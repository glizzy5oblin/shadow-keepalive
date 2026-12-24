# Shadow session keep-alive — reverse-engineering report

Status: static REA evidence (REA 7.2.0 / Ghidra 12.2) + managed IL disassembly.
No Shadow binary was executed. Every protocol constant below is cited to the
IL method it came from, so a script can be written from this document alone.
The reference implementation is `analysis/shadow_keepalive.py` — verified
end-to-end against a fake TLS server that implements this exact protocol.

## 1. Component map

| Binary | Kind | Role |
|---|---|---|
| `Streaming_Only/Core/ShadowStreamer.exe` | native C++ (protobuf, MsQuic, libssh2, ~30k fns) | streaming server on the remote PC; listens on TCP 7011 |
| `Blade Group/ShadowManager/ShadowManager.exe` | .NET managed (512 types / 3162 methods) | local session manager; **source of the whole control protocol** (`StreamerControlProtocol`, embedded `ControlPayload.proto`) |
| `Blade Group/ShadowSvsManager/ShadowSvsManager.exe` | native (libuv) | storage; `uv_tcp_keepalive()` is per-socket, NOT the session signal |
| `Blade Group/ShadowProcessator/ShadowProcessator.exe` | native | process/service manager; no Ping |
| `Shadow PC.exe` (178 MB) | Electron | local client, not the remote-PC side |

Key insight: the *manager* (client side of the control channel) is fully
managed and its IL is directly readable, so the wire protocol is a fact, not
a guess. The native ShadowStreamer side needs no further decompilation to
replicate the client.

## 2. Transport and connection parameters

Source: `StreamerControlProtocol.ConnectToStreamer_` (RVA 0xdd2c).

| Parameter | Value | IL evidence |
|---|---|---|
| Address | `IPAddress.Loopback` (127.0.0.1) | `ldsfld 0x0a0000c2` (static `IPAddress.Loopback`) |
| Port | **7011** | `ldc.i4 7011` + log string `"…Error connecting to port {0}: {1} {2}"` boxed with 7011 |
| Connect style | async `BeginConnect` | `callvirt 0x0a0000c3` |
| Connect timeout | 15000 ms | `WaitOne(15000)` (`0x0a0000c5`) |
| SendTimeout | 15000 ms | `set_SendTimeout` (`0x0a0000c0`) |
| ReceiveTimeout | 50000 ms | `set_ReceiveTimeout` (`0x0a0000c1`) |

Note: the manager connects to **loopback** — manager and streamer run on the
same PC. A keep-alive script therefore must run *on the remote PC*, or the
port must be reachable/reachable-forwarded.

## 3. TLS

Source: `ConnectToStreamer_` IL 184–261.

- `new SslStream(tcpClient.GetStream(), authenticateAsServer: false, callback)`
- The validation callback `<>c.<ConnectToStreamer_>b__15_0` (token 0x060003f6)
  is literally `ldc.i4.1; ret` → **always returns true: any certificate is
  accepted.**
- `AuthenticateAsClient(host: Environment.MachineName, certs: null,
  protocols: 3072, checkRevocation: false)`
- `3072` = `SslProtocols.Tls12` (enum value) → **TLS 1.2 only.**
- SNI / host name = the PC's machine name (for a local script, any value
  works since validation is off; use `socket.gethostname()` to mirror it).

Python equivalent: `ssl._create_unverified_context()` + `wrap_socket(sock,
server_hostname=gethostname())`.

## 4. Wire framing

Source: `BuildControlProtoMessageWithHeader` (RVA 0x1aac4, writer side) and
`SendAndReadFromStreamer_` (RVA 0xdeb4, reader side).

```
+---------+------------------+--------------------------+
| version | payload length   | ControlProto.Message     |
| int16   | int16, big-endian | protobuf serialization   |
| = 0     |                  |                          |
+---------+------------------+--------------------------+
```

- Version is written with `BinaryWriter.Write((short)0)`; the reader reads
  2 bytes and **discards** them (no validation) — value 0 is endianness-
  irrelevant.
- Length: writer does `HostToNetworkOrder(length)` before `Write(short)`;
  reader does `ToInt16` (LE) then `NetworkToHostOrder` (swap) → the length
  field is **big-endian on the wire**.
- One frame = one request, one reply. `Message.Parser.ParseFrom(payload)`
  on the reader side.

`struct.pack(">hh", 0, len(payload))` covers both header fields correctly.

## 5. Envelope — every Message carries a sender

Source: `PingRequest` / `AuthenticationRequest` IL (reflection helpers
0x0a0000d6/d7/d9) + descriptor.

```
Message {
  sender (field 4) = BladeComponent {
    type    = MANAGER (enum CompType value 3)
    version = "3.5.4"          // literal 0x7000b7b7
    name    = "ShadowManager"  // literal 0x7000b79b
  }
  request (field 2) = <one of Request>
}
```

CompType enum: 0 UNKNOWN, 1 CAPTURE, 2 RENDERER, **3 MANAGER**, 4 INSTALLER,
5 VMPROXY.

## 6. Handshake — Authentication (first frame on every connection)

Source: `AuthenticationRequest` (RVA 0xe298) + `BuildAuthenticationMessage_`.

Request side (`Request.authentication`, field 4):

```
Authentication {
  isSupervisionClient = true   // set via reflection helper, both IL paths
  isOwner             = true
  permissions         = 0      // default; never set
  // vmToken/sessionUniqueId/connectionUniqueId/capabilities: NOT set
}
```

Reply side (`Reply.authentication`, field 4):

```
Authentication {
  status         = enum { VALID=0, INVALID=1, NETWORK=2 }
  streamingToken = bytes        // returned; may be empty locally
  ...
}
```

- `Error.MISSING_AUTHENTICATION` (Reply.Error field 1, enum value 1) is the
  failure the manager checks for.
- **No client credential is transmitted** — the manager's auth request is
  pure role flags. (This is what makes a standalone keep-alive script
  plausible; see §10 caveats.)

## 7. Keep-alive — Ping

Source: `BuildPingRequest_` (RVA 0xdcd8) + descriptor + `PingRequest` (RVA 0xea9c).

```
Request.ping (field 2) = Ping {}      // EMPTY message, no fields
Reply.ping  (field 2) = Ping {}      // empty mirror
```

Caller chain: `ShadowManagerServer.IsStreamerReachableMessage` →
`StreamerControlProtocol.PingRequest()` (returns bool) →
`SendAndReadFromStreamer_`. On the server side the string
`"ControlProto.Request.Ping"` / `"ControlProto.Reply.Ping"` exists in
ShadowStreamer at file offset 11546272 (.rdata; the protobuf descriptor is
referenced via data pointers, which is why no code xref was found).

`Request.LastInput` (field 22) and `Reply.LastInput.secondsSinceLastInput`
(field 1) exist too — the protocol also tracks user input, and
`Reply.State.Activity` carries per-channel inactivity counters
(`videoInactivity`, `mouseInactivity`, `keyboardInactivity`,
`durationSincelastInput`…). Session expiry is plausibly driven by these,
not by TCP presence — see §10.

## 8. Full session sequence

```
client                                    ShadowStreamer (remote PC)
  | TCP connect 127.0.0.1:7011, 15s timeout
  | TLS 1.2, accept-any-cert, SNI=MachineName
  |--------------------------------------------------->
  | frame: version 0 + len + Message{
  |        sender=MANAGER, request=Authentication}
  | <--------------------------------------------------- (reply)
  | Reply{authentication={status=VALID, streamingToken=…}}
  |
  | every interval: frame Message{sender=MANAGER,
  |        request=Ping{}}
  | <--------------------------------------------------- Reply{ping={}}
  | (repeat; on error: reconnect from scratch, re-auth)
```

## 9. Byte-level reference frames

From `shadow_keepalive.py --dry-run`:

```
auth frame (38 bytes):
  00 00 00 22                                   header: ver=0, len=0x22
  22 18 08 03 12 05 33 2e 35 2e 34 1a 0d 53 68  Message.sender(4)=BladeComponent{
  61 64 6f 77 4d 61 6e 61 67 65 72                type=3, ver="3.5.4", name="ShadowManager"}
  12 06 22 04 08 01 10 01                       Message.request(2)=Request{
                                                  authentication(4)=
                                                  {isSupervisionClient=1, isOwner=1}}

ping frame (34 bytes):
  00 00 00 1e                                   header: ver=0, len=0x1e
  22 18 08 03 12 05 33 2e 35 2e 34 1a 0d 53 68  sender (same as above)
  61 64 6f 77 4d 61 6e 61 67 65 72
  12 02 12 00                                   request(2)=Request{ ping(2)=Ping{} }
```

Expected reply for ping: `00 00 <len> 22 … 1a <len> 12 00` — Message with
`reply(3)` containing `ping(2)`.

## 10. Caveats and open questions (verify live before relying on this)

1. **Interval / timeout**: the IL gives no ping interval — `IsStreamerReachableMessage`
   is called ad hoc. The 15 s default in the script is a guess; measure the
   streamer's idle cutoff live (stop pinging, watch when the session dies).
2. **Ping may not be the whole keep-alive**: `Reply.State.Activity` tracks
   per-channel inactivity (video/mouse/keyboard/audio) and
   `durationSincelastInput`. If session expiry keys off *input* inactivity,
   a ping may keep the socket alive but not the session. Check whether a
   real session stays up with only control-channel traffic.
3. **Auth may not be the only gate**: `isSupervisionClient`/`isOwner` are
   role flags, but the streamer may still require a valid `streamingToken`
   or session registration (`RegisterSession`) before accepting pings. The
   fake-server test proves the *client* side; server-side acceptance is
   unverified against the real binary.
4. **Sleep inhibition**: no `SetThreadExecutionState`/`ES_CONTINUOUS` string
   exists in any surveyed binary, so "keeping the PC awake" is not done via
   that API. If the PC sleeps when idle, the session may die regardless of
   pings — test with the PC actually idle.
5. **Port scope**: 7011 is loopback-bound from the manager's perspective.
   If ShadowStreamer binds only 127.0.0.1, remote scripting needs to run on
   the PC itself (or via a forward).

## 11. Evidence index (claim → source)

| Claim | Source |
|---|---|
| Port 7011, Loopback, timeouts 15000/50000/15000 | `ConnectToStreamer_` RVA 0xdd2c |
| TLS 1.2, accept-any-cert, SNI=MachineName | `ConnectToStreamer_` IL 184–261; callback 0x060003f6 (`ldc.i4.1; ret`) |
| Header = int16 ver(0) + int16 BE len | `BuildControlProtoMessageWithHeader` 0x1aac4; `SendAndReadFromStreamer_` 0xdeb4 (`NetworkToHostOrder`) |
| Message fields 1..5, BladeComponent 1..3 | descriptor (`ControlPayload.proto`, base64 @ offset 508625) |
| CompType.MANAGER=3, version "3.5.4", name "ShadowManager" | descriptor + literals 0x7000b79b/0x7000b7b7 |
| Auth flags {supervision, owner}=true, permissions=0 | `AuthenticationRequest` 0xe298 + `BuildAuthenticationMessage_` |
| Reply.Authentication.Status VALID=0/INVALID=1/NETWORK=2 | descriptor |
| Error.MISSING_AUTHENTICATION=1 | descriptor (`Reply.Error`) |
| Request.Ping field 2 empty; Reply.Ping field 2 | descriptor + `BuildPingRequest_` 0xdcd8 |
| Ping caller = IsStreamerReachableMessage | managed-members JSON (`ShadowManagerServer`) |
| "ControlProto.Request.Ping" string in streamer | file offset 11546272 in ShadowStreamer.exe (.rdata) |
| Input-inactivity tracking exists | descriptor: `Request.LastInput`, `Reply.LastInput.secondsSinceLastInput`, `Reply.State.Activity.*Inactivity` |

## 12. Reproduction / tooling

- Driver: `analysis/run_rea_keepalive.sh` (resumable; `state.tsv` checkpoints,
  flock, atomic writes, Ghidra journal resume). Rerun after any drop.
- Managed evidence: `analysis/evidence/managed-members-ShadowManager.json`
  (512 types, 3162 methods, full IL anchors).
- Descriptor extraction: base64 string chunks (60 chars, offset step 122 from
  508625) → `analysis/ControlPayload.pb` → decoded to
  `analysis/ControlPayload.proto`.
- String evidence: `analysis/strings/*.json` (paged 8 MiB windows).
- Keep-alive script: `analysis/shadow_keepalive.py` (stdlib only; `--dry-run`,
  `--once`, `--interval`, `--host`, `--port`).

## 13. Resumable driver usage

```bash
./analysis/run_rea_keepalive.sh                          # all phases, resumable
PHASES=decompile DECOMPILE_LIMIT=200 ./analysis/run_rea_keepalive.sh
# background:
nohup ./analysis/run_rea_keepalive.sh >> analysis/run.log 2>&1 &
```