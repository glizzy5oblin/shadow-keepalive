# Shadow Keep-Alive

> Reverse-engineered session keep-alive for the Shadow remote-PC streaming
> protocol — keep a Shadow host's control session alive without a direct
> connection.

[![Python](https://img.shields.io/badge/python-3.8%2B-blue)](#requirements)
[![deps](https://img.shields.io/badge/deps-stdlib%20only-green)](#requirements)
[![platform](https://img.shields.io/badge/platform-Windows%20%7C%20Linux-lightgrey)](#deployment)

**TL;DR** — a single stdlib-only Python script that connects to the Shadow
Streamer control service (TCP `:7011`, TLS 1.2), authenticates, and sends an
empty `Ping` message on a fixed interval — reconnecting with exponential
backoff if the link drops. The whole protocol was recovered by reverse
engineering `ShadowManager.exe`'s managed IL and its embedded protobuf
descriptor. No binaries are distributed with this repo.

---

## What this is

`Shadow` is a cloud PC / game-streaming product. Its remote host runs a
**ShadowStreamer** service that keeps a session alive over a control channel.
This project reproduces the *client side* of that channel so a script can keep
the session (and thus the remote PC) from going idle/disconnected — useful for
automation, self-hosted setups, or just understanding the protocol.

Everything here was derived by **static reverse engineering**:

1. Inventory + string extraction across the Shadow binaries (REA / Ghidra).
2. Managed-IL disassembly of `ShadowManager.exe` (the .NET component that owns
   the control protocol).
3. Extraction of the embedded `ControlPayload.proto` descriptor straight out of
   the binary's string literals.
4. A resumable RE driver so the whole analysis is reproducible.

The result is a complete, evidence-backed wire spec (`analysis/REPORT.md`) and a
working, tested daemon (`analysis/shadow_keepalive.py`).

## Why a keep-alive?

When a Shadow session has no active input/connection, the host can drop it.
The control protocol has an explicit **Ping** request/reply. Sending it
periodically tells the streamer "still here." This repo implements that ping
loop — plus the auth handshake and TLS framing needed to speak the protocol at
all.

## How it works

```
 client (this daemon)                        ShadowStreamer  (remote PC, :7011)
      |                                             |
      |--- TCP connect ---------------------------->|
      |--- TLS 1.2 handshake (any cert accepted) -->|
      |--- Message { sender = MANAGER,              |
      |            request = Authentication } ----->|
      |<------------------------------------------- |
      |--- Reply { authentication.status = VALID }<-|
      |                                             |
      |===== session alive, channel established =====|
      |--- Message { request = Ping } ------------->|   every N seconds
      |<------------------------------------------- |
      |--- Reply { reply.ping } ------------------- |
```

### Wire format (all values IL-derived — see `analysis/REPORT.md`)

| Layer | Detail |
|---|---|
| **Transport** | TCP to `127.0.0.1:7011` (loopback — manager and streamer are co-located) |
| **TLS** | 1.2 only (`SslProtocols 3072`); client; SNI = machine name; **certificate validation disabled** (the IL callback returns `true` unconditionally) |
| **Frame** | `int16 version (=0, ignored)` + `int16 big-endian length` + protobuf `ControlProto.Message` |
| **Envelope** | every `Message` carries `sender = BladeComponent{ type=MANAGER(3), version="3.5.4", name="ShadowManager" }` (field 4); the payload lives in `Message.request` (field 2) |
| **Handshake** | `Request.authentication` (field 4) = `{ isSupervisionClient=true, isOwner=true, permissions=0 }` — **no token**; reply `status` must be `VALID(0)` |
| **Keep-alive** | `Request.ping` (field 2) is an **empty** message; the streamer answers with `Reply.reply.ping` |

The reference `.proto` is `analysis/ControlPayload.proto`.

## Requirements

- **Python 3.8+** (stdlib only — `socket`, `ssl`, `struct`, `logging`, etc. No
  pip, no venv, no third-party packages.)
- Runs on the machine where ShadowStreamer listens (the **remote PC**). Because
  the control port is loopback-bound, run the daemon *on* the host, or forward
  the port.
- A legal copy of the Shadow binaries if you want to re-run the RE analysis
  (they are **not** included — see [Legal](#legal--responsible-use)).

## Quick start

```bash
cd analysis

# see the exact frames it would send (no socket)
python3 shadow_keepalive.py --dry-run

# one connect/auth/ping cycle, then exit (sanity check)
python3 shadow_keepalive.py --once --host 127.0.0.1 --port 7011

# the daemon: auth, ping every 15s, reconnect with backoff
python3 shadow_keepalive.py
```

It writes a rotating log (`shadow_keepalive.log`) and a status heartbeat
(`shadow_keepalive.status.json`) next to itself.

## Usage

### Modes

| Flag | Effect |
|---|---|
| `--dry-run` | print auth + ping frame hex, open no socket |
| `--once` | single connect → auth → ping, then exit (0 on success) |
| *(none)* | daemon: connect, auth, ping loop, reconnect on failure |
| `--verbose` | DEBUG-level logging |

### Configuration

Precedence: **CLI flag > environment variable > default.**

| Env var | CLI | Default | Meaning |
|---|---|---|---|
| `SHADOW_HOST` | `--host` | `127.0.0.1` | streamer address |
| `SHADOW_PORT` | `--port` | `7011` | streamer control port |
| `SHADOW_INTERVAL` | `--interval` | `15.0` | seconds between pings |
| `SHADOW_BACKOFF_BASE` | `--backoff-base` | `1.0` | first reconnect wait (s) |
| `SHADOW_BACKOFF_MAX` | `--backoff-max` | `60.0` | reconnect-wait cap (s) |
| `SHADOW_LOG` | `--log-file` | `./shadow_keepalive.log` | log path |
| `SHADOW_STATUS` | `--status-file` | `./shadow_keepalive.status.json` | heartbeat path |
| `SHADOW_PID` | `--pid-file` | *(none)* | PID file to prevent double-launch |

Example — ping every 10s against a non-default host:

```bash
SHADOW_HOST=10.0.0.5 SHADOW_INTERVAL=10 python3 shadow_keepalive.py
```

## Deployment

Full steps in [`analysis/DEPLOY.md`](analysis/DEPLOY.md); summaries:

### Linux — systemd

```bash
sudo cp analysis/shadow-keepalive.service /etc/systemd/system/
# edit ExecStart + User (absolute paths)
sudo systemctl daemon-reload
sudo systemctl enable --now shadow-keepalive
journalctl -u shadow-keepalive -f
```

### Windows — Task Scheduler

The real target is the Windows PC running ShadowStreamer. From an elevated
PowerShell in the repo root:

```powershell
.\analysis\install-windows-task.ps1                      # AtLogon, defaults
.\analysis\install-windows-task.ps1 -Trigger AtStartup   # run at boot (SYSTEM)
```

The installer prefers `pythonw.exe` (no console window), restarts the task if
the process dies, and disables the 3-day execution cap.

## Testing & verification

Both tests spin up a **fake TLS ShadowStreamer** that implements the exact
protocol, then drive the daemon against it:

```bash
cd analysis
python3 test_fake_server.py   # full auth+ping cycle          -> PASS
python3 test_reconnect.py     # server drops link; backoff+reconnect -> PASS
```

`test_reconnect.py` actively closes the first connection after one ping and
asserts the daemon backs off, reconnects, and re-authenticates.

## Repository layout

```
shadow-decomp/
├── README.md                     ← you are here
├── .gitignore
├── analysis/
│   ├── shadow_keepalive.py       # ★ the keep-alive daemon
│   ├── REPORT.md                 # ★ protocol spec + evidence index (IL-cited)
│   ├── ControlPayload.proto      # control messages, extracted from the binary
│   ├── DEPLOY.md                 # systemd + Task Scheduler install notes
│   ├── shadow-keepalive.service  # systemd unit
│   ├── install-windows-task.ps1  # Windows Task Scheduler installer
│   ├── test_fake_server.py       # end-to-end protocol test
│   ├── test_reconnect.py         # backoff + reconnect test
│   ├── run_rea_keepalive.sh      # resumable RE driver (inventory→strings→IL→proto)
│   ├── FINDINGS.md               # RE keyword findings across the binaries
│   └── inventory.tsv             # sha256 inventory of every surveyed file
└── source/                       # ← Shadow binaries (NOT committed — see Legal)
```

**Not committed** (large, regenerable, or copyright-sensitive — see
`.gitignore`): `source/` (the binaries), `analysis/ghidra-checkpoint/`,
`analysis/decomp*/`, `analysis/evidence/`, `analysis/strings/`, and all logs.
The RE driver regenerates them from the binaries.

## Reverse-engineering methodology

The analysis is reproducible with [`analysis/run_rea_keepalive.sh`](analysis/run_rea_keepalive.sh),
which checkpoints progress to `state.tsv` (so it survives interruption) and
runs: inventory → string extraction → managed-type/member dumps → Ghidra
decompilation → findings.

Key techniques that cracked this protocol:

- **Managed IL over native decomp.** The native C++ binaries have fully mangled
  names (no symbol-level filtering works). But the control protocol lives in
  `ShadowManager.exe`, a .NET assembly whose IL is directly readable — so the
  wire protocol became a *fact*, not a guess.
- **Descriptor extraction.** The `ControlPayload.proto` schema is embedded in
  `ShadowManager.exe` as base64 string chunks. Decoding those chunks yields the
  exact field numbers, enums, and message shapes (`ControlPayload.proto`).
- **Call-chain tracing.** `IsStreamerReachableMessage → PingRequest() →
  SendAndReadFromStreamer_` pins down who pings, when, and over what socket.

## Limitations & caveats

These are honest unknowns — see `analysis/REPORT.md` §10 for the full list:

- **The ping interval (15 s) is a starting guess**, not a measured value. The
  streamer's real idle cutoff hasn't been observed; tune it live.
- **Ping may not be the whole story.** The protocol also tracks *input*
  inactivity (`Request.LastInput`, `Reply.State.*Inactivity`). If session
  expiry keys off user input rather than control-channel presence, ping-only
  traffic may not be enough.
- **Auth has no token in the IL**, but the server might still require a valid
  `streamingToken` or session registration before accepting pings. The client
  side is verified; server-side acceptance against the real binary is not.
- **Port 7011 is loopback-bound** from the manager's perspective. Run the
  daemon on the host itself.
- **No sleep-inhibition API** was found in the binaries (`SetThreadExecutionState`
  is absent), so "keeping the PC awake" isn't done that way.

## Legal & responsible use

- This is **reverse engineering for research, interoperability, and personal /
  self-hosted use.** It is **not** affiliated with, endorsed by, or certified by
  the makers of Shadow.
- **No Shadow binaries, code, or data are committed here.** The `source/`
  directory (where the binaries live) is git-ignored; you must obtain a legal
  copy yourself to reproduce the analysis.
- Reproducing or using this protocol **may violate Shadow's Terms of Service /
  EULA.** Use at your own risk and responsibility; you are accountable for
  complying with the product's terms and applicable law.
- **No warranty.** Provided "as is," without any, for the purposes stated above.

## Roadmap / open questions

- [ ] Measure the streamer's real idle timeout and set `--interval` from data.
- [ ] Confirm whether a real session survives ping-only traffic (vs. requiring
      input events).
- [ ] Verify server-side auth acceptance against a live ShadowStreamer.
- [ ] Optional: a `--report` mode that dumps the last N status heartbeats.

## Acknowledgments

Protocol recovery driven by the **REA** reverse-engineering CLI (Ghidra-backed)
plus managed-IL disassembly of `ShadowManager`. See `analysis/FINDINGS.md` and
`analysis/REPORT.md` for the full evidence trail.