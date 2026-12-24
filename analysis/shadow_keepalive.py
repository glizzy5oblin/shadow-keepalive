#!/usr/bin/env python3
"""Shadow keep-alive daemon: speak ControlProto to the ShadowStreamer control service.

Reverse-engineered from ShadowManager.exe managed IL (StreamerControlProtocol)
+ embedded ControlPayload.proto descriptor. Run ON THE REMOTE PC (the box
where ShadowStreamer listens). Cross-platform (stdlib only).

Usage
-----
  python shadow_keepalive.py --dry-run        # build frames, print hex, no socket
  python shadow_keepalive.py --once           # one connect/auth/ping cycle, then exit
  python shadow_keepalive.py                  # daemon: auth, ping every interval,
                                              #   reconnect with exponential backoff
  python shadow_keepalive.py --verbose        # DEBUG logging

Config precedence: CLI flag > environment variable > default.
  host    --host        SHADOW_HOST          127.0.0.1
  port    --port        SHADOW_PORT          7011
  interval--interval    SHADOW_INTERVAL      15.0   (seconds between pings)
  bbase   --backoff-base SHADOW_BACKOFF_BASE 1.0    (first reconnect wait, s)
  bmax    --backoff-max SHADOW_BACKOFF_MAX  60.0    (cap on reconnect wait, s)
  log     --log-file    SHADOW_LOG           <script dir>/shadow_keepalive.log
  status  --status-file SHADOW_STATUS        <script dir>/shadow_keepalive.status.json
  pid     --pid-file    SHADOW_PID           (none)

Protocol (every value below is an IL fact, see REPORT.md):
  Connect   TCP IPAddress.Loopback:7011 (SendTimeout 15000, ReceiveTimeout 50000,
            connect WaitOne 15000)
  TLS       SslStream(TLS1.2=3072), client, host=MachineName, cert validation
            callback returns true (accept anything)
  Frame     int16 version=0 (ignored) + int16 BE length + ControlProto.Message
  Envelope  Message.sender = BladeComponent{type=MANAGER(3), version="3.5.4",
            name="ShadowManager"} (field 4); payload in Message.request (field 2)
  Handshake Request.authentication (field 4) = {isSupervisionClient=true,
            isOwner=true, permissions=0}; reply status must be VALID(0)
  Keepalive Request.ping (field 2, EMPTY) -> Reply.reply.ping (field 2)

Exit codes: 0 ok / --once success; 1 config or fatal error; 130 SIGINT.
"""
import argparse
import json
import logging
import os
import random
import signal
import socket
import ssl
import struct
import sys
import time
from logging.handlers import RotatingFileHandler

HOST, PORT, INTERVAL = "127.0.0.1", 7011, 15.0
AUTH_STATUS_VALID = 0
SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
LOG_FORMAT = "%(asctime)s %(levelname)-7s %(message)s"

# ---------------------------------------------------------------- protobuf
def varint(n):
    out = bytearray()
    while True:
        b = n & 0x7F; n >>= 7
        if n: out.append(b | 0x80)
        else: out.append(b); return bytes(out)

def tag(field, wire): return varint((field << 3) | wire)
def f_var(field, val): return tag(field, 0) + varint(val)
def f_bytes(field, data): return tag(field, 2) + varint(len(data)) + data
def f_str(field, s): return f_bytes(field, s.encode())

def decode_fields(payload):
    """Yield (field_no, wire_type, value); value = int (varint) or bytes."""
    i = 0
    while i < len(payload):
        key, i = _varint(payload, i)
        fn, wt = key >> 3, key & 7
        if wt == 0:
            v, i = _varint(payload, i)
        elif wt == 2:
            ln, i = _varint(payload, i); v = payload[i:i + ln]; i += ln
        else:
            raise ValueError(f"unsupported wire type {wt}")
        yield fn, wt, v

def _varint(b, i):
    r = s = 0
    while True:
        x = b[i]; i += 1; r |= (x & 0x7F) << s
        if x < 128: return r, i
        s += 7

def subfield(payload, field_no):
    for fn, wt, v in decode_fields(payload):
        if fn == field_no and wt == 2: return v
    return None

# ---------------------------------------------------------------- envelope
def blade_component():
    return f_var(1, 3) + f_str(2, "3.5.4") + f_str(3, "ShadowManager")  # MANAGER

def message(request_field, request_bytes):
    return f_bytes(4, blade_component()) + f_bytes(request_field, request_bytes)

def auth_request():
    auth = f_var(1, 1) + f_var(2, 1)          # isSupervisionClient, isOwner
    return f_bytes(4, auth)                    # Request.authentication

def ping_request():
    return f_bytes(2, b"")                     # Request.ping, empty message

def frame(payload): return struct.pack(">hh", 0, len(payload)) + payload

# ---------------------------------------------------------------- I/O
def read_exact(sock, n):
    buf = b""
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk: raise ConnectionError("EOF from streamer")
        buf += chunk
    return buf

def read_message(sock):
    read_exact(sock, 2)                        # version (0, ignored)
    (length,) = struct.unpack(">h", read_exact(sock, 2))
    if not (0 < length < 65536): raise ValueError(f"bad frame length {length}")
    return read_exact(sock, length)

def transact(sock, payload):
    sock.sendall(frame(payload))
    return read_message(sock)

def connect(host, port, connect_timeout=15, recv_timeout=50):
    sock = socket.create_connection((host, port), timeout=connect_timeout)
    sock.settimeout(recv_timeout)
    ctx = ssl._create_unverified_context()     # SslStream accepts any cert
    return ctx.wrap_socket(sock, server_hostname=socket.gethostname())

def check_auth_reply(reply_msg):
    """reply_msg = full Message payload; returns (ok, detail)."""
    reply = subfield(reply_msg, 3)                     # Message.reply
    if reply is None:
        return False, "no reply field in envelope"
    auth = subfield(reply, 4)                           # Reply.authentication
    if auth is None:
        return False, "authentication sub-message missing"
    status = None
    for fn, wt, v in decode_fields(auth):
        if fn == 1 and wt == 0: status = v
    if status != AUTH_STATUS_VALID:
        return False, f"auth status={status} (VALID=0, INVALID=1, NETWORK=2)"
    token = subfield(auth, 2)                           # Reply.streamingToken
    return True, (f"streamingToken={len(token) if token else 0}B" if token else "no token")

# ---------------------------------------------------------------- backoff
class Backoff:
    """Exponential backoff with jitter, capped."""
    def __init__(self, base=1.0, maximum=60.0, jitter=0.2):
        self.base, self.maximum, self.jitter = base, maximum, jitter
        self.attempt = 0
    def next_delay(self):
        d = min(self.maximum, self.base * (2 ** self.attempt))
        self.attempt += 1
        return d * (1 + random.uniform(-self.jitter, self.jitter))
    def reset(self):
        self.attempt = 0

# ---------------------------------------------------------------- daemon
class KeepAlive:
    def __init__(self, cfg, log):
        self.cfg = cfg
        self.log = log
        self._shutdown = __import__("threading").Event()
        self.backoff = Backoff(cfg["backoff_base"], cfg["backoff_max"])
        self.started = time.monotonic()
        self.pings = 0
        self.failures = 0
        self.last_ping = None
        self.state = "starting"

    def install_signals(self):
        def handler(signum, _frame):
            self.log.info("signal %s received, shutting down", signal.Signals(signum).name)
            self._shutdown.set()
        for sig in (signal.SIGINT, signal.SIGTERM):
            try:
                signal.signal(sig, handler)
            except (OSError, ValueError):
                pass  # SIGTERM not deliverable on some platforms

    def write_status(self):
        if not self.cfg["status_file"]:
            return
        status = {
            "pid": os.getpid(),
            "state": self.state,
            "started_at": time.strftime("%Y-%m-%dT%H:%M:%S%z"),
            "uptime_s": round(time.monotonic() - self.started, 1),
            "last_ping_at": self.last_ping,
            "pings": self.pings,
            "failures": self.failures,
            "backoff_attempt": self.backoff.attempt,
            "host": self.cfg["host"],
            "port": self.cfg["port"],
            "interval": self.cfg["interval"],
        }
        tmp = self.cfg["status_file"] + ".tmp"
        try:
            with open(tmp, "w") as f:
                json.dump(status, f, indent=2)
            os.replace(tmp, self.cfg["status_file"])
        except OSError as e:
            self.log.warning("could not write status file: %s", e)

    def connect_auth(self, sock):
        resp = transact(sock, message(2, auth_request()))
        ok, detail = check_auth_reply(resp)
        if not ok:
            raise RuntimeError(f"authentication failed: {detail}")
        self.log.info("authenticated (%s)", detail)

    def ping(self, sock):
        resp = transact(sock, message(2, ping_request()))
        reply = subfield(resp, 3)
        if reply is None or subfield(reply, 2) is None:
            raise RuntimeError("streamer did not answer ping (no Reply.ping)")
        self.pings += 1
        self.last_ping = time.strftime("%Y-%m-%dT%H:%M:%S%z")
        self.log.debug("ping #%d ok", self.pings)

    def run_cycle(self, single=False):
        """One connection: connect -> auth -> ping loop. Raises on failure.
        single=True sends one ping then returns (used by --once)."""
        self.log.info("connecting to %s:%s", self.cfg["host"], self.cfg["port"])
        sock = connect(self.cfg["host"], self.cfg["port"])
        try:
            self.connect_auth(sock)
            self.state = "authenticated"
            next_ping = time.monotonic()   # first ping immediately after auth
            while not self._shutdown.is_set():
                if time.monotonic() >= next_ping:
                    self.ping(sock)
                    if single:
                        break
                    self.write_status()
                    next_ping = time.monotonic() + self.cfg["interval"]
                # small wake-ups keep shutdown responsive without busy-waiting
                self._shutdown.wait(timeout=min(1.0, self.cfg["interval"]))
            self.log.info("shutdown requested; closing cleanly")
        finally:
            try:
                sock.close()
            except OSError:
                pass

    def run(self):
        self.install_signals()
        self.log.info(
            "shadow-keepalive starting: host=%s port=%s interval=%.1fs "
            "backoff=%.1f..%.1fs log=%s status=%s",
            self.cfg["host"], self.cfg["port"], self.cfg["interval"],
            self.cfg["backoff_base"], self.cfg["backoff_max"],
            self.cfg["log_file"] or "(stdout)", self.cfg["status_file"] or "(none)")
        self.write_status()
        code = 0
        while not self._shutdown.is_set():
            try:
                self.run_cycle()
                self.backoff.reset()          # success -> reset backoff
            except KeyboardInterrupt:
                break
            except Exception as e:
                self.failures += 1
                self.state = "error"
                self.log.warning("cycle failed: %s; %s", e, type(e).__name__)
                if self._shutdown.is_set():
                    break
                delay = self.backoff.next_delay()
                self.log.info("reconnecting in %.1fs (attempt %d)", delay, self.backoff.attempt)
                self.write_status()
                if self._shutdown.wait(timeout=delay):
                    break
            self.state = "idle" if self.state != "error" else self.state
            self.write_status()
        self.log.info(
            "stopped after %.0fs uptime: %d pings, %d failures",
            time.monotonic() - self.started, self.pings, self.failures)
        if self.cfg["pid_file"]:
            try:
                os.remove(self.cfg["pid_file"])
            except OSError:
                pass
        if code == 130:
            sys.exit(130)

# ---------------------------------------------------------------- setup
def env(name, default):
    return os.environ.get(name, default)

def parse_args():
    ap = argparse.ArgumentParser(description="Shadow session keep-alive daemon")
    ap.add_argument("--host", default=env("SHADOW_HOST", HOST))
    ap.add_argument("--port", type=int, default=int(env("SHADOW_PORT", PORT)))
    ap.add_argument("--interval", type=float, default=float(env("SHADOW_INTERVAL", INTERVAL)))
    ap.add_argument("--backoff-base", type=float, default=float(env("SHADOW_BACKOFF_BASE", "1.0")))
    ap.add_argument("--backoff-max", type=float, default=float(env("SHADOW_BACKOFF_MAX", "60.0")))
    ap.add_argument("--log-file", default=env("SHADOW_LOG", os.path.join(SCRIPT_DIR, "shadow_keepalive.log")))
    ap.add_argument("--status-file", default=env("SHADOW_STATUS", os.path.join(SCRIPT_DIR, "shadow_keepalive.status.json")))
    ap.add_argument("--pid-file", default=env("SHADOW_PID", ""))
    ap.add_argument("--once", action="store_true", help="single cycle then exit")
    ap.add_argument("--dry-run", action="store_true", help="print frames, no socket")
    ap.add_argument("--verbose", action="store_true", help="DEBUG logging")
    return ap.parse_args()

def setup_logging(log_file, verbose):
    level = logging.DEBUG if verbose else logging.INFO
    root = logging.getLogger()
    root.setLevel(level)
    fmt = logging.Formatter(LOG_FORMAT)
    sh = logging.StreamHandler()
    sh.setFormatter(fmt)
    root.addHandler(sh)
    if log_file:
        try:
            fh = RotatingFileHandler(log_file, maxBytes=1_000_000, backupCount=3)
            fh.setFormatter(fmt)
            root.addHandler(fh)
        except OSError as e:
            root.warning("could not open log file %s: %s", log_file, e)
    return root

def write_pid(pid_file):
    if not pid_file:
        return
    try:
        with open(pid_file, "w") as f:
            f.write(str(os.getpid()))
    except OSError as e:
        print(f"warning: could not write pid file {pid_file}: {e}", file=sys.stderr)

def main():
    a = parse_args()
    if a.dry_run:
        print("auth frame:", frame(message(2, auth_request())).hex())
        print("ping frame:", frame(message(2, ping_request())).hex())
        return 0
    if a.interval <= 0:
        print("error: --interval must be > 0", file=sys.stderr)
        return 1
    setup_logging(a.log_file if not a.once else None, a.verbose)
    log = logging.getLogger("shadow_keepalive")
    cfg = {
        "host": a.host, "port": a.port, "interval": a.interval,
        "backoff_base": a.backoff_base, "backoff_max": a.backoff_max,
        "log_file": a.log_file, "status_file": a.status_file, "pid_file": a.pid_file,
    }
    ka = KeepAlive(cfg, log)
    if a.once:
        try:
            ka.run_cycle(single=True)
            ka.write_status()
            log.info("single cycle completed OK (%d ping)", ka.pings)
            return 0
        except Exception as e:
            log.error("single cycle failed: %s", e)
            return 1
    write_pid(a.pid_file)
    ka.run()
    return 0

if __name__ == "__main__":
    sys.exit(main())