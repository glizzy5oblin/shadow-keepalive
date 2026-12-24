# Shadow keep-alive daemon — deployment

The daemon keeps a Shadow session alive by speaking `ControlProto` to the
ShadowStreamer control service: connect, TLS, authenticate, then ping every
N seconds, reconnecting with exponential backoff if the link drops.

Protocol source and evidence: `REPORT.md`. Wire facts (port, TLS, framing,
auth, ping) are all IL-derived — see the evidence index there.

## Files

| File | What |
|---|---|
| `shadow_keepalive.py` | the daemon (stdlib only, cross-platform) |
| `shadow-keepalive.service` | systemd unit (Linux) |
| `install-windows-task.ps1` | registers a Windows Scheduled Task |
| `test_fake_server.py` | end-to-end test vs a fake TLS ShadowStreamer |
| `test_reconnect.py` | verifies backoff + reconnect after a dropped link |

## Run modes

```
python3 shadow_keepalive.py --dry-run     # print frame hex, no socket
python3 shadow_keepalive.py --once        # one connect/auth/ping, then exit
python3 shadow_keepalive.py               # daemon: ping loop + reconnect
python3 shadow_keepalive.py --verbose     # DEBUG logging
```

Config precedence: CLI flag > env var > default. Env vars:
`SHADOW_HOST`, `SHADOW_PORT`, `SHADOW_INTERVAL`, `SHADOW_BACKOFF_BASE`,
`SHADOW_BACKOFF_MAX`, `SHADOW_LOG`, `SHADOW_STATUS`, `SHADOW_PID`.

Defaults: host `127.0.0.1`, port `7011`, interval `15s`, backoff `1..60s`.

It writes a rotating log (`shadow_keepalive.log`, 1 MB x3) and a status JSON
(`shadow_keepalive.status.json`: state, uptime, last ping, ping/failure
counts, backoff attempt) next to the script. Both paths are overridable.

## Linux (systemd)

```
sudo cp shadow-keepalive.service /etc/systemd/system/
# edit the EXECSTART + User lines (absolute paths)
sudo systemctl daemon-reload
sudo systemctl enable --now shadow-keepalive
journalctl -u shadow-keepalive -f
systemctl status shadow-keepalive
```

## Windows (Task Scheduler)

The real target is the Windows PC running ShadowStreamer. From an elevated
PowerShell, in this folder:

```
.\install-windows-task.ps1                      # AtLogon trigger, defaults
.\install-windows-task.ps1 -Port 7011 -Interval 15
.\install-windows-task.ps1 -Trigger AtStartup   # run at boot (SYSTEM account)
```

Start/inspect/uninstall:

```
Start-ScheduledTask   -TaskName ShadowKeepAlive
Get-ScheduledTaskInfo -TaskName ShadowKeepAlive
Unregister-ScheduledTask -TaskName ShadowKeepAlive -Confirm:$false
```

The installer prefers `pythonw.exe` (no console window). The task runs the
script continuously; because the daemon reconnects internally, the task only
needs to keep the process alive (it restarts up to 3x/minute if it dies, and
the 3-day execution cap is disabled).

## Verify before trusting it

```
python3 test_fake_server.py   # full auth+ping cycle against a fake server -> PASS
python3 test_reconnect.py     # server drops the link -> client backs off+reconnects -> PASS
```

## Known caveats (see REPORT.md §10)

- The ping interval is a guess until measured against the real streamer's
  idle cutoff.
- Session expiry may key off *input* inactivity, not just control-channel
  pings — confirm a real session survives ping-only traffic.
- Port 7011 is loopback-bound from the manager's view; run the daemon ON the
  remote PC (or forward the port).