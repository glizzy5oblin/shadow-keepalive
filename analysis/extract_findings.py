#!/usr/bin/env python3
"""Scan REA string chunks (+ decomp/) for keep-alive/session keywords -> FINDINGS.md.
Static evidence only: a string hit is a candidate, not proof of execution.
Rerunnable; overwrites FINDINGS.md from current chunks."""
import json, glob, re, collections, pathlib
ROOT = pathlib.Path(__file__).resolve().parent
KEYWORDS = [
    r"keep.?alive", r"heartbeat", r"ping", r"pong", r"idle", r"session",
    r"timeout", r"shutdown", r"SetThreadExecutionState", r"SetThreadExecution",
    r"ES_CONTINUOUS|ES_SYSTEMREQUIRED|ES_AWAYMODE", r"SetTimer|KillTimer",
    r"websocket|wss?://", r"quic", r"msquic", r"\bssh\b", r"blade",
    r"shadowapi|shadow\.tech|api\.shadow|play\.shadow", r":\d{4,5}\b",
    r"disconnect", r"reconnect", r"standby|suspend", r"wake", r"power",
]
PAT = re.compile("|".join(KEYWORDS), re.I)
def load_strings(p):
    try: d = json.load(open(p))
    except Exception: return []
    if "records" in d and d["records"]:
        nr = d["records"][0].get("normalized_result", {})
        return nr.get("strings", []) if isinstance(nr, dict) else []
    nr = d.get("normalized_result", d)
    return nr.get("strings", []) if isinstance(nr, dict) else []
hits = collections.defaultdict(list)
for p in sorted(glob.glob(str(ROOT / "strings" / "*.json"))):
    for s in load_strings(p):
        v = s.get("value","")
        if PAT.search(v): hits[pathlib.Path(p).name].append((s.get("offset"), v[:200]))
rows = []
for name, lst in sorted(hits.items()):
    rows.append((name, len(lst)))
# Decomp hits
decomp_hits = []
for p in sorted(glob.glob(str(ROOT / "decomp" / "*" / "*.c"))) + sorted(glob.glob(str(ROOT / "decomp" / "*" / "*"))):
    if not p.endswith((".c", ".txt")): continue
    try: text = open(p, errors="ignore").read()
    except Exception: continue
    n = len(PAT.findall(text))
    if n: decomp_hits.append((p.replace(str(ROOT)+"/",""), n))
out = [ "# Shadow keep-alive — REA findings (static, string-level)\n",
        "Source: `rea inspect-file-strings --detail complete`, paged at 8 MiB windows "
        "(REA caps a window at 32768 strings). A hit is a CANDIDATE only — function-level "
        "confirmation needs the Ghidra decomp phase.\n",
        f"## String hits by evidence file ({len(hits)} files)\n",
        "| file | hits |", "|---|---:|"]
for name, c in rows: out.append(f"| {name} | {c} |")
out.append("\n## Sample hits (offset: value)\n")
shown = 0
for name in sorted(hits):
    for off, v in hits[name]:
        if shown < 120:
            out.append(f"- `{name}` @{off}: {v}"); shown += 1
out.append(f"\n({len([x for lst in hits.values() for x in lst])} total hits, first {shown} shown)\n")
out.append(f"\n## Decomp hits\n")
if decomp_hits:
    for p, n in decomp_hits[:40]: out.append(f"- {p}: {n}")
else:
    out.append("- none yet (decompile phase not run / no .c yet)")
(ROOT/"FINDINGS.md").write_text("\n".join(out) + "\n")
print(f"wrote FINDINGS.md: {len(hits)} files, {sum(c for _,c in rows)} hits")
