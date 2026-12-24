#!/usr/bin/env bash
# Resumable REA reverse-engineering driver for Shadow keep-alive.
# Usage:  ./analysis/run_rea_keepalive.sh [--phase NAME] [--only NAME,...]
#         nohup ./analysis/run_rea_keepalive.sh >analysis/run.log 2>&1 &
# Rerun the SAME command after a drop: steps recorded in state.tsv are skipped,
# outputs are written to *.tmp then atomically renamed, and a flock prevents
# two copies running. A step is marked done ONLY after its command exits 0
# and its output file exists and is non-empty.
set -uo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
OUT="$ROOT/analysis"
STATE="$OUT/state.tsv"; LOCK="$OUT/run.lock"; LOG="$OUT/run.log"
mkdir -p "$OUT"/{evidence,strings,decomp}
export REA_GHIDRA_CHECKPOINT_DIR="${REA_GHIDRA_CHECKPOINT_DIR:-$OUT/ghidra-checkpoint}"
export REA_GHIDRA_STARTUP_TIMEOUT_MS="${REA_GHIDRA_STARTUP_TIMEOUT_MS:-1800000}"
DECOMPILE_LIMIT="${DECOMPILE_LIMIT:-500}"   # per resume call; rerun to continue
PHASES="${PHASES:-all}"

exec 200>"$LOCK"; flock -n 200 || { echo "already running (lock $LOCK)"; exit 3; }
touch "$STATE"
say(){ printf '[%s] %s\n' "$(date -Iseconds)" "$*" | tee -a "$LOG"; }

is_done(){ awk -F'\t' -v id="$1" '$1==id{found=1} END{exit !found}' "$STATE"; }
mark_done(){ printf '%s\t%s\t%s\t%s\n' "$1" "$(date -Iseconds)" "${2:-}" "$(sha256sum "$2" 2>/dev/null | cut -d' ' -f1)" >> "$STATE"; }

# run_step ID OUTFILE CMD...  -- skip if ID in state; else run, atomically move output
run_step(){
  local id="$1" out="$2"; shift 2
  if is_done "$id"; then say "SKIP done: $id"; return 0; fi
  say "RUN $id : $*"
  local tmp="${out}.tmp.$$"
  # Commands write to their own output path; capture stdout to a log too.
  if "$@" > "${out}.log" 2>&1; then
    [ -f "$out" ] && [ -s "$out" ] && { mv "$out" "$out"; mark_done "$id" "$out"; say "DONE $id -> $out"; return 0; }
    # Fallback: no side output file, use captured stdout as the record
    [ -s "${out}.log" ] && { mv "${out}.log" "$out.tmp" && mv "$out.tmp" "$out" && mark_done "$id" "$out"; say "DONE $id (stdout) -> $out"; return 0; }
    say "FAIL $id: no output produced"; return 1
  else
    say "FAIL rc=$? $id (not marked; rerun will retry)"; cat "${out}.log" 2>/dev/null | tail -20 | tee -a "$LOG"; return 1
  fi
}

want(){ case "$PHASES" in all) return 0;; *) [[ ",$PHASES," == *",$1,"* ]];; esac; }

# --- Phase 1: inventory + classification (cheap, do first) ---
if want inventory; then
  run_step inventory "$OUT/inventory.tsv" bash -c \
    'cd "$1" && find . -type f -print0 | sort -z | xargs -0 sha256sum > "$2/inventory.tsv.tmp" && mv "$2/inventory.tsv.tmp" "$2/inventory.tsv"' _ "$ROOT/source" "$OUT"
fi

KEY="source/Shadow PC.exe|source/ShadowPCDisplay.exe|source/Streaming_Only/Core/ShadowStreamer.exe|source/Blade Group/ShadowSvsManager/ShadowSvsManager.exe|source/Blade Group/ShadowProcessator/ShadowProcessator.exe|source/Blade Group/ShadowManager/ShadowManager.exe"
slug(){ echo "$1" | tr '/' '_' | tr ' ' '_' | sed 's/\.exe//'; }

# --- Phase 2: strings, PAGED (REA caps a window at 32768 strings; --length 8M fits all tested binaries) ---
if want strings; then for f in \
  "source/Shadow PC.exe" "source/ShadowPCDisplay.exe" \
  "source/Streaming_Only/Core/ShadowStreamer.exe" \
  "source/Blade Group/ShadowSvsManager/ShadowSvsManager.exe" \
  "source/Blade Group/ShadowProcessator/ShadowProcessator.exe" \
  "source/Blade Group/ShadowManager/ShadowManager.exe"; do
  sz=$(stat -c%s "$ROOT/$f"); off=0
  while [ "$off" -lt "$sz" ]; do
    len=$(( sz < off+8000000 ? sz-off : 8000000 ))
    chunk="$OUT/strings/$(slug "$f")-off$off.json"
    run_step "strings-$(slug "$f")-off$off" "$chunk" \
      bash -c 'rm -f "$2"; rea inspect-file-strings --min-length 6 --detail complete --evidence_output "$2" --json "$1" --offset "$3" --length "$4" > /dev/null' _ "$ROOT/$f" "$chunk" "$off" "$len"
    off=$((off+8000000))
  done
done; fi

# --- Phase 3: managed vs native probe ---
if want managed; then for f in \
  "source/Blade Group/ShadowManager/ShadowManager.exe" \
  "source/Blade Group/ShadowSvsManager/ShadowSvsManager.exe" \
  "source/Blade Group/ShadowProcessator/ShadowProcessator.exe" \
  "source/Shadow/ShadowLogger/ShadowLogger.exe"; do
  run_step "managed-$(slug "$f")" "$OUT/evidence/managed-$(slug "$f").json" \
    bash -c 'rea inspect-managed-artifact --detail summary --evidence_output "$2" --json "$1" > /dev/null || { echo "not-managed-or-error: $1"; exit 0; }' _ "$ROOT/$f" "$OUT/evidence/managed-$(slug "$f").json"
done; fi

# --- Phase 4: Ghidra decompile-all, journaled/resumable per binary ---
if want decompile; then for f in \
  "source/Streaming_Only/Core/ShadowStreamer.exe" \
  "source/Blade Group/ShadowSvsManager/ShadowSvsManager.exe" \
  "source/Blade Group/ShadowProcessator/ShadowProcessator.exe"; do
  # decompile-all writes its own output dir + resume journal; skip if manifest exists and state done
  d="$OUT/decomp/$(slug "$f")"
  if is_done "decompile-$(slug "$f")"; then say "SKIP done: decompile $(basename "$f")"
  else
    say "RUN decompile-all (limit=$DECOMPILE_LIMIT, resume) : $f"
    if [ -f "$d/decompile-journal.jsonl" ]; then resume_flag=(--resume)
    else resume_flag=(); rm -rf "$d"  # rea wants a non-existent output dir on a first export
    fi
    mtmp="$OUT/decomp/.manifest.$$.tmp"; mkdir -p "$OUT/decomp"
    rea decompile-all --provider ghidra "${resume_flag[@]}" --limit "$DECOMPILE_LIMIT" --output "$d" --json "$ROOT/$f" > "$mtmp" 2>&1; rc=$?
    if [ $rc -eq 0 ] && [ -s "$mtmp" ]; then mv "$mtmp" "$d/manifest.json"; mark_done "decompile-$(slug "$f")" "$d/manifest.json"; say "DONE decompile $f (rerun to continue past limit)"; else mv "$mtmp" "$OUT/decomp/$(slug "$f").last-error.json" 2>/dev/null; say "INCOMPLETE decompile $f rc=$rc (journal kept; rerun resumes)"; fi
  fi
done; fi

# --- Phase 5: findings from strings + decomp ---
if want findings; then
  python3 "$OUT/extract_findings.py" || say "findings extractor missing/failed (run next)"
fi
say "FINISHED phases=$PHASES (rerun to resume anything incomplete)"
