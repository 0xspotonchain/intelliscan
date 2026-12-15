#!/usr/bin/env bash
# IntelliScan guard 🦞 v1.3.0 — revive VM runner (all 77 equal) if dead. NEVER restart after HIT.
# 1 thread only: shares VM CPU with NFSW (2 threads), do not starve it.
set -u
ROOT="$HOME/workspace/intelliscan"
LOGDIR="$ROOT/logs"; mkdir -p "$LOGDIR"
# Hit marker = stop forever, alert only.
if ls "$LOGDIR"/HIT-puzzle*.json >/dev/null 2>&1; then
  echo "$(date -Is) HIT marker present — IntelliScan stopped forever, not restarting" >> "$LOGDIR/guard.log"
  exit 0
fi
if pgrep -f "^node node/run.mjs --mode equal" >/dev/null 2>&1; then
  exit 0 # alive
fi
cd "$ROOT" || exit 1
nohup node node/run.mjs --mode equal --threads 1 >> "$LOGDIR/runner.out" 2>&1 &
echo "$(date -Is) started IntelliScan pid=$! mode=all-77-equal threads=1" >> "$LOGDIR/guard.log"
# cap logs (counts only, no keys ever)
for f in "$LOGDIR/intelliscan.log" "$LOGDIR/runner.out" "$LOGDIR/guard.log"; do
  [ -f "$f" ] && [ "$(stat -c%s "$f" 2>/dev/null || echo 0)" -gt 1048576 ] && tail -c 262144 "$f" > "$f.tmp" && mv "$f.tmp" "$f"
done
exit 0
