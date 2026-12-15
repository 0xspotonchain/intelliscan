#!/bin/bash
# IntelliScan Hybrid guard 🦞 v2.0.0 — revive hybrid orchestrator if dead,
# NEVER restart after a HIT marker. Deco approved swap JS -> hybrid native
# 2026-12-15. 1 thread, all 77 puzzles equally, shares CPU with NFSW.
set -u
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
PIDFILE="$ROOT/logs/hybrid.pid"
mkdir -p "$ROOT/logs"
if ls "$ROOT"/logs/HIT-puzzle*.json >/dev/null 2>&1; then
  echo "$(date -u +%FT%TZ) HIT marker present — not restarting" >> "$ROOT/logs/hybrid-guard.log"
  exit 0
fi
if pgrep -f "node native/orchestrator.mjs --threads 1" >/dev/null 2>&1; then
  exit 0 # healthy, quiet
fi
cd "$ROOT" || exit 1
# Rebuild native binary if missing (VM replacement wipes it; -march=native)
if [ ! -x native/intelliscan-native ]; then
  make -C native >> logs/hybrid-guard.log 2>&1 || { echo "$(date -u +%FT%TZ) native build FAILED" >> logs/hybrid-guard.log; exit 1; }
fi
nohup node native/orchestrator.mjs --threads 1 >> logs/hybrid-runner.out 2>&1 &
echo $! > "$PIDFILE"
echo "$(date -u +%FT%TZ) hybrid revived pid=$(cat "$PIDFILE") mode=all-77-equal threads=1" >> "$ROOT/logs/hybrid-guard.log"
for f in logs/hybrid.log logs/hybrid-runner.out logs/hybrid-guard.log; do
  [ -f "$f" ] && [ "$(wc -l < "$f")" -gt 5000 ] && tail -n 2000 "$f" > "$f.tmp" && mv "$f.tmp" "$f"
done
exit 0
