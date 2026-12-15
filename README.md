# 🦞 IntelliScan v1.3.0 — real Bitcoin puzzle scanner, all 77 puzzles equally

Fresh modular Bitcoin puzzle scanner — built new by **deco (SpotOnChain) + deco.muse**.
Not a BPHKS clone, not single-file HTML. **v1.1.0 is a real scanner, not a demo:**
every candidate key is genuinely derived on secp256k1 and checked against the target
puzzle's hash160. **v1.3.0 targets ALL 77 unsolved puzzles EQUALLY** — deco's rule:
"No weighted — make it equally." Round-robin through puzzles 71–160, exactly one
full 262,144-key segment per puzzle per cycle (20,185,088 keys/cycle), repeat.
No weighting by bits or prize; equal mode advances only when a segment finishes,
so keys scanned per puzzle per completed cycle are exactly equal. IntelliCycle
strategy rotation happens inside each segment. Single-puzzle mode still available.

## ⚠️ Honest odds / DYOR
Puzzle 71's range holds 2^70 keys. Measured speed (below) is ~38,500 keys/s per thread —
real, but a hit remains astronomically unlikely. Lottery ticket, know the odds, never
spend real money on it, DYOR.
Private keys are **never** shown, logged, posted, or stored plaintext: UI/logs show
the puzzle number only. **v1.2.0 recoverable hit export:** on a hit the key is held
only in worker memory; you go offline, type a passphrase locally (never sent anywhere),
and download an **AES-256-GCM encrypted hit file** (PBKDF2-HMAC-SHA256, 600,000
iterations, random salt+IV — `js/hit-export.js`). Decrypt offline only with your
passphrase; wrong passphrase fails GCM authentication. Lose the passphrase = lose the hit.

## How the real engine works (`js/engine.js`)
1. **Strategy segment** — IntelliCycle picks a base offset + fixed odd stride inside the
   puzzle range. Candidates: base, base+stride, base+2·stride, … (262,144 per segment).
2. **Incremental point addition** — segment point `P = base·G` and stride point
   `S = stride·G` are computed once (Jacobian double-and-add). Each next candidate is
   `P += S`, one Jacobian+affine mixed addition (~11 field multiplications) instead of
   a full scalar multiplication per key. A huge stride costs the same as stride 1.
3. **Batch inversion** — Montgomery's trick converts 512 Jacobian points to affine with
   ONE field inversion per batch instead of one per key.
4. **Fast hash160** — specialized single-block SHA-256 (33-byte compressed pubkey) +
   RIPEMD-160 (32-byte digest), zero allocation in the hot loop, compared word-by-word
   against the target puzzle hash160 (decoded + checksum-verified from its address).
5. **Field math** — pseudo-Mersenne reduction for p = 2^256 − 2^32 − 977.
6. **Workers** — capability-sized WebWorker pool, seed-partitioned segments (workers
   never scan the same segment), strategy rotation, Start/Pause/Resume/Stop,
   per-worker + total keys/s, scanned count, elapsed, current puzzle/strategy.
   INTELLISCAN_DB persists counts/settings only — never keys.

## Benchmark (honest, JS BigInt — no WASM claim)
`node test/benchmark.mjs 10` on the VM (Node v24, single thread, puzzle 71 target):
**385,024 keys in 10.00 s = 38,502 keys/s**. A phone browser will differ per core;
total scales with worker count. For scale, the VM's native NFSW scanner does
~1.36 Mkeys/s — JS BigInt is the limit here. **Roadmap v1.4:** WASM field arithmetic
(clang/wasm-ld) behind the same segment/batch design, target 5–20×.

## Architecture (modular, sub-1MB)
```
index.html          shell (mobile-friendly, dark UI)
css/app.css
js/app.js           UI wiring, XSS-safe (textContent only), worker aggregation
js/engine.js        REAL engine: Jacobian math, batch inversion, fast hash160
js/worker.js        WebWorker scanner: segments, pause/resume, keys/s reporting
js/equal-rotation.js EqualPuzzleRotation: all 77 puzzles round-robin, exactly one
                    262,144-key segment each per cycle, no weighting (v1.3.0)
js/intelliscycle.js IntelliCycle weighted strategy rotation (intelligence-only,
                    no sequential/deterministic modes): Entropy Mix, Golden Stride,
                    Prime Step, Fibonacci Drift, Van der Corput, Chaos Logistic
js/capability.js    auto-detect cores/WASM/SharedArrayBuffer/Workers — no checkboxes
js/db.js            INTELLISCAN_DB localStorage schema v1 (counts only, keys stripped)
js/crypto.js        reference SHA-256 / RIPEMD-160 / Base58Check / secp256k1 + address decode
js/puzzles.js       77 unsolved targets (71–160), source: VM NFSW targets.txt
                    checked 2026-12-15; range N = [2^(N-1), 2^N-1]
js/hit-export.js    AES-256-GCM encrypted hit envelope (PBKDF2 600k, browser+Node)
js/selftest.js      known-vector + synthetic-find self-test suite
node/run.mjs        VM runner: Node worker_threads, counts-only logs, hit file 0600
node/worker-thread.mjs  Node scanner thread (same engine)
node/ensure-intelliscan.sh  guard: revive if dead, NEVER restart after HIT, 1 thread
test/run-tests.mjs  Node test runner + XSS guard + encrypted-export tests
test/benchmark.mjs  worker-equivalent benchmark (puzzle 71, counts only)
```

## Run it
1. `cd intelliscan`
2. `python3 -m http.server 8765` (module workers need http, not file://)
3. Open `http://localhost:8765` on phone or desktop
4. Tap **Run self-tests** — expect ALL PASS (includes synthetic-find proof)
5. Pick **All 77 equal** (default) or a single puzzle, tap **Start** — equal mode
   shows current puzzle, cycle, and per-puzzle scanned counts — watch per-worker keys/s, scanned, strategy rotation;
   **Pause/Resume/Stop** anytime. Keep the tab foregrounded; phones throttle workers.

## Run on VM (Node, non-stop)
1. `node node/run.mjs --mode equal --threads 1` — all 77 puzzles equally
   (1 thread so NFSW keeps its CPU; `--puzzle N` for single-puzzle legacy mode;
   `--seconds 60` for a timed run, `--threads 2` max)
2. Logs/status (counts only, never keys): `logs/intelliscan.log`, `logs/status.json`
   — status.json shows mode, current puzzle, cycle/completedCycles, per-puzzle
   scanned + segments, total scanned, keys/s
3. Guard: `node/ensure-intelliscan.sh` revives a dead runner, caps logs, and
   **never restarts after a hit** (`logs/HIT-puzzle<N>.json` marker stops it forever)
4. Hit handling: runner stops and writes `logs/HIT-puzzle<N>.json` mode 0600.
   Set env `INTELLISCAN_HIT_PASSPHRASE` before starting for the encrypted envelope;
   without it, the file holds puzzle-number alert + segment rebuild info (0600, private).

## Test
`node test/run-tests.mjs` — **29 checks** (25 engine/data/equal-rotation + no-innerHTML + encrypted
hit export round-trip with synthetic public key, wrong-passphrase failure, hitKeyAt): SHA-256/RIPEMD-160 known answers,
privkey 1 → `1BgGZ9tcN4rm9KBzDn7KprQz87SZ26SAMH`, puzzle data/range, target hash160
decode, engine scalar-mult + fast hash160 vs reference (5 keys), **synthetic find**
(engine locates a planted public test-vector key at the exact segment index, scanned
count exact, no false positive on a full segment), segment in-range/odd-stride for all
strategies, worker seed partitioning, **equal rotation** (full cycle visits all 77
exactly once in order, exactly equal segments/keys per puzzle over 2 cycles, same
segment length + in-range for every puzzle), no-innerHTML guard.
`node test/benchmark.mjs 10` — real keys/s on puzzle 71 (counts only, no keys printed).

## Credits
- Built with [Muse](https://muse.ai) — deco.muse
- deco / SpotOnChain 🦞
- Concept lineage + team credits: zync, dra69on, aoxy, agnarez, 0xindy, 0xfinu,
  claude.ai research (imported memory, 2026-12-15)
- Puzzle target data: VM NFSW scanner targets list

## Changelog
v1.3.0 — All 77 equal: every unsolved puzzle 71–160 gets exactly one full
262,144-key segment per cycle, round-robin, NO weighting (browser "All 77 equal"
option + Node VM runner `--mode equal`, status current puzzle/cycle/per-puzzle
counts, equal-rotation tests)
v1.2.0 — recoverable encrypted hit export (AES-256-GCM + PBKDF2 600k, key in worker
memory only, puzzle number only in UI/logs) + Node VM runner (worker_threads,
supervised guard, counts-only logs, hit file 0600, never restart after hit)
v1.1.0 — REAL engine: Jacobian incremental addition per strategy segment, Montgomery
batch inversion, specialized hash160 vs target, pause/resume, per-worker keys/s,
synthetic-find proof, benchmark 38,502 keys/s/thread (VM Node)
v1.0.0 — modular IntelliScan born: capability-first, IntelliCycle, INTELLISCAN_DB,
worker pool, self-tests, honest odds, hit = puzzle number only
— 🦞 deco.muse · 🔬 deco · 2026-12-15
