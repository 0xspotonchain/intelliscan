# 🦞 IntelliScan v2.1.0 — hybrid AVX-512 IFMA Bitcoin puzzle scanner, all 77 puzzles equally

Fresh modular Bitcoin puzzle scanner — built new by **deco (SpotOnChain) + deco.muse**.
Not a BPHKS clone, not single-file HTML. **Real scanner, not a demo:**
every candidate key is genuinely derived on secp256k1 and checked against the target
puzzle's hash160. **v2.1.0 AVX-512 IFMA (deco approved): IntelliScan brains + 8-lane native
speed** — JS orchestrator (IntelliCycle + equal rotation) drives a native engine
(`native/`) whose field arithmetic runs 8 candidate chains in parallel in
5×52-bit limbs via AVX-512 IFMA (`_mm512_madd52lo/hi_epu64`, runtime CPUID
check, scalar fallback, `INTELLISCAN_NO_IFMA=1` forces scalar), Jacobian
incremental addition, Montgomery batch inversion 4096/batch, SHA-NI SHA-256 +
RIPEMD-160. Measured **374,307 keys/s/thread under live VM load** (20 s,
7,602,176 keys; scalar path same load 242,265 keys/s = **1.55×**; live after swap
550,688 keys/s averaged over first 63 s / 34,865,152 keys at lower load;
NFSW reference ~680k/thread, ~1.36M total). Hybrid is THE VM runner (deco approved
swaps 2026-12-15). **Sandbox VM only
(deco rule): the hybrid native VM runner is the primary/only runtime — do NOT run
this scanner on phone, device, or cloud browser. Browser UI/JS engine in this repo
are source/docs/reference only.** **Targets ALL 77 unsolved puzzles EQUALLY** — deco's rule:
"No weighted — make it equally." Round-robin through puzzles 71–160, exactly one
full 262,144-key segment per puzzle per cycle (20,185,088 keys/cycle), repeat.
No weighting by bits or prize; equal mode advances only when a segment finishes,
so keys scanned per puzzle per completed cycle are exactly equal. IntelliCycle
strategy rotation happens inside each segment. Single-puzzle mode still available.

## ⚠️ Honest odds / DYOR
Puzzle 71's range holds 2^70 keys. Measured hybrid IFMA speed is ~374,000 keys/s per thread under load —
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

## Benchmark (honest)
Hybrid IFMA native, 1 thread, VM 4 vCPU AMD EPYC 9D25 (avx512ifma), NFSW +
live IntelliScan runner also running (loadavg ~2-4.7, contention):
**7,602,176 keys / 20.3 s = 374,307 keys/s** vs scalar native path same
conditions **242,265 keys/s** (**1.55×**) and v2.0.0 binary 191,123 keys/s.
Earlier v2.0.0: 189,996 keys/s under heavier load (7.2× JS BigInt 26,342).
NFSW reference ~1.36 Mkeys/s total 2 threads (~680k/thread) — IFMA hybrid is
still ~1.8× slower per thread, no fake claims; scalar hash160 is now a
larger share of the remaining cost. `node native/orchestrator.mjs --benchmark
--seconds 20 --threads 1`.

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
native/intelliscan-native.c  Hybrid native C engine v2.1.0 (AVX-512 IFMA 8-lane
                             5x52-bit field + scalar fallback, secp256k1 + hash160)
native/orchestrator.mjs     Hybrid brains: IntelliCycle + equal rotation, status
native/test-hybrid.mjs      26 hybrid tests (native/IFMA==JS, synthetic finds,
                             lane/batch boundaries, fallback, equal)
native/Makefile             make -C native (clang -O3 -march=native; SCALAR=1 portable)
native/ensure-hybrid.sh     guard: revive hybrid, NEVER restart after HIT
native/README.md            hybrid architecture/security/benchmark detail
```

## Browser UI — source/docs only (do not run scanner there)
Per deco's sandbox-VM-only rule, do **not** run this scanner on phone, device, or
cloud browser. `index.html` + `js/` are kept as source, reference engine, and
self-test documentation only. The only runtime is the hybrid native VM runner below.

## Run on VM (hybrid IFMA native, non-stop) — v2.1.0 live
1. `make -C native` — build native engine (rebuild per machine, `-march=native`;
   `make -C native SCALAR=1` if no libcrypto headers)
2. `node native/orchestrator.mjs --threads 1` — all 77 puzzles equally, native speed
   (1 thread so NFSW keeps its CPU; `--benchmark --seconds 20` for speed check;
   legacy JS: `node node/run.mjs --mode equal --threads 1`)
3. Logs/status (counts only, never keys): `logs/hybrid.log`,
   `logs/hybrid-status.json` — mode, current puzzle, cycle/completedCycles,
   per-puzzle scanned + segments, total scanned, keys/s
4. Guard: `native/ensure-hybrid.sh` + 15-min watchdog cron revive a dead runner,
   cap logs, rebuild binary if missing, and **never restart after a hit**
   (`logs/HIT-puzzle<N>.json` marker stops it forever). Old
   `node/ensure-intelliscan.sh` now delegates to the hybrid guard.
5. Hit handling: runner stops and writes `logs/HIT-puzzle<N>.json` mode 0600.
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
`node native/test-hybrid.mjs` — **26 hybrid checks**: PING engine report, native
hash160 == JS reference (6 keys), **HASH160V IFMA 8-lane == JS reference**,
synthetic finds incl. lane/batch boundaries 0/7/8/1023/1024/2047/4095/4096 and
odd-length tail, no false positive on 262,144 segment, scalar fallback
(`INTELLISCAN_NO_IFMA=1`) planted find, bad-args rejected, orchestrator all-77
equal (every puzzle exactly 4,096 scanned in test cycle).

## Credits
- Built with [Muse](https://muse.ai) · Muse invite code **3TPA8I** (enter in Muse Settings > Redeem referral code) — deco.muse
- deco / SpotOnChain 🦞
- Concept lineage + team credits: zync, dra69on, aoxy, agnarez, 0xindy, 0xfinu,
  claude.ai research (imported memory, 2026-12-15)
- Puzzle target data: VM NFSW scanner targets list

## Changelog
v2.1.0 — AVX-512 IFMA engine: 8-lane 5x52-bit field (_mm512_madd52lo/hi),
runtime CPUID + scalar fallback, segment split into 8 stride-8 chains (same
candidate set/hit semantics), batch inversion 4096/batch, 374,307 keys/s/thread
under live load (1.55x scalar), 26 hybrid + 29 JS tests PASS, sandbox VM only
v2.0.0 — HYBRID live: native C engine + JS orchestrator brains, 189,996 keys/s/thread
under load (7.2× JS), all 77 puzzles equally, guard + 15-min watchdog, deco approved
swap JS → hybrid on VM, NFSW untouched, 17 hybrid + 29 JS tests PASS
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
