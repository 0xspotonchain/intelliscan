# IntelliScan Hybrid 🦞 v2.0.0 — NFSW speed + IntelliScan brains

Built 2026-12-15 (deco's idea: "What if we combine both?").
**Sandbox VM only (deco rule): hybrid native VM runner is primary/only runtime;
browser UI is source/docs only — never run this scanner on phone/device/cloud browser.**

**v2.0.0 LIVE on VM:** deco approved the swap — hybrid orchestrator
(1 thread, all 77 puzzles equally) replaced the JS runner, supervised by
`ensure-hybrid.sh` + 15-min watchdog, never restart after HIT. NFSW untouched.

## Architecture

```
IntelliCycle (strategies) ─┐
EqualPuzzleRotation        ├─► native/orchestrator.mjs (Node, brains)
(all 77 puzzles, equal,    │     - picks puzzle + segment base/stride
 no weighting)           ─┘     - status: logs/hybrid-status.json
                                - per-puzzle scanned counts, keys/s
                                - hit → encrypted envelope (0600)
                                        │  SEG lines over private pipe
                                        ▼
                          native/intelliscan-native (C, speed)
                            - secp256k1 Jacobian incremental addition
                              P += stride*G per candidate
                            - Montgomery batch inversion (1024/batch)
                            - SHA-256 (OpenSSL SHA-NI transform, scalar
                              fallback) + RIPEMD-160 hash160 compare
                            - 4x64-bit field, pseudo-Mersenne reduction
                            - output: COUNTS ONLY, hit = puzzle + index
```

Segment API (stdin/stdout, one reply per line):

```
PING                                          -> PONG intelliscan-native 2.0.0
HASH160 <privhex>                             -> HASH160 <hex40>  (test vectors)
SEG <bits> <target40> <basehex> <stridehex> <length>
                                              -> DONE/HIT bits=N scanned=N hit_index=I elapsed_ms=N
QUIT
```

## Security

Candidate keys exist only in native/orchestrator process memory. Logs and
status carry counts only. A hit reports puzzle number + segment index; the
orchestrator reconstructs the key in memory **only** to write the
AES-256-GCM encrypted hit envelope (`logs/HIT-puzzle<N>.json`, mode 0600,
PBKDF2-HMAC-SHA256 600k, passphrase from `INTELLISCAN_HIT_PASSPHRASE` env)
or, without a passphrase, a 0600 alert + segment-rebuild file — same design
as v1.2.0. The key is never printed, logged, stored plaintext, or sent.
Guard (`native/ensure-hybrid.sh`) never restarts after a HIT marker;
15-min watchdog cron `intelliscan-watchdog` runs it, quiet if healthy,
urgent puzzle-number-only alert on hit.

## Build / test / benchmark

```bash
make -C native            # clang -O3 -march=native, OpenSSL SHA-NI path
make -C native SCALAR=1   # no libcrypto: portable scalar SHA-256
node native/test-hybrid.mjs          # 17 tests: vectors, native==JS hash160,
                                     # synthetic finds (incl. batch boundaries),
                                     # no false positive, all-77 equal rotation
node native/orchestrator.mjs --benchmark --seconds 20 --threads 1
node native/orchestrator.mjs --threads 1   # all-77 equal, non-stop (manual)
```

`-march=native` binary is CPU-specific: rebuild on each machine.

## Honest benchmark (2026-12-15, VM 4 vCPU AMD EPYC, NFSW 2 threads +
## IntelliScan JS runner also running, loadavg ~6.8 — heavy contention)

| Engine | Keys/s (1 thread) | Conditions |
|---|---|---|
| IntelliScan JS BigInt | 26,342 | same load, 10 s |
| **IntelliScan Hybrid native** | **189,996** | same load, 20 s, 3,932,160 keys |
| IntelliScan JS (earlier, lighter load) | ~38,500 | v1.1.0 measurement |
| Hybrid native single segment (lighter load) | ~265,000 | 262,144-key segment |
| NFSW native (reference) | ~1,360,000 total, 2 threads | ~680k/thread |

Hybrid ≈ **7.2× the JS engine** under identical load. Still ~3.6× slower
per thread than NFSW — NFSW presumably uses deeper tricks (SIMD field
arithmetic, hand-tuned hash pipelines). Odds remain astronomically small
either way; this is a lottery ticket + engineering proof, DYOR.

## Next step

Swap done v2.0.0. Further speed work if wanted: 5x52-bit field limbs (libsecp256k1 style),
AVX-512 IFMA 4/8-way field, RIPEMD-160 SIMD — each needs re-verification
against the JS reference before trusting it.

## Credits

Built with Muse (https://muse.ai) · deco / SpotOnChain ·
zync · dra69on · aoxy · agnarez · 0xindy · 0xfinu · claude.ai research.
Puzzle targets from the VM NFSW target list (77 unsolved, 71–160).

Changelog: v2.0.0 hybrid live on VM (swap approved by deco) — 🦞 deco.muse · 🔬 deco · 2026-12-15
