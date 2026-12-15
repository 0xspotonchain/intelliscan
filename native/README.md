# IntelliScan Hybrid 🦞 v2.1.0 — AVX-512 IFMA speed + IntelliScan brains

Built 2026-12-15 (deco's idea: "What if we combine both?").
**Sandbox VM only (deco rule): hybrid native VM runner is primary/only runtime;
browser UI is source/docs only — never run this scanner on phone/device/cloud browser.**

**v2.1.0 LIVE on VM:** deco approved IFMA — hybrid orchestrator
(1 thread, all 77 puzzles equally, AVX-512 IFMA 8-lane native engine with
scalar fallback) supervised by `ensure-hybrid.sh` + 15-min watchdog, never
restart after HIT. NFSW untouched. Sandbox VM only.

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
                            - AVX-512 IFMA: 8 lanes x 5x52-bit field
                              (_mm512_madd52lo/hi_epu64), segment split
                              into 8 stride-8 chains, runtime CPUID
                              check + scalar 4x64-bit fallback
                              (INTELLISCAN_NO_IFMA=1 forces scalar)
                            - Montgomery batch inversion (4096/batch IFMA)
                            - SHA-256 (OpenSSL SHA-NI transform, scalar
                              fallback) + RIPEMD-160 hash160 compare
                            - output: COUNTS ONLY, hit = puzzle + index
```

Segment API (stdin/stdout, one reply per line):

```
PING                                          -> PONG intelliscan-native 2.1.0 engine=ifma|scalar
HASH160V <8 privhex>                          -> HASH160V <8 hex40> (IFMA test vectors)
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
node native/test-hybrid.mjs          # 26 tests: vectors, native/IFMA==JS,
                                     # HASH160V 8-lane, synthetic finds (lane/
                                     # batch boundaries, odd tail), fallback,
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
| IntelliScan Hybrid native v2.0.0 | 189,996 | same load, 20 s, 3,932,160 keys |
| **IntelliScan Hybrid IFMA v2.1.0** | **374,307** | live load, 20.3 s, 7,602,176 keys |
| Scalar path v2.1.0 (fallback) | 242,265 | same conditions, 20.6 s |
| IFMA live after swap | 550,688 | first 63 s, 34,865,152 keys, lower load |
| IntelliScan JS (earlier, lighter load) | ~38,500 | v1.1.0 measurement |
| Hybrid native single segment (lighter load) | ~265,000 | 262,144-key segment |
| NFSW native (reference) | ~1,360,000 total, 2 threads | ~680k/thread |

IFMA ≈ **1.55× the scalar native path** under identical live load, and
~14× the JS engine. Still ~1.8× slower per thread than NFSW; scalar
hash160 (SHA-NI + RIPEMD-160 per lane) is now a larger share of cost.
Odds remain astronomically small either way; lottery ticket + engineering
proof, DYOR.

## Next step

IFMA swap done v2.1.0. Further speed work if wanted: SIMD hash160
(8/16-lane SHA-256 + RIPEMD-160), IFMA squaring symmetry — each needs
re-verification against the JS reference before trusting it.

## Credits

Built with Muse (https://muse.ai) · deco / SpotOnChain ·
zync · dra69on · aoxy · agnarez · 0xindy · 0xfinu · claude.ai research.
Puzzle targets from the VM NFSW target list (77 unsolved, 71–160).

Changelog: v2.1.0 AVX-512 IFMA live on VM (deco approved); v2.0.0 hybrid live — 🦞 deco.muse · 🔬 deco · 2026-12-15
