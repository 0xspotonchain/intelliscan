/* IntelliScan Hybrid native engine v2.0.0 🦞 — NFSW-style speed, IntelliScan brains.
 *
 * Real secp256k1 segment scanner in C:
 *  - Segment = base, base+stride, base+2*stride, ... (IntelliCycle chooses
 *    base/stride; EqualPuzzleRotation chooses the puzzle, equally, no weighting)
 *  - P = base*G and S = stride*G once; every next candidate is P += S
 *    (Jacobian + affine mixed addition), never a scalar mult per key.
 *  - Montgomery batch inversion: one field inversion per batch of 1024.
 *  - Specialized single-block SHA-256 + RIPEMD-160 of the 33-byte compressed
 *    pubkey, compared against the target puzzle hash160.
 *  - Field: 4x64-bit limbs, __uint128_t products, pseudo-Mersenne reduction
 *    p = 2^256 - 2^32 - 977.
 *
 * SECURITY: candidate keys exist only in this process's memory (segment
 * parameters arrive over a private stdin pipe from the orchestrator).
 * Output is COUNTS ONLY. A hit reports puzzle number + segment index only;
 * the key is never printed, logged, or written by this binary. The Node
 * orchestrator reconstructs it in memory solely to write the AES-256-GCM
 * encrypted hit envelope (0600), same design as v1.2.0.
 *
 * Protocol (stdin lines, stdout replies, flushed):
 *   PING                                        -> PONG intelliscan-native 2.0.0
 *   HASH160 <privhex>                           -> HASH160 <hex40>   (test vectors only)
 *   SEG <bits> <target40> <basehex> <stridehex> <length>
 *                                               -> DONE bits=N scanned=N hit_index=-1 elapsed_ms=N
 *                                               -> HIT  bits=N scanned=N hit_index=I elapsed_ms=N
 *   QUIT
 * Changelog: — 🦞 deco.muse · 🔬 deco · 2026-12-15
 */
#define _POSIX_C_SOURCE 200809L
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#ifdef INTELLISCAN_OPENSSL_SHA256
#include <openssl/sha.h> /* SHA256_Transform: SHA-NI assembly where available */
#endif

#define BATCH 1024

/* ---------------- field arithmetic mod p ---------------- */
typedef struct { uint64_t v[4]; } fe; /* little-endian limbs, normalized < p */
static const fe FE_P = {{0xFFFFFFFEFFFFFC2FULL, 0xFFFFFFFFFFFFFFFFULL,
                         0xFFFFFFFFFFFFFFFFULL, 0xFFFFFFFFFFFFFFFFULL}};
static const fe FE_ZERO = {{0, 0, 0, 0}};
static const fe FE_ONE = {{1, 0, 0, 0}};
#define FE_C 0x1000003D1ULL /* 2^32 + 977 */

static int fe_is_zero(const fe *a) { return !(a->v[0] | a->v[1] | a->v[2] | a->v[3]); }
static int fe_eq(const fe *a, const fe *b) {
  return a->v[0] == b->v[0] && a->v[1] == b->v[1] && a->v[2] == b->v[2] && a->v[3] == b->v[3];
}
static int fe_ge_p(const uint64_t v[4]) {
  for (int i = 3; i >= 0; i--) {
    if (v[i] != FE_P.v[i]) return v[i] > FE_P.v[i];
  }
  return 1;
}
/* r = a - p (a >= p assumed for the 4-limb part; carry handled by caller) */
static void sub_p(uint64_t r[4]) {
  __uint128_t borrow = 0;
  for (int i = 0; i < 4; i++) {
    __uint128_t d = (__uint128_t)r[i] - FE_P.v[i] - borrow;
    r[i] = (uint64_t)d;
    borrow = (d >> 64) & 1 ? 1 : 0; /* underflow wraps: high bits all set */
    if ((int64_t)(d >> 64) < 0) borrow = 1;
  }
}
static fe fe_add(const fe *a, const fe *b) {
  fe r; __uint128_t carry = 0;
  for (int i = 0; i < 4; i++) {
    __uint128_t s = (__uint128_t)a->v[i] + b->v[i] + carry;
    r.v[i] = (uint64_t)s; carry = s >> 64;
  }
  if (carry || fe_ge_p(r.v)) sub_p(r.v);
  return r;
}
static fe fe_sub(const fe *a, const fe *b) {
  fe r; __uint128_t borrow = 0;
  for (int i = 0; i < 4; i++) {
    __uint128_t d = (__uint128_t)a->v[i] - b->v[i] - borrow;
    r.v[i] = (uint64_t)d;
    borrow = ((int64_t)(d >> 64) < 0) ? 1 : 0;
  }
  if (borrow) { /* add p back */
    __uint128_t carry = 0;
    for (int i = 0; i < 4; i++) {
      __uint128_t s = (__uint128_t)r.v[i] + FE_P.v[i] + carry;
      r.v[i] = (uint64_t)s; carry = s >> 64;
    }
  }
  return r;
}

static fe fe_mul2(const fe *a) { return fe_add(a, a); }
static fe fe_mul3(const fe *a) { fe d = fe_add(a, a); return fe_add(&d, a); }
static fe fe_mul4(const fe *a) { fe d = fe_add(a, a); return fe_add(&d, &d); }
static fe fe_mul8(const fe *a) { fe d = fe_mul4(a); return fe_add(&d, &d); }
static fe fe_mul(const fe *a, const fe *b) {
  uint64_t t[8] = {0};
  for (int i = 0; i < 4; i++) {
    __uint128_t carry = 0;
    for (int j = 0; j < 4; j++) {
      __uint128_t s = (__uint128_t)a->v[i] * b->v[j] + t[i + j] + carry;
      t[i + j] = (uint64_t)s; carry = s >> 64;
    }
    t[i + 4] = (uint64_t)carry;
  }
  /* Reduce: value = lo + hi*C, hi = t[4..7].
   * hi*C = (hi << 32) + hi*977, computed into 5 limbs u[0..4]. */
  uint64_t u[5] = {0};
  for (int i = 0; i < 4; i++) { /* hi << 32 */
    u[i] |= t[4 + i] << 32;
    u[i + 1] |= t[4 + i] >> 32;
  }
  __uint128_t carry = 0;
  for (int i = 0; i < 4; i++) { /* += hi * 977 */
    __uint128_t s = (__uint128_t)t[4 + i] * 977 + u[i] + carry;
    u[i] = (uint64_t)s; carry = s >> 64;
  }
  u[4] += (uint64_t)carry;
  /* s = lo + u (5 limbs, s[4] < 2^34) */
  uint64_t s[5]; carry = 0;
  for (int i = 0; i < 4; i++) {
    __uint128_t x = (__uint128_t)t[i] + u[i] + carry;
    s[i] = (uint64_t)x; carry = x >> 64;
  }
  s[4] = u[4] + (uint64_t)carry;
  /* fold s[4]: result = s[0..3] + s[4]*C (< 2^256 + 2^67) */
  fe r; __uint128_t c = (__uint128_t)s[4] * FE_C;
  for (int i = 0; i < 4; i++) {
    __uint128_t x = (__uint128_t)s[i] + (uint64_t)c;
    r.v[i] = (uint64_t)x; c = (c >> 64) + (x >> 64);
  }
  while (c || fe_ge_p(r.v)) { sub_p(r.v); if (c) c--; }
  return r;
}
static fe fe_sqr(const fe *a) { return fe_mul(a, a); }
static fe fe_inv(const fe *a) { /* Fermat: a^(p-2), once per batch */
  static const uint64_t e[4] = {0xFFFFFFFEFFFFFC2DULL, 0xFFFFFFFFFFFFFFFFULL,
                                0xFFFFFFFFFFFFFFFFULL, 0xFFFFFFFFFFFFFFFFULL};
  fe r = FE_ONE;
  for (int i = 255; i >= 0; i--) {
    r = fe_sqr(&r);
    if ((e[i >> 6] >> (i & 63)) & 1) r = fe_mul(&r, a);
  }
  return r;
}

/* ---------------- secp256k1 points ---------------- */
typedef struct { fe x, y, z; int inf; } jac;
typedef struct { fe x, y; } aff;
static const aff G_POINT = {
  {{0x59F2815B16F81798ULL, 0x029BFCDB2DCE28D9ULL, 0x55A06295CE870B07ULL, 0x79BE667EF9DCBBACULL}},
  {{0x9C47D08FFB10D4B8ULL, 0xFD17B448A6855419ULL, 0x5DA4FBFC0E1108A8ULL, 0x483ADA7726A3C465ULL}}};

static jac jac_double(const jac *p) {
  if (p->inf || fe_is_zero(&p->y)) { jac r = *p; r.inf = 1; return r; }
  fe A = fe_sqr(&p->x), B = fe_sqr(&p->y), Cc = fe_sqr(&B);
  fe xb = fe_add(&p->x, &B), xbs = fe_sqr(&xb);
  fe d0 = fe_sub(&xbs, &A); d0 = fe_sub(&d0, &Cc);
  fe D = fe_mul2(&d0);
  fe E = fe_mul3(&A), F = fe_sqr(&E);
  fe d2 = fe_mul2(&D);
  fe x = fe_sub(&F, &d2);
  fe dmx = fe_sub(&D, &x), em = fe_mul(&E, &dmx);
  fe c8 = fe_mul8(&Cc);
  fe y = fe_sub(&em, &c8);
  fe yz = fe_mul(&p->y, &p->z);
  fe z = fe_mul2(&yz);
  jac r = {x, y, z, 0};
  return r;
}
static jac jac_add_affine(const jac *p, const aff *q) {
  if (p->inf) { jac r = {q->x, q->y, FE_ONE, 0}; return r; }
  fe z1z1 = fe_sqr(&p->z);
  fe u2 = fe_mul(&q->x, &z1z1);
  fe zz = fe_mul(&p->z, &z1z1);
  fe s2 = fe_mul(&q->y, &zz);
  fe h = fe_sub(&u2, &p->x);
  if (fe_is_zero(&h)) {
    if (fe_eq(&s2, &p->y)) return jac_double(p);
    jac r = *p; r.inf = 1; return r;
  }
  fe hh = fe_sqr(&h), i = fe_mul4(&hh), j = fe_mul(&h, &i);
  fe sd = fe_sub(&s2, &p->y), rr = fe_mul2(&sd);
  fe v = fe_mul(&p->x, &i);
  fe rs = fe_sqr(&rr), v2 = fe_mul2(&v);
  fe x0 = fe_sub(&rs, &j), x = fe_sub(&x0, &v2);
  fe vmx = fe_sub(&v, &x), rm = fe_mul(&rr, &vmx);
  fe yj = fe_mul(&p->y, &j), yj2 = fe_mul2(&yj);
  fe y = fe_sub(&rm, &yj2);
  fe pzh = fe_add(&p->z, &h), pzs = fe_sqr(&pzh);
  fe z0 = fe_sub(&pzs, &z1z1), z = fe_sub(&z0, &hh); /* 2*z*h */
  jac r = {x, y, z, 0};
  return r;
}
static jac scalar_mult_g(const uint64_t k[4]) {
  jac r = {FE_ZERO, FE_ZERO, FE_ZERO, 1};
  for (int i = 255; i >= 0; i--) {
    if (!r.inf) r = jac_double(&r);
    if ((k[i >> 6] >> (i & 63)) & 1) r = jac_add_affine(&r, &G_POINT);
  }
  return r;
}
static aff to_affine(const jac *p) {
  fe zi = fe_inv(&p->z), zi2 = fe_sqr(&zi), zi3 = fe_mul(&zi2, &zi);
  aff a = {fe_mul(&p->x, &zi2), fe_mul(&p->y, &zi3)};
  return a;
}

/* ---------------- SHA-256 (single block, 33 bytes) + RIPEMD-160 (32 bytes) ---------------- */
#ifndef INTELLISCAN_OPENSSL_SHA256
static const uint32_t SK[64] = {
  0x428a2f98,0x71374491,0xb5c0fbcf,0xe9b5dba5,0x3956c25b,0x59f111f1,0x923f82a4,0xab1c5ed5,
  0xd807aa98,0x12835b01,0x243185be,0x550c7dc3,0x72be5d74,0x80deb1fe,0x9bdc06a7,0xc19bf174,
  0xe49b69c1,0xefbe4786,0x0fc19dc6,0x240ca1cc,0x2de92c6f,0x4a7484aa,0x5cb0a9dc,0x76f988da,
  0x983e5152,0xa831c66d,0xb00327c8,0xbf597fc7,0xc6e00bf3,0xd5a79147,0x06ca6351,0x14292967,
  0x27b70a85,0x2e1b2138,0x4d2c6dfc,0x53380d13,0x650a7354,0x766a0abb,0x81c2c92e,0x92722c85,
  0xa2bfe8a1,0xa81a664b,0xc24b8b70,0xc76c51a3,0xd192e819,0xd6990624,0xf40e3585,0x106aa070,
  0x19a4c116,0x1e376c08,0x2748774c,0x34b0bcb5,0x391c0cb3,0x4ed8aa4a,0x5b9cca4f,0x682e6ff3,
  0x748f82ee,0x78a5636f,0x84c87814,0x8cc70208,0x90befffa,0xa4506ceb,0xbef9a3f7,0xc67178f2};
#endif
#define ROR(x,n) (((x) >> (n)) | ((x) << (32 - (n))))
#define ROL(x,n) (((x) << (n)) | ((x) >> (32 - (n))))

static void hash160_pubkey(const fe *x, int odd, uint8_t out[20]) {
  uint8_t msg[33];
  msg[0] = odd ? 3 : 2;
  for (int i = 0; i < 32; i++) /* x big-endian */
    msg[1 + i] = (uint8_t)(x->v[3 - (i >> 3)] >> (56 - 8 * (i & 7)));
  uint32_t h[8];
#ifdef INTELLISCAN_OPENSSL_SHA256
  uint8_t block[64] = {0};
  memcpy(block, msg, 33); block[33] = 0x80; block[62] = 1; block[63] = 8; /* 264 bits */
  SHA256_CTX ctx;
  ctx.h[0]=0x6a09e667; ctx.h[1]=0xbb67ae85; ctx.h[2]=0x3c6ef372; ctx.h[3]=0xa54ff53a;
  ctx.h[4]=0x510e527f; ctx.h[5]=0x9b05688c; ctx.h[6]=0x1f83d9ab; ctx.h[7]=0x5be0cd19;
  SHA256_Transform(&ctx, block);
  memcpy(h, ctx.h, sizeof(h));
#else
  uint32_t w[64];
  for (int i = 0; i < 8; i++)
    w[i] = ((uint32_t)msg[4*i] << 24) | ((uint32_t)msg[4*i+1] << 16) |
           ((uint32_t)msg[4*i+2] << 8) | msg[4*i+3];
  w[8] = ((uint32_t)msg[32] << 24) | 0x800000u;
  for (int i = 9; i < 15; i++) w[i] = 0;
  w[15] = 264;
  #pragma clang loop unroll(full)
  for (int i = 16; i < 64; i++) {
    uint32_t a = w[i-15], b = w[i-2];
    uint32_t s0 = ROR(a,7) ^ ROR(a,18) ^ (a >> 3);
    uint32_t s1 = ROR(b,17) ^ ROR(b,19) ^ (b >> 10);
    w[i] = w[i-16] + s0 + w[i-7] + s1;
  }
  uint32_t A=0x6a09e667,B=0xbb67ae85,C=0x3c6ef372,D=0xa54ff53a,
           E=0x510e527f,F=0x9b05688c,G=0x1f83d9ab,H=0x5be0cd19;
  #pragma clang loop unroll(full)
  for (int i = 0; i < 64; i++) {
    uint32_t S1 = ROR(E,6) ^ ROR(E,11) ^ ROR(E,25);
    uint32_t ch = (E & F) ^ (~E & G);
    uint32_t t1 = H + S1 + ch + SK[i] + w[i];
    uint32_t S0 = ROR(A,2) ^ ROR(A,13) ^ ROR(A,22);
    uint32_t mj = (A & B) ^ (A & C) ^ (B & C);
    uint32_t t2 = S0 + mj;
    H=G; G=F; F=E; E=D+t1; D=C; C=B; B=A; A=t1+t2;
  }
  uint32_t hh[8] = {0x6a09e667+A,0xbb67ae85+B,0x3c6ef372+C,0xa54ff53a+D,
                   0x510e527f+E,0x9b05688c+F,0x1f83d9ab+G,0x5be0cd19+H};
  memcpy(h, hh, sizeof(h));
#endif
  /* RIPEMD-160 over the 32-byte digest (message words little-endian) */
  static const uint8_t RL[80]={0,1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,7,4,13,1,10,6,15,3,12,0,9,5,2,14,11,8,3,10,14,4,9,15,8,1,2,7,0,6,13,11,5,12,1,9,11,10,0,8,12,4,13,3,7,15,14,5,6,2,4,0,5,9,7,12,2,10,14,1,3,8,11,6,15,13};
  static const uint8_t RR[80]={5,14,7,0,9,2,11,4,13,6,15,8,1,10,3,12,6,11,3,7,0,13,5,10,14,15,8,12,4,9,1,2,15,5,1,3,7,14,6,9,11,8,12,2,10,0,4,13,8,6,4,1,3,11,15,0,5,12,2,13,9,7,10,14,12,15,10,4,1,5,8,7,6,2,13,14,0,3,9,11};
  static const uint8_t SL[80]={11,14,15,12,5,8,7,9,11,13,14,15,6,7,9,8,7,6,8,13,11,9,7,15,7,12,15,9,11,7,13,12,11,13,6,7,14,9,13,15,14,8,13,6,5,12,7,5,11,12,14,15,14,15,9,8,9,14,5,6,8,6,5,12,9,15,5,11,6,8,13,12,5,12,13,14,11,8,5,6};
  static const uint8_t SR[80]={8,9,9,11,13,15,15,5,7,7,8,11,14,14,12,6,9,13,15,7,12,8,9,11,7,7,12,7,6,15,13,11,9,7,15,11,8,6,6,14,12,13,5,14,13,13,7,5,15,5,8,11,14,14,6,14,6,9,12,9,12,5,15,8,8,5,12,9,12,5,14,6,8,13,6,5,15,13,11,11};
  static const uint32_t KL[5]={0,0x5a827999,0x6ed9eba1,0x8f1bbcdc,0xa953fd4e};
  static const uint32_t KR[5]={0x50a28be6,0x5c4dd124,0x6d703ef3,0x7a6d76e9,0};
  uint32_t m[16];
  for (int i = 0; i < 8; i++) { /* digest byte i*4..i*4+3 read little-endian */
    uint32_t word = h[i];
    m[i] = ((word & 0xff) << 24) | ((word & 0xff00) << 8) |
           ((word >> 8) & 0xff00) | (word >> 24);
  }
  m[8] = 0x80; for (int i = 9; i < 16; i++) m[i] = 0; m[14] = 256;
  uint32_t a1=0x67452301,b1=0xefcdab89,c1=0x98badcfe,d1=0x10325476,e1=0xc3d2e1f0;
  uint32_t a2=a1,b2=b1,c2=c1,d2=d1,e2=e1;
#define RF(j,x,y,z) ((j)<16 ? ((x)^(y)^(z)) : (j)<32 ? (((x)&(y))|(~(x)&(z))) : \
                     (j)<48 ? (((x)|~(y))^(z)) : (j)<64 ? (((x)&(z))|((y)&~(z))) : ((x)^((y)|~(z))))
  #pragma clang loop unroll(full)
  for (int j = 0; j < 80; j++) {
    uint32_t t = a1 + RF(j,b1,c1,d1) + m[RL[j]] + KL[j>>4];
    t = ROL(t, SL[j]) + e1;
    a1=e1; e1=d1; d1=ROL(c1,10); c1=b1; b1=t;
    t = a2 + RF(79-j,b2,c2,d2) + m[RR[j]] + KR[j>>4];
    t = ROL(t, SR[j]) + e2;
    a2=e2; e2=d2; d2=ROL(c2,10); c2=b2; b2=t;
  }
  uint32_t o[5] = {0xefcdab89 + c1 + d2, 0x98badcfe + d1 + e2,
                   0x10325476 + e1 + a2, 0xc3d2e1f0 + a1 + b2,
                   0x67452301 + b1 + c2};
  for (int i = 0; i < 5; i++)
    for (int j = 0; j < 4; j++) out[i*4+j] = (uint8_t)(o[i] >> (8*j));
}

/* ---------------- segment scanning ---------------- */
static fe batch_x[BATCH], batch_y[BATCH], batch_z[BATCH], batch_pre[BATCH];

/* Returns hit index within segment, or -1. scanned_out = keys tested
 * (hit position + 1 on a hit, else full length). */
static int64_t scan_segment(const uint8_t target[20], const uint64_t base[4],
                            const uint64_t stride[4], uint64_t length,
                            uint64_t *scanned_out) {
  jac p = scalar_mult_g(base);
  jac sp = scalar_mult_g(stride);
  aff s = to_affine(&sp);
  uint64_t done = 0;
  while (done < length) {
    uint64_t n = length - done;
    if (n > BATCH) n = BATCH;
    for (uint64_t i = 0; i < n; i++) {
      batch_x[i] = p.x; batch_y[i] = p.y; batch_z[i] = p.z;
      if (i + 1 < n || done + n < length) p = jac_add_affine(&p, &s);
    }
    fe acc = FE_ONE;
    for (uint64_t i = 0; i < n; i++) { acc = fe_mul(&acc, &batch_z[i]); batch_pre[i] = acc; }
    fe inv_acc = fe_inv(&acc);
    int64_t hit = -1;
    for (int64_t i = (int64_t)n - 1; i >= 0; i--) {
      fe zi = (i == 0) ? inv_acc : fe_mul(&inv_acc, &batch_pre[i-1]);
      inv_acc = fe_mul(&inv_acc, &batch_z[i]);
      fe zi2 = fe_sqr(&zi), zi3 = fe_mul(&zi2, &zi);
      fe x = fe_mul(&batch_x[i], &zi2);
      fe y = fe_mul(&batch_y[i], &zi3);
      uint8_t h160[20];
      hash160_pubkey(&x, (int)(y.v[0] & 1), h160);
      if (memcmp(h160, target, 20) == 0) hit = (int64_t)(done + (uint64_t)i);
    }
    done += n;
    if (hit >= 0) { *scanned_out = (uint64_t)hit + 1; return hit; }
  }
  *scanned_out = length;
  return -1;
}

/* ---------------- protocol helpers ---------------- */
static int hexval(char c) {
  if (c >= '0' && c <= '9') return c - '0';
  if (c >= 'a' && c <= 'f') return c - 'a' + 10;
  if (c >= 'A' && c <= 'F') return c - 'A' + 10;
  return -1;
}
/* Parse big-endian hex (<=64 chars) into 4 little-endian limbs. */
static int parse_scalar(const char *s, uint64_t k[4]) {
  size_t len = strlen(s);
  if (len == 0 || len > 64) return -1;
  memset(k, 0, 32);
  for (size_t i = 0; i < len; i++) {
    int v = hexval(s[len - 1 - i]);
    if (v < 0) return -1;
    k[(i * 4) >> 6] |= (uint64_t)v << ((i * 4) & 63);
  }
  return 0;
}
static int parse_bytes(const char *s, uint8_t *out, size_t n) {
  if (strlen(s) != 2 * n) return -1;
  for (size_t i = 0; i < n; i++) {
    int hi = hexval(s[2*i]), lo = hexval(s[2*i+1]);
    if (hi < 0 || lo < 0) return -1;
    out[i] = (uint8_t)((hi << 4) | lo);
  }
  return 0;
}
static double now_ms(void) {
  struct timespec ts;
  clock_gettime(CLOCK_MONOTONIC, &ts);
  return ts.tv_sec * 1000.0 + ts.tv_nsec / 1e6;
}

int main(void) {
  char *line = NULL;
  size_t cap = 0;
  setvbuf(stdout, NULL, _IOLBF, 0);
  while (getline(&line, &cap, stdin) > 0) {
    char cmd[16] = {0};
    if (sscanf(line, "%15s", cmd) != 1) continue;
    if (strcmp(cmd, "QUIT") == 0) break;
    if (strcmp(cmd, "PING") == 0) {
      printf("PONG intelliscan-native 2.0.0\n");
    } else if (strcmp(cmd, "HASH160") == 0) {
      char priv[80] = {0};
      uint64_t k[4];
      if (sscanf(line, "%*s %79s", priv) != 1 || parse_scalar(priv, k) != 0) {
        printf("ERR bad-hash160-args\n"); continue;
      }
      jac p = scalar_mult_g(k);
      aff a = to_affine(&p);
      uint8_t h[20];
      hash160_pubkey(&a.x, (int)(a.y.v[0] & 1), h);
      printf("HASH160 ");
      for (int i = 0; i < 20; i++) printf("%02x", h[i]);
      printf("\n");
    } else if (strcmp(cmd, "SEG") == 0) {
      long bits = 0; char target_s[48] = {0}, base_s[80] = {0}, stride_s[80] = {0};
      unsigned long long length = 0;
      uint8_t target[20]; uint64_t base[4], stride[4];
      if (sscanf(line, "%*s %ld %47s %79s %79s %llu", &bits, target_s, base_s,
                 stride_s, &length) != 5 ||
          parse_bytes(target_s, target, 20) != 0 ||
          parse_scalar(base_s, base) != 0 || parse_scalar(stride_s, stride) != 0 ||
          length == 0 || length > 0x7fffffffULL ||
          !(base[0]|base[1]|base[2]|base[3]) ||
          !(stride[0]|stride[1]|stride[2]|stride[3])) {
        printf("ERR bad-seg-args\n"); continue;
      }
      double t0 = now_ms();
      uint64_t scanned = 0;
      int64_t hit = scan_segment(target, base, stride, length, &scanned);
      double elapsed = now_ms() - t0;
      if (hit >= 0)
        printf("HIT bits=%ld scanned=%llu hit_index=%lld elapsed_ms=%.1f\n",
               bits, (unsigned long long)scanned, (long long)hit, elapsed);
      else
        printf("DONE bits=%ld scanned=%llu hit_index=-1 elapsed_ms=%.1f\n",
               bits, (unsigned long long)scanned, elapsed);
      /* segment parameters are not retained or echoed */
      memset(base, 0, sizeof(base)); memset(stride, 0, sizeof(stride));
    } else {
      printf("ERR unknown-command\n");
    }
    fflush(stdout);
  }
  free(line);
  return 0;
}
