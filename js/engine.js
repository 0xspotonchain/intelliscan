// IntelliScan real engine 🦞 v1.2.0 — genuine secp256k1 puzzle scanning, pure JS BigInt.
// Design (how real scanners work, no demo shortcuts):
//  - A strategy picks a SEGMENT: base key + fixed stride. Segment point P = base*G and
//    stride point S = stride*G are computed ONCE by scalar multiplication.
//  - Every next candidate is P += S: one Jacobian+affine mixed addition (~11 field
//    multiplications) instead of a full 256-bit scalar multiplication per key.
//  - Affine conversion uses Montgomery batch inversion: ONE field inversion per batch
//    of 512 points instead of one per key.
//  - Each candidate's compressed pubkey (prefix + x) is hashed with specialized
//    single-block SHA-256 + RIPEMD-160 (33-byte / 32-byte inputs, zero allocation in
//    the hot loop) and compared word-by-word against the target puzzle hash160.
//  - Field arithmetic uses the secp256k1 pseudo-Mersenne prime p = 2^256 - 2^32 - 977
//    for fast reduction. No WASM claim: this is JS BigInt, honest speed in README.
// SECURITY: candidate keys live only as BigInt locals in the worker. A hit reports
// the puzzle/test id only in UI/logs. Recoverable export (v1.2.0): the hit key is
// reconstructed in worker memory ONLY (hitKeyAt) and leaves solely as an
// AES-256-GCM encrypted envelope (js/hit-export.js) under a local passphrase —
// never displayed, logged, stored plaintext, or sent anywhere.

export const P = (1n << 256n) - 0x1000003d1n; // field prime
const C = 0x1000003d1n;                        // 2^32 + 977
const MASK = (1n << 256n) - 1n;
export const GX = 0x79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798n;
export const GY = 0x483ada7726a3c4655da4fbfc0e1108a8fd17b448a68554199c47d08ffb10d4b8n;

function red(r) { // reduce r < p^2 modulo p: two pseudo-Mersenne folds suffice
  r = (r & MASK) + (r >> 256n) * C; // r < 2^289
  r = (r & MASK) + (r >> 256n) * C; // r < 2^256 + 2^66
  if (r >= P) r -= P;
  return r;
}
export const mulmod = (a, b) => red(a * b);
const sqrmod = a => red(a * a);
const addmod = (a, b) => { const r = a + b; return r >= P ? r - P : r; };
const submod = (a, b) => { const r = a - b; return r < 0n ? r + P : r; };
function invmod(a) { // Fermat inversion, used once per batch / segment setup
  let b = P - 2n, r = 1n, x = ((a % P) + P) % P;
  while (b) { if (b & 1n) r = mulmod(r, x); x = sqrmod(x); b >>= 1n; }
  return r;
}

// Jacobian point {x,y,z}; null = point at infinity. Affine point {x,y}.
export function jacDouble(p) {
  if (!p || p.y === 0n) return null;
  const A = sqrmod(p.x), B = sqrmod(p.y), Cc = sqrmod(B);
  const D = mulmod(2n, submod(submod(sqrmod(addmod(p.x, B)), A), Cc));
  const E = mulmod(3n, A), F = sqrmod(E);
  const x = submod(F, mulmod(2n, D));
  const y = submod(mulmod(E, submod(D, x)), mulmod(8n, Cc));
  const z = mulmod(2n, mulmod(p.y, p.z));
  return { x, y, z };
}
export function jacAddAffine(p, q) { // mixed addition, q affine (z=1)
  if (!p) return { x: q.x, y: q.y, z: 1n };
  const z1z1 = sqrmod(p.z);
  const u2 = mulmod(q.x, z1z1);
  const s2 = mulmod(q.y, mulmod(p.z, z1z1));
  const h = submod(u2, p.x);
  if (h === 0n) return s2 === p.y ? jacDouble(p) : null;
  const hh = sqrmod(h), i = mulmod(4n, hh), j = mulmod(h, i);
  const r = mulmod(2n, submod(s2, p.y));
  const v = mulmod(p.x, i);
  const x = submod(submod(sqrmod(r), j), mulmod(2n, v));
  const y = submod(mulmod(r, submod(v, x)), mulmod(2n, mulmod(p.y, j)));
  const z = submod(submod(sqrmod(addmod(p.z, h)), z1z1), hh); // 2*z*h
  return { x, y, z };
}
export function scalarMultG(k) { // k*G, Jacobian; double-and-add with mixed G additions
  let r = null;
  const bits = k.toString(2);
  for (let i = 0; i < bits.length; i++) {
    if (r) r = jacDouble(r);
    if (bits[i] === '1') r = jacAddAffine(r, { x: GX, y: GY });
  }
  return r;
}
export function toAffine(p) {
  if (!p) return null;
  const zi = invmod(p.z), zi2 = sqrmod(zi);
  return { x: mulmod(p.x, zi2), y: mulmod(p.y, mulmod(zi2, zi)) };
}

// --- specialized hash160 of a compressed pubkey given affine x + y-parity ---
const SK = new Uint32Array([0x428a2f98,0x71374491,0xb5c0fbcf,0xe9b5dba5,0x3956c25b,0x59f111f1,0x923f82a4,0xab1c5ed5,0xd807aa98,0x12835b01,0x243185be,0x550c7dc3,0x72be5d74,0x80deb1fe,0x9bdc06a7,0xc19bf174,0xe49b69c1,0xefbe4786,0x0fc19dc6,0x240ca1cc,0x2de92c6f,0x4a7484aa,0x5cb0a9dc,0x76f988da,0x983e5152,0xa831c66d,0xb00327c8,0xbf597fc7,0xc6e00bf3,0xd5a79147,0x06ca6351,0x14292967,0x27b70a85,0x2e1b2138,0x4d2c6dfc,0x53380d13,0x650a7354,0x766a0abb,0x81c2c92e,0x92722c85,0xa2bfe8a1,0xa81a664b,0xc24b8b70,0xc76c51a3,0xd192e819,0xd6990624,0xf40e3585,0x106aa070,0x19a4c116,0x1e376c08,0x2748774c,0x34b0bcb5,0x391c0cb3,0x4ed8aa4a,0x5b9cca4f,0x682e6ff3,0x748f82ee,0x78a5636f,0x84c87814,0x8cc70208,0x90befffa,0xa4506ceb,0xbef9a3f7,0xc67178f2]);
const RL=[0,1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,7,4,13,1,10,6,15,3,12,0,9,5,2,14,11,8,3,10,14,4,9,15,8,1,2,7,0,6,13,11,5,12,1,9,11,10,0,8,12,4,13,3,7,15,14,5,6,2,4,0,5,9,7,12,2,10,14,1,3,8,11,6,15,13];
const RR=[5,14,7,0,9,2,11,4,13,6,15,8,1,10,3,12,6,11,3,7,0,13,5,10,14,15,8,12,4,9,1,2,15,5,1,3,7,14,6,9,11,8,12,2,10,0,4,13,8,6,4,1,3,11,15,0,5,12,2,13,9,7,10,14,12,15,10,4,1,5,8,7,6,2,13,14,0,3,9,11];
const SL=[11,14,15,12,5,8,7,9,11,13,14,15,6,7,9,8,7,6,8,13,11,9,7,15,7,12,15,9,11,7,13,12,11,13,6,7,14,9,13,15,14,8,13,6,5,12,7,5,11,12,14,15,14,15,9,8,9,14,5,6,8,6,5,12,9,15,5,11,6,8,13,12,5,12,13,14,11,8,5,6];
const SR=[8,9,9,11,13,15,15,5,7,7,8,11,14,14,12,6,9,13,15,7,12,8,9,11,7,7,12,7,6,15,13,11,9,7,15,11,8,6,6,14,12,13,5,14,13,13,7,5,15,5,8,11,14,14,6,14,6,9,12,9,12,5,15,8,8,5,12,9,12,5,14,6,8,13,6,5,15,13,11,11];
const rf=(j,x,y,z)=>j<16?x^y^z:j<32?(x&y)|(~x&z):j<48?(x|~y)^z:j<64?(x&z)|(y&~z):x^(y|~z);
const KL=[0,0x5a827999,0x6ed9eba1,0x8f1bbcdc,0xa953fd4e],KR=[0x50a28be6,0x5c4dd124,0x6d703ef3,0x7a6d76e9,0];
const rev32=x=>((x&0xff)<<24)|((x&0xff00)<<8)|((x>>>8)&0xff00)|(x>>>24);

export class Hash160Fast {
  constructor(){ this.w=new Uint32Array(64); this.h=new Int32Array(8); this.x=new Int32Array(16); this.out=new Int32Array(5); }
  // x: BigInt affine x, odd: y parity. Returns Int32Array(5) RIPEMD state words
  // (serialize little-endian per word to get the 20 hash160 bytes).
  hash(x, odd) {
    const w=this.w, h=this.h;
    // SHA-256 single block over 33 bytes: prefix || x(32 BE), pad, len=264 bits
    let prev = odd ? 3 : 2;
    for (let i=0;i<8;i++){
      const word = Number((x >> BigInt(224-32*i)) & 0xffffffffn);
      w[i] = ((prev<<24) | (word>>>8)) | 0;
      prev = word & 0xff;
    }
    w[8] = ((prev<<24) | 0x800000) | 0;
    for (let i=9;i<15;i++) w[i]=0;
    w[15]=264;
    for (let i=16;i<64;i++){
      const a=w[i-15], b=w[i-2];
      const s0=((a>>>7)|(a<<25))^((a>>>18)|(a<<14))^(a>>>3);
      const s1=((b>>>17)|(b<<15))^((b>>>19)|(b<<13))^(b>>>10);
      w[i]=(w[i-16]+s0+w[i-7]+s1)|0;
    }
    let A=0x6a09e667,B=0xbb67ae85,Cc=0x3c6ef372,D=0xa54ff53a,E=0x510e527f,F=0x9b05688c,G=0x1f83d9ab,H=0x5be0cd19;
    for (let i=0;i<64;i++){
      const S1=((E>>>6)|(E<<26))^((E>>>11)|(E<<21))^((E>>>25)|(E<<7));
      const ch=(E&F)^(~E&G), t1=(H+S1+ch+SK[i]+w[i])|0;
      const S0=((A>>>2)|(A<<30))^((A>>>13)|(A<<19))^((A>>>22)|(A<<10));
      const mj=(A&B)^(A&Cc)^(B&Cc), t2=(S0+mj)|0;
      H=G;G=F;F=E;E=(D+t1)|0;D=Cc;Cc=B;B=A;A=(t1+t2)|0;
    }
    h[0]=(0x6a09e667+A)|0;h[1]=(0xbb67ae85+B)|0;h[2]=(0x3c6ef372+Cc)|0;h[3]=(0xa54ff53a+D)|0;
    h[4]=(0x510e527f+E)|0;h[5]=(0x9b05688c+F)|0;h[6]=(0x1f83d9ab+G)|0;h[7]=(0x5be0cd19+H)|0;
    // RIPEMD-160 single block over the 32-byte SHA digest, pad, len=256 bits.
    // Message words are little-endian reads of the big-endian digest = byte-reversed.
    const m=this.x;
    for (let i=0;i<8;i++) m[i]=rev32(h[i]);
    m[8]=0x80; for (let i=9;i<16;i++) m[i]=0; m[14]=256; // 64-bit LE bit-length
    let a1=0x67452301,b1=0xefcdab89|0,c1=0x98badcfe|0,d1=0x10325476,e1=0xc3d2e1f0|0;
    let a2=a1,b2=b1,c2=c1,d2=d1,e2=e1;
    for (let j=0;j<80;j++){
      let t=(a1+rf(j,b1,c1,d1)+m[RL[j]]+KL[(j/16)|0])|0;
      t=(((t<<SL[j])|(t>>>(32-SL[j])))+e1)|0;
      a1=e1;e1=d1;d1=(c1<<10)|(c1>>>22);c1=b1;b1=t;
      t=(a2+rf(79-j,b2,c2,d2)+m[RR[j]]+KR[(j/16)|0])|0;
      t=(((t<<SR[j])|(t>>>(32-SR[j])))+e2)|0;
      a2=e2;e2=d2;d2=(c2<<10)|(c2>>>22);c2=b2;b2=t;
    }
    const o=this.out;
    o[0]=(0xefcdab89+c1+d2)|0; o[1]=(0x98badcfe+d1+e2)|0; o[2]=(0x10325476+e1+a2)|0;
    o[3]=(0xc3d2e1f0+a1+b2)|0; o[4]=(0x67452301+b1+c2)|0;
    return o;
  }
}
export function targetWords(hash160Bytes){ // 20 bytes -> 5 LE words matching Hash160Fast.out
  const dv=new DataView(hash160Bytes.buffer,hash160Bytes.byteOffset,20);
  const o=new Int32Array(5); for(let i=0;i<5;i++) o[i]=dv.getInt32(i*4,true); return o;
}

export class SegmentScanner {
  constructor(targetHash160Bytes, batchSize=512){
    this.target=targetWords(targetHash160Bytes);
    this.batchSize=batchSize;
    this.hasher=new Hash160Fast();
    this.px=new Array(batchSize); this.py=new Array(batchSize); this.pz=new Array(batchSize);
    this.prefix=new Array(batchSize);
    this.point=null; this.stridePoint=null; this.remaining=0; this.index=0;
    this.basePriv=null; this.stride=null; // segment params, worker memory only
  }
  setSegment(basePriv, stride, length){
    this.basePriv=basePriv; this.stride=stride;
    this.point=scalarMultG(basePriv);
    this.stridePoint=toAffine(scalarMultG(stride));
    this.remaining=length; this.index=0;
  }
  // Reconstruct the hit key in memory only, for encrypted export. Never log/post it.
  hitKeyAt(hitIndex){ return this.basePriv + this.stride*BigInt(hitIndex); }
  clearSegmentSecrets(){ this.basePriv=null; this.stride=null; }
  // Scan up to batchSize candidates. Returns {scanned, hitIndex|null, done}
  // hitIndex is the index inside the segment; the key itself never leaves here.
  scanBatch(){
    const n=Math.min(this.batchSize,this.remaining);
    if(n<=0) return {scanned:0,hitIndex:null,done:true};
    let p=this.point;
    for(let i=0;i<n;i++){
      this.px[i]=p.x; this.py[i]=p.y; this.pz[i]=p.z;
      if(i<n-1||this.remaining>n) p=jacAddAffine(p,this.stridePoint);
    }
    // Montgomery batch inversion of all z coordinates: one inversion total.
    const pre=this.prefix; let acc=1n;
    for(let i=0;i<n;i++){ acc=mulmod(acc,this.pz[i]); pre[i]=acc; }
    let invAcc=invmod(acc);
    const t=this.target, hasher=this.hasher;
    let hitIndex=null;
    for(let i=n-1;i>=0;i--){
      const zi = i===0 ? invAcc : mulmod(invAcc,pre[i-1]);
      invAcc = mulmod(invAcc,this.pz[i]);
      const zi2=sqrmod(zi);
      const x=mulmod(this.px[i],zi2);
      const y=mulmod(this.py[i],mulmod(zi2,zi));
      const words=hasher.hash(x,(y&1n)===1n);
      if(words[0]===t[0]&&words[1]===t[1]&&words[2]===t[2]&&words[3]===t[3]&&words[4]===t[4])
        hitIndex=this.index+i;
    }
    this.point=p; this.index+=n; this.remaining-=n;
    if(hitIndex!==null) return {scanned:hitIndex-(this.index-n)+1,hitIndex,done:true};
    return {scanned:n,hitIndex:null,done:this.remaining<=0};
  }
}
