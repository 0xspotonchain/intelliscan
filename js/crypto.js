// IntelliScan crypto core 🦞 pure JS, no dependencies, test-vector verified (test/run-tests.mjs)
const K=[0x428a2f98,0x71374491,0xb5c0fbcf,0xe9b5dba5,0x3956c25b,0x59f111f1,0x923f82a4,0xab1c5ed5,0xd807aa98,0x12835b01,0x243185be,0x550c7dc3,0x72be5d74,0x80deb1fe,0x9bdc06a7,0xc19bf174,0xe49b69c1,0xefbe4786,0x0fc19dc6,0x240ca1cc,0x2de92c6f,0x4a7484aa,0x5cb0a9dc,0x76f988da,0x983e5152,0xa831c66d,0xb00327c8,0xbf597fc7,0xc6e00bf3,0xd5a79147,0x06ca6351,0x14292967,0x27b70a85,0x2e1b2138,0x4d2c6dfc,0x53380d13,0x650a7354,0x766a0abb,0x81c2c92e,0x92722c85,0xa2bfe8a1,0xa81a664b,0xc24b8b70,0xc76c51a3,0xd192e819,0xd6990624,0xf40e3585,0x106aa070,0x19a4c116,0x1e376c08,0x2748774c,0x34b0bcb5,0x391c0cb3,0x4ed8aa4a,0x5b9cca4f,0x682e6ff3,0x748f82ee,0x78a5636f,0x84c87814,0x8cc70208,0x90befffa,0xa4506ceb,0xbef9a3f7,0xc67178f2];
const rr=(x,n)=>(x>>>n)|(x<<(32-n));
export function sha256(bytes){
  let h=[0x6a09e667,0xbb67ae85,0x3c6ef372,0xa54ff53a,0x510e527f,0x9b05688c,0x1f83d9ab,0x5be0cd19];
  const ml=bytes.length,total=((ml+9+63)>>6)<<6,m=new Uint8Array(total);
  m.set(bytes);m[ml]=0x80;const dv=new DataView(m.buffer);
  dv.setUint32(total-4,ml*8); // messages here are < 2^29 bytes
  const w=new Uint32Array(64);
  for(let o=0;o<total;o+=64){
    for(let i=0;i<16;i++)w[i]=dv.getUint32(o+i*4);
    for(let i=16;i<64;i++){const s0=rr(w[i-15],7)^rr(w[i-15],18)^(w[i-15]>>>3),s1=rr(w[i-2],17)^rr(w[i-2],19)^(w[i-2]>>>10);w[i]=(w[i-16]+s0+w[i-7]+s1)|0;}
    let[a,b,c,d,e,f,g,hh]=h;
    for(let i=0;i<64;i++){
      const S1=rr(e,6)^rr(e,11)^rr(e,25),ch=(e&f)^(~e&g),t1=(hh+S1+ch+K[i]+w[i])|0;
      const S0=rr(a,2)^rr(a,13)^rr(a,22),mj=(a&b)^(a&c)^(b&c),t2=(S0+mj)|0;
      hh=g;g=f;f=e;e=(d+t1)|0;d=c;c=b;b=a;a=(t1+t2)|0;
    }
    h=[(h[0]+a)|0,(h[1]+b)|0,(h[2]+c)|0,(h[3]+d)|0,(h[4]+e)|0,(h[5]+f)|0,(h[6]+g)|0,(h[7]+hh)|0];
  }
  const out=new Uint8Array(32),od=new DataView(out.buffer);
  h.forEach((x,i)=>od.setUint32(i*4,x>>>0));return out;
}
const RL=[0,1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,7,4,13,1,10,6,15,3,12,0,9,5,2,14,11,8,3,10,14,4,9,15,8,1,2,7,0,6,13,11,5,12,1,9,11,10,0,8,12,4,13,3,7,15,14,5,6,2,4,0,5,9,7,12,2,10,14,1,3,8,11,6,15,13];
const RR_=[5,14,7,0,9,2,11,4,13,6,15,8,1,10,3,12,6,11,3,7,0,13,5,10,14,15,8,12,4,9,1,2,15,5,1,3,7,14,6,9,11,8,12,2,10,0,4,13,8,6,4,1,3,11,15,0,5,12,2,13,9,7,10,14,12,15,10,4,1,5,8,7,6,2,13,14,0,3,9,11];
const SL=[11,14,15,12,5,8,7,9,11,13,14,15,6,7,9,8,7,6,8,13,11,9,7,15,7,12,15,9,11,7,13,12,11,13,6,7,14,9,13,15,14,8,13,6,5,12,7,5,11,12,14,15,14,15,9,8,9,14,5,6,8,6,5,12,9,15,5,11,6,8,13,12,5,12,13,14,11,8,5,6];
const SR=[8,9,9,11,13,15,15,5,7,7,8,11,14,14,12,6,9,13,15,7,12,8,9,11,7,7,12,7,6,15,13,11,9,7,15,11,8,6,6,14,12,13,5,14,13,13,7,5,15,5,8,11,14,14,6,14,6,9,12,9,12,5,15,8,8,5,12,9,12,5,14,6,8,13,6,5,15,13,11,11];
const rf=(j,x,y,z)=>j<16?x^y^z:j<32?(x&y)|(~x&z):j<48?(x|~y)^z:j<64?(x&z)|(y&~z):x^(y|~z);
const rol=(x,n)=>(x<<n)|(x>>>(32-n));
export function ripemd160(bytes){
  let h=[0x67452301,0xefcdab89,0x98badcfe,0x10325476,0xc3d2e1f0];
  const ml=bytes.length,total=((ml+9+63)>>6)<<6,m=new Uint8Array(total);
  m.set(bytes);m[ml]=0x80;const dv=new DataView(m.buffer);
  dv.setUint32(total-8,ml*8,true);
  const KL=[0,0x5a827999,0x6ed9eba1,0x8f1bbcdc,0xa953fd4e],KR=[0x50a28be6,0x5c4dd124,0x6d703ef3,0x7a6d76e9,0];
  for(let o=0;o<total;o+=64){
    const x=[];for(let i=0;i<16;i++)x[i]=dv.getUint32(o+i*4,true);
    let[a1,b1,c1,d1,e1]=h,[a2,b2,c2,d2,e2]=h;
    for(let j=0;j<80;j++){
      let t=(rol((a1+rf(j,b1,c1,d1)+x[RL[j]]+KL[(j/16)|0])|0,SL[j])+e1)|0;
      a1=e1;e1=d1;d1=rol(c1,10);c1=b1;b1=t;
      t=(rol((a2+rf(79-j,b2,c2,d2)+x[RR_[j]]+KR[(j/16)|0])|0,SR[j])+e2)|0;
      a2=e2;e2=d2;d2=rol(c2,10);c2=b2;b2=t;
    }
    const t=(h[1]+c1+d2)|0;
    h=[t,(h[2]+d1+e2)|0,(h[3]+e1+a2)|0,(h[4]+a1+b2)|0,(h[0]+b1+c2)|0];
  }
  const out=new Uint8Array(20),od=new DataView(out.buffer);
  h.forEach((x,i)=>od.setUint32(i*4,x>>>0,true));return out;
}
export const hash160=b=>ripemd160(sha256(b));
export const hex=b=>[...b].map(x=>x.toString(16).padStart(2,'0')).join('');
export const utf8=s=>new TextEncoder().encode(s);
const B58='123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz';
export function base58check(payload){
  const chk=sha256(sha256(payload)).slice(0,4),full=new Uint8Array(payload.length+4);
  full.set(payload);full.set(chk,payload.length);
  let n=0n;for(const b of full)n=(n<<8n)|BigInt(b);
  let s='';while(n>0n){s=B58[Number(n%58n)]+s;n/=58n;}
  for(const b of full){if(b===0)s='1'+s;else break;}
  return s;
}
export function base58Decode(s){
  let n=0n;for(const ch of s){const i=B58.indexOf(ch);if(i<0)throw new Error('bad base58');n=n*58n+BigInt(i);}
  const bytes=[];while(n>0n){bytes.unshift(Number(n&255n));n>>=8n;}
  for(const ch of s){if(ch==='1')bytes.unshift(0);else break;}
  return new Uint8Array(bytes);
}
export function hash160FromAddress(address){ // P2PKH: 0x00 || hash160(20) || checksum(4)
  const raw=base58Decode(address);
  if(raw.length!==25||raw[0]!==0)throw new Error('not a P2PKH address');
  const payload=raw.slice(0,21),chk=sha256(sha256(payload)).slice(0,4);
  for(let i=0;i<4;i++)if(chk[i]!==raw[21+i])throw new Error('address checksum mismatch');
  return raw.slice(1,21);
}
// secp256k1 (BigInt, affine — self-test/reference speed; real scanning is js/engine.js)
const P=(1n<<256n)-0x1000003d1n;
const GX=0x79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798n;
const GY=0x483ada7726a3c4655da4fbfc0e1108a8fd17b448a68554199c47d08ffb10d4b8n;
const mod=(a,m=P)=>((a%m)+m)%m;
function inv(a){let b=P-2n,r=1n,x=mod(a);while(b){if(b&1n)r=mod(r*x);x=mod(x*x);b>>=1n;}return r;}
function add(p,q){
  if(!p)return q;if(!q)return p;
  if(p[0]===q[0]&&mod(p[1]+q[1])===0n)return null;
  const l=p[0]===q[0]?mod(3n*p[0]*p[0]*inv(2n*p[1])):mod((q[1]-p[1])*inv(q[0]-p[0]));
  const x=mod(l*l-p[0]-q[0]);return[x,mod(l*(p[0]-x)-p[1])];
}
export function pubkeyCompressed(priv){
  let r=null,q=[GX,GY],k=priv;
  while(k){if(k&1n)r=add(r,q);q=add(q,q);k>>=1n;}
  const out=new Uint8Array(33);out[0]=(r[1]&1n)?3:2;
  let x=r[0];for(let i=32;i>=1;i--){out[i]=Number(x&255n);x>>=8n;}
  return out;
}
export function addressFromPriv(priv){
  const payload=new Uint8Array(21);payload[0]=0;payload.set(hash160(pubkeyCompressed(priv)),1);
  return base58check(payload);
}
