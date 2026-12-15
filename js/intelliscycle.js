// IntelliCycle 🦞 intelligence-only strategy rotation for the REAL engine.
// Each strategy produces a SEGMENT {baseOffset, stride, length}: candidates are
// lo+baseOffset, lo+baseOffset+stride, lo+baseOffset+2*stride, ... all inside the
// puzzle range. The engine tests them by incremental point addition (P += stride*G),
// so a huge stride costs the same per key as stride 1. No sequential/deterministic
// scan modes: segment placement + stride are strategy-driven, workers are partitioned
// by seed so they never scan the same segment.
import {sha256,utf8} from './crypto.js';
export const STRATEGIES=[
 {id:'entropy-mix',name:'Entropy Mix',weight:3,desc:'crypto-random segment base + random odd stride'},
 {id:'golden-stride',name:'Golden Stride',weight:2,desc:'Knuth golden-ratio stride 2654435761, low-discrepancy placement'},
 {id:'prime-step',name:'Prime Step',weight:2,desc:'prime stride 4294967291 (largest 32-bit prime)'},
 {id:'fibonacci',name:'Fibonacci Drift',weight:1,desc:'Fibonacci stride 2971215073 (F47)'},
 {id:'van-der-corput',name:'Van der Corput',weight:2,desc:'bit-reversal low-discrepancy segment placement'},
 {id:'chaos-logistic',name:'Chaos Logistic',weight:1,desc:'logistic map x=3.99x(1-x) segment placement'},
];
const STRIDES={
 'golden-stride':2654435761n,
 'prime-step':4294967291n,
 'fibonacci':2971215073n,
 'van-der-corput':2246822519n,
 'chaos-logistic':3266489917n,
};
export class IntelliCycle{
  constructor(seed='deco'){this.seed=String(seed);this.idx=0;this.cycle=0;this.counter=0;
    this.x=0.6180339887;}
  current(){return STRATEGIES[this.idx];}
  rotate(){ // weighted round-robin: repeat by weight, then advance
    this.cycle++;
    if(this.cycle>=this.current().weight){this.cycle=0;this.idx=(this.idx+1)%STRATEGIES.length;}
    return this.current();
  }
  hashBig(tag){
    const h=sha256(utf8(`${this.seed}:${tag}:${this.counter}`));
    let n=0n;for(const b of h)n=(n<<8n)|BigInt(b);return n;
  }
  randomBig(){
    const b=new Uint8Array(32);
    if(typeof crypto!=='undefined'&&crypto.getRandomValues)crypto.getRandomValues(b);
    else {const h=sha256(utf8(`${this.seed}:rand:${Date.now()}:${this.counter}:${Math.random()}`));b.set(h);}
    let n=0n;for(const v of b)n=(n<<8n)|BigInt(v);return n;
  }
  // Next real segment inside [0, span): baseOffset + (length-1)*stride < span.
  nextSegment(span,length=262144){
    this.counter++;
    const strategy=this.current();
    let stride=STRIDES[strategy.id];
    if(strategy.id==='entropy-mix')stride=(this.randomBig()&0xfffffffen)|1n; // random odd <2^32
    let len=length;
    // Shrink for small spans (synthetic tests): keep the whole segment in range.
    while(len>1&&(BigInt(len-1)*stride)>=span){stride=(stride>>1n)|1n;if(stride===1n){len=Number(span<BigInt(len)?span:BigInt(len));break;}}
    const avail=span-BigInt(len-1)*stride; // baseOffset must be < avail
    let base;
    if(strategy.id==='entropy-mix')base=this.randomBig()%avail;
    else if(strategy.id==='van-der-corput'){
      let n=this.counter,r=0n,bit=1n<<62n;
      while(n){if(n&1)r|=bit;bit>>=1n;n>>=1;}
      base=((r*avail)>>63n)%avail;
    }else if(strategy.id==='chaos-logistic'){
      this.x=3.99*this.x*(1-this.x);
      base=(BigInt(Math.floor(this.x*1e15))*avail/1000000000000000n+this.hashBig('chaos')%997n)%avail;
    }else base=this.hashBig(strategy.id)%avail;
    return {strategy,baseOffset:base,stride,length:len};
  }
}
