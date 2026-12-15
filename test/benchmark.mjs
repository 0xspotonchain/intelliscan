// IntelliScan benchmark 🦞 worker-equivalent engine, single thread, puzzle 71 target.
// Usage: node test/benchmark.mjs [seconds]   (default 10)
// Keys are never printed/stored; only counts and keys/s.
import {SegmentScanner} from '../js/engine.js';
import {hash160FromAddress} from '../js/crypto.js';
import {PUZZLES,rangeFor} from '../js/puzzles.js';
import {IntelliCycle} from '../js/intelliscycle.js';

const seconds=Number(process.argv[2]||10);
const puzzle=PUZZLES[0]; // 71
const {lo,span}=rangeFor(puzzle.bits);
const scanner=new SegmentScanner(hash160FromAddress(puzzle.address),512);
const cycle=new IntelliCycle('benchmark');
let scanned=0,segments=0,hit=false;
const t0=Date.now(),deadline=t0+seconds*1000;
while(Date.now()<deadline&&!hit){
  const seg=cycle.nextSegment(span);
  scanner.setSegment(lo+seg.baseOffset,seg.stride,seg.length);
  segments++;
  let done=false;
  while(!done&&Date.now()<deadline){
    const r=scanner.scanBatch();
    scanned+=r.scanned;
    if(r.hitIndex!==null){hit=true;break;}
    done=r.done;
  }
  cycle.rotate();
}
const elapsed=(Date.now()-t0)/1000;
console.log(`IntelliScan v1.2.0 benchmark: puzzle ${puzzle.bits}, single thread, JS BigInt engine`);
console.log(`scanned=${scanned} elapsed=${elapsed.toFixed(2)}s keysPerSec=${Math.round(scanned/elapsed)} segments=${segments} hit=${hit}`);
