// IntelliScan Node worker thread 🦞 v1.3.0 — same real engine as browser.
// Modes: 'equal' = all 77 unsolved puzzles EQUALLY (round-robin, one full
// 262,144-key segment per puzzle per cycle, no weighting, no time-based early
// rotation — advance only when the segment is done, so keys per puzzle per
// cycle are exactly equal); 'single' = one puzzle (legacy --puzzle N).
// IntelliCycle strategy rotation happens inside each segment assignment.
// Hit: key stays in this thread's memory; parent gets puzzle number + segment
// rebuild info only. Encrypted export happens here if passphrase is provided
// via workerData (from env INTELLISCAN_HIT_PASSPHRASE, never logged).
import {parentPort,workerData} from 'node:worker_threads';
import {SegmentScanner} from '../js/engine.js';
import {hash160FromAddress} from '../js/crypto.js';
import {PUZZLES,rangeFor} from '../js/puzzles.js';
import {IntelliCycle} from '../js/intelliscycle.js';
import {EqualPuzzleRotation,EQUAL_SEGMENT_LENGTH} from '../js/equal-rotation.js';
import {encryptHitPayload} from '../js/hit-export.js';

const {workerId,bits,seed,rotateSeconds,hitPassphrase}=workerData;
const mode=workerData.mode==='equal'?'equal':'single';
const rotation=mode==='equal'
  ? new EqualPuzzleRotation(PUZZLES,EQUAL_SEGMENT_LENGTH,(workerId*13)%PUZZLES.length)
  : null;
let puzzle=mode==='equal'?PUZZLES[0]:(PUZZLES.find(p=>p.bits===bits)||PUZZLES[0]);
let lo=rangeFor(puzzle.bits).lo;
const scanner=new SegmentScanner(hash160FromAddress(puzzle.address),512);
const cycle=new IntelliCycle(seed);
let scanned=0,segments=0,segInfo=null,segmentStarted=0;
let assignment=null;
const perPuzzleScanned={}; // bits -> keys actually scanned (counts only)
for(const p of PUZZLES)perPuzzleScanned[p.bits]=0;
const startedAt=Date.now();let lastReport=0,lastScanned=0,lastAt=Date.now();

function newSegment(){
  if(mode==='equal'){
    assignment=rotation.next(); // next puzzle, exactly equal segment
    puzzle=assignment.puzzle;
    lo=rangeFor(puzzle.bits).lo;
    scanner.setTarget(hash160FromAddress(puzzle.address));
  }
  const seg=cycle.nextSegment(rangeFor(puzzle.bits).span,
    mode==='equal'?EQUAL_SEGMENT_LENGTH:262144);
  scanner.setSegment(lo+seg.baseOffset,seg.stride,seg.length);
  segInfo={strategy:seg.strategy.name,baseOffset:seg.baseOffset.toString(),
    stride:seg.stride.toString(),length:seg.length,seed:cycle.seed,counter:cycle.counter,
    ...(mode==='equal'?{mode,cycle:assignment.cycle,indexInCycle:assignment.indexInCycle}:{})};
  segments++;segmentStarted=Date.now();
}
newSegment();
parentPort.postMessage({type:'started',workerId,mode,bits:puzzle.bits,
  strategy:segInfo.strategy,...(mode==='equal'?{cycle:assignment.cycle}:{})});
while(true){
  const r=scanner.scanBatch();
  scanned+=r.scanned;
  perPuzzleScanned[puzzle.bits]+=r.scanned;
  if(r.hitIndex!==null){
    const meta={bits:puzzle.bits,address:puzzle.address,hitIndex:r.hitIndex,
      scanned,segment:segInfo,at:new Date().toISOString(),
      ...(mode==='equal'?{mode,cycle:assignment.cycle}:{})};
    let envelope=null;
    if(hitPassphrase){
      const hitKey=scanner.hitKeyAt(r.hitIndex); // memory only
      envelope=await encryptHitPayload(
        {app:'IntelliScan',version:'1.3.0',...meta,
         privateKeyHex:hitKey.toString(16).padStart(64,'0')},hitPassphrase);
    }
    scanner.clearSegmentSecrets();
    // Puzzle number + segment rebuild info + ciphertext only. Never the key.
    parentPort.postMessage({type:'hit',workerId,...meta,envelope});
    break;
  }
  // Equal mode: advance ONLY on segment completion (exactly equal keys/puzzle).
  // Single mode: legacy time-based strategy rotation too.
  if(r.done||(mode==='single'&&Date.now()-segmentStarted>=rotateSeconds*1000)){
    cycle.rotate();newSegment();
  }
  const now=Date.now();
  if(now-lastReport>=5000){
    const dt=(now-lastAt)/1000;
    parentPort.postMessage({type:'progress',workerId,mode,bits:puzzle.bits,scanned,
      keysPerSec:dt>0?Math.round((scanned-lastScanned)/dt):0,
      strategy:segInfo.strategy,segments,elapsedMs:now-startedAt,
      ...(mode==='equal'?{cycle:assignment.cycle,
        completedCycles:rotation.completedCycles,
        segmentLength:EQUAL_SEGMENT_LENGTH,
        perPuzzleScanned:{...perPuzzleScanned},
        segmentsByPuzzle:{...rotation.segmentsByPuzzle}}:{})});
    lastReport=now;lastScanned=scanned;lastAt=now;
  }
}
