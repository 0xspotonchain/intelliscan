// IntelliScan worker 🦞 REAL scanner engine (js/engine.js) v1.3.0 — modes: 'equal' all 77 puzzles
// EQUALLY round-robin (one full 262,144-key segment each per cycle, no weighting,
// advance only on segment completion) or 'single' one puzzle..
// Strategy segments -> incremental secp256k1 addition -> batch inversion ->
// hash160 compare vs target puzzle. Hit: UI shows puzzle number only; the key
// stays in THIS worker's memory and leaves only as an AES-256-GCM encrypted
// envelope (js/hit-export.js) under a passphrase typed locally. Never
// displayed, logged, stored plaintext, or sent anywhere.
import {SegmentScanner} from './engine.js';
import {hash160FromAddress} from './crypto.js';
import {PUZZLES,rangeFor} from './puzzles.js';
import {IntelliCycle} from './intelliscycle.js';
import {encryptHitPayload} from './hit-export.js';
import {EqualPuzzleRotation,EQUAL_SEGMENT_LENGTH} from './equal-rotation.js';

let running=false,paused=false,scanner=null,cycle=null,puzzle=null,lo=0n;
let mode='single',rotation=null,assignment=null;
const perPuzzleScanned={};for(const p of PUZZLES)perPuzzleScanned[p.bits]=0;
let workerId=0,scanned=0,segments=0,rotateMs=15000,segmentStarted=0,startedAt=0,pausedTotal=0,pauseBegan=0;
let lastReport=0,lastScanned=0,lastReportAt=0;
let hitKey=null,hitMeta=null,segInfo=null; // worker-memory only, never posted plaintext

function newSegment(){
  if(mode==='equal'){
    assignment=rotation.next(); // next puzzle, exactly equal segment
    puzzle=assignment.puzzle;lo=rangeFor(puzzle.bits).lo;
    scanner.setTarget(hash160FromAddress(puzzle.address));
  }
  const seg=cycle.nextSegment(rangeFor(puzzle.bits).span,
    mode==='equal'?EQUAL_SEGMENT_LENGTH:262144);
  scanner.setSegment(lo+seg.baseOffset,seg.stride,seg.length);
  segInfo={strategy:seg.strategy.name,baseOffset:seg.baseOffset.toString(),
    stride:seg.stride.toString(),length:seg.length,seed:cycle.seed,counter:cycle.counter,
    ...(mode==='equal'?{mode,cycle:assignment.cycle,indexInCycle:assignment.indexInCycle}:{})};
  segments++;segmentStarted=Date.now();
  self.postMessage({type:'strategy',workerId,strategy:seg.strategy.name,segments,
    mode,bits:puzzle.bits,...(mode==='equal'?{cycle:assignment.cycle}:{})});
}
function report(now){
  const dt=(now-lastReportAt)/1000;
  const kps=dt>0?Math.round((scanned-lastScanned)/dt):0;
  lastScanned=scanned;lastReportAt=now;
  self.postMessage({type:'progress',workerId,mode,bits:puzzle.bits,scanned,keysPerSec:kps,
    strategy:cycle.current().name,segments,
    elapsedMs:now-startedAt-pausedTotal,
    ...(mode==='equal'?{cycle:assignment.cycle,
      completedCycles:rotation.completedCycles,segmentLength:EQUAL_SEGMENT_LENGTH,
      perPuzzleScanned:{...perPuzzleScanned},
      segmentsByPuzzle:{...rotation.segmentsByPuzzle}}:{})});
}
function loop(){
  if(!running)return;
  if(paused)return; // resume() restarts the loop; segment state is retained
  const sliceEnd=Date.now()+50; // yield regularly so pause/stop messages land
  while(Date.now()<sliceEnd){
    const r=scanner.scanBatch();
    scanned+=r.scanned;perPuzzleScanned[puzzle.bits]+=r.scanned;
    if(r.hitIndex!==null){
      running=false;
      hitKey=scanner.hitKeyAt(r.hitIndex); // memory only
      hitMeta={bits:puzzle.bits,address:puzzle.address,hitIndex:r.hitIndex,
        scanned,segment:segInfo,at:new Date().toISOString(),
        ...(mode==='equal'?{mode,cycle:assignment.cycle}:{})};
      scanner.clearSegmentSecrets();
      // SECURITY: puzzle number only. Key NOT posted/shown/stored.
      self.postMessage({type:'hit',workerId,bits:puzzle.bits,scanned,exportReady:true,
        warning:'HIT on puzzle '+puzzle.bits+'. Key held in worker memory only. '+
          'Go offline, set a passphrase below, download the encrypted hit file.'});
      return;
    }
    // Equal: advance only on segment completion (exactly equal keys/puzzle).
    if(r.done||(mode==='single'&&Date.now()-segmentStarted>=rotateMs)){cycle.rotate();newSegment();}
  }
  const now=Date.now();
  if(now-lastReport>=500){report(now);lastReport=now;}
  setTimeout(loop,0);
}
self.onmessage=async e=>{
  const m=e.data;
  if(m.type==='export-hit'){ // passphrase typed locally; only ciphertext leaves
    if(hitKey===null){self.postMessage({type:'export-error',workerId,error:'no hit held in this worker'});return;}
    try{
      const payload={app:'IntelliScan',version:'1.3.0',...hitMeta,
        privateKeyHex:hitKey.toString(16).padStart(64,'0')};
      const envelope=await encryptHitPayload(payload,m.passphrase);
      hitKey=null; // drop after export
      self.postMessage({type:'hit-envelope',workerId,bits:hitMeta.bits,envelope});
    }catch(err){self.postMessage({type:'export-error',workerId,error:String(err&&err.message||err)});}
    return;
  }
  if(m.type==='stop'){running=false;paused=false;
    self.postMessage({type:'stopped',workerId,scanned});return;}
  if(m.type==='pause'&&running&&!paused){paused=true;pauseBegan=Date.now();
    report(Date.now());self.postMessage({type:'paused',workerId,scanned});return;}
  if(m.type==='resume'&&running&&paused){paused=false;pausedTotal+=Date.now()-pauseBegan;
    lastScanned=scanned;lastReportAt=Date.now();loop();return;}
  if(m.type!=='start')return;
  workerId=m.workerId||0;
  mode=m.mode==='equal'?'equal':'single';
  rotation=mode==='equal'
    ?new EqualPuzzleRotation(PUZZLES,EQUAL_SEGMENT_LENGTH,(workerId*13)%PUZZLES.length)
    :null;
  for(const p of PUZZLES)perPuzzleScanned[p.bits]=0;
  puzzle=mode==='equal'?PUZZLES[0]:(PUZZLES.find(p=>p.bits===m.bits)||PUZZLES[0]);
  lo=rangeFor(puzzle.bits).lo;
  rotateMs=(m.rotateSeconds||15)*1000;
  scanner=new SegmentScanner(hash160FromAddress(puzzle.address),512);
  cycle=new IntelliCycle(m.seed||('deco-'+workerId));
  scanned=0;segments=0;startedAt=Date.now();pausedTotal=0;
  lastReport=0;lastScanned=0;lastReportAt=Date.now();
  hitKey=null;hitMeta=null;
  running=true;paused=false;
  newSegment();
  loop();
};
