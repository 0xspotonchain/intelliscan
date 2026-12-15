// IntelliScan Node worker thread 🦞 v1.2.0 — same real engine as browser.
// Hit: key stays in this thread's memory; parent gets puzzle number + segment
// rebuild info only. Encrypted export happens here if passphrase is provided
// via workerData (from env INTELLISCAN_HIT_PASSPHRASE, never logged).
import {parentPort,workerData} from 'node:worker_threads';
import {SegmentScanner} from '../js/engine.js';
import {hash160FromAddress} from '../js/crypto.js';
import {PUZZLES,rangeFor} from '../js/puzzles.js';
import {IntelliCycle} from '../js/intelliscycle.js';
import {encryptHitPayload} from '../js/hit-export.js';

const {workerId,bits,seed,rotateSeconds,hitPassphrase}=workerData;
const puzzle=PUZZLES.find(p=>p.bits===bits)||PUZZLES[0];
const {lo,span}=rangeFor(puzzle.bits);
const scanner=new SegmentScanner(hash160FromAddress(puzzle.address),512);
const cycle=new IntelliCycle(seed);
let scanned=0,segments=0,segInfo=null,segmentStarted=0;
const startedAt=Date.now();let lastReport=0,lastScanned=0,lastAt=Date.now();

function newSegment(){
  const seg=cycle.nextSegment(span);
  scanner.setSegment(lo+seg.baseOffset,seg.stride,seg.length);
  segInfo={strategy:seg.strategy.name,baseOffset:seg.baseOffset.toString(),
    stride:seg.stride.toString(),length:seg.length,seed:cycle.seed,counter:cycle.counter};
  segments++;segmentStarted=Date.now();
}
newSegment();
parentPort.postMessage({type:'started',workerId,bits:puzzle.bits,strategy:segInfo.strategy});
while(true){
  const r=scanner.scanBatch();
  scanned+=r.scanned;
  if(r.hitIndex!==null){
    const meta={bits:puzzle.bits,address:puzzle.address,hitIndex:r.hitIndex,
      scanned,segment:segInfo,at:new Date().toISOString()};
    let envelope=null;
    if(hitPassphrase){
      const hitKey=scanner.hitKeyAt(r.hitIndex); // memory only
      envelope=await encryptHitPayload(
        {app:'IntelliScan',version:'1.2.0',...meta,
         privateKeyHex:hitKey.toString(16).padStart(64,'0')},hitPassphrase);
    }
    scanner.clearSegmentSecrets();
    // Puzzle number + segment rebuild info + ciphertext only. Never the key.
    parentPort.postMessage({type:'hit',workerId,...meta,envelope});
    break;
  }
  if(r.done||Date.now()-segmentStarted>=rotateSeconds*1000){cycle.rotate();newSegment();}
  const now=Date.now();
  if(now-lastReport>=5000){
    const dt=(now-lastAt)/1000;
    parentPort.postMessage({type:'progress',workerId,bits:puzzle.bits,scanned,
      keysPerSec:dt>0?Math.round((scanned-lastScanned)/dt):0,
      strategy:segInfo.strategy,segments,elapsedMs:now-startedAt});
    lastReport=now;lastScanned=scanned;lastAt=now;
  }
}
