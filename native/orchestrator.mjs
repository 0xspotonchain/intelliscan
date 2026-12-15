#!/usr/bin/env node
// IntelliScan Hybrid orchestrator 🦞 v2.0.0 — IntelliScan brains, native speed.
// JS decides WHAT to scan (IntelliCycle strategies + EqualPuzzleRotation:
// all 77 unsolved puzzles, equal segments, no weighting — deco's rule).
// The native C engine (native/intelliscan-native) does the secp256k1 +
// hash160 work per segment and returns COUNTS ONLY.
// Hit: native reports puzzle + segment index; the key is reconstructed in
// this process's memory ONLY to write the AES-256-GCM encrypted hit
// envelope (0600, js/hit-export.js) when INTELLISCAN_HIT_PASSPHRASE is set,
// else a 0600 alert + segment-rebuild file. Key never printed/logged.
// Status goes to logs/hybrid-status.json. v2.0.0: deco approved swap —
// hybrid is THE VM runner (JS runner retired, legacy node/run.mjs kept).
//
// Usage:
//   node native/orchestrator.mjs [--seconds 0] [--threads 1]
//        [--segment 262144] [--max-segments 0] [--benchmark]
//        [--status logs/hybrid-status.json]
//   --benchmark: puzzle 71 segments back-to-back (speed measurement only)
//   --seconds 0 + no --max-segments = run until stopped (supervised by
//   native/ensure-hybrid.sh + 15-min watchdog cron, never restart after HIT)
import {spawn} from 'node:child_process';
import {writeFileSync,mkdirSync,appendFileSync,existsSync} from 'node:fs';
import {dirname,join} from 'node:path';
import {fileURLToPath} from 'node:url';
import {availableParallelism,loadavg} from 'node:os';
import {PUZZLES,rangeFor} from '../js/puzzles.js';
import {hash160FromAddress,hex} from '../js/crypto.js';
import {IntelliCycle} from '../js/intelliscycle.js';
import {EqualPuzzleRotation} from '../js/equal-rotation.js';
import {encryptHitPayload} from '../js/hit-export.js';

const here=dirname(fileURLToPath(import.meta.url));
const root=join(here,'..');
const args=process.argv.slice(2);
const opt=(n,d)=>{const i=args.indexOf('--'+n);return i>=0?args[i+1]:d;};
const benchmark=args.includes('--benchmark');
const seconds=Number(opt('seconds',benchmark?20:0));
const threads=Math.max(1,Math.min(2,Number(opt('threads',1)))); // cap 2: share VM with NFSW
const segmentLength=Number(opt('segment',262144));
const maxSegments=Number(opt('max-segments',0));
const statusPath=join(root,opt('status','logs/hybrid-status.json'));
const logDir=join(root,'logs');mkdirSync(logDir,{recursive:true});
const binary=join(here,'intelliscan-native');
if(!existsSync(binary)){console.error('native binary missing — run: make -C native');process.exit(1);}
const hitPassphrase=process.env.INTELLISCAN_HIT_PASSPHRASE||null;
const startedAt=Date.now();
let stopped=false,totalScanned=0,totalSegments=0;
const perPuzzleScanned={},segmentsByPuzzle={};
for(const p of PUZZLES){perPuzzleScanned[p.bits]=0;segmentsByPuzzle[p.bits]=0;}
let current={bits:71,strategy:'—',cycle:1,completedCycles:0};
const workers=[];

function log(msg){const line=`${new Date().toISOString()} ${msg}`;
  console.log(line);
  try{appendFileSync(join(logDir,'hybrid.log'),line+'\n');}catch{}}
function writeStatus(extra={}){
  const elapsedSec=(Date.now()-startedAt)/1000;
  const st={app:'IntelliScan Hybrid',version:'2.0.0',
    mode:benchmark?'benchmark-puzzle-71':'all-77-equal',
    engine:'native-c',threads,cpus:availableParallelism(),
    loadavg:loadavg().map(x=>Math.round(x*100)/100),
    puzzle:current.bits,strategy:current.strategy,
    cycle:current.cycle,completedCycles:current.completedCycles,
    puzzles:PUZZLES.length,segmentLength,
    scanned:totalScanned,segments:totalSegments,
    keysPerSec:Math.round(totalScanned/Math.max(0.001,elapsedSec)),
    elapsedSec:Math.round(elapsedSec),hit:false,
    perPuzzleScanned,segmentsByPuzzle,
    updatedAt:new Date().toISOString(),...extra};
  try{writeFileSync(statusPath,JSON.stringify(st,null,2));}catch{}
  return st;
}
function stopAll(code=0){if(stopped)return;stopped=true;
  for(const w of workers){try{w.stdin.write('QUIT\n');w.kill();}catch{}}
  process.exit(code);}

async function onHit(assignment,segment,hitIndex,scanned){
  const key=segment.basePriv+segment.stride*BigInt(hitIndex); // memory only
  const hitPath=join(logDir,`HIT-puzzle${assignment.bits}.json`);
  let body;
  if(hitPassphrase){
    body=await encryptHitPayload(
      {bits:assignment.bits,address:assignment.puzzle.address,
       privateKeyHex:key.toString(16).padStart(64,'0'),
       hitIndex,at:new Date().toISOString()},hitPassphrase);
  }else{
    body={alert:`HIT puzzle ${assignment.bits} — no passphrase env was set. `+
      'Rebuild offline from segment info below. Keep this file private (0600).',
      bits:assignment.bits,address:assignment.puzzle.address,hitIndex,scanned,
      segment:{basePrivHex:segment.basePriv.toString(16),
               strideHex:segment.stride.toString(16),
               length:segment.length,strategy:segment.strategy.name},
      at:new Date().toISOString()};
  }
  writeFileSync(hitPath,JSON.stringify(body,null,2),{mode:0o600});
  writeStatus({hit:true,hitPuzzle:assignment.bits});
  log(`HIT puzzle=${assignment.bits} scanned=${totalScanned} hitFile=${hitPassphrase?'encrypted':'alert+segment'} (0600) — stopping, guard must not restart`);
  stopAll(0);
}

function runWorker(workerId){
  return new Promise((resolve)=>{
    const proc=spawn(binary,[],{stdio:['pipe','pipe','inherit']});
    workers.push(proc);
    const cycle=new IntelliCycle('deco-hybrid-'+workerId);
    const rotation=new EqualPuzzleRotation(PUZZLES,segmentLength,workerId);
    let buffer='',pending=null;
    proc.stdout.on('data',async(chunk)=>{
      buffer+=chunk;
      let nl;
      while((nl=buffer.indexOf('\n'))>=0){
        const line=buffer.slice(0,nl).trim();buffer=buffer.slice(nl+1);
        if(!line||line.startsWith('PONG'))continue;
        const m=line.match(/^(DONE|HIT) bits=(\d+) scanned=(\d+) hit_index=(-?\d+) elapsed_ms=([\d.]+)$/);
        if(!m){log(`worker ${workerId} unexpected native output: ${line}`);continue;}
        const [,kind,bitsS,scannedS,hitIndexS]=m;
        const scanned=Number(scannedS),hitIndex=Number(hitIndexS);
        const {assignment,segment}=pending;pending=null;
        totalScanned+=scanned;totalSegments++;
        perPuzzleScanned[assignment.bits]+=scanned;
        segmentsByPuzzle[assignment.bits]++;
        current={bits:assignment.bits,strategy:segment.strategy.name,
          cycle:assignment.cycle,completedCycles:rotation.completedCycles};
        if(kind==='HIT'){await onHit(assignment,segment,hitIndex,scanned);return;}
        const st=writeStatus();
        log(`mode=${benchmark?'benchmark':'all-77-equal'} puzzle=${assignment.bits} cycle=${assignment.cycle} scanned=${st.scanned} keysPerSec=${st.keysPerSec} threads=${threads} strategy=${segment.strategy.name} segments=${totalSegments}`);
        if(stopped)return;
        if(maxSegments>0&&totalSegments>=maxSegments*threads){resolve();return;}
        if(seconds>0&&(Date.now()-startedAt)/1000>=seconds){resolve();return;}
        sendNext();
      }
    });
    proc.on('exit',(code)=>{if(!stopped)log(`worker ${workerId} native exited code=${code}`);resolve();});
    function sendNext(){
      const assignment=benchmark
        ?{puzzle:PUZZLES[0],bits:71,cycle:1,segmentLength}
        :rotation.next();
      const {lo,span}=rangeFor(assignment.bits);
      const seg=cycle.nextSegment(span,segmentLength);
      cycle.rotate();
      const segment={...seg,basePriv:lo+seg.baseOffset};
      pending={assignment,segment};
      const target=hex(hash160FromAddress(assignment.puzzle.address));
      proc.stdin.write(`SEG ${assignment.bits} ${target} ${segment.basePriv.toString(16)} ${segment.stride.toString(16)} ${segment.length}\n`);
    }
    proc.stdin.write('PING\n');
    sendNext();
  });
}

log(`IntelliScan Hybrid v2.0.0 mode=${benchmark?'benchmark-puzzle-71':'all-77-equal'} threads=${threads} segment=${segmentLength} seconds=${seconds||'non-stop'} hitExport=${hitPassphrase?'encrypted(env passphrase)':'alert+segment'}`);
writeStatus();
if(seconds>0&&!benchmark)setTimeout(()=>{const st=writeStatus();
  log(`done scanned=${st.scanned} elapsedSec=${st.elapsedSec} avgKeysPerSec=${st.keysPerSec} hit=false`);stopAll(0);},seconds*1000+5000);
process.on('SIGTERM',()=>{const st=writeStatus();log(`SIGTERM scanned=${st.scanned} keysPerSec=${st.keysPerSec}`);stopAll(0);});
process.on('SIGINT',()=>{const st=writeStatus();log(`SIGINT scanned=${st.scanned} keysPerSec=${st.keysPerSec}`);stopAll(0);});
await Promise.all(Array.from({length:threads},(_,i)=>runWorker(i)));
if(!stopped){const st=writeStatus();
  log(`done scanned=${st.scanned} segments=${st.segments} elapsedSec=${st.elapsedSec} avgKeysPerSec=${st.keysPerSec} hit=false`);
  stopAll(0);}
