#!/usr/bin/env node
// IntelliScan VM runner 🦞 v1.3.0 — real scanner on Node worker_threads.
// Usage: node node/run.mjs [--mode equal] [--puzzle 71|all] [--threads 1] [--seconds 0]
//   --mode equal (default via --puzzle all): all 77 unsolved puzzles EQUALLY,
//   round-robin one full 262,144-key segment per puzzle per cycle, no weighting.
//   --puzzle N alone = single-puzzle legacy mode.
//   --seconds 0 = run non-stop (supervised). Counts only in logs, never keys.
// Hit: writes logs/HIT-puzzle<N>.json (0600) + stops. If env
// INTELLISCAN_HIT_PASSPHRASE is set, hit file is the AES-256-GCM encrypted
// envelope; otherwise puzzle-number alert + segment rebuild info (0600).
// Guard scripts must NEVER restart after a HIT marker exists.
import {Worker} from 'node:worker_threads';
import {writeFileSync,mkdirSync,appendFileSync} from 'node:fs';
import {dirname,join} from 'node:path';
import {fileURLToPath} from 'node:url';

const root=join(dirname(fileURLToPath(import.meta.url)),'..');
const args=process.argv.slice(2);
const opt=(name,def)=>{const i=args.indexOf('--'+name);return i>=0?args[i+1]:def;};
const puzzleOpt=opt('puzzle',null);
const mode=(opt('mode',null)==='equal'||puzzleOpt==='all'||puzzleOpt===null)?'equal':'single';
const bits=mode==='equal'?71:Number(puzzleOpt);
const threads=Math.max(1,Math.min(2,Number(opt('threads',1)))); // cap 2: share VM with NFSW
const seconds=Number(opt('seconds',0));
const logDir=join(root,'logs');mkdirSync(logDir,{recursive:true});
const statusPath=join(logDir,'status.json');
const hitPassphrase=process.env.INTELLISCAN_HIT_PASSPHRASE||null;
const startedAt=Date.now();
const perWorker=new Map();let stopped=false;

function log(msg){const line=`${new Date().toISOString()} ${msg}`;
  console.log(line);try{appendFileSync(join(logDir,'intelliscan.log'),line+'\n');}catch{}}
function writeStatus(extra={}){
  let scanned=0,kps=0;for(const w of perWorker.values()){scanned+=w.scanned;kps+=w.keysPerSec;}
  const first=[...perWorker.values()][0]||{};
  const perPuzzleScanned={},segmentsByPuzzle={};
  if(mode==='equal')for(const w of perWorker.values()){
    for(const[k,v]of Object.entries(w.perPuzzleScanned||{}))
      perPuzzleScanned[k]=(perPuzzleScanned[k]||0)+v;
    for(const[k,v]of Object.entries(w.segmentsByPuzzle||{}))
      segmentsByPuzzle[k]=(segmentsByPuzzle[k]||0)+v;
  }
  const st={app:'IntelliScan',version:'1.3.0',mode,
    puzzle:mode==='equal'?(first.bits||71):bits, // current puzzle in equal mode
    ...(mode==='equal'?{puzzles:77,segmentLength:262144,
      cycle:first.cycle||1,completedCycles:first.completedCycles||0,
      perPuzzleScanned,segmentsByPuzzle}:{}),
    threads,scanned,keysPerSec:kps,
    elapsedSec:Math.round((Date.now()-startedAt)/1000),hit:false,
    updatedAt:new Date().toISOString(),workers:[...perWorker.values()],...extra};
  try{writeFileSync(statusPath,JSON.stringify(st,null,2));}catch{}
  return st;
}
const workers=[];
for(let i=0;i<threads;i++){
  const w=new Worker(new URL('./worker-thread.mjs',import.meta.url),
    {workerData:{workerId:i,mode,bits,seed:'deco-vm-'+i,rotateSeconds:15,hitPassphrase}});
  workers.push(w);
  perWorker.set(i,{workerId:i,scanned:0,keysPerSec:0,strategy:'—',segments:0});
  w.on('message',m=>{
    if(m.type==='progress'){perWorker.set(m.workerId,m);
      const st=writeStatus();
      log(mode==='equal'
        ?`mode=all-77-equal puzzle=${m.bits} cycle=${m.cycle} scanned=${st.scanned} keysPerSec=${st.keysPerSec} threads=${threads} strategy=${m.strategy} segments=${m.segments}`
        :`puzzle=${bits} scanned=${st.scanned} keysPerSec=${st.keysPerSec} threads=${threads} strategy=${m.strategy} segments=${m.segments}`);}
    if(m.type==='started')log(`worker ${m.workerId} started puzzle=${m.bits} strategy=${m.strategy}`);
    if(m.type==='hit'&&!stopped){
      stopped=true;
      const hitPath=join(logDir,`HIT-puzzle${m.bits}.json`);
      const body=m.envelope?m.envelope:{alert:'HIT puzzle '+m.bits+' — no passphrase env was set. '+
        'Rebuild offline from segment info below. Keep this file private (0600).',
        bits:m.bits,address:m.address,hitIndex:m.hitIndex,scanned:m.scanned,
        segment:m.segment,at:m.at};
      writeFileSync(hitPath,JSON.stringify(body,null,2),{mode:0o600});
      writeStatus({hit:true,hitPuzzle:m.bits});
      log(`HIT puzzle=${m.bits} scanned=${m.scanned} hitFile=${m.envelope?'encrypted':'alert+segment'} (0600) — stopping, guard must not restart`);
      workers.forEach(x=>x.terminate());
      process.exit(0);
    }
  });
  w.on('error',e=>{log(`worker ${i} error: ${e.message}`);});
  w.on('exit',code=>{if(!stopped&&code!==0){log(`worker ${i} exited code=${code}`);}});
}
log(`IntelliScan v1.3.0 VM runner mode=${mode==='equal'?'all-77-equal':'single'} puzzle=${bits} threads=${threads} seconds=${seconds||'non-stop'} hitExport=${hitPassphrase?'encrypted(env passphrase)':'alert+segment'}`);
writeStatus();
if(seconds>0)setTimeout(()=>{if(stopped)return;stopped=true;
  const st=writeStatus();
  log(`done scanned=${st.scanned} elapsedSec=${st.elapsedSec} avgKeysPerSec=${Math.round(st.scanned/Math.max(1,st.elapsedSec))} hit=false`);
  workers.forEach(x=>x.terminate());process.exit(0);},seconds*1000);
process.on('SIGTERM',()=>{const st=writeStatus();log(`SIGTERM scanned=${st.scanned} keysPerSec=${st.keysPerSec}`);process.exit(0);});
process.on('SIGINT',()=>{const st=writeStatus();log(`SIGINT scanned=${st.scanned} keysPerSec=${st.keysPerSec}`);process.exit(0);});
