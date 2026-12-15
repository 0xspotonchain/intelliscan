// IntelliScan app 🦞 v1.3.0 real scanner UI — 'All 77 equal' round-robin, no weighting. XSS-safe: dynamic data via textContent only.
import {detectCapabilities,recommendedWorkers} from './capability.js';
import {PUZZLES,rangeFor} from './puzzles.js';
import {loadDb,saveDb} from './db.js';
import {runSelfTests} from './selftest.js';
const $=id=>document.getElementById(id);
const caps=detectCapabilities(),db=loadDb();
for(const[k,v]of Object.entries(caps)){
  const li=document.createElement('li');li.textContent=`${k}: ${v}`;$('caps').append(li);
}
const li=document.createElement('li');
li.textContent=`recommended workers: ${recommendedWorkers(caps)}`;$('caps').append(li);
const allOpt=document.createElement('option');allOpt.value='all';
allOpt.textContent='All 77 equal — round-robin puzzles 71–160, no weighting';
$('puzzle').append(allOpt);
for(const p of PUZZLES){
  const o=document.createElement('option');o.value=p.bits;
  o.textContent=`Puzzle ${p.bits} — ${p.address}`;$('puzzle').append(o);
}
$('puzzle').value=db.settings.puzzleBits;
function showTarget(){
  if($('puzzle').value==='all'){
    $('targetInfo').textContent='77 unsolved targets (71–160) · EQUALLY: one full '+
      '262,144-key segment per puzzle per cycle = 20,185,088 keys/cycle · no weighting';
    db.settings.puzzleBits='all';saveDb(db);return;
  }
  const bits=Number($('puzzle').value),p=PUZZLES.find(x=>x.bits===bits),r=rangeFor(bits);
  $('targetInfo').textContent=`${p.address} · range [2^${bits-1}, 2^${bits}-1] · span ${r.span.toString()} keys`;
  db.settings.puzzleBits=bits;saveDb(db);
}
$('puzzle').addEventListener('change',showTarget);showTarget();

let workers=[],perWorker=new Map(),state='idle',startedAt=0,elapsedTimer=null,dbKeysAtStart=0,hitWorker=null;
function fmtElapsed(ms){const s=Math.floor(ms/1000);
  return `${String(Math.floor(s/3600)).padStart(2,'0')}:${String(Math.floor(s/60)%60).padStart(2,'0')}:${String(s%60).padStart(2,'0')}`;}
function render(){
  let scanned=0,kps=0;
  $('workers').replaceChildren();
  for(const[id,w]of [...perWorker.entries()].sort((a,b)=>a[0]-b[0])){
    scanned+=w.scanned;kps+=w.keysPerSec;
    const el=document.createElement('li');
    el.textContent=`worker ${id}: ${w.keysPerSec.toLocaleString()} keys/s · ${w.scanned.toLocaleString()} scanned · ${w.strategy} · segment ${w.segments}`+(w.mode==='equal'?` · puzzle ${w.bits} · cycle ${w.cycle}`:'');
    $('workers').append(el);
  }
  const eq=[...perWorker.values()].find(w=>w.mode==='equal');
  if(eq){
    $('rotation').textContent=`All 77 equal · cycle ${eq.cycle} · completed cycles `+
      `${eq.completedCycles} · now puzzle ${eq.bits} · segment ${eq.segmentLength.toLocaleString()} keys/puzzle`;
    const agg={};
    for(const w of perWorker.values())
      for(const[k,v]of Object.entries(w.perPuzzleScanned||{}))agg[k]=(agg[k]||0)+v;
    $('perPuzzle').textContent=PUZZLES.map(p=>`${p.bits}:${(agg[p.bits]||0).toLocaleString()}`).join(' · ');
  }else{$('rotation').textContent='';$('perPuzzle').textContent='';}
  $('keys').textContent=scanned.toLocaleString();
  $('kps').textContent=kps.toLocaleString();
  $('bar').value=(scanned%100000)/1000;
  db.stats.totalKeys=dbKeysAtStart+scanned;saveDb(db);
}
function setButtons(){
  $('start').disabled=state!=='idle';
  $('pause').disabled=state!=='running';
  $('resume').disabled=state!=='paused';
  $('stop').disabled=state==='idle';
  $('puzzle').disabled=state!=='idle';
}
function stopAll(status){
  workers.forEach(w=>{try{w.postMessage({type:'stop'});}catch{} w.terminate();});
  workers=[];state='idle';clearInterval(elapsedTimer);
  $('status').textContent=status;setButtons();render();
}
$('start').addEventListener('click',()=>{
  const n=recommendedWorkers(caps)||1;
  const equal=$('puzzle').value==='all',bits=equal?71:Number($('puzzle').value);
  perWorker=new Map();dbKeysAtStart=db.stats.totalKeys;db.stats.sessions++;saveDb(db);
  state='running';startedAt=Date.now();$('hit').textContent='';
  $('status').textContent=equal?'running — all 77 equal':'running — puzzle '+bits;setButtons();
  elapsedTimer=setInterval(()=>{$('elapsed').textContent=fmtElapsed(Date.now()-startedAt);},500);
  for(let i=0;i<n;i++){
    const w=new Worker('js/worker.js',{type:'module'});workers.push(w);
    perWorker.set(i,{scanned:0,keysPerSec:0,strategy:'—',segments:0});
    w.onmessage=e=>{
      const m=e.data;
      if(m.type==='progress'){
        perWorker.set(m.workerId,{scanned:m.scanned,keysPerSec:m.keysPerSec,
          strategy:m.strategy,segments:m.segments,elapsedMs:m.elapsedMs,
          mode:m.mode,bits:m.bits,cycle:m.cycle,completedCycles:m.completedCycles,
          segmentLength:m.segmentLength,perPuzzleScanned:m.perPuzzleScanned});
        $('strategy').textContent=m.strategy;
        $('elapsed').textContent=fmtElapsed(m.elapsedMs);
        db.lastStrategy=m.strategy;render();
      }
      if(m.type==='strategy')$('strategy').textContent=m.strategy;
      if(m.type==='hit'){ // puzzle number only — key in worker memory, export encrypted
        $('hit').textContent=m.warning;
        db.stats.hits.push({bits:m.bits,at:new Date().toISOString()});saveDb(db);
        hitWorker=w; // keep alive for encrypted export; stop the rest
        workers.filter(x=>x!==w).forEach(x=>{try{x.postMessage({type:'stop'});}catch{} x.terminate();});
        workers=[w];state='idle';clearInterval(elapsedTimer);
        $('status').textContent='HIT puzzle '+m.bits+' — export encrypted hit file below';
        $('exportBox').hidden=false;setButtons();render();
      }
      if(m.type==='hit-envelope'){ // ciphertext only — download locally
        const blob=new Blob([JSON.stringify(m.envelope,null,2)],{type:'application/json'});
        const a=document.createElement('a');a.href=URL.createObjectURL(blob);
        a.download='intelliscan-hit-puzzle'+m.bits+'.enc.json';a.click();
        setTimeout(()=>URL.revokeObjectURL(a.href),5000);
        $('hit').textContent='Encrypted hit file downloaded. Decrypt OFFLINE only with your passphrase. Never share it.';
        if(hitWorker){hitWorker.terminate();hitWorker=null;workers=[];}
        $('exportBox').hidden=true;
      }
      if(m.type==='export-error')$('hit').textContent='Export failed: '+m.error;
    };
    w.postMessage({type:'start',mode:equal?'equal':'single',bits,workerId:i,seed:'deco-'+i,rotateSeconds:db.settings.rotateSeconds});
  }
  render();
});
$('pause').addEventListener('click',()=>{
  workers.forEach(w=>w.postMessage({type:'pause'}));
  state='paused';clearInterval(elapsedTimer);
  $('status').textContent='paused';setButtons();
});
$('resume').addEventListener('click',()=>{
  workers.forEach(w=>w.postMessage({type:'resume'}));
  state='running';$('status').textContent=$('puzzle').value==='all'?'running — all 77 equal':'running — puzzle '+$('puzzle').value;setButtons();
  const base=Date.now();
  elapsedTimer=setInterval(()=>{$('elapsed').textContent=fmtElapsed(
    Math.max(0,...[...perWorker.values()].map(w=>w.elapsedMs||0))+(Date.now()-base));},500);
});
$('stop').addEventListener('click',()=>stopAll('stopped'));
setButtons();
$('runTests').addEventListener('click',()=>{
  $('tests').replaceChildren();
  const{pass,results}=runSelfTests();
  for(const r of results){const el=document.createElement('li');
    el.textContent=`${r.ok?'✅':'❌'} ${r.name}`;$('tests').append(el);}
  const el=document.createElement('li');el.textContent=pass?'ALL PASS 🦞':'FAIL — do not scan';
  $('tests').append(el);
});
$('exportHit').addEventListener('click',()=>{
  const pass=$('hitPass').value;
  if(!hitWorker){$('hit').textContent='No hit held. Nothing to export.';return;}
  if(pass.length<8){$('hit').textContent='Passphrase must be at least 8 characters.';return;}
  hitWorker.postMessage({type:'export-hit',passphrase:pass}); // local only
  $('hitPass').value='';
});
