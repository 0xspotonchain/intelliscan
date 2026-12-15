#!/usr/bin/env node
// IntelliScan Hybrid tests 🦞 v2.1.0 — native engine vs JS reference.
// Synthetic/public test keys only. Run: node native/test-hybrid.mjs
import {spawn,execFileSync} from 'node:child_process';
import {dirname,join} from 'node:path';
import {fileURLToPath} from 'node:url';
import {hash160,pubkeyCompressed,hex,hash160FromAddress} from '../js/crypto.js';
import {PUZZLES} from '../js/puzzles.js';

const here=dirname(fileURLToPath(import.meta.url));
const binary=join(here,'intelliscan-native');
let pass=0,fail=0;
const ok=(name,cond,extra='')=>{cond?pass++:fail++;
  console.log(`${cond?'PASS':'FAIL'} ${name}${extra?' '+extra:''}`);};

const proc=spawn(binary,[],{stdio:['pipe','pipe','inherit']});
let buffer='';const waiters=[];
proc.stdout.on('data',c=>{buffer+=c;let nl;
  while((nl=buffer.indexOf('\n'))>=0){const line=buffer.slice(0,nl).trim();
    buffer=buffer.slice(nl+1);if(line&&waiters.length)waiters.shift()(line);}});
const ask=line=>new Promise(res=>{waiters.push(res);proc.stdin.write(line+'\n');});

const pong=await ask('PING');
ok('PING engine reported',/^PONG intelliscan-native 2\.1\.0 engine=(ifma|scalar)$/.test(pong),pong);
const engine=pong.includes('engine=ifma')?'ifma':'scalar';

// Native hash160 == JS reference for several keys (incl. privkey 1 vector)
for(const k of [1n,2n,3n,0xdeadbeefn,(1n<<70n)+12345n,(1n<<159n)+987654321n]){
  const reply=await ask('HASH160 '+k.toString(16));
  const js=hex(hash160(pubkeyCompressed(k)));
  ok(`hash160 native==JS key=${k.toString(16).slice(0,12)}`,reply==='HASH160 '+js);
}
ok('privkey1 known vector',
  (await ask('HASH160 1'))==='HASH160 751e76e8199196d454941c45d1b3a323f1433bd6');

// Synthetic planted find: planted = base + stride*123, exact index + scanned
{
  const stride=999983n,base=1000000n,planted=base+stride*123n;
  const target=hex(hash160(pubkeyCompressed(planted)));
  const reply=await ask(`SEG 71 ${target} ${base.toString(16)} ${stride.toString(16)} 1000`);
  ok('synthetic planted find index=123 scanned=124',
    /^HIT bits=71 scanned=124 hit_index=123 /.test(reply),reply);
}
// No false positive: full segment against a target outside it
{
  const target=hex(hash160FromAddress(PUZZLES[0].address));
  const base=(1n<<70n).toString(16);
  const reply=await ask(`SEG 71 ${target} ${base} 9e3779b1 262144`);
  ok('no false positive 262144 segment',
    /^DONE bits=71 scanned=262144 hit_index=-1 /.test(reply),reply);
}
// Batch-boundary hit (index 1024 = first key of second batch, and 1023 last of first)
for(const idx of [1023n,1024n,2047n]){
  const stride=2654435761n,base=(1n<<70n)+777n,planted=base+stride*idx;
  const target=hex(hash160(pubkeyCompressed(planted)));
  const reply=await ask(`SEG 71 ${target} ${base.toString(16)} ${stride.toString(16)} 4096`);
  ok(`batch-boundary find index=${idx}`,
    new RegExp(`^HIT bits=71 scanned=${idx+1n} hit_index=${idx} `).test(reply),reply);
}

// IFMA-specific: 8-lane vector hash160 == JS reference (or scalar fallback)
if(engine==='ifma'){
  const keys=[1n,2n,3n,0xdeadbeefn,(1n<<70n)+12345n,(1n<<159n)+987654321n,0xabcdefn,999999n];
  const reply=await ask('HASH160V '+keys.map(k=>k.toString(16)).join(' '));
  const expect='HASH160V '+keys.map(k=>hex(hash160(pubkeyCompressed(k)))).join(' ');
  ok('HASH160V ifma 8-lane == JS reference',reply===expect);
  // Lane-boundary planted finds: first/last lane, lane wrap, batch edges
  for(const idx of [0n,7n,8n,4095n,4096n]){
    const stride=2654435761n,base=(1n<<70n)+777n,planted=base+stride*idx;
    const target=hex(hash160(pubkeyCompressed(planted)));
    const r=await ask(`SEG 71 ${target} ${base.toString(16)} ${stride.toString(16)} 8192`);
    ok(`ifma lane/batch-boundary find index=${idx}`,
      new RegExp(`^HIT bits=71 scanned=${idx+1n} hit_index=${idx} `).test(r),r);
  }
  // Odd-length tail: planted at final index 999 of 1000
  const stride=999983n,base=1000000n,planted=base+stride*999n;
  const target=hex(hash160(pubkeyCompressed(planted)));
  const r=await ask(`SEG 71 ${target} ${base.toString(16)} ${stride.toString(16)} 1000`);
  ok('ifma odd-length tail find index=999',
    /^HIT bits=71 scanned=1000 hit_index=999 /.test(r),r);
}else{
  ok('HASH160V unavailable on scalar fallback',
    (await ask('HASH160V 1 2 3 4 5 6 7 8')).startsWith('ERR'));
}
// Fallback: INTELLISCAN_NO_IFMA=1 forces scalar, still finds planted key
{
  const fp=spawn(binary,[],{stdio:['pipe','pipe','inherit'],
    env:{...process.env,INTELLISCAN_NO_IFMA:'1'}});
  let fb='';const fw=[];
  fp.stdout.on('data',c=>{fb+=c;let nl;
    while((nl=fb.indexOf('\n'))>=0){const line=fb.slice(0,nl).trim();
      fb=fb.slice(nl+1);if(line&&fw.length)fw.shift()(line);}});
  const fask=line=>new Promise(res=>{fw.push(res);fp.stdin.write(line+'\n');});
  ok('fallback PING engine=scalar',
    (await fask('PING')).includes('engine=scalar'));
  const stride=999983n,base=1000000n,planted=base+stride*123n;
  const target=hex(hash160(pubkeyCompressed(planted)));
  const r=await fask(`SEG 71 ${target} ${base.toString(16)} ${stride.toString(16)} 1000`);
  ok('fallback scalar planted find index=123',
    /^HIT bits=71 scanned=124 hit_index=123 /.test(r),r);
  fp.stdin.write('QUIT\n');fp.kill();
}
// Bad args rejected, no crash
ok('bad SEG rejected',(await ask('SEG 71 zz 1 1 10')).startsWith('ERR'));
ok('zero stride rejected',(await ask(
  `SEG 71 ${'00'.repeat(20)} 1 0 10`)).startsWith('ERR'));
proc.stdin.write('QUIT\n');proc.kill();

// Orchestrator equal rotation: 77 small segments, every puzzle exactly equal
{
  const out=execFileSync('node',[join(here,'orchestrator.mjs'),
    '--max-segments','77','--segment','4096','--threads','1',
    '--status','logs/hybrid-test-status.json'],{cwd:join(here,'..'),encoding:'utf8'});
  const st=JSON.parse((await import('node:fs')).readFileSync(
    join(here,'..','logs','hybrid-test-status.json'),'utf8'));
  const counts=Object.values(st.perPuzzleScanned);
  ok('orchestrator all-77 equal scanned',counts.length===77&&
    counts.every(c=>c===4096),`total=${st.scanned}`);
  ok('orchestrator segments=77',st.segments===77&&out.includes('done'));
}
console.log(`\nALL ${pass} PASS${fail?` / ${fail} FAIL`:''} (hybrid native)`);
process.exit(fail?1:0);
