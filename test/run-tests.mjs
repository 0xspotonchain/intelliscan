import {runSelfTests} from '../js/selftest.js';
import {readFileSync,readdirSync,statSync} from 'node:fs';
const {pass,results}=runSelfTests();
for(const r of results)console.log(`${r.ok?'PASS':'FAIL'} ${r.name}`);
console.log(pass?`ALL ${results.length} PASS`:'FAILURES PRESENT');
// XSS guard: no innerHTML anywhere in js/
let xss=true;
for(const f of readdirSync(new URL('../js',import.meta.url))){
  const s=readFileSync(new URL('../js/'+f,import.meta.url),'utf8');
  if(s.includes('innerHTML')){console.log('FAIL innerHTML in js/'+f);xss=false;}
}
console.log(xss?'PASS no innerHTML in js/':'FAIL XSS guard');
if(!(pass&&xss))process.exit(1);
// --- v1.2.0 encrypted hit export (synthetic PUBLIC test key only) ---
import {encryptHitPayload,decryptHitEnvelope} from '../js/hit-export.js';
import {SegmentScanner} from '../js/engine.js';
let expOk=true;
try{
  // synthetic planted key = base+stride*123, public test vector, never a real key
  const payload={app:'IntelliScan',version:'1.2.0',bits:71,hitIndex:123,
    privateKeyHex:(1000n+37n*123n).toString(16).padStart(64,'0')};
  const env=await encryptHitPayload(payload,'test-passphrase-🦞');
  const envStr=JSON.stringify(env);
  if(envStr.includes(payload.privateKeyHex))expOk=false; // ciphertext only
  const back=await decryptHitEnvelope(env,'test-passphrase-🦞');
  if(back.privateKeyHex!==payload.privateKeyHex||back.hitIndex!==123)expOk=false;
  console.log(`${expOk?'PASS':'FAIL'} encrypted hit export round-trip (synthetic key, ciphertext only)`);
  let wrongFailed=false;
  try{await decryptHitEnvelope(env,'wrong-passphrase');}catch{wrongFailed=true;}
  console.log(`${wrongFailed?'PASS':'FAIL'} wrong passphrase fails (GCM auth)`);
  if(!wrongFailed)expOk=false;
  // engine hitKeyAt reconstructs planted key in memory
  const sc=new SegmentScanner(new Uint8Array(20),64);sc.setSegment(1000n,37n,1000);
  const keyOk=sc.hitKeyAt(123)===1000n+37n*123n;sc.clearSegmentSecrets();
  console.log(`${keyOk?'PASS':'FAIL'} engine hitKeyAt reconstructs planted synthetic key`);
  if(!keyOk)expOk=false;
}catch(e){console.log('FAIL encrypted hit export: '+e.message);expOk=false;}
if(!expOk)process.exit(1);
console.log('ALL PASS incl. v1.2.0 encrypted hit export + v1.3.0 all-77-equal rotation 🦞');
