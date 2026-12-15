// Rigorous self-test suite 🦞 known vectors + real-engine proof, no real funds.
// Synthetic scan test plants a PUBLIC test-vector key in a small segment and proves
// the engine finds it; the hit is reported as a test id/index only.
import {sha256,ripemd160,hash160,hex,utf8,addressFromPriv,pubkeyCompressed,hash160FromAddress} from './crypto.js';
import {PUZZLES,rangeFor} from './puzzles.js';
import {IntelliCycle,STRATEGIES} from './intelliscycle.js';
import {SegmentScanner,Hash160Fast,scalarMultG,toAffine} from './engine.js';
import {EqualPuzzleRotation,EQUAL_SEGMENT_LENGTH} from './equal-rotation.js';
export function runSelfTests(){
  const t=[];const check=(name,ok)=>t.push({name,ok:!!ok});
  check('sha256("abc")',hex(sha256(utf8('abc')))==='ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad');
  check('sha256("")',hex(sha256(utf8('')))==='e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855');
  check('ripemd160("abc")',hex(ripemd160(utf8('abc')))==='8eb208f7e05d987a9b044a8e98c6b087f15a0bfc');
  check('ripemd160("")',hex(ripemd160(utf8('')))==='9c1185a5c5e9fc54612808977ee8f548b2258d31');
  check('privkey 1 pubkey',hex(pubkeyCompressed(1n))==='0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798');
  check('privkey 1 address',addressFromPriv(1n)==='1BgGZ9tcN4rm9KBzDn7KprQz87SZ26SAMH');
  check('hash160(pubkey1)',hex(hash160(pubkeyCompressed(1n)))==='751e76e8199196d454941c45d1b3a323f1433bd6');
  check('puzzle data count 77',PUZZLES.length===77);
  check('puzzle 71 address',PUZZLES[0].bits===71&&PUZZLES[0].address==='1PWo3JeB9jrGwfHDNpdGK54CRas7fsVzXU');
  check('puzzle 160 address',PUZZLES[PUZZLES.length-1].bits===160&&PUZZLES[PUZZLES.length-1].address==='1NBC8uXJy1GiJ6drkiZa1WuKn51ps7EPTv');
  const r=rangeFor(71);
  check('range 71 bounds',r.lo===(1n<<70n)&&r.hi===(1n<<71n)-1n&&r.span===r.lo);
  check('all addresses base58-ish',PUZZLES.every(p=>/^1[1-9A-HJ-NP-Za-km-z]{25,34}$/.test(p.address)));
  check('bits strictly increasing',PUZZLES.every((p,i)=>i===0||p.bits>PUZZLES[i-1].bits));
  check('target hash160 decode+checksum (puzzle 71)',hash160FromAddress(PUZZLES[0].address).length===20);
  check('no sequential strategy',!STRATEGIES.some(s=>/sequential|deterministic/i.test(s.id+s.name)));
  // --- real engine ---
  const fast=new Hash160Fast();
  let fastOk=true;
  for(const k of [1n,2n,3n,12345n,(1n<<70n)+123456789n]){
    const aff=toAffine(scalarMultG(k));
    const words=fast.hash(aff.x,(aff.y&1n)===1n);
    const bytes=new Uint8Array(20),dv=new DataView(bytes.buffer);
    words.forEach((w,i)=>dv.setInt32(i*4,w,true));
    if(hex(bytes)!==hex(hash160(pubkeyCompressed(k))))fastOk=false;
  }
  check('engine scalarMultG + fast hash160 == reference (5 keys)',fastOk);
  // Incremental segment scan vs direct reference: base 1000, stride 37.
  // Planted synthetic target = key at segment index 123 (public test vector only).
  const plantedIndex=123,base=1000n,stride=37n;
  const target=hash160(pubkeyCompressed(base+stride*BigInt(plantedIndex)));
  const scanner=new SegmentScanner(target,64);
  scanner.setSegment(base,stride,1000);
  let found=null,scannedTotal=0,guard=0;
  while(found===null&&guard++<100){
    const res=scanner.scanBatch();scannedTotal+=res.scanned;
    if(res.hitIndex!==null)found=res.hitIndex;
    if(res.done)break;
  }
  check('SYNTHETIC FIND: engine locates planted key in segment',found===plantedIndex);
  check('synthetic scanned count exact to hit',scannedTotal===plantedIndex+1);
  // No false positive: same segment, target outside it must not hit.
  const miss=new SegmentScanner(hash160(pubkeyCompressed(999999937n)),128);
  miss.setSegment(base,stride,1000);
  let missHit=false,missScanned=0;guard=0;
  while(guard++<100){const res=miss.scanBatch();missScanned+=res.scanned;
    if(res.hitIndex!==null)missHit=true;if(res.done)break;}
  check('no false positive + full segment scanned',!missHit&&missScanned===1000);
  // Segments from every strategy stay inside the puzzle range, odd stride.
  const c=new IntelliCycle('test');let segOk=true;
  for(let i=0;i<STRATEGIES.length*3;i++){c.rotate();
    const seg=c.nextSegment(r.span);
    if(seg.baseOffset<0n||seg.baseOffset+BigInt(seg.length-1)*seg.stride>=r.span)segOk=false;
    if((seg.stride&1n)!==1n)segOk=false;}
  check('IntelliCycle segments in-range, odd stride (all strategies)',segOk);
  // Workers partitioned by seed get different segments.
  const a=new IntelliCycle('deco-0').nextSegment(r.span);
  const b=new IntelliCycle('deco-1').nextSegment(r.span);
  check('worker seed partitioning (different segments)',a.baseOffset!==b.baseOffset||a.stride!==b.stride);
  // --- v1.3.0 equal rotation: all 77 puzzles EQUALLY, no weighting ---
  const rot=new EqualPuzzleRotation();
  const firstCycle=[];for(let i=0;i<77;i++)firstCycle.push(rot.next());
  check('equal rotation: full cycle visits all 77 puzzles exactly once, in order',
    firstCycle.every((a,i)=>a.bits===PUZZLES[i].bits&&a.indexInCycle===i&&a.cycle===1));
  check('equal rotation: exactly equal segments + keys per puzzle after 1 cycle',
    PUZZLES.every(p=>rot.segmentsByPuzzle[p.bits]===1&&
      rot.keysByPuzzle[p.bits]===EQUAL_SEGMENT_LENGTH)&&
    rot.completedCycles===1&&rot.cycle===2);
  const secondCycle=[];for(let i=0;i<77;i++)secondCycle.push(rot.next());
  check('equal rotation: 2nd cycle repeats equally (2 segments/puzzle, cycle 3 next)',
    secondCycle.every((a,i)=>a.bits===PUZZLES[i].bits&&a.cycle===2)&&
    PUZZLES.every(p=>rot.segmentsByPuzzle[p.bits]===2&&
      rot.keysByPuzzle[p.bits]===2*EQUAL_SEGMENT_LENGTH)&&rot.completedCycles===2);
  // Every puzzle's equal segment (same length, IntelliCycle strategy) in-range.
  const ec=new IntelliCycle('equal-test');let eqOk=true;
  for(const p of PUZZLES){ec.rotate();
    const seg=ec.nextSegment(rangeFor(p.bits).span,EQUAL_SEGMENT_LENGTH);
    if(seg.length!==EQUAL_SEGMENT_LENGTH)eqOk=false;
    if(seg.baseOffset<0n||seg.baseOffset+BigInt(seg.length-1)*seg.stride>=rangeFor(p.bits).span)eqOk=false;
    if((seg.stride&1n)!==1n)eqOk=false;}
  check('equal rotation: same segment length + in-range for all 77 puzzles',eqOk);
  return {pass:t.every(x=>x.ok),results:t};
}
