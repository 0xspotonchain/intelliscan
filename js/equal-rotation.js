// Equal puzzle rotation 🦞 v1.3.0 — ALL 77 unsolved puzzles, EQUALLY, no weighting.
// Round-robin through puzzles 71–160 (the 77 verified targets in js/puzzles.js):
// every puzzle gets exactly ONE segment of exactly EQUAL_SEGMENT_LENGTH keys per
// cycle, then the cycle repeats. No weighting by bits, prize, or anything else —
// deco's rule: "No weighted — make it equally."
// Workers advance to the next puzzle only when the current segment is fully
// scanned (no time-based early rotation in equal mode), so keys scanned per
// puzzle per completed cycle are exactly equal, not approximately equal.
// IntelliCycle strategy rotation happens inside each segment assignment.
import {PUZZLES} from './puzzles.js';

export const EQUAL_SEGMENT_LENGTH=262144; // same segment size for every puzzle

export class EqualPuzzleRotation{
  constructor(puzzles=PUZZLES,segmentLength=EQUAL_SEGMENT_LENGTH,startIndex=0){
    if(!puzzles.length)throw new Error('EqualPuzzleRotation: no puzzles');
    this.puzzles=puzzles;
    this.segmentLength=segmentLength;
    this.idx=((startIndex%puzzles.length)+puzzles.length)%puzzles.length;
    this.cycle=1;           // current cycle number (1-based)
    this.completedCycles=0; // full 77-puzzle cycles finished
    this.segmentsByPuzzle={}; // bits -> segments assigned (equal by construction)
    this.keysByPuzzle={};     // bits -> keys scheduled (segments * segmentLength)
    for(const p of puzzles){this.segmentsByPuzzle[p.bits]=0;this.keysByPuzzle[p.bits]=0;}
  }
  // Next assignment: {puzzle, bits, indexInCycle, cycle, segmentLength}.
  next(){
    const puzzle=this.puzzles[this.idx];
    const assignment={puzzle,bits:puzzle.bits,indexInCycle:this.idx,
      cycle:this.cycle,segmentLength:this.segmentLength};
    this.segmentsByPuzzle[puzzle.bits]++;
    this.keysByPuzzle[puzzle.bits]+=this.segmentLength;
    this.idx++;
    if(this.idx>=this.puzzles.length){
      this.idx=0;this.completedCycles++;this.cycle++;
    }
    return assignment;
  }
  snapshot(){
    return {mode:'all-77-equal',puzzleCount:this.puzzles.length,
      segmentLength:this.segmentLength,cycle:this.cycle,
      completedCycles:this.completedCycles,
      nextBits:this.puzzles[this.idx].bits,
      segmentsByPuzzle:{...this.segmentsByPuzzle},
      keysScheduledByPuzzle:{...this.keysByPuzzle}};
  }
}
