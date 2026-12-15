// INTELLISCAN_DB 🦞 localStorage schema v1. Never stores private keys.
export const DB_KEY='INTELLISCAN_DB';
export function defaultDb(){return{version:1,created:new Date().toISOString(),
  stats:{totalKeys:0,sessions:0,hits:[]}, // hits: puzzle numbers only, never keys
  settings:{puzzleBits:71,rotateSeconds:15},lastStrategy:null};}
export function loadDb(){
  try{const raw=localStorage.getItem(DB_KEY);if(!raw)return defaultDb();
    const db=JSON.parse(raw);return db&&db.version===1?db:defaultDb();
  }catch{return defaultDb();}
}
export function saveDb(db){
  // Strip anything key-like defensively before persisting
  const safe=JSON.parse(JSON.stringify(db,(k,v)=>/priv|seed|secret|wif/i.test(k)?undefined:v));
  try{localStorage.setItem(DB_KEY,JSON.stringify(safe));}catch{}
  return safe;
}
