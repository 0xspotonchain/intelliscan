// Automatic capability detection 🦞 replaces manual checkboxes
export function detectCapabilities(){
  return {
    cores: (typeof navigator!=='undefined'&&navigator.hardwareConcurrency)||1,
    webWorkers: typeof Worker!=='undefined',
    wasm: typeof WebAssembly!=='undefined',
    sharedArrayBuffer: typeof SharedArrayBuffer!=='undefined',
    crossOriginIsolated: typeof crossOriginIsolated!=='undefined'&&crossOriginIsolated,
    bigInt: typeof BigInt!=='undefined',
    cryptoRandom: !!(typeof crypto!=='undefined'&&crypto.getRandomValues),
    localStorage: (()=>{try{localStorage.setItem('__is','1');localStorage.removeItem('__is');return true;}catch{return false;}})(),
    mobile: typeof navigator!=='undefined'&&/Android|iPhone|iPad/i.test(navigator.userAgent||''),
  };
}
export function recommendedWorkers(caps){
  if(!caps.webWorkers)return 0;
  return Math.max(1,Math.min(caps.cores||1,caps.mobile?4:8));
}
