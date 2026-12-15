// IntelliScan hit export 🦞 v1.2.0 — recoverable, encrypted, offline-first.
// On a hit the private key exists ONLY in worker/engine memory. It is never
// displayed, logged, stored plaintext, or sent anywhere. The only way out is
// this envelope: AES-256-GCM with a key derived from a passphrase the user
// types locally (PBKDF2-HMAC-SHA256, 600,000 iterations, random salt+IV).
// Decryption happens offline by the owner with the same passphrase.
// Works in browser + Node (WebCrypto globalThis.crypto.subtle).
const enc=new TextEncoder(),dec=new TextDecoder();
export const HIT_MAGIC='INTELLISCAN-HIT';
export const PBKDF2_ITERATIONS=600000;
const b64=bytes=>{let s='';for(const b of bytes)s+=String.fromCharCode(b);return btoa(s);};
const unb64=s=>Uint8Array.from(atob(s),c=>c.charCodeAt(0));
async function deriveKey(passphrase,salt,iterations){
  const base=await crypto.subtle.importKey('raw',enc.encode(passphrase),'PBKDF2',false,['deriveKey']);
  return crypto.subtle.deriveKey(
    {name:'PBKDF2',salt,iterations,hash:'SHA-256'},base,
    {name:'AES-GCM',length:256},false,['encrypt','decrypt']);
}
// payload: plain object (may contain the key hex). Returns envelope object —
// ciphertext only, safe to download/store. Passphrase never leaves the device.
export async function encryptHitPayload(payload,passphrase){
  if(!passphrase||passphrase.length<8)throw new Error('passphrase must be at least 8 characters');
  const salt=crypto.getRandomValues(new Uint8Array(16));
  const iv=crypto.getRandomValues(new Uint8Array(12));
  const key=await deriveKey(passphrase,salt,PBKDF2_ITERATIONS);
  const ct=await crypto.subtle.encrypt({name:'AES-GCM',iv},key,enc.encode(JSON.stringify(payload)));
  return {magic:HIT_MAGIC,version:1,kdf:'PBKDF2-HMAC-SHA256',iterations:PBKDF2_ITERATIONS,
    cipher:'AES-256-GCM',salt:b64(salt),iv:b64(iv),ciphertext:b64(new Uint8Array(ct)),
    note:'IntelliScan encrypted hit file. Decrypt OFFLINE only, with your passphrase. Never share.'};
}
// Owner-side offline decryption. Wrong passphrase => throws (GCM auth failure).
export async function decryptHitEnvelope(envelope,passphrase){
  if(!envelope||envelope.magic!==HIT_MAGIC)throw new Error('not an IntelliScan hit file');
  const key=await deriveKey(passphrase,unb64(envelope.salt),envelope.iterations);
  const pt=await crypto.subtle.decrypt({name:'AES-GCM',iv:unb64(envelope.iv)},key,unb64(envelope.ciphertext));
  return JSON.parse(dec.decode(pt));
}
