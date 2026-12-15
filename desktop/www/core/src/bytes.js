// Browser/MV3-safe byte codecs. Node Buffer does not exist in extension
// service workers or pages; never use it outside tests/tools.
export const bytesToHex=(bytes)=>[...new Uint8Array(bytes)].map(b=>b.toString(16).padStart(2,'0')).join('');
export function hexToBytes(hex){if(typeof hex!=='string'||hex.length%2||/[^0-9a-f]/i.test(hex))throw new Error('BAD_HEX');
 const out=new Uint8Array(hex.length/2);for(let i=0;i<out.length;i++)out[i]=parseInt(hex.slice(i*2,i*2+2),16);return out;}
export function bytesToBase64(bytes){let s='';const b=new Uint8Array(bytes);
 for(let i=0;i<b.length;i+=0x8000)s+=String.fromCharCode(...b.subarray(i,i+0x8000));return btoa(s);}
export function base64ToBytes(s){if(typeof s!=='string'||!/^[A-Za-z0-9+/]*={0,2}$/.test(s))throw new Error('BAD_BASE64');
 const bin=atob(s);const out=new Uint8Array(bin.length);for(let i=0;i<bin.length;i++)out[i]=bin.charCodeAt(i);return out;}
