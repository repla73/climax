import {need,sha} from './bytes.js';

// The outer RPC still uses its call ID. Only the first, read-only compilation
// of that durable call creates the original native submission ID.
export function matchesPreparedId(nativeId:string,callId:string,commitment?:string):boolean {
  if(commitment!==undefined)return isManagedCallId(nativeId)
    &&nativeId===managedCallRequestId(nativeId.slice(2,66),callId,commitment);
  if(nativeId===callId)return true; // Historical fixture and read-only compatibility.
  return /^g-[0-9a-f]{64}\.[0-9a-f]{48}$/.test(nativeId)
    &&nativeId.split('.')[1]===sha(Buffer.from(callId)).slice(0,48);
}
export function isManagedCallId(id:string):boolean {
  return /^g-[0-9a-f]{64}\.mh1-[0-9a-f]{48}$/.test(id);
}
export function managedCallRequestId(generation:string|undefined,reference:string,commitment:string|undefined):string {
  need(generation!==undefined&&/^[0-9a-f]{64}$/.test(generation)&&/^pih-[0-9a-f]{64}$/.test(reference),'scope_changed');
  need(typeof commitment==='string'&&/^[0-9a-f]{64}$/.test(commitment),'scope_changed');
  return 'g-'+generation+'.mh1-'+sha(Buffer.from(reference+'.'+commitment)).slice(0,48);
}
export function newDurableCallRequestId(generation:string|undefined,id:string):string {
  if(generation===undefined||/^g-[0-9a-f]{64}\./.test(id))return id;
  need(/^[0-9a-f]{64}$/.test(generation),'invalid_response');
  return 'g-'+generation+'.'+sha(Buffer.from(id)).slice(0,48);
}
