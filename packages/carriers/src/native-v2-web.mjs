/** Native /2 validation for browser and Worker runtimes. Uses only WebCrypto,
 * TextEncoder and the shared static validators and proof-reference checks. */
import {snapshot} from './core.mjs';
import {nativeDigestBytes,nativeV2Checks} from './native-v2-checks.mjs';
import validators from './native-validators-portable.generated.mjs';
export {canonicalNative} from './native-v2-checks.mjs';
const checks=nativeV2Checks(validators);
/** Supports only the generated portable registry's explicit native /2 and
 * backend read roots. The Node adapter retains all frozen schema definitions. */
export const {nativeShape,checkNativeV2Request}=checks;

/** Snapshot untrusted JSON descriptors before applying a frozen native schema. */
export function parseNativeShape(value,definition,bundle){
  return nativeShape(snapshot(value,262144),definition,bundle);
}

export async function nativeDigestWeb(domain,value){
  const bytes=nativeDigestBytes(domain,value);
  const digest=await globalThis.crypto.subtle.digest('SHA-256',bytes);
  return Array.from(new Uint8Array(digest),byte=>byte.toString(16).padStart(2,'0')).join('');
}

export async function parseNativeObservationWeb(value,input,selected,expectedAttempt){
  // Freeze expectations before the first asynchronous digest. Caller mutation
  // cannot change the owner, action, target or cursor partway through checking.
  const request=snapshot(input,262144),target=selected?snapshot(selected):selected;
  const inspection=checks.nativeObservationChecks(value,request,target,expectedAttempt);
  let step=inspection.next();
  while(!step.done)step=inspection.next(await nativeDigestWeb(step.value.domain,step.value.value));
  return step.value;
}
