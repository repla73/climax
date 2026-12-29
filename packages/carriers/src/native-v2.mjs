/** Backend native /2 synchronous Node binding. Portable consumers use native-v2-web. */
import {createHash} from 'node:crypto';
import {canonicalNative,nativeDigestPrefix,nativeV2Checks} from './native-v2-checks.mjs';
import validators from './native-validators.generated.cjs';
import {nativeBinding} from './native.mjs';
const checks=nativeV2Checks(validators);
export const {nativeShape,checkNativeV2Request}=checks;
export function nativeDigest(domain,value){
  const prefix=nativeDigestPrefix(domain);
  return createHash('sha256').update(prefix).update(canonicalNative(value)).digest('hex');
}
export function parseNativeObservation(value,input,selected,expectedAttempt){
  const inspection=checks.nativeObservationChecks(value,input,selected,expectedAttempt);
  let step=inspection.next();
  while(!step.done)step=inspection.next(nativeDigest(step.value.domain,step.value.value));
  return step.value;
}
export const nativeV2Binding=Object.freeze({protocol:'climax.native/2',checkRequest:checkNativeV2Request,
  checkResponse:parseNativeObservation,routing(input,selected){
    checkNativeV2Request(input,selected);
    if(input.action!=='inventory')return nativeBinding.routing(input,selected);
    const t=input.request.target;
    return {target:{project_id:selected.project_id,host_ref:t.host_ref,host_generation:t.host_generation},broker:{ref:t.broker_ref,generation:t.broker_generation}};
  }});
