/** Strict bounded backend envelopes. Authentication remains outside this codec. */
import {equal,need} from './bytes.js';
import {snapshot,selectedTarget} from '../../carriers/src/core.mjs';
import {connectionSelection} from '../../carriers/src/connections.mjs';
import {nativeOwner} from '../../carriers/src/native.mjs';
import {nativeShape,checkNativeV2Request,nativeV2Binding,parseNativeObservation} from '../../carriers/src/native-v2.mjs';
import {parseNativeInspectionObservation} from './native-settlement.js';
import type {NativeTarget} from './native-host.js';
import type {NativeBackendCall,NativeBackendResult,NativeBackendError,NativeBackendOperation,NativePostSigningHint} from '../../contracts/src/native-backend.generated.js';
export type * from '../../contracts/src/native-backend.generated.js';
const bundle={$id:'urn:climax:native-backend:1'};
export const backendShape=<T>(value:unknown,definition:string):T=>nativeShape<T>(value,definition,bundle);
export function backendRequestId(call:NativeBackendOperation):string{return call.action==='dispatch'?call.request.request.request_id:call.request_id;}
export function parseNativeBackendCall(input:unknown):NativeBackendCall{
  const v=backendShape<NativeBackendCall>(snapshot(input,262144),'native-backend-call');
  connectionSelection(v.connection);selectedTarget(v.target);
  if(v.call.action==='dispatch'){
    const q=v.call.request,c=v.call.recovery_context;checkNativeV2Request(q,v.target);
    need((q.action==='submit')===(c!==null),'recovery_context_required');
    if(q.action==='submit'&&c){const r=q.request.request,t=r.target_identity;
      need(equal(c.target,{host_ref:t.host_ref,host_generation:t.host_generation,broker_ref:t.broker.ref,broker_generation:t.broker.generation})
        &&equal(c.selector,{scope:r.retry.scope,namespace:r.retry.namespace,key:r.retry.key}),'scope_changed');}
  }else if(v.call.action==='recover')need(v.call.target.host_ref===v.target.host_ref&&v.call.target.host_generation===v.target.host_generation
    &&v.call.selector.scope.host_ref===v.target.host_ref,'scope_changed');
  return v;
}
export function bindNativeBackendCall(call:NativeBackendCall,target:NativeTarget):void{
  need(call.target.host_ref===target.host_ref&&call.target.host_generation===target.host_generation,'scope_changed');
  if(call.call.action==='recover')need(equal(call.call.target,target),'scope_changed');
  if(call.call.action==='dispatch'){
    const q=call.call.request,b=nativeV2Binding.routing(q,call.target).broker;
    need(b?.ref===target.broker_ref&&b.generation===target.broker_generation,'scope_changed');
    if(call.call.recovery_context)need(equal(call.call.recovery_context.target,target),'scope_changed');
  }
}
export function validPostSigningHint(input:unknown,target:NativeTarget):NativePostSigningHint|null{
  try{const {stage,...hint}=snapshot(input) as Record<string,unknown>;
    // The private broker port may retain its reservation stage. Public hints
    // carry only the complete post-signing identity, never native diagnostics.
    need(stage===undefined||stage==='prepare'||stage==='start','invalid_response');
    const v=backendShape<NativePostSigningHint>(hint,'native-post-signing-hint');nativeOwner(v.owner);
    need(v.owner.broker_ref===target.broker_ref&&v.owner.broker_generation===target.broker_generation,'scope_changed');return v;
  }catch{return null;}
}
const errors=new Set(['authentication','unauthenticated','expired','not_admitted','permission_denied','entitlement_required','entitlement_expired','entitlement_ceiling',
 'config_profile_ceiling','config_profile_target','config_profile_workspace','ambiguous_entitlement','authority_denied','host_ceiling','denied','unready','unavailable',
 'config_missing','config_apply_pending','config_connection_denied','config_conflict','invalid_command','invalid_request','invalid_environment','invalid_executable',
 'executable_changed','command_limit','delivery_unconfirmed','request_conflict','retry_conflict','retry_unverifiable','scope_changed','backpressure','stale_policy',
 'binding_mismatch','revision_conflict','closed','invalid_response','recovery_context_required','not_sent']);
export function nativeBackendError(call:NativeBackendCall,error:unknown,target:NativeTarget):NativeBackendError{
  const e=error as {code?:string;nativeCode?:string;recovery?:unknown},candidate=e?.nativeCode??e?.code??'';
  const code=errors.has(candidate)?candidate:'delivery_unconfirmed';
  const recovery=code==='delivery_unconfirmed'&&call.call.action==='dispatch'&&call.call.request.action==='submit'?validPostSigningHint(e?.recovery,target):null;
  return {schema:'climax.native-backend-error/1',action:call.call.action,request_id:backendRequestId(call.call),code,recovery};
}
export function parseNativeBackendReply(input:unknown,call:NativeBackendCall,target:NativeTarget,profile_id:string):NativeBackendResult|NativeBackendError{
  const raw=snapshot(input,1048576) as {schema?:unknown};
  if(raw?.schema==='climax.native-backend-error/1'){
    const v=backendShape<NativeBackendError>(raw,'native-backend-error');
    need(v.action===call.call.action&&v.request_id===backendRequestId(call.call)&&errors.has(v.code),'invalid_response');
    if(v.recovery!==null)need(call.call.action==='dispatch'&&call.call.request.action==='submit'&&v.code==='delivery_unconfirmed'
      &&validPostSigningHint(v.recovery,target)!==null,'invalid_response');return v;
  }
  const v=backendShape<NativeBackendResult>(raw,'native-backend-result');
  need(equal(v.connection,call.connection)&&equal(v.target,call.target)&&v.action===call.call.action&&v.request_id===backendRequestId(call.call),'binding_mismatch');
  if(v.action==='describe')need(equal(v.result.target,target)&&v.result.profile_id===profile_id,'scope_changed');
  else if(v.action==='prepare_submit'&&call.call.action==='prepare_submit'){
    const prepared=v.result;need(prepared.request.action==='submit','invalid_response');
    parseNativeBackendCall({...call,call:{action:'dispatch',request:prepared.request,recovery_context:prepared.recovery_context}});
    need(equal(prepared.recovery_context.target,target)&&prepared.request.request.request_id===v.request_id
      &&prepared.recovery_context.selector.key===v.request_id&&prepared.request.request.request.bounds.lifetime.kind==='bounded'
      &&prepared.request.request.request.bounds.lifetime.deadline_ms<=call.call.deadline_ms,'binding_mismatch');
    if(call.call.use_absolute_deadline){
      const bounds=prepared.request.request.request.bounds;
      need(bounds.lifetime.kind==='bounded'&&bounds.lifetime.deadline_ms===call.call.deadline_ms
        &&bounds.limits.wall_ms<=Math.min(call.call.command.timeout_ms??10000,10000),'binding_mismatch');
    }
  }else if(v.action==='dispatch'&&call.call.action==='dispatch')parseNativeObservation(v.result,call.call.request,call.target);
  else if(v.action==='recover'&&call.call.action==='recover'&&v.result.state==='original'){
    nativeOwner(v.result.owner);parseNativeInspectionObservation(v.result.status,{action:'status',request_id:v.request_id,owner:v.result.owner,target,cursor:0});
    const hint=call.call.recovery_hint;if(hint)need(equal(v.result.owner,hint.owner)&&v.result.status.inspection.t0.request_fingerprint===hint.original_request_fingerprint,'binding_mismatch');
  }
  return v;
}
