/** Read-only preparation shared by native backend and local W1 composition. */
import {equal,need} from './bytes.js';
import {snapshot} from '../../carriers/src/core.mjs';
import {commandRequest} from './command.js';
import {parseNativeApplicationRequest} from './native-w1.js';
import {nativeShape} from '../../carriers/src/native-v2.mjs';
import type {NativeAuthoritySession} from './native.js';
import type {Target} from '../../carriers/src/core.mjs';
import type {NativeTarget} from './native-host.js';
import type {NativeInventoryObservation} from '../../contracts/src/native-observations.generated.js';
import type {PreparedHostSubmit,ConfiguredCommandWithoutRequestId} from '../../contracts/src/native-backend.generated.js';
export {matchesPreparedId,isManagedCallId,managedCallRequestId,newDurableCallRequestId} from './native-call-id.js';
export async function prepareNativeSubmit(input:{target:Target;nativeTarget:NativeTarget;profile:Record<string,any>;
  inventory:NativeInventoryObservation['inventory'];request_id:string;deadline_ms:number;verifiedSubject?:unknown;reviewSessionExpires?:number;command:ConfiguredCommandWithoutRequestId;
  authority:NativeAuthoritySession;now:number},signal:AbortSignal):Promise<PreparedHostSubmit>{
  const {profile,inventory,nativeTarget,target,request_id,deadline_ms,now}=input;
  need(equal(inventory.target,nativeTarget),'scope_changed');
  const identity=Object.fromEntries(['host_ref','host_generation','workspace','run_as','profile','broker'].map(k=>[k,profile.identity?.[k]]));
  need(inventory.profiles.some(p=>equal(p.identity,identity)),'scope_changed');
  need(identity.host_ref===nativeTarget.host_ref&&identity.host_generation===nativeTarget.host_generation
    &&identity.broker.ref===nativeTarget.broker_ref&&identity.broker.generation===nativeTarget.broker_generation,'scope_changed');
  const remaining=deadline_ms-now;
  need(Number.isSafeInteger(now)&&now>=0&&Number.isSafeInteger(deadline_ms)&&Number.isSafeInteger(remaining)&&remaining>0
    &&Number.isSafeInteger(profile.timeout_ms)&&profile.timeout_ms>0,'command_limit');
  const timeout=input.command.timeout_ms??Math.min(profile.timeout_ms,remaining);
  need(Number.isSafeInteger(timeout)&&timeout>0&&timeout<=profile.timeout_ms&&timeout<=remaining,'command_limit');
  if(inventory.execution_generation!==undefined)
    need(request_id.startsWith('g-'+inventory.execution_generation+'.'),'expired');
  const compiled=await commandRequest(profile,{...input.command,request_id,timeout_ms:timeout},String(inventory.host_revision),now,inventory.executables);
  need(Number.isSafeInteger(compiled.bounds.lifetime.deadline_ms)&&compiled.bounds.lifetime.deadline_ms===now+timeout
    &&compiled.bounds.lifetime.deadline_ms<=deadline_ms,'command_limit');
  if(input.reviewSessionExpires!==undefined){
    // A reviewed request has two immutable limits. Publication consumes its
    // absolute lifetime. The supervisor separately enforces the execution wall.
    const ceiling=profile.bounds.lifetime;
    need(deadline_ms<=input.reviewSessionExpires&&(ceiling.kind==='until_revoked'
      ||(ceiling.kind==='bounded'&&ceiling.deadline_ms===deadline_ms)),'command_limit');
    compiled.bounds.lifetime.deadline_ms=deadline_ms;
    compiled.bounds.limits.wall_ms=timeout;
  }
  const request=parseNativeApplicationRequest({host_ref:target.host_ref,action:'submit',request:{request_id,request:compiled}},target);
  const selector={scope:compiled.retry.scope,namespace:'configured-command' as const,key:request_id};
  signal.throwIfAborted();
  // The provider already has the exact actor of the broker-verified signed
  // inventory. Local callers without that observation retain the query.
  const admission=input.verifiedSubject===undefined?await input.authority.command({command:'authorize_retry_query',query:{schema:'climax.retry-owner-query/1',
    request_id,target:nativeTarget,selector,expected_subject:null}},signal) as {subject:unknown}:{subject:input.verifiedSubject};
  const subject=nativeShape(admission?.subject,'native-subject',{$id:'urn:climax:contracts:2'});
  return snapshot({schema:'climax.pi-prepared-host-submit/2',request,recovery_context:{schema:'climax.retry-context/1',target:nativeTarget,selector,subject}}) as PreparedHostSubmit;
}
