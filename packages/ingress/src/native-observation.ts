/** Portable native /2 binding checks. No connection to the host transport. */
import {equal,need} from './bytes.js';
import {snapshot,type Target} from '../../carriers/src/core.mjs';
import {nativeShape,checkNativeV2Request,parseNativeObservation} from '../../carriers/src/native-v2.mjs';
import type {Owner,Scope,AcknowledgementV2,ControlInspectionResultV2} from '../../contracts/src/schema.generated.js';
import type {NativeApplicationRequest,NativeApplicationResponse,NativeInspectionObservation,NativeInventoryObservation} from '../../contracts/src/native-observations.generated.js';
import type {NativeTarget,NativeSubject,RetryContext,NativeHostRecovery,NativeSettlementRequest} from './native-host.js';
export type {Owner,Scope,AcknowledgementV2,ControlInspectionResultV2,NativeApplicationRequest,NativeInspectionObservation,NativeInventoryObservation,NativeTarget,NativeSubject,RetryContext};
export type {NativeSettlementVerdict,UnsignedPublicRequest as UnsignedNativePublicRequest,UnsignedControl as UnsignedIngressControl2} from '../../contracts/src/native-observations.generated.js';
export type {SettlementExpectation,VerifiedHostSettlement,NativeHostRoute,NativeHostDispatch} from './native-host.js';
export {isVerifiedHostSettlement,parseNativeInspectionObservation} from './native-settlement.js';
export type NativeApplicationReply=NativeApplicationResponse;
export type RetainedNativeRecovery=Pick<NativeHostRecovery<unknown>,'target'|'selector'|'expected_subject'|'recovery_hint'>;
export type VerifySettlementInput<B=unknown>=NativeSettlementRequest<B>;
export interface NativeReplyExpectation {
  readonly request:NativeApplicationRequest;readonly target:NativeTarget;readonly owner?:Owner;
  readonly attempt_id?:string|null;readonly plan_digest?:string;readonly original_request_fingerprint?:string;
}
export function parseNativeApplicationRequest(value:unknown,selected:Target):NativeApplicationRequest{
  const v=snapshot(value,262144);checkNativeV2Request(v,selected);return v as NativeApplicationRequest;
}
export function parseNativeApplicationReply(value:unknown,expected:NativeReplyExpectation):NativeApplicationReply{
  const e=snapshot(expected);nativeShape(e.request,'native-application-request');
  // Output is only exposed after the caller supplies its retained attempt.
  // Status is the separate current-authorized operation that discovers drift.
  if(e.request.action==='collect')need(Object.hasOwn(e,'attempt_id'),'attempt_expectation_required');
  const result=parseNativeObservation(value,e.request,undefined,e.attempt_id);
  if(result.schema==='climax.native-inspection-observation/1'){
    need(equal(result.inspection.target,e.target),'scope_changed');
    if(e.owner!==undefined)need(equal(result.inspection.owner,e.owner),'owner_mismatch');
    if(e.plan_digest!==undefined)need(result.inspection.plan_digest===e.plan_digest,'binding_mismatch');
    if(e.original_request_fingerprint!==undefined)need(result.inspection.t0.request_fingerprint===e.original_request_fingerprint,'binding_mismatch');
  }else if(result.schema==='climax.native-inventory-observation/1')need(equal(result.inventory.target,e.target),'scope_changed');
  else{
    need(result.owner.broker_ref===e.target.broker_ref&&result.owner.broker_generation===e.target.broker_generation,'scope_changed');
    if(e.owner!==undefined)need(equal(result.owner,e.owner),'owner_mismatch');
    if(e.request.action==='submit'){
      const t=e.request.request.request.target_identity;
      need(equal(e.target,{host_ref:t.host_ref,host_generation:t.host_generation,broker_ref:t.broker.ref,broker_generation:t.broker.generation}),'scope_changed');
    }
  }
  need(e.request.host_ref===e.target.host_ref,'scope_changed');return result;
}
