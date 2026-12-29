/** Fresh authenticated status verification shared by local and network paths.
 * The brand is process-local object identity, never a serialized credential. */
import {randomUUID} from 'node:crypto';
import {equal,need} from './bytes.js';
import {shape} from './contracts.js';
import {snapshot} from '../../carriers/src/core.mjs';
import {managedCallRequestId} from './native-call-id.js';
import {nativeDigest,parseNativeObservation} from '../../carriers/src/native-v2.mjs';
import type {Owner,TargetV2 as NativeTarget} from '../../contracts/src/schema.generated.js';
import type {NativeApplicationRequest,NativeApplicationResponse,NativeInspectionObservation,NativeSettlementVerdict} from '../../contracts/src/native-observations.generated.js';
export interface SettlementExpectation {readonly attempt_id:string|null;readonly plan_digest:string;readonly settlement_digest:string;readonly receipt_digest:string|null}
export interface NativeSettlementRequest<B>{readonly binding:B;readonly target_ref:string;readonly operation_ref:string;readonly owner:Owner;readonly expected:SettlementExpectation;readonly managed?:{generation:string;commitment:string}}
declare const verifiedSettlement:unique symbol;
export type VerifiedHostSettlement=Readonly<Pick<NativeSettlementVerdict,'owner'|'target'|'attempt_id'|'plan_digest'|'receipt_digest'|'prestart_evidence_digest'|'checked_attempts'>>
  &{readonly settlement_digest:string;readonly basis:'receipt'|'prestart'|'unconsumed_cancellation'}
  &{readonly [verifiedSettlement]:true};
const verified=new WeakSet<object>();
/** Object identity is intentional: parsed/copied/cached JSON cannot carry trust. */
export function isVerifiedHostSettlement(value:unknown):value is VerifiedHostSettlement {
  return !!value&&typeof value==='object'&&verified.has(value);
}
export function parseNativeInspectionObservation(value:unknown,expected:{action:'status'|'collect';request_id:string;owner:Owner;target:NativeTarget;cursor:number;attempt_id?:string|null}):NativeInspectionObservation {
  const result=parseNativeObservation(value,{host_ref:expected.target.host_ref,action:expected.action,request:{request_id:expected.request_id,owner:expected.owner,cursor:expected.cursor}},undefined,expected.attempt_id);
  need(result.schema==='climax.native-inspection-observation/1'&&equal(result.inspection.target,expected.target),'scope_changed');
  return result;
}

export async function verifyNativeSettlement<B>(input:NativeSettlementRequest<B>,target:NativeTarget,status:(request:NativeApplicationRequest,signal:AbortSignal)=>Promise<NativeApplicationResponse>,signal:AbortSignal):Promise<VerifiedHostSettlement>{
    const v=snapshot(input);shape(v.operation_ref,'id');shape(v.owner,'owner');
    shape(v.expected.plan_digest,'digest');shape(v.expected.settlement_digest,'digest');
    if(v.expected.attempt_id!==null)shape(v.expected.attempt_id,'id');if(v.expected.receipt_digest!==null)shape(v.expected.receipt_digest,'digest');
    const id=randomUUID();
    const request:NativeApplicationRequest={host_ref:target.host_ref,action:'status',request:{schema:'climax.ingress-control/2',
      action:'status',owner:v.owner,request_id:id,auth_evidence_ref:id,cursor:0}};
    const reply=await status(request,signal);
    const observation=parseNativeInspectionObservation(reply,{action:'status',request_id:id,owner:v.owner,target:target,cursor:0,attempt_id:v.expected.attempt_id});
    if(v.managed){
      // Reconstruct the original retry slot from the fresh T0. A caller
      // cannot substitute another settled owner or swap two valid receipts.
      const {identity,retry_slot}=observation.inspection.t0;
      const {authority_id,principal_id}=identity.principal;
      const {host_ref,workspace}=identity;
      const key=managedCallRequestId(v.managed.generation,v.operation_ref,v.managed.commitment);
      const principal={authority_id,principal_id};
      const scope=workspace?{kind:'workspace',host_ref,workspace_ref:workspace.ref}:{kind:'host',host_ref};
      need(nativeDigest('retry-slot',{principal,scope,namespace:'configured-command',key})===retry_slot,'binding_mismatch');
    }
    const verdict=observation.settlement;
    need(verdict.state==='quiescent','settlement_not_proven');
    for(const key of ['attempt_id','plan_digest','settlement_digest','receipt_digest'] as const)need(verdict[key]===v.expected[key],'binding_mismatch');
    const result=snapshot({owner:verdict.owner,target:verdict.target,attempt_id:verdict.attempt_id,plan_digest:verdict.plan_digest,
      settlement_digest:verdict.settlement_digest,receipt_digest:verdict.receipt_digest,prestart_evidence_digest:verdict.prestart_evidence_digest,
      basis:verdict.basis,checked_attempts:verdict.checked_attempts});
    verified.add(result);return result as VerifiedHostSettlement;
}
