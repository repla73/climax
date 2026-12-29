/** Worker-usable authenticated backend transport. Resolve verifies the current
 * run guard and returns its frozen mapping. Endpoints/auth live in exchange. */
import {snapshot,selectedTarget,type Target} from '../../carriers/src/core.mjs';
import {connectionSelection,type ConnectionSelection} from '../../carriers/src/connections.mjs';
import {need} from './bytes.js';
import {shape} from './contracts.js';
import {nativeShape} from '../../carriers/src/native-v2.mjs';
import {parseNativeBackendCall,parseNativeBackendReply,bindNativeBackendCall,type NativeBackendCall,type NativeBackendOperation,
 type NativeBackendDescription,type NativeBackendRecovery,type PreparedHostSubmit,type ConfiguredCommandWithoutRequestId} from './native-backend-contract.js';
import {verifyNativeSettlement,type NativeSettlementRequest,type VerifiedHostSettlement} from './native-settlement.js';
import type {NativeTarget,NativeHostDispatch,NativeHostRecovery} from './native-host.js';
import type {NativeApplicationRequest,NativeApplicationResponse} from '../../contracts/src/native-observations.generated.js';
export type * from './native-backend-contract.js';
export {parseNativeBackendCall,parseNativeBackendReply} from './native-backend-contract.js';
export {isVerifiedHostSettlement} from './native-settlement.js';
export type {NativeSettlementRequest,VerifiedHostSettlement,SettlementExpectation} from './native-settlement.js';
export type {NativeTarget,NativeHostDispatch,NativeHostRecovery} from './native-host.js';
export {nativeBackendHttpExchange,workerNativeTransport} from '../../carriers/src/http.mjs';
export interface NativeBackendRoute {
 readonly connection:ConnectionSelection;readonly target:Target;readonly nativeTarget:NativeTarget;readonly profile_id:string;
 readonly exchange:(call:NativeBackendCall,signal:AbortSignal)=>Promise<unknown>;
}
export class NativeBackendTransport<B>{
 constructor(private readonly resolve:(binding:B,target_ref:string,signal:AbortSignal)=>Promise<NativeBackendRoute>){}
 async #route(binding:B,target_ref:string,signal:AbortSignal):Promise<NativeBackendRoute>{
  signal.throwIfAborted();shape(target_ref,'id');const r=await this.resolve(binding,target_ref,signal);
  need(r&&typeof r.exchange==='function','unavailable');const connection=connectionSelection(r.connection),target=selectedTarget(r.target),nativeTarget=snapshot(r.nativeTarget);
  nativeShape(nativeTarget,'target',{$id:'urn:climax:contracts:2'});shape(r.profile_id,'id');
  need(target.host_ref===nativeTarget.host_ref&&target.host_generation===nativeTarget.host_generation,'scope_changed');
  return {connection,target,nativeTarget,profile_id:r.profile_id,exchange:r.exchange};
 }
 async #call(route:NativeBackendRoute,operation:NativeBackendOperation,signal:AbortSignal){
  const call=parseNativeBackendCall({schema:'climax.native-backend-call/1',connection:route.connection,target:route.target,call:operation});
  bindNativeBackendCall(call,route.nativeTarget);signal.throwIfAborted();let raw:unknown;
  try{raw=await route.exchange(call,signal);}catch(e){
   const code=(e as {code?:string}).code;throw Object.assign(Error('backend_transport'),{code:['not_sent','unauthenticated','denied','invalid_response'].includes(code??'')?code:'delivery_unconfirmed'});
  }
  const reply=parseNativeBackendReply(raw,call,route.nativeTarget,route.profile_id);
  if(reply.schema==='climax.native-backend-error/1')throw Object.assign(Error(reply.code),{code:reply.code,...(reply.recovery?{recovery:reply.recovery}:{})});
  return reply.result;
 }
 async describe(q:{binding:B;target_ref:string;request_id:string},signal:AbortSignal):Promise<NativeBackendDescription>{
  q=snapshot(q);return await this.#call(await this.#route(q.binding,q.target_ref,signal),{action:'describe',request_id:q.request_id},signal) as NativeBackendDescription;
 }
 async prepareSubmit(q:{binding:B;target_ref:string;request_id:string;deadline_ms:number;use_absolute_deadline?:true;command:ConfiguredCommandWithoutRequestId},signal:AbortSignal):Promise<PreparedHostSubmit>{
  q=snapshot(q);const r=await this.#route(q.binding,q.target_ref,signal);return await this.#call(r,{action:'prepare_submit',request_id:q.request_id,profile_id:r.profile_id,deadline_ms:q.deadline_ms,...(q.use_absolute_deadline?{use_absolute_deadline:true as const}:{}),command:q.command},signal) as PreparedHostSubmit;
 }
 async prepareInventory(q:{binding:B;target_ref:string;request_id:string},signal:AbortSignal):Promise<Extract<NativeApplicationRequest,{action:'inventory'}>>{
  q=snapshot(q);const r=await this.#route(q.binding,q.target_ref,signal),t=r.nativeTarget;shape(q.request_id,'id');
  return snapshot({host_ref:t.host_ref,action:'inventory',request:{schema:'climax.host-action-request/1',request_id:q.request_id,action:'inventory.read',target:t,
   resource:{kind:'host',host_ref:t.host_ref,host_generation:t.host_generation,include_descendants:false},change:null}});
 }
 async dispatch(q:NativeHostDispatch<B>,signal:AbortSignal):Promise<NativeApplicationResponse>{
  q=snapshot(q);return await this.#call(await this.#route(q.binding,q.target_ref,signal),{action:'dispatch',request:q.request,recovery_context:q.recovery_context},signal) as NativeApplicationResponse;
 }
 async recover(q:NativeHostRecovery<B>,signal:AbortSignal):Promise<NativeBackendRecovery>{
  q=snapshot(q);shape(q.operation_ref,'id');return await this.#call(await this.#route(q.binding,q.target_ref,signal),{action:'recover',request_id:q.request_id,target:q.target,selector:q.selector,
   expected_subject:q.expected_subject,recovery_hint:q.recovery_hint},signal) as NativeBackendRecovery;
 }
 async verifySettlement(q:NativeSettlementRequest<B>,signal:AbortSignal):Promise<VerifiedHostSettlement>{
  q=snapshot(q);const r=await this.#route(q.binding,q.target_ref,signal);
  return verifyNativeSettlement(q,r.nativeTarget,async(request,s)=>await this.#call(r,{action:'dispatch',request,recovery_context:null},s) as NativeApplicationResponse,signal);
 }
}
