import {verifyNativeSettlement,parseNativeInspectionObservation,type NativeSettlementRequest,type VerifiedHostSettlement} from './native-settlement.js';
export {isVerifiedHostSettlement,parseNativeInspectionObservation} from './native-settlement.js';
export type {SettlementExpectation,NativeSettlementRequest,VerifiedHostSettlement} from './native-settlement.js';
/** Trusted backend composition for W1. Run/target mapping and authenticated ports
 * are injected by the owner; no endpoint, session or evidence comes from JSON. */
import {equal,need} from './bytes.js';
import {shape} from './contracts.js';
import {NativeOnlineInterface,type NativeAuthoritySession,type NativeBrokerPort} from './native.js';
import {NamedConnectionClient,type ConnectionSelection} from '../../carriers/src/connections.mjs';
import {nativeBinding,nativeOwner} from '../../carriers/src/native.mjs';
import {nativeV2Binding,parseNativeObservation} from '../../carriers/src/native-v2.mjs';
import {snapshot,type Target} from '../../carriers/src/core.mjs';
import type {Owner,NativeSubjectV2,TargetV2} from '../../contracts/src/schema.generated.js';
import type {NativeApplicationRequest,NativeApplicationResponse,NativeInspectionObservation,NativeSettlementVerdict} from '../../contracts/src/native-observations.generated.js';
export type {NativeApplicationRequest,NativeApplicationResponse,NativeInspectionObservation,NativeInventoryObservation,NativeSettlementVerdict} from '../../contracts/src/native-observations.generated.js';
export type {UnsignedPublicRequest as UnsignedNativePublicRequest} from '../../contracts/src/native-observations.generated.js';
export type NativeSubject=NativeSubjectV2;
export type NativeTarget=TargetV2;
export type RetrySelector={readonly scope:{readonly kind:'host';readonly host_ref:string}|{readonly kind:'workspace';readonly host_ref:string;readonly workspace_ref:string};readonly namespace:'configured-command';readonly key:string};
export interface RetryContext {readonly schema:'climax.retry-context/1';readonly subject:NativeSubject;readonly target:NativeTarget;readonly selector:RetrySelector}
export interface NativeHostRoute {
  readonly connection:ConnectionSelection;readonly target:Target;readonly nativeTarget:NativeTarget;
  readonly authority:NativeAuthoritySession;readonly broker:NativeBrokerPort;
}
interface ResolvedNativeRoute {connection:ConnectionSelection;target:Target;nativeTarget:NativeTarget;authority:NativeAuthoritySession;client:NativeOnlineInterface}
export interface NativeHostDispatch<B> {readonly binding:B;readonly target_ref:string;readonly request:NativeApplicationRequest;readonly recovery_context:RetryContext|null}
export interface NativeHostRecovery<B> {readonly binding:B;readonly target_ref:string;readonly operation_ref:string;readonly request_id:string;
  readonly target:NativeTarget;
  readonly selector:RetrySelector;readonly expected_subject:NativeSubject;
  readonly recovery_hint:null|{readonly owner:Owner;readonly original_request_fingerprint:string}}
const record=(v:unknown):Record<string,any>=>{need(v!==null&&typeof v==='object'&&!Array.isArray(v),'invalid_request');return v as Record<string,any>;};


export class NativeHostTransport<B> {
  readonly #configuration:Record<string,any>;
  /** resolve must verify the current run guard and return that run's originally
   * frozen mapping. It must never substitute today's default target/session.
   * Ports are authenticated installation composition, not values in binding. */
  constructor(configuration:unknown,private readonly resolve:(binding:B,target_ref:string,signal:AbortSignal)=>Promise<NativeHostRoute>){
    this.#configuration=record(snapshot(configuration));need(this.#configuration.schema==='climax.configuration/3','configuration');
  }
  async #route(binding:B,target_ref:string,signal:AbortSignal){
    signal.throwIfAborted();shape(target_ref,'id');
    const resolved=await this.resolve(binding,target_ref,signal);
    need(resolved&&typeof resolved.authority?.command==='function'&&resolved.broker,'unavailable');
    const connection=snapshot(resolved.connection),target=snapshot(resolved.target),nativeTarget=snapshot(resolved.nativeTarget);
    const row=record(this.#configuration.connections)[connection.id];
    const route=row?.instance?.routes?.[connection.route];
    need(row?.enabled===true&&row.instance.generation===connection.generation&&route?.protocol==='climax.native/2','scope_changed');
    need(equal(route.target,nativeTarget)&&equal(target,{project_id:route.project_id,host_ref:nativeTarget.host_ref,host_generation:nativeTarget.host_generation}),'scope_changed');
    return {connection,target,nativeTarget,authority:resolved.authority,client:new NativeOnlineInterface(resolved.broker)};
  }
  async #dispatch(route:ResolvedNativeRoute,request:NativeApplicationRequest,context:RetryContext|null,signal:AbortSignal):Promise<NativeApplicationResponse>{
    // Per-call closure retains preparation context without altering the native
    // wire grammar or introducing a shared concurrent-call cache.
    let retainedHint:unknown;
    const ports={[route.connection.id]:{exchange:async(q:unknown,t:Target,s:AbortSignal)=>{
      try{return await route.client.applicationV2(q,t,route.authority,s,()=>{},context);}
      catch(error){
        // The native port creates this only after actual execution signing.
        // Preserve it across transport error normalization, never as an ACK.
        const hint=(error as {recovery?:unknown}).recovery;
        if(request.action==='submit'&&hint!==undefined){
          const h=record(hint),owner=shape<Owner>(h.owner,'owner');shape(h.original_request_fingerprint,'digest');
          need(h.authoritative===false&&h.action==='query_original_owner'
            &&owner.broker_ref===route.nativeTarget.broker_ref&&owner.broker_generation===route.nativeTarget.broker_generation,'scope_changed');
          retainedHint=snapshot({owner,original_request_fingerprint:h.original_request_fingerprint,authoritative:false,action:'query_original_owner'});
        }
        throw error;
      }
    }}};
    const client=new NamedConnectionClient<unknown,unknown>(this.#configuration,ports,[nativeBinding,nativeV2Binding]);
    try{return await client.dispatch(route.connection,route.target,request,signal) as NativeApplicationResponse;}
    catch(error){if(retainedHint!==undefined&&error instanceof Error)Object.assign(error,{recovery:retainedHint});throw error;}
  }
  async dispatch(input:NativeHostDispatch<B>,signal:AbortSignal):Promise<NativeApplicationResponse>{
    const v=snapshot(input);const route=await this.#route(v.binding,v.target_ref,signal);
    need((v.request.action==='submit')===(v.recovery_context!==null),'recovery_context_required');
    if(v.recovery_context!==null)need(equal(v.recovery_context.target,route.nativeTarget),'scope_changed');
    return this.#dispatch(route,v.request,v.recovery_context,signal);
  }
  /** First-tool inventory gets broker identity exclusively from the admitted
   * constructor route; TargetSelection alone cannot supply it. */
  async prepareInventory(input:{binding:B;target_ref:string;request_id:string},signal:AbortSignal):Promise<Extract<NativeApplicationRequest,{action:'inventory'}>>{
    const v=snapshot(input);shape(v.request_id,'id');const route=await this.#route(v.binding,v.target_ref,signal),t=route.nativeTarget;
    return snapshot<Extract<NativeApplicationRequest,{action:'inventory'}>>({host_ref:t.host_ref,action:'inventory',request:{schema:'climax.host-action-request/1',request_id:v.request_id,
      action:'inventory.read',target:t,resource:{kind:'host',host_ref:t.host_ref,host_generation:t.host_generation,include_descendants:false},change:null}});
  }
  async recover(input:NativeHostRecovery<B>,signal:AbortSignal):Promise<{state:'original';owner:Owner;status:NativeInspectionObservation}|{state:'unconfirmed';owner:null;status:null}>{
    const v=snapshot(input);shape(v.operation_ref,'id');shape(v.request_id,'id');
    const route=await this.#route(v.binding,v.target_ref,signal);
    need(equal(v.target,route.nativeTarget),'scope_changed');
    if(v.recovery_hint!==null){nativeOwner(v.recovery_hint.owner);shape(v.recovery_hint.original_request_fingerprint,'digest');}
    const result=await route.client.retryOwner({schema:'climax.retry-owner-query/1',request_id:v.request_id,target:v.target,
      selector:v.selector,expected_subject:v.expected_subject},route.authority,signal,true);
    if(result.state==='unconfirmed')return {state:'unconfirmed',owner:null,status:null};
    need(result.state==='existing','invalid_response');const owner=shape<Owner>(result.owner,'owner');
    if(v.recovery_hint!==null)need(equal(owner,v.recovery_hint.owner)&&result.original_request_fingerprint===v.recovery_hint.original_request_fingerprint,'scope_changed');
    const status=parseNativeInspectionObservation(result.status,{action:'status',request_id:v.request_id,owner,target:route.nativeTarget,cursor:0});
    return snapshot({state:'original',owner,status});
  }
  async verifySettlement(input:NativeSettlementRequest<B>,signal:AbortSignal):Promise<VerifiedHostSettlement>{
    const v=snapshot(input),route=await this.#route(v.binding,v.target_ref,signal);
    return verifyNativeSettlement(v,route.nativeTarget,(request,s)=>this.#dispatch(route,request,null,s),signal);
  }
}
