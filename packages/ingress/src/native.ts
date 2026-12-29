import {isManagedCallId} from './native-call-id.js';
/** S4 native online interface. Legacy M08/provider session semantics are untouched.
 * The application authority port and broker port are backend-owned, never URLs or
 * actor assertions supplied by the browser. Signed S3 records cross only here. */
import { need, equal, parse, unhex, sha } from './bytes.js';
import { parseReadJsonBytes } from './strict-json.js';
import { submitStep, type SubmitTimings } from './submit-timing.js';
import { shape } from './contracts.js';
import {checkNativeResponse} from '../../carriers/src/native.mjs';
import {snapshot} from '../../carriers/src/core.mjs';
import {checkNativeV2Request,parseNativeObservation,nativeDigest} from '../../carriers/src/native-v2.mjs';
import type {Target} from '../../carriers/src/core.mjs';
export interface NativeAuthoritySession {
  beforeInventory?():void;
  executionPolicy?:unknown;
  command(body:unknown,signal:AbortSignal):Promise<unknown>;
}
/** The broker authenticates the signed bytes. Bind the returned online
 * inventory to the same action, actor and current control view. */
export function inventorySelection(authorization:unknown,request:unknown,revision:unknown,now:number){
  const payload=record(authorization).payload;
  need(typeof payload==='string','invalid_response');
  const proof=record(parseReadJsonBytes(unhex(payload))) as Record<string,any>;
  need(proof.schema==='climax.host-action-authorization/1'&&equal(proof.request,request)
    &&Number.isSafeInteger(revision)&&proof.policy?.control_revision===String(revision)
    &&proof.actor?.subject?.authority_id===proof.policy.authority_id
    &&Number.isSafeInteger(proof.expires_ms)&&proof.expires_ms>now,'stale_policy');
  return proof;
}
export interface NativeBrokerPort {
  controlFailure?(error:unknown,request:unknown,authority:NativeAuthoritySession,signal:AbortSignal):Promise<void>;
  inspection?(request:unknown, authorization:unknown, signal:AbortSignal):Promise<unknown>;
  retryOwner?(query: unknown, admission: unknown, signal: AbortSignal): Promise<unknown>;
  offline?(action: string, request: unknown, identityEvidence: unknown, signal: AbortSignal): Promise<unknown>;
  files?(request: unknown, authorization: unknown, signal: AbortSignal): Promise<unknown>;
  inventory?(request: unknown, authorization: unknown, signal: AbortSignal): Promise<unknown>;
  history(owner: unknown, signal: AbortSignal, forCancel?: boolean): Promise<unknown>;
  submit(request: unknown, authorization: unknown, signal: AbortSignal): Promise<unknown>;
  control(request: unknown, authorization: unknown, signal: AbortSignal): Promise<unknown>;
}
function record(v: unknown): Record<string, unknown> { need(!!v && typeof v === 'object' && !Array.isArray(v), 'invalid'); return v as Record<string,unknown>; }
function bound(value: unknown) { need(Buffer.byteLength(JSON.stringify(value)) <= 262144, 'bounds_exceeded'); }
/** The public /1 observation predates authenticated material-role metadata.
 * Project only that explicit internal extension; every other unknown field is
 * still rejected here or by the unchanged closed observation validator. */
export function publicNativeInventory(input:unknown):Record<string,unknown> {
  const inventory=record(input);
  if(!Object.hasOwn(inventory,'executables'))return inventory;
  need(Array.isArray(inventory.executables)&&inventory.executables.length<=128,'invalid_response');
  const executables=inventory.executables.map(value=>{
    const row=record(value);
    need(Object.hasOwn(row,'path')&&Object.hasOwn(row,'sha256')
      &&Object.keys(row).every(key=>['path','sha256','role'].includes(key)),'invalid_response');
    if(Object.hasOwn(row,'role'))need(['executable','interpreter'].includes(row.role as string),'invalid_response');
    return {path:row.path,sha256:row.sha256};
  });
  return {...inventory,executables};
}
/** Local diagnostic context only. Never serialize history or authorization progress
 * to an unverified operation caller. The original typed error remains intact. */
async function controlStep<T>(stage:'control_history'|'control_authorization'|'control_broker',run:()=>Promise<T>):Promise<T> {
  try {return await run();}
  catch(error) {
    // Diagnostic enrichment must not replace a frozen/foreign original error.
    if(error instanceof Error)try {Object.assign(error,{controlStage:stage});}catch {/* Keep the original failure. */}
    throw error;
  }
}
/** Protected failure location only. No stage participates in authorization,
 * error masking, request construction or retry selection. */
export const retryDiagnosticStages=['retry_query_authority','retry_query_response','retry_subject_validation',
  'retry_owner_broker','retry_owner_response','retry_owner_authority','retry_owner_authority_response',
  'retry_owner_status','retry_owner_status_response'] as const;
type RetryDiagnosticStage=typeof retryDiagnosticStages[number];
function retryFailure(error:unknown,stage:RetryDiagnosticStage){
  if(error instanceof Error)try{
    Object.assign(error,{retryStage:stage});
    if((stage.endsWith('_response')||stage==='retry_subject_validation')&&!Object.hasOwn(error,'diagnosticFailureKind'))
      Object.assign(error,{diagnosticFailureKind:'response_validation'});
  }catch{/* Frozen/foreign original errors remain intact. */}
}
export class NativeOnlineInterface {
  constructor(private readonly broker: NativeBrokerPort, private readonly now=Date.now) {}
  get supportsBoundedOffline(): boolean { return this.broker.offline !== undefined; }
  async retryOwner(input: unknown, authority: NativeAuthoritySession, signal: AbortSignal, nativeV2=false, timings?:SubmitTimings, onUnconfirmed?:(error:unknown)=>void): Promise<Record<string,unknown>> {
    need(this.broker.retryOwner!==undefined,'unavailable');bound(input);
    const query=record(snapshot(input));
    let beforeStage:RetryDiagnosticStage='retry_query_authority';
    let admitted:Record<string,unknown>,subject:Record<string,unknown>;
    try{
      const raw=await submitStep(timings,'retry_owner_authority',()=>authority.command({command:'authorize_retry_query',query},signal));
      beforeStage='retry_query_response';admitted=record(snapshot(raw));subject=record(admitted.subject);
      beforeStage='retry_subject_validation';
      need(query.expected_subject===null||equal(query.expected_subject,subject),'scope_changed');
    }catch(error){retryFailure(error,beforeStage);throw error;}
    const retained={...query,expected_subject:subject};
    let retryStage:RetryDiagnosticStage='retry_owner_broker';
    try {
      const raw=await submitStep(timings,'retry_owner_broker',()=>this.broker.retryOwner!(query,admitted.admission,signal));
      retryStage='retry_owner_response';const result=record(raw);
      bound(result);
      if(result.state==='unconfirmed') {
        need(Object.keys(result).length===2&&result.owner===null,'invalid_response');
        return {state:'unconfirmed',owner:null,query:retained};
      }
      need(result.state==='existing'&&Object.keys(result).length===2,'invalid_response');
      // Only the native authority verifies signatures and resolves current read
      // permission. Raw signed broker history is never disclosed by this carrier.
      retryStage='retry_owner_authority';
      const authorizedRaw=await submitStep(timings,'retry_owner_authority',()=>authority.command({command:'authorize_retry_owner',query,context:result.context},signal));
      retryStage='retry_owner_authority_response';const authorized=record(snapshot(authorizedRaw));
      const context=record(authorized.context),request=record(authorized.request);
      need(equal(context.subject,subject)&&equal(context.selector,query.selector)&&equal(context.target,query.target)
        &&equal(context.owner,request.owner)&&request.action==='status'&&request.request_id===query.request_id
        &&request.cursor===0&&equal(request.actor,subject),'binding_mismatch');
      shape(context.owner,'owner');
      need(typeof context.original_request_fingerprint==='string'&&/^[0-9a-f]{64}(?![\s\S])/.test(context.original_request_fingerprint),'invalid_response');
      if(nativeV2){
        need(this.broker.inspection!==undefined,'unavailable');
        retryStage='retry_owner_status';
        const statusRaw=await submitStep(timings,'retry_owner_broker',()=>this.broker.inspection!(request,authorized.authorization,signal));
        retryStage='retry_owner_status_response';const status=parseNativeObservation(statusRaw,
          {host_ref:record(query.target).host_ref,action:'status',request},undefined);
        const inspection=record(record(status).inspection);
        need(equal(inspection.target,query.target)
          &&record(inspection.t0).request_fingerprint===context.original_request_fingerprint,'scope_changed');
        return {state:'existing',owner:context.owner,original_request_fingerprint:context.original_request_fingerprint,
          query:retained,authoritative:false,action:'query_original_owner',status};
      }
      retryStage='retry_owner_status';
      const statusRaw=await submitStep(timings,'retry_owner_broker',()=>this.broker.control(request,authorized.authorization,signal));
      retryStage='retry_owner_status_response';const status=record(statusRaw);bound(status);
      const projected=Object.fromEntries(['owner','initiator','outcome','terminal','cancel_requested'].map(k=>[k,status[k]]));
      checkNativeResponse(projected,{action:'status',request});
      return {state:'existing',owner:context.owner,original_request_fingerprint:context.original_request_fingerprint,
        query:retained,authoritative:false,action:'query_original_owner',status:projected};
    } catch(error){
      retryFailure(error,retryStage);
      const reason=error as {nativeCode?:string;code?:string};
      // Read may be revoked between query, authority verification and status.
      // None of those denials may distinguish a claim from an absent selector.
      // Preserve authentication, target and malformed-response failures.
      if(['permission_denied','retry_unverifiable','unavailable','unready','not_initialized','closed','delivery_unconfirmed'].includes(reason.nativeCode??reason.code??'')){
        onUnconfirmed?.(error);
        return {state:'unconfirmed',owner:null,query:retained};
      }
      throw error;
    }
  }
  async bounded(action: 'capabilities'|'inventory'|'submit'|'control', input: unknown, identityEvidence: unknown, signal: AbortSignal, beforeDispatch = () => {}): Promise<unknown> {
    need(this.broker.offline !== undefined,'unavailable');bound(input);bound(identityEvidence);
    const q=record(input);need(!Object.hasOwn(q,'actor'),'actor_assertion_forbidden');
    if(action==='submit') {
      need(!Object.hasOwn(record(q.retry),'principal')&&!['principal','principal_generation','membership_revision','authority_generation'].some(k=>Object.hasOwn(record(q.target_identity),k)),'actor_assertion_forbidden');
    }
    signal.throwIfAborted();if(action==='submit'||(action==='control'&&q.action==='cancel'))beforeDispatch();
    // Exactly one selected route and one attempt; a lost response is not absence.
    const result=record(await this.broker.offline(action,input,identityEvidence,signal));bound(result);
    if(action==='submit') {const owner=shape(result.owner,'owner'),o=record(owner),b=record(record(q.target_identity).broker);need(o.broker_ref===b.ref&&o.broker_generation===b.generation,'binding_mismatch');return {owner};}
    if(action==='inventory') {need(equal(result.target,q.target),'binding_mismatch');return Object.fromEntries(['target','profiles','policy','host_revision','mode'].map(k=>[k,result[k]]));}
    if(action==='control') {
      need(equal(result.owner,q.owner)&&(q.action!=='cancel'||result.request_id===q.request_id),'binding_mismatch');
      const fields=q.action==='cancel'?['owner','request_id','cancel_requested','termination_proven']:q.action==='status'?['owner','initiator','outcome','terminal','cancel_requested']:['owner','initiator','plan','settlement','receipt','cursor'];
      need(fields.every(k=>Object.hasOwn(result,k)),'invalid_response');return Object.fromEntries(fields.map(k=>[k,result[k]]));
    }
    const fields=['read','execute','control','revision','reason','selected_mode','route_reachable','caller_evidence_valid','caller_expires_ms','lease_valid','lease_expires_ms','host_application_state','entitlement_within_host_ceiling','restart_renewal_required','authority_reachable'];
    need(fields.every(k=>Object.hasOwn(result,k)),'invalid_response');return Object.fromEntries(fields.map(k=>[k,result[k]]));
  }
  /** Online only. The caller cannot supply an actor, root, grant, digest or socket. */
  async files(profile:Record<string,any>,input:unknown,authority:NativeAuthoritySession,signal:AbortSignal) {
    need(this.broker.files!==undefined,'unavailable');
    const args=record(snapshot(input)), t=record(profile.target), w=record(profile.identity.workspace);
    const resource={kind:'workspace',host_ref:t.host_ref,host_generation:t.host_generation,
      workspace_ref:w.ref,workspace_generation:w.generation};
    const {op,request_id,name,expected,content_hex,prefix,after,original}=args;
    const leaf=(s:unknown)=>typeof s==='string'&&/^[A-Za-z0-9_-][A-Za-z0-9_.-]{0,127}(?![\s\S])/.test(s);
    const digest=(s:unknown)=>typeof s==='string'&&/^[0-9a-f]{64}(?![\s\S])/.test(s);
    const fields=new Map([['list',['prefix','after']],['read',['name']],['create',['name','content_hex']],
      ['replace',['name','expected','content_hex']],['delete',['name','expected']],['status',['original']]]);
    need(typeof op==='string'&&fields.has(op)&&Object.keys(args).every(k=>
      k==='request_id'||k==='op'||fields.get(op)!.includes(k)),'invalid_request');
    shape(request_id,'id');
    const file:Record<string,unknown>={op};
    if(op==='list'){
      need((prefix===undefined||prefix===''||leaf(prefix))&&(after===undefined||after===''||leaf(after)),'invalid_request');
      Object.assign(file,{prefix:prefix??'',after:after??''});
    } else if(op==='status')file.original=shape(original,'id');
    else {
      need(leaf(name),'invalid_request');file.name=name;
      if(op==='replace'||op==='delete'){need(digest(expected),'invalid_request');file.expected=expected;}
      if(op==='create'||op==='replace'){
        need(typeof content_hex==='string'&&content_hex.length<=32768,'invalid_request');
        file.digest=sha(unhex(content_hex));
      }
    }
    const action=['read','list'].includes(op)?'files.read':'files.write';
    const q=snapshot({schema:'climax.host-action-request/1',request_id,action,resource,target:t,change:null,file});
    const signed=record(await authority.command({command:'authorize_files',request:q},signal));
    need(equal(signed.request,q),'binding_mismatch');
    signal.throwIfAborted();
    const mutation=['create','replace','delete'].includes(op);
    try {
      const result=record(await this.broker.files({request:q,content_hex:content_hex??null},signed.authorization,signal));
      bound(result);
      need(equal(result.resource,resource)&&result.request_id===(op==='status'?original:request_id),'binding_mismatch');
      if(op==='list'){
        need(Object.keys(result).length===4&&Array.isArray(result.entries)&&result.entries.length<=16&&typeof result.more==='boolean','invalid_response');
        let last=String(file.after);
        for(const entry of result.entries){
          const r=record(entry);
          need(Object.keys(r).length===4&&leaf(r.name)&&String(r.name)>last&&String(r.name).startsWith(String(file.prefix))&&digest(r.version)&&digest(r.digest)
            &&Number.isSafeInteger(r.bytes)&&Number(r.bytes)>=0&&Number(r.bytes)<=16384,'invalid_response');
          last=String(r.name);
        }
      } else {
        need(digest(result.version)&&leaf(result.name)&&(op==='status'||result.name===name),'binding_mismatch');
        if(op==='read'){
          need(Object.keys(result).length===6&&typeof result.content_hex==='string'&&result.content_hex.length<=32768&&sha(unhex(result.content_hex))===result.digest,'binding_mismatch');
        }else{
          need(Object.keys(result).length===8&&result.schema==='climax.file-receipt/1'
            &&Number.isSafeInteger(result.revision)&&Number(result.revision)>0
            &&(result.digest===null?result.bytes===null:digest(result.digest)&&Number.isSafeInteger(result.bytes)
               &&Number(result.bytes)>=0&&Number(result.bytes)<=16384)
            &&(op==='status'||result.digest===(file.digest??null)
               &&result.bytes===(typeof content_hex==='string'?content_hex.length/2:null)),'binding_mismatch');
        }
      }
      return result;
    }catch(error){
      if(!mutation||['file_conflict','retry_conflict','file_scope','file_capacity','permission_denied']
          .includes(String((error as {code?:string})?.code)))throw error;
      // The original may already be durable. Only status can resolve a lost reply.
      throw Object.assign(Error('file_unconfirmed'),{code:'file_unconfirmed',request_id});
    }
  }
  async inventory(request: unknown, authority: NativeAuthoritySession, signal: AbortSignal, timings?:SubmitTimings): Promise<unknown> {
    need(this.broker.inventory !== undefined, 'unavailable');
    const frozen=snapshot(request);
    const signed=record(snapshot(await submitStep(timings,'inventory_authority',()=>authority.command({command:'authorize_inventory',request:frozen},signal))));
    need(equal(signed.request,frozen),'binding_mismatch');
    signal.throwIfAborted();
    authority.beforeInventory?.();
    const result=record(await submitStep(timings,'inventory_broker',()=>this.broker.inventory!(signed.request,signed.authorization,signal)));
    bound(result);need(equal(result.target,record(request).target),'binding_mismatch');
    const fields=['target','profiles','policy','host_revision','mode'];
    if(Object.hasOwn(result,'executables'))fields.push('executables');
    if(Object.hasOwn(result,'execution_generation')){
      need(typeof result.execution_generation==='string'&&/^[0-9a-f]{64}$/.test(result.execution_generation),'invalid_response');
      fields.push('execution_generation');
    }
    need(fields.every(k=>Object.hasOwn(result,k)),'invalid_response');
    return Object.fromEntries(fields.map(k=>[k,result[k]]));
  }
  /** Explicit configured native /2 application entrance; no legacy decoder is widened. */
  async applicationV2(input:unknown,selected:Target,authority:NativeAuthoritySession,signal:AbortSignal,
    beforeDispatch=()=>{},recoveryContext:unknown=null):Promise<unknown>{
    const v=record(snapshot(input,262144));checkNativeV2Request(v,selected);
    const q=record(v.request);let reply:unknown;
    if(v.action==='submit'){
      need(recoveryContext!==null,'recovery_context_required');
      reply=await this.submit(q,authority,signal,beforeDispatch,recoveryContext);
    }else{
      need(recoveryContext===null,'invalid_request');
      if(v.action==='inventory')reply={schema:'climax.native-inventory-observation/1',request_id:q.request_id,
        action:'inventory',inventory:publicNativeInventory(await this.inventory(q,authority,signal))};
      else if(v.action==='cancel')reply=await this.control(q,authority,signal,beforeDispatch);
      else{
        need(this.broker.inspection!==undefined,'unavailable');
        const history=await controlStep('control_history',()=>this.broker.history(q.owner,signal));
        const signed=await controlStep('control_authorization',async()=>{
          const value=record(snapshot(await authority.command({command:'authorize_operation',request:q,history},signal)));
          const {actor,...unsigned}=record(value.request);
          need(equal(unsigned,q),'binding_mismatch');shape(q.owner,'owner');record(value.context);
          return value;
        });
        signal.throwIfAborted();
        // Keep response validation in the same protected diagnostic scope as IPC.
        return controlStep('control_broker',async()=>{
          const value=await this.broker.inspection!(signed.request,signed.authorization,signal);
          const inspection=record(record(value).inspection);
          need(equal(inspection.target,record(signed.context).target),'scope_changed');
          return parseNativeObservation(value,v,selected);
        });
      }
    }
    return parseNativeObservation(reply,v,selected);
  }
  async submit(input: unknown, authority: NativeAuthoritySession, signal: AbortSignal, beforeDispatch = () => {}, recoveryContext?: unknown, timings?:SubmitTimings): Promise<unknown> {
    bound(input); const envelope=record(snapshot(input)); need(Object.keys(envelope).length===2 && typeof envelope.request_id==='string','invalid'); shape(envelope.request_id,'id'); const q = record(envelope.request), target = record(q.target_identity);
    need(!Object.hasOwn(record(q.retry),'principal'),'actor_assertion_forbidden');
    need(!['principal','principal_generation','membership_revision','authority_generation'].some(k => Object.hasOwn(target,k)), 'actor_assertion_forbidden');
    const expected=recoveryContext===undefined?null:record(snapshot(recoveryContext));
    let submitHop:'authorize_execution'|'broker_submit'='authorize_execution';
    try {
    const checkDeadline=()=>{
      signal.throwIfAborted();
      if(!q.bounds)return;
      const lifetime=record(record(q.bounds).lifetime);
      if(lifetime.kind==='bounded')need(Number.isSafeInteger(lifetime.deadline_ms)&&Number(lifetime.deadline_ms)>this.now(),'expired');
    };
    checkDeadline();
    const signed = record(snapshot(await submitStep(timings,'authorize_execution',()=>authority.command({ command:'authorize_execution', request:q },signal))));
    {
      const actual=record(signed.request),identity=record(actual.target_identity),broker=record(identity.broker),retry=record(actual.retry);
      const unsignedIdentity={...identity};
      for(const field of ['principal','principal_generation','membership_revision','authority_generation'])delete unsignedIdentity[field];
      const {principal,...unsignedRetry}=retry;
      if(principal!==undefined||identity.principal!==undefined||expected!==null)
        need(principal!==undefined&&identity.principal!==undefined&&equal(principal,identity.principal),'scope_changed');
      if(expected!==null)need(expected.schema==='climax.retry-context/1'&&equal(expected.subject,retry.principal)
        &&equal(expected.target,{host_ref:identity.host_ref,host_generation:identity.host_generation,broker_ref:broker.ref,broker_generation:broker.generation})
        &&equal(expected.selector,{scope:retry.scope,namespace:retry.namespace,key:retry.key}),'scope_changed');
      need(equal({...actual,target_identity:unsignedIdentity,retry:unsignedRetry},q),'binding_mismatch');
    }
    // The frozen envelope remains unchanged even for legacy callers without
    // a prepared context. The broker independently verifies the signature.
    const evidence=record(signed.authorization);
    // Refuse an older issuer before sending the frozen submit. The broker
    // authenticates the signature and checks the same binding at reservation.
    const managed=isManagedCallId(String(record(q.retry).key));
    if(managed||authority.executionPolicy!==undefined)need(Object.hasOwn(evidence,'payload_hex'),'binding_mismatch');
    if(Object.hasOwn(evidence,'payload_hex')){
      need(typeof evidence.payload_hex==='string','binding_mismatch');
      const proof=record(parse(unhex(evidence.payload_hex))),binding=record(proof.binding);
      if(managed)need(typeof proof.id==='string'&&proof.id.startsWith('home-call-'),'binding_mismatch');
      const identity=record(record(signed.request).target_identity),broker=record(identity.broker);
      const actor=record(proof.actor),policy=record(proof.policy);
      need(proof.schema==='climax.online-authorization/1'&&proof.action==='execution.submit'&&equal(proof.target,{host_ref:identity.host_ref,host_generation:identity.host_generation,
        broker_ref:broker.ref,broker_generation:broker.generation})&&equal(record(proof.actor).subject,identity.principal)
        &&actor.principal_generation===identity.principal_generation&&actor.membership_revision===identity.membership_revision
        &&policy.authority_generation===identity.authority_generation&&policy.authority_id===record(identity.principal).authority_id
        &&binding.request_contract===q.schema&&binding.request_digest===nativeDigest('request',signed.request),'binding_mismatch');
      if(authority.executionPolicy!==undefined)need(equal(policy,authority.executionPolicy),'stale_policy');
      const now=this.now(),validity=record(proof.validity);
      need(Number.isSafeInteger(validity.not_before_ms)&&Number(validity.not_before_ms)<=now
        &&Number.isSafeInteger(validity.expires_ms)&&Number(validity.expires_ms)>now,'expired');
    }
    checkDeadline();beforeDispatch();
    // The broker independently verifies exact authorization, local policy and T0.
    submitHop='broker_submit';
    const result = record(await submitStep(timings,'broker_submit',()=>this.broker.submit(signed.request,signed.authorization,signal)));
    const owner=shape(result.owner,'owner');const physical=record(owner),selected=record(target.broker);need(physical.broker_ref===selected.ref&&physical.broker_generation===selected.generation,'binding_mismatch');
    if(result.existing===true)throw Object.assign(Error('request_conflict'),{code:'request_conflict'});
    need(result.existing===undefined||result.existing===false,'invalid_response');
    return Object.freeze({ schema:'climax.acknowledgement/1', action:'submit', request_id:envelope.request_id, owner, authoritative:false });
    } catch(error) {
      // Protected-only last reached hop; never replace or retry an original error.
      if(error instanceof Error)try {Object.assign(error,{submitHop});}catch {}
      throw error;
    }
  }
  async control(input: unknown, authority: NativeAuthoritySession, signal: AbortSignal, beforeDispatch = () => {}): Promise<unknown> {
    bound(input); const q=record(snapshot(input)); need(!Object.hasOwn(q,'actor') && ['cancel','status','collect'].includes(String(q.action)), 'invalid');
    let history:unknown;
    try {history=await controlStep('control_history',()=>this.broker.history(q.owner,signal,q.action==='cancel'));}
    catch(error) {
      // One optional diagnostic chain, never a retry of history or control.
      // It must independently authorize the exact original owner before disclosure.
      try {await this.broker.controlFailure?.(error,input,authority,signal);}catch {}
      throw error;
    }
    const signed=await controlStep('control_authorization',async()=>{
      const value=record(snapshot(await authority.command({command:'authorize_operation',request:q,history},signal)));
      const {actor,...unsigned}=record(value.request);
      need(equal(unsigned,q),'binding_mismatch');
      return value;
    });
    signal.throwIfAborted(); if(q.action==='cancel')beforeDispatch();
    return controlStep('control_broker',async()=>{
      const result=await this.broker.control(signed.request,signed.authorization,signal);
      try {
      if(q.action==='cancel') {
        // The acknowledgement makes no termination or inventory/output claim.
        const response=record(result); need(equal(response.owner,q.owner) && response.request_id===q.request_id,'binding_mismatch');
        return Object.freeze({schema:'climax.acknowledgement/1',action:'cancel',request_id:q.request_id,owner:shape(q.owner,'owner'),authoritative:false});
      }
      bound(result); const response=record(result); need(equal(response.owner,q.owner),'binding_mismatch');
      if(response.schema==='climax.command-diagnostic/1') {
        checkNativeResponse(response,{action:q.action,request:q});
        return response;
      }
      const fields=q.action==='status'?['owner','initiator','outcome','terminal','cancel_requested']:['owner','initiator','plan','settlement','receipt','cursor'];
      need(fields.every(k=>Object.hasOwn(response,k)),'invalid_response');
      if(q.action==='collect'&&Object.hasOwn(response,'output'))fields.push('output');
      const projected=Object.fromEntries(fields.map(k=>[k,response[k]]));
      // Use the existing native envelope consumer before presenting output or
      // terminal flags. A successful IPC exchange is not valid command evidence.
      checkNativeResponse(projected,{action:q.action,request:q});
      if(q.action==='collect'){
        const receipt=response.receipt&&record(response.receipt),settlement=response.settlement&&record(response.settlement);
        if(receipt&&record(receipt).schema==='climax.receipt/2'){
          const r=record(receipt);
          need(equal(r.owner,q.owner)&&typeof r.attempt_id==='string','binding_mismatch');
          if(response.output&&record(response.output).eof===true)
            need(record(r.facts).output==='proven','binding_mismatch');
        }
        if(settlement&&record(settlement).schema==='climax.t2/2'){
          const t2=record(settlement);
          need(equal(t2.owner,q.owner),'binding_mismatch');
          if(t2.receipt_digest!==null){
            const r=record(receipt);
            need(r.schema==='climax.receipt/2'&&t2.attempt_id===r.attempt_id
              &&t2.plan_digest===r.plan_digest&&t2.invocation_digest===r.invocation_digest
              &&t2.receipt_digest===nativeDigest('receipt',r)&&equal(t2.facts,r.facts),'binding_mismatch');
          }else need(receipt===null,'binding_mismatch');
        }
      }
      return projected;
      }catch(error){
        if(error instanceof Error)try {Object.assign(error,{diagnosticFailureKind:'response_validation'});}catch {}
        throw error;
      }
    });
  }
}
