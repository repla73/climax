/** Optional read-only evidence after a definite rejection. Never an admission,
 * operation retry, transport-loss recovery or source of native error codes. */
import {createHash, randomBytes} from 'node:crypto';
import {canonical, equal} from './bytes.js';
import {parseReadJsonBytes} from './strict-json.js';
import type {AuthorityPort} from './native-ports.js';
import type {NativeAuthoritySession} from './native.js';

const schema='climax.packaged-readiness-diagnostic/1';
const reason='runtime_host_refresh_required';
const digest=(v:unknown):v is string=>typeof v==='string'&&/^[0-9a-f]{64}(?![\s\S])/.test(v);
const object=(v:unknown):v is Record<string,unknown>=>v!==null&&typeof v==='object'&&!Array.isArray(v);
const closed=(v:unknown,keys:string[]):v is Record<string,unknown>=>object(v)&&Object.keys(v).length===keys.length&&keys.every(k=>Object.hasOwn(v,k));
const validBinding=(v:unknown):v is Record<string,unknown>=>closed(v,['release_sha256','activation_digest'])&&digest(v.release_sha256)&&digest(v.activation_digest);
const rejection=(e:unknown):e is Error&{nativeCode:string}=>e instanceof Error&&(e as {diagnosticEligible?:unknown}).diagnosticEligible===true&&typeof (e as {nativeCode?:unknown}).nativeCode==='string'
  &&!['authentication','expired','not_admitted','permission_denied','authority_denied','entitlement_required',
    'entitlement_expired','entitlement_ceiling','ambiguous_entitlement','foreign_owner','delivery_unconfirmed'].includes((e as Error&{nativeCode:string}).nativeCode);
export function publicReadiness(value:unknown) {
  if(!closed(value,['schema','authority','reason'])||value.schema!=='climax.readiness-diagnostic/1'
    ||value.authority!=='none'||value.reason!==reason)return undefined;
  return {schema:'climax.readiness-diagnostic/1',authority:'none',reason};
}
function evidenceRevision(kind:'inventory'|'control',evidence:unknown):number {
  if(!object(evidence))throw Error('readiness_unavailable');
  const raw=kind==='control'?evidence.payload_hex:evidence.payload;
  if(typeof raw!=='string'||raw.length>524288||!/^(?:[0-9a-f]{2})+(?![\s\S])/.test(raw))throw Error('readiness_unavailable');
  const bytes=Buffer.from(raw,'hex');
  // Authority supplied these signed bytes; only the broker verifies them. This
  // comparison binds its observation to that exact freshly authorized revision.
  const payload=parseReadJsonBytes(bytes);
  if(!object(payload)||!object(payload.policy)||typeof payload.policy.control_revision!=='string'
    ||!/^[1-9][0-9]{0,15}(?![\s\S])/.test(payload.policy.control_revision))throw Error('readiness_unavailable');
  const revision=Number(payload.policy.control_revision);
  if(!Number.isSafeInteger(revision))throw Error('readiness_unavailable');
  return revision;
}
type Context={token:string;binding:Record<string,unknown>;history:unknown;started:number;wall:number;signal:AbortSignal;kind:'inventory'|'control'};
export class ReadinessProbe {
  constructor(private readonly port:AuthorityPort,private readonly target:Record<string,unknown>){}
  async #exchange(q:unknown,signal:AbortSignal) {
    const reply=await this.port.exchange(q,signal);
    if(!closed(reply,['result','error'])||reply.error!==null)throw Error('readiness_unavailable');
    return reply.result;
  }
  async #context(kind:'inventory'|'control',owner:unknown,signal:AbortSignal):Promise<Context> {
    const started=performance.now(),wall=Date.now(),token=randomBytes(32).toString('hex');
    // The whole supplementary chain is bounded, including Authority authorization.
    const bounded=AbortSignal.any([signal,AbortSignal.timeout(1500)]);
    const value=await this.#exchange({schema,action:'context',kind,token,target:this.target,
      binding:null,request:kind==='control'?owner:null,evidence:null},bounded);
    if(!closed(value,['schema','token','target','binding','context'])||value.schema!=='climax.readiness-context/1'
      ||value.token!==token||!equal(value.target,this.target)||!validBinding(value.binding)
      ||(kind==='inventory'&&value.context!==null))throw Error('readiness_unavailable');
    return {token,binding:value.binding,history:value.context,started,wall,signal:bounded,kind};
  }
  async #observe(context:Context,request:unknown,evidence:unknown) {
    const {kind,token,binding,signal,started,wall}=context;
    const revision=evidenceRevision(kind,evidence);
    const requestDigest=createHash('sha256').update(canonical({kind,request,evidence})).digest('hex');
    const value=await this.#exchange({schema,action:'observe',kind,token,target:this.target,binding,request,evidence},signal);
    const now=Date.now(),elapsed=performance.now()-started;
    if(signal.aborted||elapsed<0||elapsed>1500||now<wall||now-wall>1500
      ||!closed(value,['schema','token','target','binding','request_digest','control_revision','observed_at_ms','expires_at_ms','policy_ready','authority','reason'])
      ||value.schema!=='climax.readiness-observation/1'||value.token!==token
      ||!equal(value.target,this.target)||!equal(value.binding,binding)||value.request_digest!==requestDigest
      ||value.control_revision!==revision
      ||!Number.isSafeInteger(value.observed_at_ms)||!Number.isSafeInteger(value.expires_at_ms)
      ||(value.observed_at_ms as number)<wall||(value.observed_at_ms as number)>now
      ||(value.expires_at_ms as number)!==(value.observed_at_ms as number)+1000||now>(value.expires_at_ms as number)
      ||value.policy_ready!==false||value.authority!=='none'||value.reason!==reason)throw Error('readiness_unavailable');
    return {schema:'climax.readiness-diagnostic/1',authority:'none',reason};
  }
  async enrich(error:unknown,kind:'inventory'|'control',request:unknown,evidence:unknown,signal:AbortSignal) {
    if(!rejection(error))return;
    try {
      const context=await this.#context(kind,object(request)?request.owner:undefined,signal);
      const readinessDiagnostic=await this.#observe(context,request,evidence);
      Object.assign(error,{readinessDiagnostic});
    }catch {/* Supplementary failure never changes the original rejection. */}
  }
  async controlHistory(error:unknown,request:unknown,authority:NativeAuthoritySession,signal:AbortSignal) {
    if(!rejection(error)||!object(request))return;
    try {
      const context=await this.#context('control',request.owner,signal);
      const signed=await authority.command({command:'authorize_operation',request,history:context.history},context.signal);
      if(!object(signed)||!object(signed.request))return;
      const {actor,...unsigned}=signed.request;
      if(!object(actor)||!equal(unsigned,request))return;
      const readinessDiagnostic=await this.#observe(context,signed.request,signed.authorization);
      Object.assign(error,{readinessDiagnostic});
    }catch {/* Signed history and authorization remain internal on every denial. */}
  }
  async host(error:unknown,authority:NativeAuthoritySession,signal:AbortSignal,nativeCode:unknown) {
    if(!(error instanceof Error)||!rejection(Object.assign(new Error(),{nativeCode,diagnosticEligible:true})))return;
    try {
      const context=await this.#context('inventory',null,signal);
      const request={schema:'climax.host-action-request/1',request_id:context.token,action:'inventory.read',
        target:this.target,resource:{kind:'host',host_ref:this.target.host_ref,host_generation:this.target.host_generation,include_descendants:false},change:null};
      const signed=await authority.command({command:'authorize_inventory',request},context.signal);
      if(!object(signed)||!equal(signed.request,request))return;
      const readinessDiagnostic=await this.#observe(context,signed.request,signed.authorization);
      Object.assign(error,{readinessDiagnostic});
    }catch {/* Do not expose authorization or a partial readiness observation. */}
  }
}
