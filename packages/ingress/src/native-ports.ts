/** Backend-only protected native IPC. This preserves the accepted Direct wire,
 * bounds, error distinctions and original-owner recovery, without a Workspace.
 * No transport retry, fallback, grant owner or physical execution lives here. */
import { connect } from 'node:net';
import { lstat, realpath } from 'node:fs/promises';
import { dirname, isAbsolute } from 'node:path';
import { createHash } from 'node:crypto';
import { canonical, need, equal } from './bytes.js';
import { parseReadJsonBytes } from './strict-json.js';
import { IngressError } from './errors.js';
import type { NativeBrokerPort } from './native.js';
import {ReadinessProbe} from './readiness-diagnostic.js';
import {nativeOwner} from '../../carriers/src/native.mjs';

/** A configured transport cannot reach its peer. Malformed replies and unsafe
 * endpoint configuration remain ordinary unavailable errors. */
export class NativeRouteUnavailable extends IngressError {
  constructor(){super('unavailable');}
}
export interface AuthorityPort { exchange(request: unknown, signal: AbortSignal): Promise<unknown> }
/** Protected diagnostics only. These closed native literals are source-backed;
 * unknown text is never retained and this table never changes public errors. */
export const nativeDiagnosticCodes=Object.freeze([
  'authentication','expired','not_admitted','permission_denied','authority_denied','unready','unavailable',
  'stale_policy','timeout','scope_changed','binding_mismatch','backpressure','stale_generation','stale_identity','revision_conflict',
  'config_missing','config_apply_pending','config_connection_denied','config_conflict',
  'retry_unverifiable','retry_conflict','request_conflict','maintenance','physical_owner_busy',
  'schema_invalid','unsupported_version','canonical_mismatch','unicode_invalid','bounds_exceeded',
  'json_invalid','number_forbidden','duplicate_key','untrusted_time','unknown_host','native_publication_required',
  'recovery_required','writer_fenced','counter_exhausted','snapshot_resource_exhausted','snapshot_inconclusive',
  'recovery_metadata_expansion','restore_intent_invalid','recovery_only','activation_capability',
  'activation_read_capability','activation_recovery','activation_owner','activation_floor','activation_changed',
  'incompatible_reader','activation_invalid','activation_required','config_profile','config_component',
  'config_authentication_profile','unauthenticated','entitlement_required','entitlement_expired',
  'entitlement_ceiling','ambiguous_entitlement','unaffected_authentication_required','delivery_unconfirmed',
] as const);
export function protectedNativeResponseCode(value:unknown):string|undefined {
  return typeof value==='string'&&(nativeDiagnosticCodes as readonly string[]).includes(value)?value:undefined;
}
/** Static protected endpoint; there is no HTTP/header-selected socket or peer.
 * Directory ownership plus non-writability protects pathname resolution. The
 * authority independently checks the connected backend's real OS UID. */
export async function verifyNativeSocketDirectory(path:string, authorityUid:number):Promise<void> {
  need(isAbsolute(path) && await realpath(path) === path, 'unavailable');
  const ancestors:string[]=[];
  for(let item=path;;item=dirname(item)){ancestors.push(item);if(dirname(item)===item)break;}
  // Root-first custody is essential: checking only the immediate parent allows
  // an attacker to replace a writable ancestor between lstat and connect.
  for(const item of ancestors.reverse()){
    const metadata=await lstat(item);
    need(metadata.isDirectory()&&!metadata.isSymbolicLink()
      &&[0,authorityUid].includes(metadata.uid)&&(metadata.mode&0o022)===0,'unavailable');
  }
  need((await lstat(path)).uid===authorityUid,'unavailable');
}
export class UnixAuthorityPort implements AuthorityPort {
  constructor(private readonly path: string, private readonly authorityUid: number, private readonly correlation?:()=>string, private readonly timeoutMs=5000) {
    need(isAbsolute(path) && Number.isSafeInteger(authorityUid) && authorityUid >= 0
      && Number.isSafeInteger(timeoutMs) && timeoutMs>=1000 && timeoutMs<=120000);
  }
  async exchange(request: unknown, signal: AbortSignal): Promise<unknown> {
    let requestDispatched=false;
    let socketFailure: 'signal_aborted'|'socket_idle_timeout'|'socket_error'|'socket_eof'|'invalid_response'|null=null;
    let diagnosticResponseCode:string|undefined;
    try {
    if(signal.aborted)socketFailure='signal_aborted';
    signal.throwIfAborted();
    const parent = dirname(this.path);
    await verifyNativeSocketDirectory(parent,this.authorityUid).catch((e:NodeJS.ErrnoException) => { throw e.code==='ENOENT'?new NativeRouteUnavailable():new IngressError('unavailable'); });
    const socket = await lstat(this.path).catch((e:NodeJS.ErrnoException) => { throw e.code==='ENOENT'?new NativeRouteUnavailable():new IngressError('unavailable'); });
    need(socket.isSocket() && !socket.isSymbolicLink() && socket.uid === this.authorityUid
      && (socket.mode & 0o007) === 0, 'unavailable');
    // The accepted broker IPC decodes canonical bytes. The Authority JSON lane
    // accepts the same encoding, so both protected peers share this one wire.
    const correlation=this.correlation?.();
    const bytes = canonical(correlation?{...object(request),correlation_id:correlation}:request); need(bytes.length <= 262144);
    const length = Buffer.alloc(4); length.writeUInt32BE(bytes.length);
    return await new Promise((resolve, reject) => {
      signal.throwIfAborted();
      const stream = connect(this.path); let input = Buffer.alloc(0), settled = false;
      const finish = (error?: IngressError, value?: unknown, cause:typeof socketFailure=null) => {
        if (settled) return; settled = true; socketFailure=cause; bytes.fill(0); input.fill(0);
        signal.removeEventListener('abort', abort); stream.destroy(); error ? reject(error) : resolve(value);
      };
      const abort = () => finish(new IngressError('closed'),undefined,'signal_aborted');
      signal.addEventListener('abort', abort, { once: true }); if (signal.aborted) { abort(); return; }
      stream.setTimeout(this.timeoutMs, () => finish(new NativeRouteUnavailable(),undefined,'socket_idle_timeout'));
      stream.once('close', () => { if(!settled)finish(new IngressError('delivery_unconfirmed'),undefined,'socket_eof'); });
      stream.once('connect', () => { if(settled||signal.aborted){abort();return;} requestDispatched=true; stream.write(length); stream.write(bytes); });
      stream.on('error', () => finish(new NativeRouteUnavailable(),undefined,'socket_error'));
      stream.on('end', () => { if (!settled) finish(new IngressError('delivery_unconfirmed'),undefined,'socket_eof'); });
      stream.on('data', chunk => {
        if (input.length + chunk.length > 262148) { finish(new IngressError('unavailable'),undefined,'invalid_response'); return; }
        input = Buffer.concat([input, chunk]);
        if (input.length < 4) return;
        const size = input.readUInt32BE(); if (size > 262144) { finish(new IngressError('unavailable'),undefined,'invalid_response'); return; }
        if (input.length < size + 4) return;
        try { need(input.length === size + 4); let value = parseReadJsonBytes(input.subarray(4)); if(correlation){
          const envelope=object(value);
          // A malformed/missing correlation still fails exactly as before. A
          // closed error seen in that rejected envelope is observation only,
          // never an accepted native rejection or a reason to retry.
          if(Object.keys(envelope).every(k=>['error','correlation_id'].includes(k))&&Object.hasOwn(envelope,'error'))
            diagnosticResponseCode=protectedNativeResponseCode(envelope.error);
          const {correlation_id,...reply}=envelope;need(correlation_id===correlation,'unavailable');value=reply;
        } finish(undefined, value); }
        catch { finish(new IngressError('unavailable'),undefined,'invalid_response'); }
      });
    });
    } catch(error) {
      // False proves no request bytes were handed to this protected socket.
      // True includes partial writes and malformed/lost replies: never infer failure.
      throw Object.assign(error instanceof Error ? error : new IngressError('unavailable'),{requestDispatched,socketFailure,
        ...(diagnosticResponseCode?{diagnosticResponseCode}:{})});
    }
  }
}
function object(value: unknown): Record<string, unknown> {
  need(value !== null && typeof value === 'object' && !Array.isArray(value), 'unavailable');
  return value as Record<string, unknown>;
}
// Protected diagnostics only. Do not classify outcome, authorize or retry from
// this metadata; unrecognized native text must never be retained.
const endpointCodes=['verity_plan_binding','binding_mismatch','authority_denied','expired','unready',
  'stale_identity','current_policy_required','linux_admissions_disabled','invalid_transition'];
export function protectedEndpointRejection(value:unknown) {
  if(value===null||typeof value!=='object'||Array.isArray(value))return undefined;
  const v=value as Record<string,unknown>;
  if(Object.keys(v).length!==2||v.endpoint!=='supervisor'||typeof v.code!=='string'||!endpointCodes.includes(v.code))return undefined;
  return {endpoint:'supervisor',code:v.code};
}
// Only an exact, authenticated broker progress frame is a pending observation.
// A socket loss, a string with the same name or a bare rejection is insufficient.
export class CancelCommitPending extends Error {}
class AuthorityRejection extends IngressError { nativeCode?:string }
function failure(code: unknown): IngressError {
  const error = new AuthorityRejection(['authentication','expired','not_admitted'].includes(String(code)) ? 'unauthenticated'
    : ['permission_denied','unaffected_authentication_required','entitlement_required','authority_denied','ambiguous_entitlement'].includes(String(code)) ? 'denied'
    : ['revision_conflict','request_conflict','stale_generation'].includes(String(code)) ? 'scope_changed' : 'unavailable');
  if(typeof code==='string'&&/^[a-z_]{1,80}$/.test(code))error.nativeCode=code;
  return error;
}
/** Explicit protected host-direct route. The configured socket is never taken
 * from a browser or a failed proxy response. No transport retries any request. */
// The predecessor rejects unknown envelope keys before reading history.
// Drop the scheduling hint only for that exact negative response. No
// resubmission is permitted for a control, a failed transport or an ambiguity.
export async function cancellationRead(port:AuthorityPort,request:Record<string,unknown>,signal:AbortSignal){
  need((request.schema==='climax.packaged-online-request/1'&&request.action==='history'&&request.evidence===null)
    ||request.schema==='climax.packaged-retry-reference/1'||request.schema==='climax.packaged-retry-lookup/1','invalid_request');
  const reply=await port.exchange({...request,cancel_history:true},signal);
  if(!equal(reply,{error:'schema_invalid',result:null}))return reply;
  signal.throwIfAborted();
  return port.exchange(request,signal);
}

export class PackagedNativeBrokerPort implements NativeBrokerPort {
  readonly readiness?:ReadinessProbe;
  constructor(private readonly port:AuthorityPort, private readonly recoveryOwner?:Record<string,unknown>, diagnosticTarget?:Record<string,unknown>){
    // Explicit personal-carrier opt-in. Existing native consumers make no query.
    if(diagnosticTarget)this.readiness=new ReadinessProbe(port,diagnosticTarget);
  }
  async controlFailure(error:unknown,request:unknown,authority:import('./native.js').NativeAuthoritySession,signal:AbortSignal){
    await this.readiness?.controlHistory(error,request,authority,signal);
  }
  #owner(value:unknown){
    const owner=object(nativeOwner(value));need(owner.runtime==='climax-target','binding_mismatch');
    // configuration/3 pins the broker pair; installed personal composition may
    // additionally pin its store tuple. Validate all supplied constraints while
    // retaining the complete actual owner supplied by the native broker.
    if(this.recoveryOwner)need(Object.entries(this.recoveryOwner).every(([k,v])=>owner[k]===v),'scope_changed');
  }
  async #call(schema:string,action:string,request:unknown,evidence:unknown,signal:AbortSignal,forCancel=false):Promise<unknown>{
    let received=false;
    try {
    const frame={schema,action,request,evidence};
    const raw=await (forCancel?cancellationRead(this.port,frame,signal):this.port.exchange(frame,signal));received=true;
    const reply=object(raw);
    if(reply.error!==null){
      if(reply.error==='cancel_commit_pending') {
        need(action==='control' && object(request).action==='cancel','invalid_response');
        const q=object(request);
        need(equal(reply,{error:'cancel_commit_pending',result:null,
          pending:{owner:q.owner,request_id:q.request_id}}),'invalid_response');
        throw new CancelCommitPending('cancel_commit_pending');
      }
      const hasRecovery=action==='submit'&&Object.hasOwn(reply,'recovery');
      need(typeof reply.error==='string'&&reply.result===null
        &&Object.keys(reply).length===(hasRecovery?3:2),'invalid_response');
      if(action==='files'&&['file_conflict','retry_conflict','file_missing','file_unconfirmed','file_scope','file_capacity','file_custody','file_identity','file_storage'].includes(reply.error as string))
        throw Object.assign(new Error(String(reply.error)),{code:reply.error});
      const error=failure(reply.error);
      Object.assign(error,{diagnosticFailureKind:'native_rejection',diagnosticEligible:!hasRecovery});
      if(action==='control'&&typeof reply.error==='string'&&reply.error.startsWith('endpoint_rejected:'))
        Object.assign(error,{controlRejection:reply.error==='endpoint_rejected:output_pending'
          ?'supervisor_output_pending':'supervisor_rejected'});
      if(action==='submit'&&typeof reply.error==='string'&&reply.error.startsWith('endpoint_rejected:')) {
        const endpointRejection=protectedEndpointRejection({endpoint:'supervisor',code:reply.error.slice('endpoint_rejected:'.length)});
        if(endpointRejection)Object.assign(error,{endpointRejection});
      }
      if(action==='submit'&&reply.recovery!==undefined){
        const recovery=object(reply.recovery),owner=object(recovery.owner);
        need(Object.keys(owner).length===6&&owner.runtime==='climax-target'
          &&['broker_ref','store_uuid','operation_id'].every(k=>typeof owner[k]==='string'&&/^[A-Za-z0-9][A-Za-z0-9._:/+-]{0,127}(?![\s\S])/.test(owner[k] as string))
          &&['broker_generation','store_generation'].every(k=>typeof owner[k]==='string'&&/^(0|[1-9][0-9]{0,19})(?![\s\S])/.test(owner[k] as string)),'unavailable');
        need(Object.keys(recovery).length===4&&recovery.authoritative===false&&recovery.action==='query_original_owner'
          &&['prepare','start'].includes(String(recovery.stage)),'unavailable');
        if(this.recoveryOwner)need(Object.keys(this.recoveryOwner)
          .every(k=>owner[k]===this.recoveryOwner![k]),'unavailable');
        Object.assign(error,{recovery:{owner,authoritative:false,action:'query_original_owner',stage:recovery.stage}});
      }
      if(reply.result===null&&!Object.hasOwn(reply,'recovery')&&['inventory','control'].includes(action))
        await this.readiness?.enrich(error,action as 'inventory'|'control',request,evidence,signal);
      throw error;
    }
    const result=object(reply.result);
    if(action==='control'&&result.authorization){
      const authorized=object(result.authorization);
      // Native collect already requires output permission and authenticates the
      // original physical owner. Preserve its bounded output batch for Direct.
      if(object(request).action==='collect'&&result.physical){
        const rawOutput=object(object(object(result.physical).physical).response).output;
        if(rawOutput===null)return {...authorized,output:null};
        const output=object(rawOutput);
        need(['stdout_hex','stderr_hex'].every(k=>typeof output[k]==='string'&&/^(?:[0-9a-f]{2})*$/.test(output[k] as string))
          &&Number.isSafeInteger(output.cursor)&&Number.isSafeInteger(output.next_cursor)&&typeof output.eof==='boolean','unavailable');
        return {...authorized,output:Object.fromEntries(['cursor','next_cursor','stdout_hex','stderr_hex','eof'].map(k=>[k,output[k]]))};
      }
      return authorized;
    }
    return result;
    }catch(error){
      // Protected provenance only. Never replace an original/frozen error or retry.
      if(received&&error instanceof Error&&!('diagnosticFailureKind' in error)&&!('socketFailure' in error))
        try {Object.assign(error,{diagnosticFailureKind:'response_validation'});}catch {}
      throw error;
    }
  }
  files(request:unknown,evidence:unknown,signal:AbortSignal){
    return this.#call('climax.packaged-online-request/1','files',request,evidence,signal);
  }
  inventory(request:unknown,evidence:unknown,signal:AbortSignal){return this.#call('climax.packaged-online-request/1','inventory',request,evidence,signal);}
  async inspection(request:unknown,evidence:unknown,signal:AbortSignal){
    const q=object(request);need(['status','collect'].includes(String(q.action)),'invalid_request');
    this.#owner(q.owner);
    const reply=object(await this.port.exchange({schema:'climax.packaged-native-inspection/1',request,evidence},signal));
    need(Object.keys(reply).length===2&&Object.hasOwn(reply,'result')&&Object.hasOwn(reply,'error'),'invalid_response');
    if(reply.error!==null){
      need(typeof reply.error==='string'&&reply.result===null,'invalid_response');
      // A verified live tail supplies no inspection page. Keep the original
      // owner and cursor and use the existing retryable read error.
      if(q.action==='collect'&&reply.error==='output_pending')throw new IngressError('backpressure');
      throw failure(reply.error);
    }
    return object(reply.result);
  }
  async retryOwner(query:unknown,admission:unknown,signal:AbortSignal){
    const raw=await this.port.exchange({schema:'climax.packaged-retry-owner-query/1',query,admission},signal);
    try {
      const reply=object(raw);
      if(reply.error!==null){
        need(typeof reply.error==='string'&&reply.result===null&&Object.keys(reply).length===2,'invalid_response');
        const error=failure(reply.error);
        Object.assign(error,{diagnosticFailureKind:'native_rejection'});
        throw error;
      }
      return object(reply.result);
    }catch(error){
      if(error instanceof Error&&!Object.hasOwn(error,'diagnosticFailureKind'))
        try{Object.assign(error,{diagnosticFailureKind:'response_validation'});}catch{}
      throw error;
    }
  }
  history(owner:unknown,signal:AbortSignal,forCancel=false){
    return this.#call('climax.packaged-online-request/1','history',owner,null,signal,forCancel);
  }
  async submit(request:unknown,evidence:unknown,signal:AbortSignal){
    const raw=canonical(request);
    const fingerprint=createHash('sha256').update(Buffer.from('Climax\0request\0v2\0')).update(raw).digest('hex');
    try {
      const result=object(await this.#call('climax.packaged-online-request/1','submit',{retry:object(request).retry,request_hex:raw.toString('hex')},evidence,signal));
      this.#owner(result.owner);
      return result;
    }
    catch(error) {
      // The existing packaged broker derives this exact operation ID from the
      // signed request. This is a lookup hint, never proof of submit or start.
      if(this.recoveryOwner && ['runtime','broker_ref','broker_generation','store_uuid','store_generation'].every(k=>typeof this.recoveryOwner![k]==='string') && error instanceof Error && !(error as AuthorityRejection).nativeCode && !Object.hasOwn(error,'recovery')) {
        const operation_id='native-'+fingerprint;
        Object.assign(error,{recovery:{owner:{...this.recoveryOwner,operation_id},original_request_fingerprint:fingerprint,authoritative:false,action:'query_original_owner'}});
      }
      if(error instanceof Error&&Object.hasOwn(error,'recovery')){
        const recovery=object((error as Error&{recovery:unknown}).recovery);
        Object.assign(error,{recovery:{...recovery,original_request_fingerprint:fingerprint}});
      }
      throw error;
    }
  }
  control(request:unknown,evidence:unknown,signal:AbortSignal){
    this.#owner(object(request).owner);
    return this.#call('climax.packaged-online-request/1','control',request,evidence,signal);
  }
  offline(action:string,request:unknown,evidence:unknown,signal:AbortSignal){return this.#call('climax.packaged-offline-request/1',action,request,evidence,signal);}
}
