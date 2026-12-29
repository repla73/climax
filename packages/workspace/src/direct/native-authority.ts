import { createHash, randomUUID } from 'node:crypto';
import { canonical, equal, sha } from '../../../ingress/src/bytes.js';
import { parseReadJsonBytes } from '../../../ingress/src/strict-json.js';
import { DirectError, requireDirect } from './errors.js';
import { IngressError } from '../../../ingress/src/errors.js';
import { UnixAuthorityPort as NativePeer, NativeRouteUnavailable as Unreachable } from '../../../ingress/src/native-ports.js';
import { nativeDigest, nativeShape } from '../../../carriers/src/native-v2.mjs';
import { nativeOwner } from '../../../carriers/src/native.mjs';
export { PackagedNativeBrokerPort } from '../../../ingress/src/native-ports.js';
import type { VerifiedWorkspaceSession, WorkspaceSession } from './session.js';

/** A configured transport cannot reach its peer. Malformed replies and unsafe
 * endpoint configuration remain ordinary unavailable errors. */
export class NativeRouteUnavailable extends DirectError {
  constructor(){super('unavailable');}
}
export interface AuthorityPort { exchange(request: unknown, signal: AbortSignal): Promise<unknown> }
export interface NativeLoginConfiguration {
  readonly profile: string;
  readonly application: string;
  readonly context: Readonly<{ audience: string; resource: string; client: string; frontend: string; context_digest: string }>;
  readonly rules: Readonly<{ schema: 'climax.provider-context/1'; adapter: string; client_claim: string | null;
    required_claims: Readonly<Record<string, string | boolean>>; action_scopes: Readonly<Record<string, string>> }>;
}
export interface NativeLocalConfiguration {
  readonly mode: 'native_local';
  readonly application: string;
  readonly application_generation: number;
}
type LoginConfiguration = NativeLoginConfiguration | NativeLocalConfiguration;
function localConfiguration(config: LoginConfiguration): config is NativeLocalConfiguration {
  return 'mode' in config && config.mode === 'native_local';
}
// Share framing, ancestry, peer checks and deadlines with the packaged port.
// Only translate the error domain expected by Direct's bounded-offline probe.
export class UnixAuthorityPort implements AuthorityPort {
  readonly #peer: NativePeer;
  constructor(path:string,uid:number,correlation?:()=>string,timeoutMs=5000) {
    this.#peer=new NativePeer(path,uid,correlation,timeoutMs);
  }
  async exchange(request:unknown,signal:AbortSignal):Promise<unknown> {
    try { return await this.#peer.exchange(request,signal); }
    catch (error) {
      if (!(error instanceof IngressError)) throw error;
      const translated=error instanceof Unreachable ? new NativeRouteUnavailable()
        : new DirectError(error.code==='closed'||error.code==='delivery_unconfirmed'?error.code:'unavailable');
      throw Object.assign(translated,{requestDispatched:(error as {requestDispatched?:boolean}).requestDispatched});
    }
  }
}
function object(value: unknown): Record<string, unknown> {
  requireDirect(value !== null && typeof value === 'object' && !Array.isArray(value), 'unavailable');
  return value as Record<string, unknown>;
}
class AuthorityRejection extends DirectError { nativeCode?:string }
function failure(code: unknown): DirectError {
  const error = new AuthorityRejection(['authentication','expired','not_admitted'].includes(String(code)) ? 'unauthenticated'
    : ['permission_denied','unaffected_authentication_required','entitlement_required','authority_denied','ambiguous_entitlement'].includes(String(code)) ? 'denied'
    : ['revision_conflict','request_conflict','stale_generation'].includes(String(code)) ? 'scope_changed' : 'unavailable');
  if(typeof code==='string'&&/^[a-z_]{1,80}$/.test(code))error.nativeCode=code;
  return error;
}
interface Credential { readonly handle: string; readonly application: string; readonly application_session: string; readonly generation: number }
interface Stored { readonly identity: VerifiedWorkspaceSession; readonly credential: Credential; readonly execution?: boolean; bookmarks?: Map<string,Correlation> }
export interface NativeTailnetConfiguration extends NativeLoginConfiguration { readonly principal_id: string; readonly application_generation: number }
export interface NativeBrowserBridge {
  begin(identity: VerifiedWorkspaceSession, originalAccessToken: string, signal: AbortSignal): Promise<void>;
  revoke(identity: VerifiedWorkspaceSession, signal: AbortSignal): Promise<void>;
  forget(identity: VerifiedWorkspaceSession): void;
  prepareLink(identity: VerifiedWorkspaceSession, originalAccessToken: string, signal: AbortSignal): Promise<void>;
  close(): void;
}
/** Only opaque handles persist in this process, beside presentation sessions.
 * Restart loses them; no identity/cookie can recreate one. No token persistence.
 */
export class NativeApplicationBridge implements NativeBrowserBridge {
  readonly #sessions = new Map<string, Stored>();
  readonly #links = new Map<string, string>();
  readonly #offline = new Map<string, Map<string, {target:unknown;attestation:unknown;expires:number}>>();
  readonly #config: LoginConfiguration;
  readonly #localAttempts = new Map<string, { expires: number; result: Promise<void>; token: {valid: boolean} }>();
  get localAdmission(): boolean { return localConfiguration(this.#config); }
  #closed = false;
  constructor(private readonly port: AuthorityPort, config: LoginConfiguration, private readonly clock: () => number = Date.now, private readonly tailnet: NativeTailnetConfiguration | null = null) {
    if (tailnet) requireDirect(tailnet.application === config.application && tailnet.context.frontend === config.application && tailnet.rules.adapter === 'tailscale-whois/1');
    if (localConfiguration(config)) {
      requireDirect(Object.keys(config).length === 3 && /^[A-Za-z0-9][A-Za-z0-9_.:/+-]{0,127}$/.test(config.application)
        && Number.isSafeInteger(config.application_generation) && config.application_generation > 0);
    } else requireDirect(config.application === config.context.frontend);
    this.#config = structuredClone(config);this.tailnet=tailnet?structuredClone(tailnet):null;
  }
  async #call(body: unknown, credential: Credential | null, signal: AbortSignal): Promise<unknown> {
    requireDirect(!this.#closed && !signal.aborted, 'closed');
    const response = object(await this.port.exchange({ schema: 'climax.control-service/1', session: credential, body }, signal));
    if (Object.hasOwn(response, 'error')) throw failure(response.error);
    requireDirect(Object.keys(response).length === 1 && Object.hasOwn(response, 'ok'), 'unavailable'); return response.ok;
  }
  async begin(identity: VerifiedWorkspaceSession, originalAccessToken: string, signal: AbortSignal): Promise<void> {
    requireDirect(!localConfiguration(this.#config), 'denied');
    requireDirect(!this.#sessions.has(identity.session_id), 'scope_changed');
    const status = object(await this.#call({ command: 'status' }, null, signal));
    const result = object(await this.#call({ command: 'exchange', profile: this.#config.profile,
      evidence: { token: originalAccessToken, rules: this.#config.rules }, context: this.#config.context,
      request: { request_id: randomUUID(), expected_revision: status.revision, application: this.#config.application,
        application_session: identity.session_id, session_generation: 1, frontend_expires_ms: identity.expires_at } }, null, signal));
    requireDirect(typeof result.handle === 'string' && /^[0-9a-f]{64}$/.test(result.handle), 'unauthenticated');
    requireDirect(!this.#closed && !signal.aborted, 'closed');
    this.#sessions.set(identity.session_id, { identity: Object.freeze({ ...identity }), credential: Object.freeze({ handle: result.handle,
      application: this.#config.application, application_session: identity.session_id, generation: 1 }) });
  }
  isExecutionSession(identity: VerifiedWorkspaceSession): boolean {
    const stored=this.#sessions.get(identity.session_id);
    return stored?.execution===true && stored.identity.revision===identity.revision && stored.identity.subject===identity.subject
      && stored.identity.expires_at===identity.expires_at && identity.expires_at>this.clock();
  }
  /** Only the trusted Tailnet adapter calls this with original address/node
   * evidence. The Authority independently rechecks WhoIs and its login link. */
  async beginTailnet(identity: VerifiedWorkspaceSession, evidence: Readonly<{address:string;node:string}>, signal:AbortSignal):Promise<void> {
    const config=this.tailnet;requireDirect(config && identity.session_id.startsWith('tailnet-execution:'),'denied');
    for(const [id,attempt] of this.#localAttempts)if(attempt.expires<=this.clock()){this.#localAttempts.delete(id);this.#sessions.delete(id);}
    requireDirect(!this.#sessions.has(identity.session_id)&&!this.#localAttempts.has(identity.session_id),'scope_changed');
    requireDirect(this.#localAttempts.size<128,'unavailable');
    const token={valid:true};
    const pending=(async()=>{
      const status=object(await this.#call({command:'status'},null,signal));
      const result=object(await this.#call({command:'exchange',profile:config.profile,
        evidence:{token:canonical(evidence).toString('utf8'),rules:config.rules},context:config.context,
        request:{request_id:randomUUID(),expected_revision:status.revision,application:config.application,
          application_session:identity.session_id,session_generation:1,frontend_expires_ms:identity.expires_at}},null,signal));
      requireDirect(typeof result.handle==='string' && /^[0-9a-f]{64}$/.test(result.handle)
        && result.principal_id===config.principal_id && result.application_generation===config.application_generation,'unauthenticated');
      requireDirect(!this.#closed && !signal.aborted,'closed');
      requireDirect(token.valid&&this.#localAttempts.get(identity.session_id)?.token===token,'unauthenticated');
      this.#sessions.set(identity.session_id,{identity:Object.freeze({...identity}),execution:true,
        credential:Object.freeze({handle:result.handle,application:config.application,application_session:identity.session_id,generation:1})});
    })();
    // Reuse the existing finite issuance fence. Forget/close cannot resurrect a
    // pending session, and an uncertain exchange is never automatically retried.
    this.#localAttempts.set(identity.session_id,{expires:identity.expires_at,result:pending,token});
    await pending;
  }
  /** Called only after the selected Workspace verifier and admission policy.
   * The native authority independently admits this process; no presentation
   * subject, authority, UID or scope is sent as native authentication. */
  async #ensureLocal(session: WorkspaceSession, signal: AbortSignal): Promise<void> {
    if (!localConfiguration(this.#config) || this.#sessions.has(session.verified.session_id)) return;
    await session.revalidate(signal); requireDirect(session.access() !== null, 'denied');
    const identity = session.verified, config = this.#config;
    for (const [id, attempt] of this.#localAttempts) if (attempt.expires <= this.clock()) {
      this.#localAttempts.delete(id); this.#sessions.delete(id);
    }
    let attempt = this.#localAttempts.get(identity.session_id);
    if (!attempt) {
      requireDirect(this.#localAttempts.size < 128, 'unavailable');
      const token = {valid:true};
      const result = (async () => {
        const status = object(await this.#call({command:'status'}, null, signal));
        const result = object(await this.#call({command:'local_session', application_generation:config.application_generation,
          request:{request_id:randomUUID(),expected_revision:status.revision,application:config.application,
            application_session:identity.session_id,session_generation:1,frontend_expires_ms:identity.expires_at}},null,signal));
        requireDirect(typeof result.handle === 'string' && /^[0-9a-f]{64}$/.test(result.handle), 'unauthenticated');
        requireDirect(!this.#closed && !signal.aborted, 'closed');
        requireDirect(token.valid && this.#localAttempts.get(identity.session_id)?.token === token, 'unauthenticated');
        this.#sessions.set(identity.session_id, {identity:Object.freeze({...identity}),credential:Object.freeze({handle:result.handle,
          application:config.application,application_session:identity.session_id,generation:1})});
      })();
      attempt = {expires:identity.expires_at,result,token}; this.#localAttempts.set(identity.session_id,attempt);
    }
    // A rejected/uncertain issuance stays failed for this presentation session.
    // It is never retried under a new request ID by ordinary protected use.
    requireDirect(attempt.token.valid, 'unauthenticated');
    await attempt.result;
  }
  async prepareLink(identity: VerifiedWorkspaceSession, token: string, signal: AbortSignal): Promise<void> {
    requireDirect(!localConfiguration(this.#config), 'denied');
    const stored = this.#stored(identity);
    const result=object(await this.#call({command:'prepare_link',profile:this.#config.profile,evidence:{token,rules:this.#config.rules},context:this.#config.context},stored.credential,signal));
    requireDirect(typeof result.transaction==='string','unavailable');this.#links.set(identity.session_id,result.transaction);
  }
  async confirmLink(session: WorkspaceSession, input: Record<string,unknown>, signal: AbortSignal): Promise<unknown> {
    const transaction=this.#links.get(session.verified.session_id);requireDirect(transaction,'unauthenticated');
    // Keep the same transaction after success so an exact lost-ack retry reaches
    // the authority's durable result. It grants no authority after logout/restart.
    return this.command(session,{...input,transaction},signal);
  }
  #stored(identity: VerifiedWorkspaceSession): Stored {
    const stored = this.#sessions.get(identity.session_id);
    requireDirect(stored && stored.identity.subject === identity.subject && stored.identity.revision === identity.revision
      && stored.identity.expires_at === identity.expires_at && identity.expires_at > this.clock(), 'unauthenticated'); return stored;
  }
  // Correlations have exactly the lifetime of this authenticated presentation.
  // Forget, logout and close discard the session without affecting host truth.
  bookmarks(identity:VerifiedWorkspaceSession):Map<string,Correlation>{
    return this.#stored(identity).bookmarks??=new Map();
  }
  async command(session: WorkspaceSession, body: unknown, signal: AbortSignal): Promise<unknown> {
    await session.revalidate(signal); requireDirect(session.access() !== null, 'denied');
    await this.#ensureLocal(session, signal);
    const stored = this.#stored(session.verified);
    const result = await this.#call(body, stored.credential, signal);
    await session.revalidate(signal); requireDirect(this.#sessions.get(session.verified.session_id) === stored, 'unauthenticated'); return result;
  }
  async #probe(session:WorkspaceSession,body:unknown,signal:AbortSignal,bounded:boolean):Promise<unknown>{
    if(!bounded)return this.command(session,body,signal);
    // Only a caller with existing finite offline evidence may treat a slow
    // read-only authority probe as unreachable. This never retries an effect.
    const timeout=new AbortController(),timer=setTimeout(()=>timeout.abort(),250);
    try{return await this.command(session,body,AbortSignal.any([signal,timeout.signal]));}
    catch(e){if(timeout.signal.aborted&&!signal.aborted)throw new DirectError('timeout');throw e;}
    finally{clearTimeout(timer);}
  }
  async checkHostSession(session:WorkspaceSession,signal:AbortSignal,readiness=false):Promise<void>{
    await session.revalidate(signal);await this.#ensureLocal(session,signal);this.#stored(session.verified);
    try{await this.#probe(session,{command:'check_session'},signal,[...(this.#offline.get(session.verified.session_id)?.values()??[])].some(v=>readiness||v.expires>this.clock()));}
    catch(e){
      if(e instanceof AuthorityRejection){this.#offline.delete(session.verified.session_id);throw e;}
      requireDirect(e instanceof DirectError&&['unavailable','timeout'].includes(e.code)
        && [...(this.#offline.get(session.verified.session_id)?.values()??[])].some(v=>readiness||v.expires>this.clock()),'unavailable');
    }
  }
  async prepareHost(session:WorkspaceSession,target:unknown,signal:AbortSignal,readiness=false):Promise<{mode:'online'|'bounded_offline';attestation:unknown;authorityReachable:boolean;callerExpired?:boolean}>{
    await session.revalidate(signal);await this.#ensureLocal(session,signal);this.#stored(session.verified);
    const key=canonical(target).toString('hex'),id=session.verified.session_id;
    try {
      const v=object(await this.#probe(session,{command:'prepare_host',target},signal,readiness&&this.#offline.get(id)?.has(key)===true||(this.#offline.get(id)?.get(key)?.expires??0)>this.clock()));
      requireDirect(canonical(v.target).equals(canonical(target)),'scope_changed');
      if(v.mode==='online'){this.#offline.get(id)?.delete(key);return {mode:'online',attestation:null,authorityReachable:true};}
      requireDirect(v.mode==='bounded_offline','unavailable');
      const envelope=object(v.attestation);requireDirect(envelope.kind==='identity-attestation'&&typeof envelope.payload_hex==='string','unavailable');
      const proof=object(parseReadJsonBytes(Buffer.from(envelope.payload_hex,'hex'))),validity=object(proof.validity);
      requireDirect(canonical(proof.target).equals(canonical(target))&&Number.isSafeInteger(validity.expires_ms),'scope_changed');
      const expires=Math.min(validity.expires_ms as number,session.verified.expires_at);requireDirect(expires>this.clock(),'unauthenticated');
      const rows=this.#offline.get(id)??new Map();rows.set(key,{target:structuredClone(target),attestation:structuredClone(v.attestation),expires});this.#offline.set(id,rows);
      return {mode:'bounded_offline',attestation:v.attestation,authorityReachable:true};
    }catch(e){
      if(e instanceof AuthorityRejection){this.#offline.get(id)?.delete(key);throw e;}
      const cached=this.#offline.get(id)?.get(key);
      requireDirect(e instanceof DirectError&&['unavailable','timeout'].includes(e.code)&&cached&&(readiness||cached.expires>this.clock()),'unavailable');
      return {mode:'bounded_offline',attestation:structuredClone(cached.attestation),authorityReachable:false,callerExpired:cached.expires<=this.clock()};
    }
  }
  async revoke(identity: VerifiedWorkspaceSession, signal: AbortSignal): Promise<void> {
    const stored = this.#sessions.get(identity.session_id); this.forget(identity); if (!stored) return;
    try {
      const state = object(await this.#call({ command: 'inspect', view: 'self', principal: null }, stored.credential, signal));
      await this.#call({ command: 'logout', request_id: randomUUID(), expected_revision: state.revision }, stored.credential, signal);
    } catch (e) { if (!(e instanceof DirectError) || e.code !== 'unauthenticated') throw e; }
  }
  forget(identity: VerifiedWorkspaceSession): void { const attempt=this.#localAttempts.get(identity.session_id); if(attempt)attempt.token.valid=false; this.#sessions.delete(identity.session_id); this.#links.delete(identity.session_id); this.#offline.delete(identity.session_id); }
  close(): void { this.#closed = true; this.#sessions.clear(); this.#links.clear(); this.#offline.clear(); this.#localAttempts.clear(); }
}
const VIEWS = new Set(['self','installation','principals','providers','links','access','entitlements','sessions','hosts','application']);
const MUTATIONS = new Set(['create_principal','principal_lifecycle','membership_lifecycle','revoke_login','add_provider','rotate_provider','replace_provider','retire_provider',
  'application_generation','assign_access','revoke_access','create_entitlement','revoke_entitlement','revoke_session','revoke_host','set_mode']);
/** Browser route accepts only typed management intent. Native authentication,
 * bootstrap/recovery, provider evidence, paths and session handles are excluded. */
export class NativeManagement {
  constructor(readonly bridge: NativeApplicationBridge) {}
  async check(session: WorkspaceSession, signal: AbortSignal): Promise<void> {
    await this.bridge.command(session,{command:'check_session'},signal);
  }
  async handle(input: unknown, session: WorkspaceSession, signal: AbortSignal): Promise<{ body: string }> {
    const v = object(input);
    if (v.command === 'confirm_own_link') {
      requireDirect(Object.keys(v).length===4 && typeof v.request_id==='string' && Number.isSafeInteger(v.expected_revision) && (v.replace===null || typeof v.replace==='string'));
      return {body:JSON.stringify(await this.bridge.confirmLink(session,v,signal))};
    }
    if (v.command === 'inspect') {
      requireDirect((Object.keys(v).length === 3 || (Object.keys(v).length === 4 && (v.after === null || typeof v.after === 'string'))) && VIEWS.has(String(v.view)) && (v.principal === null || typeof v.principal === 'string'));
    } else {
      requireDirect(v.command === 'manage' && Object.keys(v).length === 4 && typeof v.request_id === 'string'
        && Number.isSafeInteger(v.expected_revision));
      const m = object(v.mutation); requireDirect(MUTATIONS.has(String(m.operation)));
      requireDirect(!['actor','verified','workspaceUserId','handle','token','evidence'].some(k => Object.hasOwn(m,k)));
    }
    const result = await this.bridge.command(session, input, signal);
    // All service views are deliberately bounded management projections. Provider
    // records contain only public trust material; session view omits handles.
    return { body: JSON.stringify(result) };
  }
}

/** Selected host routes are configured once by the backend. The request chooses
 * only a permitted registry ID; it cannot choose another transport or identity. */
export interface NativeHostBinding {
  readonly projectId: string;
  readonly hostGeneration: string;
  readonly broker: Readonly<{ref:string;generation:string}>;
  readonly workspace: Readonly<{ref:string;generation:string}> | null;
  readonly client: import('../../../ingress/src/native.js').NativeOnlineInterface;
  readonly executionProfile?: Readonly<{ref:string;generation:string}>;
}
type CarrierRoute='tailscale'|'cloudflare'|null;
type Route={project_id:string;host_ref:string;host_generation:string};
interface Correlation {
  host:NativeHostBinding;
  subject:unknown;
  selector:{scope:unknown;namespace:string;key:string};
  slot:string;
  identityDigest:string;
  fingerprint:string;
  owner?:unknown;
}

// Mirrors contracts::migration::slot. The native subject's schema is NOT in
// the v2 slot digest. Keep only the public selector and commitments in memory.
function correlation(signed:Record<string,unknown>,host:NativeHostBinding):Correlation {
  const identity=object(signed.target_identity),retry=object(signed.retry);
  nativeShape(retry,'retry_identity',{$id:'urn:climax:contracts:2'});
  const subject=object(retry.principal),{authority_id,principal_id}=subject;
  requireDirect(equal(subject,identity.principal)&&retry.namespace==='configured-command'
    &&typeof retry.key==='string'&&signed.schema==='climax.public-request/2','invalid');
  const selector={scope:retry.scope,namespace:retry.namespace,key:retry.key};
  const slot=createHash('sha256').update('Climax\0retry-slot\0v2\0')
    .update(canonical({...selector,principal:{authority_id,principal_id}})).digest('hex');
  return {host,subject,selector,slot,identityDigest:sha(canonical(identity)),fingerprint:nativeDigest('request',signed)};
}
function pinOwner(ref:Correlation,value:unknown) {
  const owner=nativeOwner(value);
  requireDirect(owner.runtime==='climax-target'&&owner.broker_ref===ref.host.broker.ref
    &&owner.broker_generation===ref.host.broker.generation
    &&(!ref.owner||equal(ref.owner,owner)),'scope_changed');
  ref.owner=structuredClone(owner);
}
function fixedHosts(hosts:ReadonlyMap<string,NativeHostBinding>):ReadonlyMap<string,NativeHostBinding> {
  return new Map([...hosts].map(([id,b])=>[id,Object.freeze({...b,broker:Object.freeze({...b.broker}),
    workspace:b.workspace===null?null:Object.freeze({...b.workspace}),
    ...(b.executionProfile?{executionProfile:Object.freeze({...b.executionProfile})}:{})})] as const));
}

export class NativeRequests {
  // Protected session bookmarks only, never commands, output or credentials.
  // Loss of the session does not authorize replay, even if no entry is visible.
  readonly #executionHosts:ReadonlyMap<string,NativeHostBinding>;
  readonly #hosts:ReadonlyMap<string,NativeHostBinding>;
  constructor(readonly bridge: NativeApplicationBridge, hosts: ReadonlyMap<string, NativeHostBinding>, executionHosts: ReadonlyMap<string,NativeHostBinding> = new Map()) {
    this.#hosts=fixedHosts(hosts);this.#executionHosts=fixedHosts(executionHosts);
  }
  #routes(session:WorkspaceSession):ReadonlyMap<string,NativeHostBinding>{return this.bridge.isExecutionSession?.(session.verified)?this.#executionHosts:this.#hosts;}
  #host(target: {project_id:string;host_ref:string;host_generation:string}, session: WorkspaceSession): NativeHostBinding {
    const host=this.#routes(session).get(target.host_ref);
    requireDirect(host && session.projects.includes(host.projectId) && session.targets.includes(target.host_ref)
      && host.projectId===target.project_id && host.hostGeneration===target.host_generation,'denied');return host;
  }
  #target(hostRef:string, host:NativeHostBinding) {
    return {host_ref:hostRef,host_generation:host.hostGeneration,broker_ref:host.broker.ref,broker_generation:host.broker.generation};
  }
  async capabilities(target: {project_id:string;host_ref:string;host_generation:string}, session:WorkspaceSession, signal:AbortSignal):Promise<unknown> {
    const host=this.#host(target,session),selected=this.#target(target.host_ref,host);
    const resource=host.workspace===null?{kind:'host',host_ref:target.host_ref,host_generation:host.hostGeneration,include_descendants:false}:
      {kind:'workspace',host_ref:target.host_ref,host_generation:host.hostGeneration,workspace_ref:host.workspace.ref,workspace_generation:host.workspace.generation};
    if(host.client.supportsBoundedOffline){
      const prepared=await this.bridge.prepareHost(session,selected,signal,true);
      if(prepared.mode==='bounded_offline'){
        try{return await host.client.bounded('capabilities',resource,prepared.attestation,signal);}
        catch(e){
          if(!(e instanceof NativeRouteUnavailable))throw e;
          // Route failure proves no current grant or host state. Preserve unknowns
          // instead of reusing a previously green capability snapshot.
          return {read:false,execute:false,control:'requires_operation',revision:null,reason:'route_unreachable',
            selected_mode:'bounded_offline',authority_reachable:prepared.authorityReachable,route_reachable:false,
            caller_evidence_valid:prepared.callerExpired?false:null,caller_expires_ms:null,
            lease_valid:null,lease_expires_ms:null,host_application_state:'unknown',
            entitlement_within_host_ceiling:null,restart_renewal_required:null};
        }
      }
    }
    return this.bridge.command(session,{command:'capabilities',target:selected,resource},signal);
  }
  async inventory(target: {project_id:string;host_ref:string;host_generation:string}, session:WorkspaceSession, signal:AbortSignal):Promise<unknown> {
    const host=this.#host(target,session),selected=this.#target(target.host_ref,host);
    if(host.client.supportsBoundedOffline){
      const prepared=await this.bridge.prepareHost(session,selected,signal);
      if(prepared.mode==='bounded_offline')return host.client.bounded('inventory',{schema:'climax.host-action-request/1',request_id:randomUUID(),action:'inventory.read',target:selected,
        resource:{kind:'host',host_ref:target.host_ref,host_generation:host.hostGeneration,include_descendants:false},change:null},prepared.attestation,signal);
    }
    return host.client.inventory({schema:'climax.host-action-request/1',request_id:randomUUID(),action:'inventory.read',target:selected,
      resource:{kind:'host',host_ref:target.host_ref,host_generation:host.hostGeneration,include_descendants:false},change:null},
      {command:(body,s)=>this.bridge.command(session,body,s)},signal);
  }
  #key(session:WorkspaceSession,carrier:CarrierRoute,request_id:string) {
    return sha(canonical([session.scope??null,carrier,request_id]));
  }
  #reserve(session:WorkspaceSession,key:string,ref:Correlation) {
    requireDirect(session.access()?.write===true,'denied');
    const refs=this.bridge.bookmarks(session.verified);
    requireDirect(!refs.has(key),'scope_changed');
    requireDirect(refs.size<256,'busy');
    refs.set(key,ref);
  }
  async recover(target:Route,request_id:string,carrier:CarrierRoute,session:WorkspaceSession,signal:AbortSignal) {
    const host=this.#host(target,session);
    const key=this.#key(session,carrier,request_id);
    const ref=this.bridge.bookmarks(session.verified).get(key);
    requireDirect(ref&&ref.host===host,'unavailable');
    await session.revalidate(signal);
    requireDirect(session.access()?.read===true,'denied');
    const query={schema:'climax.retry-owner-query/1',request_id:randomUUID(),
      target:this.#target(target.host_ref,host),selector:ref.selector,expected_subject:ref.subject};
    // This signs a fresh read and verifies current original-owner status. The
    // offline route cannot substitute a cached status for the signed lookup.
    const result=await host.client.retryOwner(query,{command:(body,s)=>this.bridge.command(session,body,s)},signal,true);
    requireDirect(result.state==='existing','unavailable');
    const t0=object(object(object(result.status).inspection).t0);
    requireDirect(result.original_request_fingerprint===ref.fingerprint
      &&t0.request_fingerprint===ref.fingerprint&&t0.retry_slot===ref.slot
      &&sha(canonical(t0.identity))===ref.identityDigest&&equal(t0.owner,result.owner),'scope_changed');
    pinOwner(ref,result.owner);
    await session.revalidate(signal);
    requireDirect(session.access()?.read===true,'denied');
    return {target,request_id,owner:ref.owner};
  }
  async handle(input: unknown, session: WorkspaceSession, signal: AbortSignal, beforeDispatch: () => void,carrier:CarrierRoute=null): Promise<{body:string}> {
    try { return await this.#handle(input,session,signal,beforeDispatch,carrier); }
    catch (error) {
      if(error instanceof IngressError&&['denied','unauthenticated','scope_changed'].includes(error.code))
        throw new DirectError(error.code as 'denied'|'unauthenticated'|'scope_changed');
      throw error;
    }
  }
  async #handle(input: unknown, session: WorkspaceSession, signal: AbortSignal, beforeDispatch: () => void,carrier:CarrierRoute) {
    const v=object(structuredClone(input));
    requireDirect(Object.keys(v).length===3 && typeof v.host_ref==='string' && session.targets.includes(v.host_ref)
      && ['submit','cancel','status','collect'].includes(String(v.action)), 'denied');
    const host=this.#routes(session).get(v.host_ref);requireDirect(host&&session.projects.includes(host.projectId),'denied');
    if(v.action==='submit'||v.action==='cancel')requireDirect(session.write,'denied');
    let ref:Correlation|undefined;
    const authority={command:async(body:unknown,s:AbortSignal)=>{
      const result=await this.bridge.command(session,body,s);
      if(object(body).command==='authorize_execution'){
        const signed=object(object(result).request);
        // Bind the bookmark to the submitted bytes even on a pre-W4 port.
        // Only the authority supplies these four identity fields and subject.
        const {principal,...retry}=object(signed.retry);
        const {principal:actor,principal_generation,membership_revision,authority_generation,...identity}=object(signed.target_identity);
        requireDirect(equal({...signed,retry,target_identity:identity},object(v.request).request),'scope_changed');
        ref=correlation(structuredClone(signed),host);
      }
      if(object(body).command==='authorize_operation'){
        const context=object(object(result).context),target=object(context.target);
        requireDirect(target.host_ref===v.host_ref&&target.host_generation===host.hostGeneration&&target.broker_ref===host.broker.ref&&target.broker_generation===host.broker.generation,'scope_changed');
        if(host.workspace===null)requireDirect(context.workspace===null,'scope_changed');
        else {const workspace=object(context.workspace);requireDirect(workspace.kind==='workspace'&&workspace.host_ref===v.host_ref&&workspace.host_generation===host.hostGeneration&&workspace.workspace_ref===host.workspace.ref&&workspace.workspace_generation===host.workspace.generation,'scope_changed');}
      }
      return result;
    }};
    const prepared=host.client.supportsBoundedOffline?await this.bridge.prepareHost(session,this.#target(v.host_ref,host),signal):null;
    let result:unknown;
    if(v.action==='submit'){
      const envelope=object(v.request);
      requireDirect(Object.keys(envelope).length===2&&typeof envelope.request_id==='string'&&/^[A-Za-z0-9][A-Za-z0-9_.:/+-]{0,127}$/.test(envelope.request_id));
      const request=object(envelope.request),target=object(request.target_identity);
      requireDirect(target.host_ref===v.host_ref&&target.host_generation===host.hostGeneration&&object(target.broker).ref===host.broker.ref&&object(target.broker).generation===host.broker.generation,'scope_changed');
      if(host.executionProfile){const profile=object(target.profile);requireDirect(profile.ref===host.executionProfile.ref&&profile.generation===host.executionProfile.generation,'scope_changed');}
      if(host.workspace===null)requireDirect(target.workspace===null,'scope_changed');
      else {const workspace=object(target.workspace);requireDirect(workspace.ref===host.workspace.ref&&workspace.generation===host.workspace.generation,'scope_changed');}
      const key=this.#key(session,carrier,envelope.request_id);
      const reserve=()=>{
        requireDirect(ref,'unavailable');
        signal.throwIfAborted();
        this.#reserve(session,key,ref);
        try { beforeDispatch(); }
        catch(error) {
          // No broker call has begun if the HTTP dispatch gate refused.
          this.bridge.bookmarks(session.verified).delete(key);
          throw error;
        }
      };
      try {
        if(prepared?.mode==='bounded_offline'){
          // Mirror the actor insertion by the offline owner for correlation
          // only. The broker still authenticates the original attestation.
          const proof=object(parseReadJsonBytes(Buffer.from(String(object(prepared.attestation).payload_hex),'hex')));
          const actor=object(proof.actor);
          requireDirect(equal(proof.target,this.#target(v.host_ref,host)),'scope_changed');
          ref=correlation({...request,retry:{...object(request.retry),principal:actor.subject},
            target_identity:{...target,principal:actor.subject,principal_generation:actor.principal_generation,
              membership_revision:actor.membership_revision,authority_generation:object(proof.policy).authority_generation}},host);
          const ack=object(await host.client.bounded('submit',request,prepared.attestation,signal,reserve));
          result={schema:'climax.acknowledgement/1',action:'submit',request_id:envelope.request_id,owner:ack.owner,authoritative:false};
        }else{
          result=await host.client.submit(v.request,authority,signal,reserve);
        }
        requireDirect(ref,'unavailable');
        pinOwner(ref,object(result).owner);
      } catch(error) {
        // A protected recovery hint narrows the lookup, never establishes T0.
        const hint=(error as {recovery?:{owner?:unknown}}|null)?.recovery;
        if(ref&&hint?.owner)pinOwner(ref,hint.owner);
        throw error;
      }
    }else{
      const request=object(v.request);requireDirect(request.action===v.action);
      const owner=object(request.owner);requireDirect(owner.broker_ref===host.broker.ref&&owner.broker_generation===host.broker.generation,'scope_changed');
      if(prepared?.mode==='bounded_offline'){
        // Host independently checks the original operation and caller. The
        // workspace restriction travels as a narrowing route constraint.
        result=await host.client.bounded('control',{...request,route_workspace:host.workspace},prepared.attestation,signal,beforeDispatch);
        if(v.action==='cancel')result={schema:'climax.acknowledgement/1',action:'cancel',request_id:request.request_id,owner:request.owner,authoritative:false};
      }else{result=await host.client.control(v.request,authority,signal,beforeDispatch);}
    }
    return {body:JSON.stringify(result)};
  }
}
