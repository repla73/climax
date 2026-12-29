import {parseNativeBackendCall,bindNativeBackendCall,backendRequestId,nativeBackendError,parseNativeBackendReply} from './native-backend-contract.js';
import {prepareNativeSubmit} from './native-preparation.js';
import {parseNativeInspectionObservation} from './native-settlement.js';
/** Named, provider-verified ingress over the existing native online contract.
 * The native authority verifies original JWT/WhoIs evidence, selects the bound
 * principal, and checks current grants. No verified-provider failure can fall
 * back to owner_session/local_session or a different route. */
import {AsyncLocalStorage} from 'node:async_hooks';
import {randomUUID, createHash} from 'node:crypto';
import {PreparationTimings,type PreparationStage} from './submit-timing.js';
import {canonical, equal, need, sha} from './bytes.js';
import {NativeOnlineInterface, inventorySelection, retryDiagnosticStages, publicNativeInventory, type NativeBrokerPort} from './native.js';
import {UnixAuthorityPort, PackagedNativeBrokerPort, type AuthorityPort, protectedNativeResponseCode, protectedEndpointRejection} from './native-ports.js';
import {checkNativeRequest, nativeOwner} from '../../carriers/src/native.mjs';
import {snapshot} from '../../carriers/src/core.mjs';
import {connectionSelection} from '../../carriers/src/connections.mjs';
import {checkNativeV2Request,parseNativeObservation} from '../../carriers/src/native-v2.mjs';
const record=(value:unknown):Record<string,any>=>{need(value!==null&&typeof value==='object'&&!Array.isArray(value),'invalid_request');return value as Record<string,any>;};
interface SubmitTrace {
  correlation:string;stage:string;started:number;signal:AbortSignal;
  diagnostic?:Record<string,unknown>; preparation?:PreparationTimings;
}
const submitTrace=new AsyncLocalStorage<SubmitTrace>();
function reached(stage:string){
  const trace=submitTrace.getStore();
  if(trace)trace.stage=stage;
}
function preparing(stage:PreparationStage) {
  const trace=submitTrace.getStore();
  if(trace?.preparation){trace.stage=stage;trace.preparation.enter(stage);}
}
function recoveryFailed(error:unknown){
  const stage=(error as {retryStage?:typeof retryDiagnosticStages[number]})?.retryStage;
  if(stage&&retryDiagnosticStages.includes(stage))reached(stage);
  failed(error);
}
function failed(error:unknown){
  const trace=submitTrace.getStore();
  if(!trace||trace.diagnostic)return;
  const e=(error??{}) as {code?:string;nativeCode?:string;diagnosticResponseCode?:string;
    requestDispatched?:boolean;socketFailure?:string;endpointRejection?:unknown;
    nativeRejection?:boolean;diagnosticEligible?:boolean;diagnosticFailureKind?:string;submitHop?:string;recovery?:unknown};
  const hop=e.submitHop==='authorize_execution'||e.submitHop==='broker_submit'?e.submitHop:trace.stage;
  const capacity=hop==='broker_submit'&&e.nativeCode==='capacity_refused'&&e.diagnosticEligible===true
    &&e.diagnosticFailureKind==='native_rejection'&&!e.recovery;
  const code=capacity?'capacity_refused':protectedNativeResponseCode(e.diagnosticResponseCode)
    ??protectedNativeResponseCode(e.nativeCode)??protectedNativeResponseCode(e.code)
    ??(e.requestDispatched===true?'delivery_unconfirmed':'unavailable');
  const socketCause=['signal_aborted','socket_idle_timeout','socket_error','socket_eof','invalid_response']
    .includes(e.socketFailure??'')?e.socketFailure:null;
  const endpoint=protectedEndpointRejection(e.endpointRejection);
  const disposition=capacity?'capacity_refused_before_claim'
    :e.nativeRejection===true||e.diagnosticFailureKind==='native_rejection'?'native_rejection'
    :e.diagnosticFailureKind==='response_validation'?'invalid_reply'
    :e.requestDispatched===true?'unconfirmed_transport'
    :e.requestDispatched===false?'ipc_not_sent':'unconfirmed';
  trace.diagnostic={stage:hop,code,provider_submit_result:disposition,...(['authorize_execution','broker_submit'].includes(hop)?{
    submit_context:{schema:'climax.submit-diagnostic/1',hop,
      elapsed_ms:Math.min(120000,Math.max(0,Math.round(performance.now()-trace.started))),
      signal_aborted:trace.signal.aborted,request_dispatched:typeof e.requestDispatched==='boolean'?e.requestDispatched:null,
      socket_cause:socketCause,...(endpoint?{endpoint_rejection:endpoint}:{})}}:{})};
}

// The private carrier generates the correlation. Request identifiers are only
// indexed by digest and never select a session, principal, route or retry.
export async function withProviderTrace(correlation:unknown,input:any,signal:AbortSignal,
  invoke:()=>Promise<unknown>,budget=120000):Promise<{ok:unknown;diagnostic?:unknown}>{
  if(typeof correlation!=='string'||!/^[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}$/.test(correlation))
    return {ok:await invoke()};
  if(input?.schema==='climax.native-backend-call/1'&&input.call?.action==='prepare_submit'){
    const started=performance.now(),preparation=new PreparationTimings(started,budget);
    const trace:SubmitTrace={correlation,stage:'configuration',started,signal,preparation};
    const diagnostic=()=>({stage:trace.diagnostic?.stage??trace.stage,
      code:trace.diagnostic?.code??'request_succeeded',preparation:preparation.snapshot()});
    return submitTrace.run(trace,async()=>{
      try{const ok=await invoke();return {ok,diagnostic:diagnostic()};}
      catch(error){
        failed(error);
        if(error instanceof Error)try{Object.assign(error,{providerDiagnostic:diagnostic()});}catch{}
        throw error;
      }
    });
  }
  if(input?.schema==='climax.native-backend-call/1'&&input.call?.action==='recover'){
    const trace:SubmitTrace={correlation,stage:'provider_session',started:performance.now(),signal};
    return submitTrace.run(trace,async()=>{
      try {
        const ok=await invoke();
        return trace.diagnostic?{ok,diagnostic:{stage:trace.diagnostic.stage,code:trace.diagnostic.code}}:{ok};
      }catch(error){
        failed(error);
        if(error instanceof Error)Object.assign(error,{providerDiagnostic:{stage:trace.diagnostic?.stage,code:trace.diagnostic?.code}});
        throw error;
      }
    });
  }
  const request=input?.schema==='climax.native-backend-call/1'&&input.call?.action==='dispatch'
    ?input.call.request:input?.request;
  const id=request?.request?.request_id;
  if(request?.action!=='submit'||typeof id!=='string'||id.length>256)
    return submitTrace.run({correlation,stage:'configuration',started:performance.now(),signal},async()=>({ok:await invoke()}));
  const trace:SubmitTrace={correlation,stage:'configuration',started:performance.now(),signal};
  const digest=createHash('sha256').update(id).digest('hex');
  return submitTrace.run(trace,async()=>{
    try{
      const ok=await invoke();
      return {ok,diagnostic:{...(trace.diagnostic??{stage:trace.stage,code:'request_succeeded',provider_submit_result:'acknowledged'}),submit_request_sha256:digest}};
    }catch(error){
      failed(error);
      if(error instanceof Error)try{Object.assign(error,{providerDiagnostic:{...trace.diagnostic,submit_request_sha256:digest}});}catch{}
      throw error;
    }
  });
}
interface Session {credential:unknown;expires:number;principal:string;policies:Map<string,Record<string,any>>}
interface Issuance {evidenceDigest:string;pending:Promise<Session>;expires:number;requestId:string;confirmed:boolean;
  receipt?:{expected:number;committed:number}}
export interface ProviderDependencies {
  authority?:AuthorityPort;
  broker?:(host:string,settings:Record<string,any>)=>NativeBrokerPort;
  now?:()=>number;
  refreshHost?:(target:unknown,signal:AbortSignal)=>Promise<void>;
}
export function providerNative(projection:unknown, dependencies:ProviderDependencies={}) {
  const p=record(snapshot(projection)),config=record(p.settings),instance=record(p.instance);
  need(p.schema==='climax.connection-projection/3'&&config.schema==='climax.connection-settings/3','configuration');
  const c=record(config.connection),auth=record(config.authentication),native=record(config.native);
  need(['cloudflare_tunnel','tailscale'].includes(c.provider)&&instance.generation===c.generation,'configuration');
  need(!['client','client_sha256','tunnel_client','tunnel_client_sha256'].some(key=>Object.hasOwn(config.boundary,key)),'configuration');
  const commitment=structuredClone(config);delete commitment.boundary.context_digest;
  need(sha(canonical({schema:'climax.provider-connection-context/2',settings:commitment}))===config.boundary.context_digest,'configuration');
  const timeout=native.request_timeout_ms;
  need(Number.isSafeInteger(timeout)&&timeout>=1000&&timeout<=120000,'configuration');
  const projectionDigest=sha(canonical(p));
  const correlation=randomUUID();
  let closed=false,admitted=false;
  const authority=dependencies.authority??new UnixAuthorityPort(native.socket,native.uid,()=>submitTrace.getStore()?.correlation??correlation,timeout);
  const clock=dependencies.now??Date.now;
  const sessions=new Map<string,Issuance>();
  const routes=new Map(Object.entries(record(instance.routes)).map(([id,row])=>{
    const route=record(row),target=record(route.target),b=record(config.brokers[target.host_ref]);
    need(['climax.native/1','climax.native/2'].includes(route.protocol)&&b.project_id===route.project_id&&b.host_generation===target.host_generation
      &&b.owner.broker_ref===target.broker_ref&&b.owner.broker_generation===target.broker_generation,'configuration');
    const transport=new UnixAuthorityPort(b.socket,b.uid,()=>submitTrace.getStore()?.correlation??correlation,timeout);
    return [id,{route,transport,client:new NativeOnlineInterface(dependencies.broker?.(target.host_ref,b)??new PackagedNativeBrokerPort(transport,b.owner),clock)}];
  }));
  async function call(body:unknown,session:unknown,signal:AbortSignal,
    schema:'climax.control-service/1'|'climax.configuration-preparation/1'='climax.control-service/1'):Promise<Record<string,any>> {
    need(!closed,'closed');signal.throwIfAborted();
    submitTrace.getStore()?.preparation?.exchange();
    const reply=record(await authority.exchange({schema,session,body},signal));
    signal.throwIfAborted();
    if(Object.hasOwn(reply,'error')&&(typeof reply.error!=='string'||Object.keys(reply).length!==1))
      throw Object.assign(Error('invalid_response'),{code:'invalid_response',diagnosticFailureKind:'response_validation'});
    if(typeof reply.error==='string')throw Object.assign(Error('native_rejection'),{code:reply.error,nativeRejection:true});
    need(Object.keys(reply).length===1&&Object.hasOwn(reply,'ok'),'invalid_response');return record(reply.ok);
  }
  async function runtime(adoption?:{revision:number;settings_digest:string;error:string|null},signal=AbortSignal.timeout(timeout)) {
    const result=await call(adoption?{command:'configuration_adopted',application_generation:native.application_generation,
      desired_revision:adoption.revision,settings_digest:adoption.settings_digest,error:adoption.error}
      :{command:'configuration_runtime',application_generation:native.application_generation},null,signal);
    // Only an exact currently enabled projection admits this process. Revision
    // movement fences first; the supervisor owns reconfiguration, never replay.
    updateAdmission(result);
    return result;
  }
  function updateAdmission(result:Record<string,any>) {
    admitted=result.enabled===true&&result.applied===true&&result.error===null
      &&equal(result.projection,p)&&result.settings_digest===projectionDigest;
  }
  async function preparationRevision(signal:AbortSignal):Promise<number|undefined> {
    try {
      const result=await call({command:'configuration_runtime',application_generation:native.application_generation},
        null,signal,'climax.configuration-preparation/1');
      need(Number.isSafeInteger(result.preparation_revision)&&result.preparation_revision>=0,'invalid_response');
      updateAdmission(result);
      return result.preparation_revision;
    } catch(error) {
      // A predecessor rejects the read's schema before issuing a session.
      // Never infer version support from a socket error or a missing field.
      const e=error as {nativeRejection?:boolean;code?:string};
      if(e?.nativeRejection!==true||e.code!=='unsupported_version')throw error;
      await runtime(undefined,signal);
      return undefined;
    }
  }
  async function observe(if_observation:unknown,signal=AbortSignal.timeout(timeout)) {
    need(if_observation===null||(typeof if_observation==='string'&&/^[0-9a-f]{64}$/.test(if_observation)),'invalid_request');
    try {
      const result=await call({command:'configuration_observe',application_generation:native.application_generation,
        if_observation},null,signal);
      need(typeof result.observation==='string'&&/^[0-9a-f]{64}$/.test(result.observation)
        &&typeof result.unchanged==='boolean','invalid_response');
      if(result.unchanged) {
        need(Object.keys(result).length===2&&if_observation!==null&&result.observation===if_observation,'invalid_response');
        // This reports the same diagnostic facts; it cannot restore admission.
      } else {
        need(Object.keys(result).length===3&&Object.hasOwn(result,'configuration'),'invalid_response');
        updateAdmission(record(result.configuration));
      }
      return result;
    } catch(error) {admitted=false;throw error;}
  }
  async function session(evidence:unknown,signal:AbortSignal,reviewUntil?:number,preparationRevision?:number) {
    const e=record(snapshot(evidence,262144));
    need(Object.keys(e).length===2&&typeof e.token==='string'&&e.token.length<=65536&&equal(e.rules,auth.rules),'unauthenticated');
    const now=clock(),key=createHash('sha256').update(canonical(e)).digest('hex');
    // A service-token request can carry a different signed JWT on every hop.
    // This key selects a session to check. Only Authority can admit the new proof.
    const singleService=c.provider==='cloudflare_tunnel'&&auth.rules.adapter==='cloudflare-access-service/1'
      &&Array.isArray(auth.subjects)&&auth.subjects.length===1;
    for(const [id,row]of sessions)if(row.expires<=now)sessions.delete(id);
    // This map belongs to one immutable application, projection, audience
    // and route set. Only a confirmed short session can be replaced early,
    // before freezing. Never replace an in-flight or ambiguous issuance.
    let pending=sessions.get(key);
    let fresh=false;
    if(pending?.confirmed&&reviewUntil!==undefined&&reviewUntil>pending.expires
      &&reviewUntil<=now+native.session_ms){sessions.delete(key);pending=undefined;}
    // Keep failed or ambiguous issuances scoped to their exact evidence.
    // A different token can only use an already authenticated session.
    if(singleService&&!pending){
      for(const candidate of sessions.values()){
        if(candidate.confirmed&&(reviewUntil===undefined||candidate.expires>=reviewUntil))pending=candidate;
      }
    }
    if(!pending) {
      need(sessions.size<128,'backpressure');
      const row:Issuance={evidenceDigest:key,expires:now+native.session_ms,requestId:randomUUID(),confirmed:false,pending:Promise.resolve(null as unknown as Session)};
      let issuing=false;
      const timings=submitTrace.getStore()?.preparation;
      row.pending=(async()=>{
        preparing('provider_status');
        const status=preparationRevision===undefined?await call({command:'status'},null,signal)
          :{revision:preparationRevision},applicationSession=randomUUID();
        signal.throwIfAborted();need(!closed&&admitted,'config_apply_pending');
        preparing('provider_issuance');issuing=true;
        if(timings)timings.issuance='possible';
        const issued=await call({command:'verified_provider_owner_session',application_generation:native.application_generation,
          connection:{schema:'climax.owner-connection/4',app_id:native.application,boundary_ref:config.boundary.boundary_ref,
            context_digest:config.boundary.context_digest,provider:c.provider,connection_id:c.instance,generation:c.generation},
          evidence:e,context:auth.context,request:{request_id:row.requestId,expected_revision:status.revision,
            application:native.application,application_session:applicationSession,session_generation:1,
            frontend_expires_ms:row.expires}},null,signal);
        need(issued.principal_id===auth.owner_principal&&issued.application_generation===native.application_generation
          &&typeof issued.handle==='string'&&/^[0-9a-f]{64}$/.test(issued.handle)
          &&Number.isSafeInteger(issued.expires_ms)&&issued.expires_ms>clock()&&issued.expires_ms<=row.expires,'unauthenticated');
        if(preparationRevision!==undefined){
          const receipt=record(issued.result);
          need(receipt.request_id===row.requestId&&receipt.expected_revision===preparationRevision
            &&Number.isSafeInteger(receipt.committed_revision)&&receipt.committed_revision===preparationRevision+1,'invalid_response');
          row.receipt={expected:receipt.expected_revision,committed:receipt.committed_revision};
          fresh=true;
        }
        // Preserve the exact issued session tuple; neither carrier label nor
        // browser identity participates in principal or retry derivation.
        row.expires=issued.expires_ms;row.confirmed=true;
        if(timings)timings.issuance='confirmed';
        return {credential:{handle:issued.handle,application:native.application,
          application_session:applicationSession,generation:1},expires:issued.expires_ms,principal:issued.principal_id,policies:new Map()};
      })().catch(error=>{
        const rejected=error?.nativeRejection===true&&['authentication','permission_denied','expired','not_admitted',
          'revision_conflict','stale_generation','maintenance','backpressure','config_connection_denied','config_apply_pending'].includes(error.code);
        if(sessions.get(key)===row){
          if(!issuing||error?.requestDispatched===false){
            sessions.delete(key);if(timings)timings.issuance='none';
          }else if(rejected){
            if(timings)timings.issuance='refused';
            // Negative cache bounds repeated denied logins independently of
            // possible sends, which retain the original full lifetime.
            row.expires=Math.min(row.expires,clock()+1000);
          }
        }
        throw error;
      });
      // An uncertain issuance remains poisoned through its finite requested
      // lifetime. This never creates a fresh mutation after a lost response.
      sessions.set(key,row);pending=row;
    }
    // A waiting control owns its deadline even when the issuer is stalled.
    signal.throwIfAborted();
    const value=await new Promise<Session>((resolve,reject)=>{
      const abort=()=>reject(signal.reason);
      signal.addEventListener('abort',abort,{once:true});
      pending!.pending.then(resolve,reject).finally(()=>signal.removeEventListener('abort',abort));
    });
    signal.throwIfAborted();
    need(value.expires>clock(),'expired');preparing('provider_session');
    if(pending.evidenceDigest!==key){
      need(singleService&&pending.confirmed,'unauthenticated');
      const checked=await call({command:'check_service_assertion',evidence:e,context:auth.context},value.credential,signal);
      need(checked.expires_ms===value.expires&&value.expires>clock()&&Number.isSafeInteger(checked.revision)
        &&checked.revision>=0,'unauthenticated');
      if(preparationRevision!==undefined)need(checked.revision===preparationRevision
        ||(pending.receipt?.expected===preparationRevision&&pending.receipt.committed===checked.revision),'stale_policy');
      return {...value,revision:checked.revision,fresh:false};
    }
    // For preparation only, the inventory authorization checks this exact
    // session and projection in the same Authority call. Never carry these
    // compare values into execution, recovery or an unrelated request.
    if(preparationRevision!==undefined){
      // A coalesced waiter may have observed the exact pre-issuance revision.
      // Only the matching durable issuance can account for its advancement.
      const receipt=pending.receipt;
      const revision=receipt?.expected===preparationRevision?receipt.committed:preparationRevision;
      return {...value,revision,fresh};
    }
    const check=await call({command:'check_session'},value.credential,signal);
    return {...value,revision:check.revision,fresh:false};
  }
  async function admission(input:unknown,evidence:unknown,signal:AbortSignal,validate:(value:Record<string,any>,selectedRoute:any)=>void) {
      need(admitted&&!closed,'config_apply_pending');
      const value=record(snapshot(input,262144));
      const selected=connectionSelection(value.connection);
      need(selected.id===c.instance&&selected.generation===c.generation,'scope_changed');
      const selectedRoute=routes.get(selected.route);need(selectedRoute,'scope_changed');
      const {route,client}=selectedRoute,t=route.target;
      need(equal(value.target,{project_id:route.project_id,host_ref:t.host_ref,host_generation:t.host_generation}),'scope_changed');
      validate(value,selectedRoute);
      // Refresh the authoritative desired/applied state before authentication or
      // dispatch. Restrictive config and removal stop starts immediately.
      const preparingCall=value.call?.action==='prepare_submit';
      const revision=preparingCall?await preparationRevision(signal):undefined;
      if(!preparingCall)await runtime(undefined,signal);
      need(admitted,'config_apply_pending');
      reached('provider_session');
      const combined=revision!==undefined;
      const authenticated=await session(evidence,signal,preparingCall&&value.call.use_absolute_deadline?value.call.deadline_ms:undefined,
        revision);
      let inventoryProof:Record<string,any>|undefined;
      let selectedProfile:Record<string,any>|undefined;
      const port={beforeInventory:()=>{
        preparing('inventory_broker');submitTrace.getStore()?.preparation?.exchange();
      },command:async(body:unknown,s:AbortSignal)=>{
        if(record(body).command==='authorize_execution')reached('authorize_execution');
        if(record(body).command==='authorize_inventory')preparing('inventory_authority');
        if(record(body).command==='authorize_retry_query')preparing('retry_query_authority');
        need(authenticated.expires>clock()&&admitted&&!closed,'expired');
        const joined=combined&&record(body).command==='authorize_inventory';
        const result=await call(joined?{...record(body),preparation_revision:authenticated.revision}:body,authenticated.credential,s);
        need(authenticated.expires>clock()&&admitted&&!closed,'expired');
        if(preparingCall&&record(body).command==='authorize_inventory'){
          if(joined){
            const view=record(result.configuration);
            need(view.control_revision===authenticated.revision&&view.settings_digest===projectionDigest
              &&view.connection===c.instance&&view.profile_id===route.profile&&view.profile_id===value.call.profile_id
              &&equal(record(view.profile).target,t),'scope_changed');
            selectedProfile=view.profile;
          }
          inventoryProof=inventorySelection(result.authorization,record(body).request,authenticated.revision,clock());
        }
        if(record(body).command==='authorize_operation')need(equal(record(result.context).target,t),'scope_changed');
        return result;
      }};
      return {value,selectedRoute,route,client,t,authenticated,port,proof:()=>inventoryProof,
        combined,selectedProfile:()=>selectedProfile};
  }
  async function refreshBinding({t,selectedRoute}:Awaited<ReturnType<typeof admission>>,signal:AbortSignal){
    reached('host_binding');preparing('host_binding');
    const trace=submitTrace.getStore()?.preparation;
    if(trace){trace.refresh='possible';trace.exchange();}
    if(dependencies.refreshHost){await dependencies.refreshHost(t,signal);return;}
    const bound=record(await selectedRoute.transport.exchange({schema:'climax.packaged-host-binding/1',
      target:{host_ref:t.host_ref,host_generation:t.host_generation},workspace:null},signal));
    if(bound.error!==null)throw Object.assign(Error('unready'),{code:'unready',
      diagnosticResponseCode:protectedNativeResponseCode(bound.error)});
    need(equal(record(bound.result).target,t),'unready');
  }
  async function execute(admittedCall:Awaited<ReturnType<typeof admission>>,request:Record<string,any>,signal:AbortSignal,recoveryContext:unknown=null){
      const {value,route,client,t,authenticated,port}=admittedCall,q=record(request.request);
      let dispatched=false,result:unknown;
      try {
        if(request.action==='submit'||request.action==='inventory')await refreshBinding(admittedCall,signal);

        if(route.protocol==='climax.native/2'||request.action==='inventory') {
          result=await client.applicationV2(request,value.target,port,signal,()=>{need(!closed,'closed');dispatched=true;reached('broker_submit');},recoveryContext);
        } else if(request.action==='submit') {
          result=await client.submit(q,port,signal,()=>{need(!closed,'closed');dispatched=true;reached('broker_submit');},recoveryContext??undefined);
        } else {
          nativeOwner(q.owner);result=await client.control(q,port,signal,()=>{need(!closed,'closed');dispatched=true;reached('broker_submit');});
        }
        reached('provider_post_submit_session');
        await call({command:'check_session'},authenticated.credential,signal);
        need(authenticated.expires>clock()&&admitted&&!closed,'expired');
        reached('broker_acknowledged');
        return result;
      } catch(error) {
        failed(error);
        if(!dispatched)throw error;
        const previous=error as {nativeCode?:string;recovery?:unknown};
        if(request.action==='submit'&&previous.nativeCode==='history_unavailable'&&previous.recovery===undefined)
          throw Object.assign(Error('expired'),{code:'expired'});
        const recovery=previous.recovery??(result?{owner:record(result).owner,authoritative:false,action:'query_original_owner'}:undefined);
        throw Object.assign(Error('delivery_unconfirmed'),{code:'delivery_unconfirmed',...(recovery?{recovery}:{})});
      }
  }
  return {
    runtime,observe,
    close(){closed=true;admitted=false;sessions.clear();},
    async dispatch(input:unknown,evidence:unknown,signal:AbortSignal,recoveryContext:unknown=null){
      const a=await admission(input,evidence,signal,(value,{route})=>{
        need(Object.keys(value).length===3&&['connection','target','request'].every(k=>Object.hasOwn(value,k)),'invalid_request');
        const t=route.target;
      const request=record(value.request);
      if(route.protocol==='climax.native/2')checkNativeV2Request(request,value.target);else checkNativeRequest(request,value.target);
      const q=record(request.request),owner=request.action==='inventory'?{ref:q.target.broker_ref,generation:q.target.broker_generation}
        :request.action==='submit'?record(record(q.request).target_identity).broker:record(q.owner);
      need((owner.ref??owner.broker_ref)===t.broker_ref&&(owner.generation??owner.broker_generation)===t.broker_generation,'scope_changed');
      });
      return execute(a,record(a.value.request),signal,recoveryContext);
    },
    async backend(input:unknown,evidence:unknown,signal:AbortSignal){
      const envelope=parseNativeBackendCall(input);
      const a=await admission(envelope,evidence,signal,(_value,{route})=>{
        // Legacy control/collection retain their /1 wire. Backend submission
        // carries the prepared subject and selector through signature validation.
        if(route.protocol==='climax.native/1'&&envelope.call.action==='dispatch'){
          need(['submit','inventory'].includes(envelope.call.request.action),'scope_changed');
          if(envelope.call.request.action==='submit')checkNativeRequest(envelope.call.request,envelope.target);
        }
        bindNativeBackendCall(envelope,route.target);
      });
      const {route,client,port,t,authenticated}=a,op=envelope.call;
      let policy:Record<string,any>|undefined;
      try {
        // The current default is relevant to new work. An original control
        // already has a bound route plus its own fresh native authorization.
        const original=op.action==='recover'||(op.action==='dispatch'
          &&['status','cancel','collect'].includes(op.request.action));
        let configured:Record<string,any>|undefined;
        if(!original&&!a.combined){
          reached('configuration_inspect');preparing('configuration_inspect');
          configured=await port.command({command:'inspect',view:'connection_configuration',principal:null,after:null},signal);
          need(configured.connection===c.instance&&configured.profile_id===route.profile&&typeof route.profile==='string','scope_changed');
          need(equal(record(configured.profile).target,t),'scope_changed');
        }
        let result:unknown;
        // A warm session may omit discovery only. Authenticate inventory
        // online again and require the full same policy, including its digest.
        // Consume this hint before the read so failure cannot perpetuate it.
        const prior=authenticated.policies.get(envelope.connection.route);
        const warm=op.action==='prepare_submit'&&prior?.control_revision===String(authenticated.revision);
        if(op.action==='prepare_submit')authenticated.policies.delete(envelope.connection.route);
        // A reused session with a cold binding can be revoked. Revalidate
        // before requesting a refresh, even when an issuance just coalesced.
        if(a.combined&&!warm&&!authenticated.fresh){
          const checked=await call({command:'check_session'},authenticated.credential,signal);
          need(checked.revision===authenticated.revision,'stale_policy');
        }
        if(op.action==='describe'||(op.action==='prepare_submit'&&!warm))await refreshBinding(a,signal);
        if(op.action==='describe'){
          // Match Authority's execution resource. The filesystem path is not a grant identity.
          const workspace=record(record(configured!.profile).identity).workspace;
          const {host_ref,host_generation}=t;
          if(workspace!==null)need(typeof workspace?.ref==='string'&&typeof workspace.generation==='string','scope_changed');
          const resource=workspace===null
            ?{kind:'host',host_ref,host_generation,include_descendants:false}
            :{kind:'workspace',host_ref,host_generation,workspace_ref:workspace.ref,workspace_generation:workspace.generation};
          const capabilities=await port.command({command:'capabilities',target:t,resource},signal);
          result={schema:'climax.native-backend-description/1',target:t,configuration_revision:configured!.revision,profile_id:configured!.profile_id,capabilities};
        }else if(op.action==='prepare_submit'){
          need(op.profile_id===route.profile&&typeof route.profile==='string','scope_changed');
          const inventory=record(await client.inventory({schema:'climax.host-action-request/1',request_id:op.request_id,action:'inventory.read',target:t,
            resource:{kind:'host',host_ref:t.host_ref,host_generation:t.host_generation,include_descendants:false},change:null},port,signal));
          const profile=record(a.combined?a.selectedProfile():configured?.profile);
          // Only the online broker validates this signed action and exact
          // selected policy. A retained binding alone is never readiness.
          const proof=record(a.proof());
          need(inventory.mode==='online'&&equal(proof.policy,inventory.policy)&&(!warm||equal(prior,proof.policy))
            &&proof.actor?.subject?.authority_id===proof.policy.authority_id&&proof.expires_ms>clock(),'stale_policy');
          policy=proof.policy;
          const trace=submitTrace.getStore()?.preparation;
          if(trace)trace.refresh='confirmed';
          preparing('command_construction');
          const observation={schema:'climax.native-inventory-observation/1',action:'inventory',request_id:op.request_id,inventory:publicNativeInventory(inventory)};
          const request={host_ref:t.host_ref,action:'inventory',request:{schema:'climax.host-action-request/1',request_id:op.request_id,action:'inventory.read',target:t,resource:{kind:'host',host_ref:t.host_ref,host_generation:t.host_generation,include_descendants:false},change:null}};
          const checked=parseNativeObservation(observation,request,envelope.target);
          need(checked.schema==='climax.native-inventory-observation/1','invalid_response');
          result=await prepareNativeSubmit({target:envelope.target,nativeTarget:t,profile,
            // The closed public projection was checked above. Keep the exact
            // authenticated internal rows for role-aware command compilation.
            inventory:{...checked.inventory,executables:inventory.executables},request_id:op.request_id,
            verifiedSubject:proof.actor.subject,deadline_ms:op.deadline_ms,reviewSessionExpires:op.use_absolute_deadline?authenticated.expires:undefined,command:op.command,authority:port,now:clock()},signal);
        }else if(op.action==='dispatch')result=await execute(a,record(op.request),signal,op.recovery_context);
        else {
          const found=await client.retryOwner({schema:'climax.retry-owner-query/1',request_id:op.request_id,target:op.target,
            selector:op.selector,expected_subject:op.expected_subject},port,signal,true,undefined,recoveryFailed);
          if(found.state==='unconfirmed')result={state:'unconfirmed',owner:null,status:null};
          else {
            need(found.state==='existing','invalid_response');nativeOwner(found.owner);
            if(op.recovery_hint)need(equal(found.owner,op.recovery_hint.owner)&&found.original_request_fingerprint===op.recovery_hint.original_request_fingerprint,'scope_changed');
            result={state:'original',owner:found.owner,status:parseNativeInspectionObservation(found.status,{action:'status',request_id:op.request_id,owner:found.owner as any,target:t,cursor:0})};
          }
        }
        if(op.action!=='dispatch'){
          preparing('disclosure');
          const final=await call({command:'check_session'},authenticated.credential,signal);
          need(authenticated.expires>clock()&&admitted&&!closed,'expired');
          if(policy){
            need(final.revision===authenticated.revision&&policy.control_revision===String(final.revision),'stale_policy');
            need(record(result).request.request.request.bounds.lifetime.deadline_ms>clock(),'expired');
            authenticated.policies.set(envelope.connection.route,policy);
          }
        }
        return parseNativeBackendReply({schema:'climax.native-backend-result/1',connection:envelope.connection,target:envelope.target,action:op.action,request_id:backendRequestId(op),result},envelope,t,route.profile);
      }catch(error){
        if(op.action==='recover')recoveryFailed(error);else failed(error);
        // These definite preparation-only refusals use the existing public code,
        // never an execution-uncertain error or a new wire contract.
        if(op.action==='prepare_submit'&&['unqualified_material_role','unsupported_material_role'].includes((error as {code?:string})?.code??''))
          return nativeBackendError(envelope,{code:'invalid_executable'},t);
        return nativeBackendError(envelope,error,t);
      }
    },
  };
}
