// Native authority and broker are synthetic source-test ports, never host evidence.
import {readFileSync} from 'node:fs';
import {providerNative} from '../../../ingress/dist/provider-native.js';
import {isManagedCallId} from '../../../ingress/dist/native-preparation.js';
import {nativeDigest} from '../../src/native-v2.mjs';
import {canonical,sha} from '../../../ingress/dist/bytes.js';
const vectors=JSON.parse(readFileSync(new URL('../../../../tests/conformance/climax/native-observations.json',import.meta.url)));
export const wire=JSON.parse(readFileSync(new URL('./native-backend.json',import.meta.url)));
export const base=vectors.base,observation=vectors.cases[0].observation,target=observation.inspection.target,owner=base.plan.owner;
export function fixture(options={}){
 const state={now:1000,starts:[],commands:[],frames:[],reads:0,denied:false,policy:55,applied:55,actualFp:base.plan.request_fingerprint};
 const profile={target,identity:structuredClone(base.plan.identity),bounds:structuredClone(base.plan.bounds),workspace:base.plan.invocation.cwd.path,shell:'/usr/bin/printf',timeout_ms:1000};
 profile.bounds.limits.memory_bytes=16777216;
 if(options.reviewWindow)profile.bounds.lifetime={kind:'until_revoked'};
 const p={schema:'climax.connection-projection/3',settings:{schema:'climax.connection-settings/3',connection:{schema:'climax.provider-connection/1',provider:'cloudflare_tunnel',instance:'provider-a',generation:1,endpoint:'https://native.example.test/backend',listen:{host:'127.0.0.1',port:8443},tunnel_id:'fixture'},boundary:{uid:process.getuid(),boundary_ref:'test-http',transport:'protected_http',context_digest:''},authentication:{owner_principal:'owner-a',rules:{fixture:'provider-rules'},context:{frontend:'app'}},native:{socket:'/unused',uid:process.getuid()+1,application:'app',application_generation:1,request_timeout_ms:3000,session_ms:30000},brokers:{[target.host_ref]:{socket:'/unused',uid:process.getuid(),project_id:'native-a',host_generation:target.host_generation,owner:{broker_ref:target.broker_ref,broker_generation:target.broker_generation}}}},instance:{generation:1,exposure:'public',routes:{primary:{protocol:options.protocol??'climax.native/2',project_id:'native-a',target,profile:'profile-a'}}}};
 if(options.service){
  p.settings.authentication.rules.adapter='cloudflare-access-service/1';
  p.settings.authentication.subjects=options.subjects??['service:client.access'];
 }
 const commitment=structuredClone(p.settings);delete commitment.boundary.context_digest;p.settings.boundary.context_digest=sha(canonical({schema:'climax.provider-connection-context/2',settings:commitment}));
 const inventory={target,profiles:[{identity:Object.fromEntries(['host_ref','host_generation','workspace','run_as','profile','broker'].map(k=>[k,profile.identity[k]])),ceiling:base.plan.authority.local_ceiling,workspace_ceiling:base.plan.authority.workspace_ceiling,run_as_ceiling:base.plan.authority.run_as_ceiling}],policy:base.plan.authority.policy,host_revision:1,mode:'online',executables:[{path:'/usr/bin/printf',sha256:'a'.repeat(64),role:'executable'}]};
 const authority={exchange:async frame=>{
  state.commands.push(frame.body.command);const q=frame.body;
  const preparing=frame.schema==='climax.configuration-preparation/1';
  if(preparing&&(!options.policy||options.legacy||q.command!=='configuration_runtime'))return {error:'unsupported_version'};
  if(q.command==='configuration_runtime')return {ok:{enabled:!options.disabled,applied:true,error:null,revision:7,apply_requested:false,
    ...(preparing?{preparation_revision:state.policy}:{}),projection:p,settings_digest:sha(canonical(p))}};
  if(q.command==='status')return {ok:{revision:7}};
  if(q.command==='verified_provider_owner_session'){
   if(options.badSession||!(q.evidence.token==='fixture-token'||(options.service&&q.evidence.token==='submit-token')))return {error:'authentication'};
   if(options.policy)state.policy++;
   state.serviceExpiry=state.now+(options.reviewWindow?30000:10000);
   return {ok:{handle:'a'.repeat(64),principal_id:options.wrongSessionOwner?'other':'owner-a',application_generation:1,expires_ms:state.now+(options.reviewWindow?30000:10000),
    result:{request_id:q.request.request_id,expected_revision:q.request.expected_revision,committed_revision:state.policy}}};
  }
  if(q.command==='check_service_assertion'){
   if(!options.service||state.denied||!['fixture-token','submit-token','read-token'].includes(q.evidence.token))return {error:'authentication'};
   return {ok:{revision:state.policy,expires_ms:state.serviceExpiry}};
  }
  if(q.command==='check_session')return options.revoked||state.denied?{error:'authentication'}:{ok:{checked:true,revision:options.policy?state.policy:7}};
  if(q.command==='inspect')return {ok:{revision:7,connection:'provider-a',profile_id:options.profileDrift?'other':'profile-a',profile}};
  if(q.command==='capabilities')return {ok:{read:true,execute:true,control:'requires_operation',revision:7,reason:'requires_current_host_admission'}};
  if(q.command==='authorize_inventory'){
   if(options.revoked||state.denied)return {error:'authentication'};
   if(q.preparation_revision!==undefined&&q.preparation_revision!==state.policy)return {error:'stale_policy'};
   if(options.policy&&state.applied!==state.policy)return {error:'stale_policy'};
   const policy={...base.plan.authority.policy,control_revision:String(options.policy?state.applied:7)};
   inventory.policy=policy;
   const proof={schema:'climax.host-action-authorization/1',policy,request:q.request,actor:base.plan.authority.actor,expires_ms:state.now+30000};
   options.alterProof?.(proof);
   const configuration={control_revision:state.policy,settings_digest:sha(canonical(p)),connection:'provider-a',
     profile_id:options.profileDrift?'other':'profile-a',profile};
   return {ok:{request:q.request,authorization:{payload:canonical(proof).toString('hex'),signature:'a'.repeat(128)},
     ...(q.preparation_revision===undefined?{}:{configuration})}};
  }
  if(q.command==='authorize_retry_query')return {ok:{subject:options.subjectDrift?{...base.plan.identity.principal,principal_id:'c'.repeat(32)}:base.plan.identity.principal,admission:{synthetic:true}}};
  if(q.command==='authorize_execution'){
   if(options.authorizationError)return {error:options.authorizationError};
   if(options.grantRevoked)return {error:'permission_denied'};
   const signed=structuredClone(q.request);signed.retry.principal=base.plan.identity.principal;
   for(const k of ['principal','principal_generation','membership_revision','authority_generation'])signed.target_identity[k]=base.plan.identity[k];
   if(options.alterSigned)options.alterSigned(signed);
   if(options.rotateAfterSigning)state.policy++;
   if(options.subjectDrift)signed.retry.principal={...signed.retry.principal,principal_id:'c'.repeat(32)};
   if(options.managed && isManagedCallId(signed.retry.key)){
    const proof={schema:'climax.online-authorization/1',action:'execution.submit',target,
     id:'home-call-'+signed.retry.key.split('.mh1-')[1],actor:base.plan.authority.actor,policy:inventory.policy,
     binding:{request_contract:signed.schema,request_digest:nativeDigest('request',signed)},
     validity:{not_before_ms:state.now,expires_ms:state.now+10000}};
    return {ok:{request:signed,authorization:{payload_hex:canonical(proof).toString('hex'),signature:'a'.repeat(128)}}};
   }
   return {ok:{request:signed,authorization:{synthetic:true}}};
  }
  if(q.command==='authorize_retry_owner')return {ok:{context:{subject:base.plan.identity.principal,selector:q.query.selector,target,owner,original_request_fingerprint:state.actualFp},request:{schema:'climax.ingress-control/2',action:'status',actor:base.plan.identity.principal,owner,request_id:q.query.request_id,auth_evidence_ref:q.query.request_id,cursor:0},authorization:{synthetic:true}}};
  if(q.command==='authorize_operation')return {ok:{request:{...q.request,actor:base.plan.identity.principal},authorization:{synthetic:true},context:{target}}};
  throw Error('unexpected synthetic command');
 }};
 const broker={
  inventory:async()=>{if(options.policy){inventory.host_revision=state.applied;inventory.execution_generation='c'.repeat(64);}
   if(options.inventoryDrift)return {...inventory,profiles:[]};state.now+=options.readDelay??0;return inventory;},
  history:async()=>({synthetic:true}),control:async q=>({owner,request_id:q.request_id,cancel_requested:true,termination_proven:false}),
  submit:async q=>{
   if(options.brokerError)throw Object.assign(Error('unavailable'),{code:'unavailable',nativeCode:options.brokerError,diagnosticFailureKind:'native_rejection'});
   if(options.policy&&q.target_identity.policy_epoch!==String(state.policy))throw Object.assign(Error('stale_policy'),{nativeCode:'stale_policy',diagnosticFailureKind:'native_rejection'});
   state.starts.push(structuredClone(q));state.actualFp=nativeDigest('request',q);if(options.revokeAfterSubmit)state.denied=true;
   if(options.lost)throw Object.assign(Error('fixture secret must not escape'),{code:'delivery_unconfirmed',...(options.noHint?{}:{recovery:{owner,original_request_fingerprint:state.actualFp,authoritative:false,action:'query_original_owner',stage:'start'}})});return {owner};},
  retryOwner:async()=>options.absent?{state:'unconfirmed',owner:null}:{state:'existing',context:{synthetic:true}},
  inspection:async q=>{state.reads++;const x=structuredClone(observation);x.request_id=q.request_id;x.action=q.action;x.inspection.t0.request_fingerprint=state.actualFp;
   if(state.starts.length)x.inspection.t0.identity=structuredClone(state.starts.at(-1).target_identity);
   if(q.action==='collect'){x.inspection.view='collection';x.inspection.output=base.physical.output;x.inspection.output_digest=base.physical.output_digest;}
   if(options.managed && state.starts.length){
    const {principal:{authority_id,principal_id},scope,namespace,key}=state.starts.at(-1).retry;
    x.inspection.t0.retry_slot=nativeDigest('retry-slot',{principal:{authority_id,principal_id},scope,namespace,key});
   }
   options.alter?.(x);return x;},
 };
 const dependencies={authority,broker:()=>broker,refreshHost:async()=>{state.applied=state.policy;state.commands.push('host_binding');},now:()=>state.now};
 const runtime=providerNative(p,dependencies),evidence={token:'fixture-token',rules:p.settings.authentication.rules};
 const route={connection:wire.fixtures.describe.connection,target:wire.fixtures.describe.target,nativeTarget:target,profile_id:'profile-a',exchange:async(q,s)=>{state.frames.push(structuredClone(q));return runtime.backend(q,evidence,s);}};
 return {p,profile,inventory,dependencies,state,runtime,evidence,route};
}
