/** Thin ChatGPT-specific binding of the maintained M08 carrier to the existing
 * protected external-client broker protocol. No grant or operation store. */
import { createIngress } from '../../../ingress/src/mcp.js';
import { createPrecheck, checkProfile, type OAuthProfile, type Evidence } from '../../../ingress/src/oauth.js';
import { canonical, need, parse, unhex, equal } from '../../../ingress/src/bytes.js';
import { parseHostControlResponse, type HostControlRequest, type HostControlResponse } from '../../../ingress/src/host-control.js';
import { parsePublicRequestBytes } from '../../../ingress/src/request.js';
import type { IngressOptions, ProtectedBrokerPort } from '../../../ingress/src/types.js';
import type { Owner, IngressControl, IngressRequest } from '@climax/contracts';
import type { JSONWebKeySet } from 'jose';
import { carrierConfiguration, type CarrierConfiguration } from '../../../carriers/src/core.mjs';
import { hostControlClient } from '../../../ingress/src/carriers.js';
import type { TargetSelection } from '../../../ingress/src/host-control.js';
import { UnixAuthorityPort } from '../direct/native-authority.js';

export interface ChatGptBrokerBinding {
  socket: string;
  uid: number;
  /** Original owner DOMAIN, not an operation ID or a host grant. Retain old
   * domains/endpoints while their operations still need observation/recovery. */
  owner: Omit<Owner,'operation_id'>;
}
export interface ChatGptConfiguration {
  carriers?: Partial<CarrierConfiguration>;
  profile: OAuthProfile;
  discovery: unknown;
  jwks: JSONWebKeySet;
  routes: IngressOptions['routes'];
  brokers: Readonly<Record<string,ChatGptBrokerBinding>>;
}

function ownerDomain(owner: Owner): Omit<Owner,'operation_id'> {
  const {operation_id:_,...domain}=owner;return domain;
}

export function createChatGptCarrier(config: ChatGptConfiguration) {
  const carriers=carrierConfiguration(config.carriers === undefined ? {chatgpt:true} : config.carriers);
  need(carriers.chatgpt,'carrier_disabled');
  const profile=checkProfile(config.profile);
  const precheck=createPrecheck(profile,config.discovery,config.jwks);
  const bindings=Object.entries(config.brokers).map(([host,binding])=>({host,binding,
    port:new UnixAuthorityPort(binding.socket,binding.uid)}));
  need(bindings.length>0 && bindings.length<=128,'broker_configuration');
  let observed: HostControlResponse | null=null;
  async function exchange(binding: typeof bindings[number], request: HostControlRequest, evidence: Evidence, signal: AbortSignal) {
    // Exact existing external wrapper. No caller-supplied principal, scopes,
    // evidence assertion or host grant crosses this protected boundary.
    const reply=await binding.port.exchange({schema:'climax.external-request/1',authorization:evidence.authorization,request},signal) as
      {result:unknown;error:unknown};
    need(reply && Object.keys(reply).length===2 && reply.error===null,'broker_rejected');
    const checked=parseHostControlResponse(reply.result,request);
    if(checked.projection)need(equal(ownerDomain(checked.projection.owner),binding.binding.owner),'owner_mismatch');
    observed=checked;
    return checked;
  }
  function dispatch(binding: typeof bindings[number], request: HostControlRequest, target: TargetSelection, evidence: Evidence, signal: AbortSignal) {
    // Carrier configuration, exact target/request binding, response validation and
    // no-retry behavior come from the SAME client used by Cloudflare and Direct.
    return hostControlClient(carriers,{chatgpt:{exchange:(input,_selected,stop)=>
      exchange(binding,input as HostControlRequest,evidence,stop)}}).dispatch('chatgpt',target,request,signal);
  }
  const base=(action:HostControlRequest['action'],id:string):HostControlRequest=>({schema:'climax.host-control-request/1',
    action,request_id:id,target:null,request_hex:null,owner:null,attempt_id:null,cursor:0});
  const broker:ProtectedBrokerPort={
    async submit(raw,evidence,signal) {
      const envelope=parse(raw) as unknown as IngressRequest;
      const original=parsePublicRequestBytes(unhex(envelope.request_hex)).value;
      const selected=bindings.find(b=>b.host===original.target_identity.host_ref);need(selected,'route_unavailable');
      const target={project_id:original.target_identity.principal.project,host_ref:original.target_identity.host_ref,
        host_generation:original.target_identity.host_generation};
      const response=await dispatch(selected,{...base('submit',envelope.correlation_id),target,request_hex:envelope.request_hex},target,evidence,signal);
      need(response.projection,'projection_missing');return canonical(response.projection);
    },
    async control(raw,evidence,signal) {
      const envelope=parse(raw) as unknown as IngressControl;
      const matches=bindings.filter(b=>equal(b.binding.owner,ownerDomain(envelope.owner)));
      need(matches.length>0,'owner_route_unavailable');const selected=matches[0]!;
      need(matches.every(b=>b.binding.socket===selected.binding.socket && b.binding.uid===selected.binding.uid),'ambiguous_owner_route');
      const request={...base(envelope.action,envelope.request_id),owner:envelope.owner,cursor:envelope.cursor};
      // Resolve the ORIGINAL owner's target/attempt, never the UI's selected
      // host or a new route. This read cannot submit or cancel an operation.
      const status=await exchange(selected,{...request,action:'status',cursor:0},evidence,signal);
      need(status.inspection?.target,'target_unavailable');
      if(envelope.action==='collect') {
        need(status.inspection.attempt_id,'attempt_unavailable');request.attempt_id=status.inspection.attempt_id;
      }
      const response=await dispatch(selected,request,status.inspection.target,evidence,signal);
      need(response.projection,'projection_missing');return canonical(response.projection);
    },
    async inspect() { throw Error('M08 MCP uses the existing status/collect control operations'); },
  };
  return {server:createIngress({profile,broker,routes:config.routes}),precheck,
    observation:()=>observed};
}
