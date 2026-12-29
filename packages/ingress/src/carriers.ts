import {parsePublicRequestBytes} from './request.js';
/** Existing M01/M08/M12 HostControl binding; no duplicate wire validator. */
import {parseHostControlRequest, parseHostControlResponse,
  type TargetSelection} from './host-control.js';
import {requireCarrier, sameTarget} from '../../carriers/src/core.mjs';

export const hostControlBinding = Object.freeze({
  protocol:'climax.host-control/1' as const,
  routing(input:unknown,selected:TargetSelection) {
    const q=parseHostControlRequest(input);
    hostControlBinding.checkRequest(q,selected);
    if(q.action==='submit') {
      const request=parsePublicRequestBytes(Buffer.from(q.request_hex!,'hex')).value;
      return {target:q.target,broker:{ref:request.target_identity.broker.ref,generation:request.target_identity.broker.generation}};
    }
    return {target:q.target,broker:q.owner===null?null:{ref:q.owner.broker_ref,generation:q.owner.broker_generation}};
  },
  checkRequest(input: unknown, selected: TargetSelection): void {
    const q = parseHostControlRequest(input);
    if (q.target !== null) requireCarrier(sameTarget(q.target, selected), 'scope_changed');
    if (q.action === 'submit') {
      requireCarrier(q.request_hex !== null && q.target !== null && q.owner===null && q.attempt_id===null && q.cursor===0);
      const request = parsePublicRequestBytes(Buffer.from(q.request_hex,'hex')).value;
      requireCarrier(request.retry.principal.project === selected.project_id
        && request.retry.scope.host_ref === selected.host_ref
        && request.target_identity.host_ref === selected.host_ref
        && request.target_identity.host_generation === selected.host_generation, 'scope_changed');
    } else if(['health','inventory','state'].includes(q.action))
      requireCarrier(q.target!==null&&q.owner===null&&q.request_hex===null&&q.attempt_id===null&&q.cursor===0);
    else requireCarrier(q.target===null&&q.request_hex===null&&q.owner!==null&&(q.action==='collect'||q.cursor===0));
    // Original owner routing and caller admission stay in HostControlService.
    // In particular, legacy owners must not be rewritten to a current broker.
  },
  checkResponse(value: unknown, input: unknown, selected: TargetSelection): void {
    const r = parseHostControlResponse(value, input);
    for (const t of [r.target, r.inspection?.target, r.child?.target]) {
      if (t) requireCarrier(sameTarget(t, selected), 'scope_changed');
    }
  },
});

import {CarrierClient, type CarrierConfiguration, type CarrierPort} from '../../carriers/src/core.mjs';
import type {HostControlResponse, HostControlService} from './host-control.js';
import type {Prechecked} from './oauth.js';
export function hostControlClient(configuration: Partial<CarrierConfiguration>, ports: Partial<Record<keyof CarrierConfiguration, CarrierPort>>): CarrierClient<unknown,HostControlResponse> {
  return new CarrierClient(configuration, ports, hostControlBinding) as CarrierClient<unknown,HostControlResponse>;
}
/** Owner controls have no target field on the existing wire. Check the selected
 * host using the original owner's status before cancellation can have an effect. */
export async function dispatchSelected(service: HostControlService, caller: Prechecked, input: unknown, target: TargetSelection, signal: AbortSignal): Promise<HostControlResponse> {
  hostControlBinding.checkRequest(input,target);
  const q = parseHostControlRequest(input);
  if (q.action === 'cancel') {
    const check = {...q, action:'status', attempt_id:null};
    const status = await service.dispatch(check,caller,signal);
    hostControlBinding.checkResponse(status,check,target);
  }
  const response = await service.dispatch(q,caller,signal);
  hostControlBinding.checkResponse(response,q,target);
  return response;
}
