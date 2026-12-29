/** Client binding for the EXISTING NativeRequests.handle application envelope.
 * It neither constructs public execution requests nor authorizes them. */
import {exact, object, requireCarrier, sameTarget, selectedTarget, snapshot} from './core.mjs';
const ownerFields = ['runtime','broker_ref','broker_generation','store_uuid','store_generation','operation_id'];
const label = /^[A-Za-z0-9][A-Za-z0-9._:/+-]{0,127}(?![\s\S])/;
const generation = /^(0|[1-9][0-9]{0,19})(?![\s\S])/;
export function nativeOwner(value) {
  const o = exact(value, ownerFields);
  requireCarrier(typeof o.runtime === 'string' && ['climax-target','legacy-python'].includes(o.runtime));
  for (const k of ['broker_ref','store_uuid','operation_id']) requireCarrier(typeof o[k] === 'string' && label.test(o[k]));
  for (const k of ['broker_generation','store_generation']) requireCarrier(typeof o[k] === 'string' && generation.test(o[k]));
  return o;
}
export function sameOwner(a, b) { return ownerFields.every(k => a[k] === b[k]); }
export function checkNativeRequest(input, selected) {
  selectedTarget(selected);
  const v = exact(input, ['host_ref','action','request']), q = object(v.request);
  requireCarrier(v.host_ref === selected.host_ref, 'scope_changed');
  requireCarrier(typeof v.action === 'string' && ['submit','status','collect','cancel'].includes(v.action));
  requireCarrier(typeof q.request_id === 'string' && label.test(q.request_id));
  if (v.action === 'submit') {
    exact(q, ['request_id','request']);
    const r = object(q.request), target = object(r.target_identity), retry = object(r.retry);
    requireCarrier(target.host_ref === selected.host_ref && target.host_generation === selected.host_generation, 'scope_changed');
    requireCarrier(!Object.hasOwn(r,'actor') && !Object.hasOwn(retry,'principal'));
    requireCarrier(!['principal','principal_generation','membership_revision','authority_generation'].some(k => Object.hasOwn(target,k)));
    const broker = exact(target.broker, ['ref','generation']);
    requireCarrier(typeof broker.ref === 'string' && label.test(broker.ref)
      && typeof broker.generation === 'string' && generation.test(broker.generation));
    // Plan, argv, script, shell, process and retry fields cross unchanged.
  } else {
    const fields=['schema','action','owner','auth_evidence_ref','request_id','cursor'];
    if(Object.hasOwn(q,'delivery_ack')) {
      requireCarrier(v.action==='collect'&&typeof q.delivery_ack==='string'&&/^[0-9a-f]{64}$/.test(q.delivery_ack));
      fields.push('delivery_ack');
    }
    exact(q, fields);
    requireCarrier(q.schema === 'climax.ingress-control/2' && q.action === v.action);
    nativeOwner(q.owner);
    requireCarrier(typeof q.auth_evidence_ref === 'string' && label.test(q.auth_evidence_ref));
    requireCarrier(typeof q.cursor === 'number' && Number.isSafeInteger(q.cursor) && q.cursor >= 0 && (v.action === 'collect' || q.cursor === 0));
  }
}
function checkOutput(value,cursor){
  if(value===null)return;
  const page=exact(value,['cursor','next_cursor','stdout_hex','stderr_hex','eof']);
  requireCarrier(Number.isSafeInteger(page.cursor)&&page.cursor===cursor&&typeof page.eof==='boolean'
    &&['stdout_hex','stderr_hex'].every(k=>typeof page[k]==='string'&&page[k].length<=131072
      &&/^(?:[0-9a-f]{2})*(?![\s\S])/.test(page[k])));
  const hasBytes=page.stdout_hex.length+page.stderr_hex.length>0;
  requireCarrier((page.eof||hasBytes)&&Number.isSafeInteger(page.next_cursor)
    &&page.next_cursor===cursor+Number(hasBytes));
}
export function checkNativeResponse(value, input) {
  const v = object(value), q = input.request, owner = nativeOwner(v.owner);
  if (input.action === 'submit' || input.action === 'cancel') {
    exact(v, ['schema','action','request_id','owner','authoritative']);
    requireCarrier(v.schema === 'climax.acknowledgement/1' && v.action === input.action
      && v.request_id === q.request_id && v.authoritative === false);
    if (input.action === 'submit') {
      requireCarrier(owner.broker_ref === q.request.target_identity.broker.ref
        && owner.broker_generation === q.request.target_identity.broker.generation, 'scope_changed');
    } else requireCarrier(sameOwner(owner, q.owner), 'scope_changed');
  } else {
    requireCarrier(sameOwner(owner, q.owner), 'scope_changed');
    const diagnostic=v.schema==='climax.command-diagnostic/1';
    if(diagnostic) {
      const fields=['schema','owner','initiator','outcome','terminal','cancel_requested','reason','exit_code','truncated'];
      if(input.action==='collect') fields.push('cursor','output');
      exact(v,fields);
      const initiator=object(v.initiator);
      if(initiator.schema==='climax.native-subject/1') {
        exact(initiator,['schema','authority_id','principal_id']);
        requireCarrier([initiator.authority_id,initiator.principal_id].every(k=>typeof k==='string'&&/^[0-9a-f]{32}(?![\s\S])/.test(k)));
      } else {
        exact(initiator,['issuer','subject','tenant','project']);
        requireCarrier(Object.values(initiator).every(k=>typeof k==='string'&&label.test(k)));
      }
      requireCarrier(['failure','outcome_unknown','cancelled_not_started'].includes(v.outcome)
        &&['zero','nonzero','signal','unknown','not_applicable','preparation_failed','cancelled_before_start'].includes(v.reason)
        &&typeof v.terminal==='boolean'&&typeof v.truncated==='boolean'&&typeof v.cancel_requested==='boolean'
        &&(v.exit_code===null||(Number.isSafeInteger(v.exit_code)&&v.exit_code>=1&&v.exit_code<=255)));
      if(input.action==='status') return;
      requireCarrier(input.action==='collect'&&v.cursor===q.cursor);
      checkOutput(v.output,q.cursor);
      return;
    }
    const fields = input.action === 'status'
      ? ['owner','initiator','outcome','terminal','cancel_requested']
      : ['owner','initiator','plan','settlement','receipt','cursor'];
    if(input.action==='collect'&&Object.hasOwn(v,'output')) {
      fields.push('output');
      checkOutput(v.output,q.cursor);
    }
    exact(v, fields);
    if (input.action === 'status') requireCarrier(typeof v.terminal === 'boolean' && typeof v.cancel_requested === 'boolean');
    else requireCarrier(Number.isSafeInteger(v.cursor) && v.cursor === q.cursor);
    // Receipt/settlement remain the native service's records, not carrier truth.
  }
}
export const nativeBinding = Object.freeze({protocol:'climax.native/1',checkRequest: checkNativeRequest, checkResponse: checkNativeResponse,
  routing(input,selected) {
    checkNativeRequest(input,selected);
    const broker=input.action==='submit'?input.request.request.target_identity.broker:input.request.owner;
    return {target:input.action==='submit'?{project_id:selected.project_id,host_ref:input.request.request.target_identity.host_ref,
      host_generation:input.request.request.target_identity.host_generation}:null,
      broker:input.action==='submit'?{ref:broker.ref,generation:broker.generation}:{ref:broker.broker_ref,generation:broker.broker_generation}};
  }});
/** Non-authoritative bookmark only. Never retain commands, credentials or replies.
 * Reload uses status/collect with this owner, not another submit. */
export function operationBookmark(target, owner, cursor = 0) {
  requireCarrier(Number.isSafeInteger(cursor) && cursor >= 0);
  return snapshot({target: selectedTarget(target), owner: nativeOwner(owner), cursor});
}
export function readOperationBookmark(value, expectedTarget) {
  const v = exact(value, ['target','owner','cursor']);
  requireCarrier(typeof v.cursor === 'number');
  const ref = operationBookmark(v.target, v.owner, v.cursor);
  requireCarrier(sameTarget(ref.target, selectedTarget(expectedTarget)), 'scope_changed');
  return ref;
}
