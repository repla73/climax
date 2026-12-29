/** Shared native /2 shape, binding and proof-reference predicates.
 * Digest requests are yielded so Node and WebCrypto execute the same checks
 * in the same order. No authorization or physical-result predicate is inferred. */
import {requireCarrier as need,selectedTarget,snapshot} from './core.mjs';
import {checkNativeResponse,checkNativeRequest} from './native.mjs';
export const canonicalNative=v=>Array.isArray(v)?'['+v.map(canonicalNative).join(',')+']':v!==null&&typeof v==='object'
  ?'{'+Object.keys(v).sort().map(k=>JSON.stringify(k)+':'+canonicalNative(v[k])).join(',')+'}':JSON.stringify(v);
const same=(a,b)=>canonicalNative(a)===canonicalNative(b);
/** Domain/version framing is shared by the synchronous and WebCrypto adapters. */
export function nativeDigestPrefix(domain){
  need(['request','plan','permit','consumption','receipt','settlement','prestart','retry-slot','invocation','output'].includes(domain));
  return 'Climax\0'+domain+'\0'+(['invocation','output'].includes(domain)?'v1':'v2')+'\0';
}
export function nativeDigestBytes(domain,value){
  const prefix=nativeDigestPrefix(domain),text=canonicalNative(value);
  if(typeof text!=='string')throw new TypeError('Native digest value must have a JSON encoding');
  return new TextEncoder().encode(prefix+text);
}
/** Bind a schema registry without duplicating or weakening any shared check. */
export function nativeV2Checks(validators){
  function nativeShape(value,definition,bundle={$id:'urn:climax:native-observations:1'}){
    const check=validators[bundle.$id+'#/$defs/'+definition];need(check&&check(value),'invalid_response');return value;
  }
  function checkNativeV2Request(input,selected){
    const v=snapshot(input,262144);nativeShape(v,'native-application-request');selectedTarget(selected);
    need(v.host_ref===selected.host_ref,'scope_changed');
    if(v.action!=='inventory'){checkNativeRequest(v,selected);return;}
    const q=v.request,t=q.target;
    need(t.host_ref===selected.host_ref&&t.host_generation===selected.host_generation
      &&same(q.resource,{kind:'host',host_ref:t.host_ref,host_generation:t.host_generation,include_descendants:false}),'scope_changed');
  }
  function* nativeObservationChecks(value,input,selected,expectedAttempt){
    const v=snapshot(value,262144),q=input.request;
    if(['submit','cancel'].includes(input.action)){checkNativeResponse(v,input);return v;}
    nativeShape(v,input.action==='inventory'?'native-inventory-observation':'native-inspection-observation');
    need(v.action===input.action&&v.request_id===q.request_id,'binding_mismatch');
    if(input.action==='inventory'){
      const inventory=v.inventory;need(same(inventory.target,q.target),'scope_changed');
      for(const p of inventory.profiles){const i=p.identity;
        need(i.host_ref===q.target.host_ref&&i.host_generation===q.target.host_generation
          &&i.broker.ref===q.target.broker_ref&&i.broker.generation===q.target.broker_generation,'scope_changed');}
      return v;
    }
    const i=v.inspection,verdict=v.settlement,p=i.projection,t0=i.t0,t1=i.t1,c=i.consumption,r=i.receipt,e=i.prestart,t2=i.settlement;
    need(i.view===(input.action==='status'?'summary':'collection')&&same(i.owner,q.owner),'binding_mismatch');
    if(selected)need(i.target.host_ref===selected.host_ref&&i.target.host_generation===selected.host_generation,'scope_changed');
    need(i.target.broker_ref===q.owner.broker_ref&&i.target.broker_generation===q.owner.broker_generation,'scope_changed');
    const target=t0.identity;
    need(same(i.target,{host_ref:target.host_ref,host_generation:target.host_generation,broker_ref:target.broker.ref,broker_generation:target.broker.generation}),'binding_mismatch');
    need(same(p.owner,i.owner)&&same(t0.owner,i.owner)&&t0.plan_digest===i.plan_digest&&t0.invocation_digest===i.invocation_digest,'binding_mismatch');
    need((i.approval.status==='not_required')===(i.approval.approval_evidence_ref===null),'binding_mismatch');
    if(expectedAttempt!==undefined)need(i.attempt_id===expectedAttempt,'attempt_mismatch');
    need((i.attempt_id===null)===(t1===null),'attempt_mismatch');
    for(const record of [t1,c,r,e,t2].filter(Boolean))need(same(record.owner,i.owner),'binding_mismatch');
    for(const record of [t1,r,e,t2].filter(Boolean))need(record.plan_digest===i.plan_digest&&record.invocation_digest===i.invocation_digest,'binding_mismatch');
    if(t1)need(t1.attempt_id===i.attempt_id&&t1.t0_sequence===t0.sequence&&t1.sequence>t0.sequence,'binding_mismatch');
    if(c)need(t1&&c.attempt_id===i.attempt_id&&c.permit_digest===(yield {domain:'permit',value:t1})&&same(c.endpoint,t1.endpoint),'binding_mismatch');
    if(r)need(t1&&r.attempt_id===i.attempt_id&&r.consumption_digest===(c?(yield {domain:'consumption',value:c}):null),'binding_mismatch');
    if(e)need(t1===null&&c===null&&r===null&&e.t0_sequence===t0.sequence,'binding_mismatch');
    if(t2)need((r!==null||e!==null)&&t2.attempt_id===i.attempt_id&&t2.t0_sequence===t0.sequence&&t2.sequence>(t1?.sequence??t0.sequence)
      &&t2.receipt_digest===(r?(yield {domain:'receipt',value:r}):null)&&t2.prestart_evidence_digest===(e?(yield {domain:'prestart',value:e}):null)
      &&same(t2.facts,(r??e).facts),'binding_mismatch');
    need(p.sequence===(t2?t2.sequence:t0.sequence)&&p.settlement_digest===(t2?(yield {domain:'settlement',value:t2}):null),'binding_mismatch');
    need(p.state===(t2?.terminal?'terminal':t2?.outcome==='outcome_unknown'||t1?'outcome_unknown':'reserved'),'binding_mismatch');
    if(i.output!==null){const o=i.output;
      need(input.action==='collect'&&t1&&o.cursor===q.cursor&&i.output_digest===(yield {domain:'output',value:o}),'binding_mismatch');
      const size=o.stdout_hex.length+o.stderr_hex.length;
      need(o.stdout_hex.length<=16384&&o.stderr_hex.length<=16384&&o.next_cursor===o.cursor+(size?1:0)&&(size>0||o.eof),'bounds_exceeded');
      if(o.eof)need(r&&r.facts.output==='proven','binding_mismatch');
    }else need(i.output_digest===null&&(input.action==='status'||(t1===null&&q.cursor===0)),'binding_mismatch');
    need(same(verdict.owner,i.owner)&&same(verdict.target,i.target)&&verdict.plan_digest===i.plan_digest
      &&verdict.attempt_id===i.attempt_id&&verdict.settlement_digest===p.settlement_digest
      &&verdict.receipt_digest===(r?(yield {domain:'receipt',value:r}):null)
      &&verdict.prestart_evidence_digest===(e?(yield {domain:'prestart',value:e}):null),'binding_mismatch');
    need((verdict.state==='not_proven')===(verdict.basis===null),'binding_mismatch');
    need((t1===null)===(verdict.checked_attempts===0),'binding_mismatch');
    // No duplicate physical predicates: quiescence is only the broker's result.
    // These checks bind its discriminant and references to the same observation.
    if(verdict.state==='quiescent')need(t2?.terminal===true&&verdict.settlement_digest!==null
      &&(verdict.basis==='prestart'?(e!==null&&r===null&&t1===null):(r!==null&&t1!==null&&e===null)),'binding_mismatch');
    return v;
  }

  return Object.freeze({nativeShape,checkNativeV2Request,nativeObservationChecks});
}
