/** Private references in the Access identity's Durable Object. Only discovery
 * and subsequent reads may resolve a reserved reference. No execution requests,
 * session secrets or output enter this store. */
import {createHash} from 'node:crypto';
import {exact,requireCarrier as check,sameTarget,selectedTarget,snapshot} from '../../carriers/src/core.mjs';
import {connectionSelection} from '../../carriers/src/connections.mjs';
import {canonicalNative} from '../../carriers/src/native-v2-checks.mjs';
import {nativeDigest} from '../../carriers/src/native-v2.mjs';
import {nativeOwner} from '../../carriers/src/native.mjs';

const hash=(value,prefix='')=>createHash('sha256').update(prefix).update(canonicalNative(value)).digest('hex');
const same=(a,b)=>canonicalNative(a)===canonicalNative(b);
const key=reference=>'bookmark:native:'+reference;
const prefix='bookmark:',limit=128,pageSize=32;
const isReference=v=>typeof v==='string'&&/^[a-f0-9]{8}-(?:[a-f0-9]{4}-){3}[a-f0-9]{12}$/.test(v);

export function nativeRoutes(credential,targets){
  const rows=snapshot(credential.native??[]);
  check(Array.isArray(rows)&&rows.length<=targets.length,'invalid_configuration');
  const routes=rows.map(v=>{
    const {endpoint,token,protocol,...route}=exact(v,['endpoint','token','protocol','connection','target','nativeTarget','profile_id']);
    const u=new URL(endpoint);
    check(protocol==='climax.native/2'&&u.protocol==='https:'&&u.href===endpoint&&!u.username&&!u.password&&!u.hash&&!u.search
      &&typeof token==='string'&&token.length>0&&!/[\r\n]/.test(token),'invalid_configuration');
    connectionSelection(route.connection);
    selectedTarget(route.target);
    check(targets.some(t=>sameTarget(t,route.target)),'invalid_configuration');
    return {endpoint,token,route,id:hash({protocol,endpoint,...route})};
  });
  check(!routes.some((r,i)=>routes.slice(0,i).some(x=>sameTarget(r.route.target,x.route.target))),'invalid_configuration');
  return routes;
}

export async function bookmarkPage(storage,after=null){
  check(after===null||typeof after==='string'&&/^bookmark:(?:[0-9a-f]{64}|native:[0-9a-f-]{36})$/.test(after));
  const rows=await storage.list({prefix,limit:pageSize+1,...(after?{startAfter:after}:{})});
  const page=[...rows].slice(0,pageSize);
  return {bookmarks:page.map(([,b])=>b.reference
    ?{reference:b.reference,route:b.route,target:b.target,command_id:b.context.selector.key,owner:null,attempt_id:null}
    :{target:b.target,owner:b.owner,attempt_id:b.attempt_id,cursor:0}),
    next:rows.size>pageSize?page.at(-1)[0]:null};
}

async function reserve(storage,b){
  return storage.transaction(async txn=>{
    const rows=await txn.list({prefix,limit:limit+1});
    check(!rows.has(key(b.reference)),'request_conflict');
    check(rows.size<limit,'bookmarks_full');
    await txn.put(key(b.reference),b);
  });
}

export async function rememberLegacy(storage,child,endpoint){
  // Keep historical owner-only keys discoverable without allowing one target
  // to overwrite a different target's bookmark. Old rows predate route pins.
  return storage.transaction(async txn=>{
    const rows=await txn.list({prefix,limit:limit+1});
    const existing=[...rows].find(([,b])=>!b.reference&&same(b.owner,child.owner)&&sameTarget(b.target,child.target));
    const old=existing?.[1];
    check(!old?.endpoint||old.endpoint===endpoint,'scope_changed');
    check(!old?.attempt_id||!child.attempt_id||old.attempt_id===child.attempt_id,'scope_changed');
    if(!old&&rows.size>=limit)return false; // An authorized historical read remains available.
    if(old&&old.endpoint===endpoint&&(old.attempt_id||!child.attempt_id))return true;
    await txn.put(existing?.[0]??prefix+hash([child.target,child.owner]),
      {...child,attempt_id:child.attempt_id??old?.attempt_id??null,cursor:0,endpoint});
    return true;
  });
}

export async function checkLegacy(storage,q,target,endpoint,retire=false){
  if(!q.owner)return;
  return storage.transaction(async txn=>{
    const rows=await txn.list({prefix,limit:limit+1});
    const entry=[...rows].find(([,b])=>!b.reference&&same(b.owner,q.owner)&&sameTarget(b.target,target));
    check(!entry?.[1].endpoint||entry[1].endpoint===endpoint,'scope_changed');
    if(retire){check(entry,'scope_changed');await txn.delete(entry[0]);}
  });
}

// Match contracts::migration::slot. The native subject's schema discriminator
// is not part of the retry-slot principal.
export function retrySlot({selector,subject:{authority_id,principal_id}}){
  return hash({...selector,principal:{authority_id,principal_id}},'Climax\0retry-slot\0v2\0');
}

function originalQuery(b){
  return {binding:null,target_ref:b.target.host_ref,operation_ref:b.reference,request_id:crypto.randomUUID(),
    target:b.context.target,selector:b.context.selector,expected_subject:b.context.subject,
    recovery_hint:b.fingerprint&&b.expected?{owner:b.expected,original_request_fingerprint:b.fingerprint}:null};
}

async function update(storage,b,change){
  return storage.transaction(async txn=>{
    const current=await txn.get(key(b.reference));
    check(current&&same(current.context,b.context)&&current.route===b.route,'scope_changed');
    for(const k of ['expected','owner','fingerprint','attempt_id','receipt','plan']){
      if(current[k]!=null&&change[k]!=null)check(same(current[k],change[k]),'scope_changed');
    }
    check(!current.owner||!change.expected||same(current.owner,change.expected),'scope_changed');
    check(!change.owner||!current.expected||same(change.owner,current.expected),'scope_changed');
    const next={...current,...change};
    if(!same(current,next))await txn.put(key(b.reference),next);
    return next;
  });
}

/** A new, explicit intent. The generation and subject come from current native
 * reads. Probe the exact recovery operation before reserving a new send. A
 * non-disclosing response does not authorize replay of any previous intent. */
export async function submitNative(storage,transport,route,target,q,signal,expires,protect){
  exact(q,['action','route','reference','command']);
  check(q.action==='submit'&&q.route===route&&isReference(q.reference),'scope_changed');
  const bind={binding:null,target_ref:target.host_ref};
  const {capabilities}=await transport.describe({...bind,request_id:crypto.randomUUID()},signal);
  check(capabilities.read&&capabilities.execute,'denied');
  const request=await transport.prepareInventory({...bind,request_id:crypto.randomUUID()},signal);
  const {inventory}=await transport.dispatch({...bind,request,recovery_context:null},signal);
  check(/^[a-f0-9]{64}$/.test(inventory.execution_generation),'lookup_unavailable');
  const request_id='g-'+inventory.execution_generation+'.'+crypto.randomUUID().replaceAll('-','');
  const prepared=protect(await transport.prepareSubmit({...bind,request_id,command:q.command,deadline_ms:expires},signal));
  const context=prepared.recovery_context,frozen=prepared.request.request.request;
  const b={reference:q.reference,route,target,context,owner:null,expected:null,fingerprint:null,attempt_id:null,receipt:null,plan:null,
    identity:hash(frozen.target_identity),invocation:nativeDigest('invocation',frozen.invocation)};
  let probe;
  try{probe=await transport.recover(originalQuery(b),signal);}
  catch{check(false,'lookup_unavailable');}
  check(probe.state==='unconfirmed','request_conflict');
  const ready=()=>!signal.aborted&&Date.now()<Math.min(expires,frozen.bounds.lifetime.deadline_ms);
  check(ready(),'not_sent');
  await reserve(storage,b);
  if(!ready()){
    await storage.delete(key(b.reference));
    check(false,'not_sent');
  }
  try{
    const ack=protect(await transport.dispatch({...bind,request:prepared.request,recovery_context:context},signal));
    await update(storage,b,{expected:ack.owner}); // Acknowledgement is not an inspection.
    return ack;
  }catch(error){
    // A failed update cannot erase the already committed original selector.
    if(error.recovery){
      const h=protect(error.recovery);
      await update(storage,b,{expected:h.owner,fingerprint:h.original_request_fingerprint}).catch(()=>{});
    }
    check(false,'delivery_unconfirmed');
  }
}

async function matchObservation(storage,b,response){
  const {inspection:i,settlement:v}=response,t=i.t0;
  const {principal,principal_generation,membership_revision,authority_generation,...identity}=t.identity;
  // The native /2 backend checks the signed retry-owner context against T0.
  // Independently bind that slot and the prepared material before disclosure,
  // even when the first response and its possible owner hint were both lost.
  check(same(principal,b.context.subject)&&same(i.target,b.context.target)&&hash(identity)===b.identity
    &&t.retry_slot===retrySlot(b.context)&&t.invocation_digest===b.invocation,'scope_changed');
  check((!b.attempt_id||b.attempt_id===i.attempt_id)&&(!b.receipt||b.receipt===v.receipt_digest),'scope_changed');
  return update(storage,b,{owner:i.owner,expected:i.owner,fingerprint:t.request_fingerprint,plan:i.plan_digest,
    ...(i.attempt_id?{attempt_id:i.attempt_id}:{}),...(v.receipt_digest?{receipt:v.receipt_digest}:{})});
}

export async function nativeControl(storage,transport,route,target,q,signal,protect){
  exact(q,['action','route','reference','owner','cursor']);
  check(['status','collect','cancel','retire'].includes(q.action)&&isReference(q.reference)&&Number.isSafeInteger(q.cursor)
    &&q.cursor>=0&&(q.action==='collect'||q.cursor===0));
  const b=await storage.get(key(q.reference));
  check(b&&q.route===route&&b.route===route&&sameTarget(b.target,target),'scope_changed');
  if(q.owner!==null)nativeOwner(q.owner);
  check((q.action==='status'&&q.owner===null)||b.owner&&same(q.owner,b.owner),'scope_changed');
  const found=protect(await transport.recover(originalQuery(b),signal));
  check(found.state==='original','delivery_unconfirmed');
  signal.throwIfAborted();
  const current=await matchObservation(storage,b,found.status);
  signal.throwIfAborted();
  if(q.action==='retire'){
    const {settlement,inspection}=found.status;
    check(settlement.state==='quiescent'&&inspection.settlement?.terminal===true
      &&inspection.settlement.outcome!=='outcome_unknown','settlement_pending');
    await storage.transaction(async txn=>{
      check(same(await txn.get(key(q.reference)),current),'scope_changed');
      await txn.delete(key(q.reference));
    });
    return ()=>({retired:true});
  }
  if(q.action==='status')return ()=>found.status;
  let bound=current;
  return async cursor=>{
    const id=crypto.randomUUID();
    const request={host_ref:target.host_ref,action:q.action,request:{schema:'climax.ingress-control/2',
      action:q.action,owner:current.owner,request_id:id,auth_evidence_ref:id,cursor}};
    const result=protect(await transport.dispatch({binding:null,target_ref:target.host_ref,request,recovery_context:null},signal));
    if(q.action==='collect')bound=await matchObservation(storage,bound,result);
    return result;
  };
}
