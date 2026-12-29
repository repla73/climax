import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { canonical, parse, digest, sha, checkRequest, checkPhysical, project, shape, createWorker } from './api.mjs';
const corpus=JSON.parse(readFileSync(new URL('./corpus.json',import.meta.url)));
const fixtures=corpus.fixtures;
const clone=v=>structuredClone(v);
function resolve(v) {
  if(v && typeof v==='object') {
    if(v.$fixture)return clone(fixtures[v.$fixture]);
    if(Array.isArray(v))return v.map(resolve);
    return Object.fromEntries(Object.entries(v).map(([k,x])=>[k,resolve(x)]));
  }return v;
}
function inputBytes(a) {
  if(a.raw_hex!==undefined)return Buffer.from(a.raw_hex,'hex');
  const {kind,count:n}=a.generate;
  if(kind==='depth')return Buffer.from('['.repeat(n)+'0'+']'.repeat(n));
  if(kind==='array')return Buffer.from('['+Array(n).fill('0').join(',')+']');
  if(kind==='string')return Buffer.from('"'+'a'.repeat(n)+'"');
  if(kind==='bytes')return Buffer.alloc(n,32);
  if(kind==='object')return Buffer.from(JSON.stringify(Object.fromEntries(Array.from({length:n},(_,i)=>['k'+i,i]))));
  if(kind==='nodes')return Buffer.from(JSON.stringify(Array.from({length:Math.floor((n+1023)/1024)},()=>Array(1023).fill(0))));
  throw Error(kind);
}
let vectors=0;
for(const c of corpus.cases) {
  if(!['schema','canonical','canonical-boundary','contract-boundary','committed','digest'].includes(c.operation))continue;
  const a=resolve(c.args);
  for(const change of c.changes??[]) {
    const parts=change.path.slice(1).split('/').map(p=>p.replaceAll('~1','/').replaceAll('~0','~'));
    let obj=a;for(const k of parts.slice(0,-1))obj=obj[k];
    if(change.remove)delete obj[parts.at(-1)];else obj[parts.at(-1)]=clone(change.value);
  }
  let result,error;
  try {
    if(c.operation==='schema'){shape(a.value,a.definition);result='valid';}
    else if(c.operation==='contract-boundary') {
      const command=a.value.invocation.commands[0];command.argv=['x',''];
      const padding=a.padding??'x',unit=canonical(padding).length-2,needed=a.canonical_bytes-canonical(a.value).length;
      command.argv[1]=padding.repeat(Math.floor(needed/unit))+'x'.repeat(needed%unit);
      assert.equal(canonical(a.value).length,a.canonical_bytes);shape(a.value,a.definition);
      a.carrier[a.carrier_field]=canonical(a.value).toString('hex');shape(a.carrier,a.carrier_definition);result='valid';
    } else if(c.operation==='digest')result=digest(a.domain,a.value);
    else {const v=parse(inputBytes(a),c.operation==='committed');result=c.operation==='canonical-boundary'?'valid':canonical(v).toString('hex');}
  } catch(e) {error=e.code??String(e);}
  assert.deepEqual(error?{error}:{result},c.expect,c.id);vectors++;
}
function request(plan,action='execute',id='request-1') {
  const p=clone(plan),permit=clone(fixtures.t1);
  p.invocation_digest=digest('invocation',p.invocation);
  Object.assign(permit,{owner:p.owner,identity:p.identity,endpoint:p.components.supervisor,plan_digest:digest('plan',p),invocation_digest:p.invocation_digest});
  return {schema:'climax.pi-request/1',action,owner:p.owner,attempt_id:permit.attempt_id,plan_hex:canonical(p).toString('hex'),
    plan_digest:digest('plan',p),invocation_hex:canonical(p.invocation).toString('hex'),invocation_digest:p.invocation_digest,
    permit_hex:action==='execute'?canonical(permit).toString('hex'):null,worker:p.components.pi,cursor:0,request_id:id};
}
function physical(q) {
  const p=JSON.parse(Buffer.from(q.plan_hex,'hex')),receipt=clone(fixtures.receipt),consumption=clone(fixtures.consumption);
  Object.assign(consumption,{owner:q.owner,attempt_id:q.attempt_id,endpoint:p.components.supervisor});
  if(q.permit_hex)consumption.permit_digest=digest('permit',JSON.parse(Buffer.from(q.permit_hex,'hex')));
  Object.assign(receipt,{owner:q.owner,attempt_id:q.attempt_id,writer:p.components.supervisor,plan_digest:q.plan_digest,invocation_digest:q.invocation_digest,consumption_digest:digest('consumption',consumption)});
  const response=clone(fixtures['supervisor-'+(q.action==='execute'?'start':q.action)+'-response']);
  Object.assign(response,{owner:q.owner,attempt_id:q.attempt_id,writer:p.components.supervisor,request_id:q.request_id,plan_digest:q.plan_digest,cursor:q.cursor,receipt_digest:digest('receipt',receipt)});
  if(q.action==='collect') {response.output={cursor:q.cursor,next_cursor:q.cursor,stdout_hex:'',stderr_hex:'',eof:true};response.output_digest=digest('output',response.output);}
  return {response,receipt,consumption};
}
const binding={worker:clone(fixtures.plan.components.pi),endpoint:clone(fixtures.plan.components.supervisor)};
let dispatches=0, reservations=0, updates=0, current;
const backend={reserve:async()=>{reservations++;},update:async()=>{updates++;},forward:async(raw,signal)=>{
  dispatches++;assert.equal(raw,current.raw);assert.equal(signal,current.signal);
  const q=JSON.parse(Buffer.from(raw,'hex'));assert.deepEqual(q,current.request);return physical(q);
}};
const worker=await createWorker(clone(binding),process.cwd(),backend);
for(const [i,name] of ['plan','plan-novel','plan-shell','plan-script'].entries()) {
  const plan=clone(fixtures[name]);plan.owner.operation_id=plan.operation_id='form-'+i;plan.retry.key='form-'+i;
  const q=request(plan,'execute','exact-'+i),raw=canonical(q),signal=new AbortController().signal;
  current={request:q,raw:raw.toString('hex'),signal};const seen=[];
  const result=await worker.call(raw,signal,u=>seen.push(u.toString('hex')));
  assert.equal(seen.length,2);assert.equal(seen.at(-1),result.toString('hex'));
  assert.deepEqual(seen.map(x=>JSON.parse(Buffer.from(x,'hex')).sequence),[2*i+1,2*i+2]);
  assert.equal(JSON.parse(result).terminal,false);assert.equal(worker.counters().toolCalls,i+1);
  const before=dispatches,replayed=[];
  assert.deepEqual(await worker.call(raw,signal,u=>replayed.push(u.toString('hex'))),result);
  assert.deepEqual(replayed,seen);assert.equal(dispatches,before);
  await assert.rejects(()=>worker.call(canonical({...q,request_id:'duplicate-attempt-'+i}),signal,()=>{}),/outcome_unknown/);
  const changed={...q,cursor:1};await assert.rejects(()=>worker.call(canonical(changed),signal,()=>{}));
}
const history=worker.snapshot(),restored=await createWorker(clone(binding),process.cwd(),backend,history);
const first=history[0],before=dispatches;
assert.equal((await restored.call(Buffer.from(first.request_hex,'hex'),new AbortController().signal,()=>{})).toString('hex'),first.updates_hex.at(-1));
assert.equal(dispatches,before);assert.equal(restored.counters().toolCalls,0);
const controller=new AbortController();controller.abort();
const aborted=request(fixtures.plan,'execute','abort-before');
assert.equal(JSON.parse(await worker.call(canonical(aborted),controller.signal,()=>{})).kind,'rejected');assert.equal(dispatches,before);
for(const action of ['cancel','collect']) {
  const q=request(fixtures.plan,action,action),signal=new AbortController().signal;
  current={request:q,raw:canonical(q).toString('hex'),signal};
  const result=JSON.parse(await worker.call(canonical(q),signal,()=>{}));
  assert.equal(result.kind,action==='cancel'?'cancel_ack':'collected');assert.equal(result.terminal,false);
}
let invalid=0;
const q=request(fixtures.plan),raw=canonical(q);
for(const bad of [Buffer.from('{}'),Buffer.from('{"x":0,"x":1}'),Buffer.from('{"x":1e0}'),Buffer.from('{"x":-0}'),
  Buffer.from([255]),Buffer.concat([raw,Buffer.from(' ')]),raw.subarray(0,-1),Buffer.alloc(1048577),
  Buffer.from('['.repeat(34)+'0'+']'.repeat(34)),Buffer.from('{"\\u0061":1,"a":2}')]) {
  assert.throws(()=>checkRequest(bad,binding));invalid++;
}
for(const [path,value] of [['schema','climax.pi-request/2'],['request_id',''],['cursor',1],['plan_digest','0'.repeat(64)],['invocation_digest','0'.repeat(64)],
  ['worker/build_digest','0'.repeat(64)],['worker/generation','stale'],['worker/protocol','climax.local/2'],['worker/store_generation','stale'],['owner/store_generation','stale'],['owner/operation_id','wrong'],['attempt_id','wrong'],['permit_hex',null],['extra',true]]) {
  const changed=clone(q),parts=path.split('/');let o=changed;for(const k of parts.slice(0,-1))o=o[k];o[parts.at(-1)]=value;
  assert.throws(()=>checkRequest(canonical(changed),binding),path);invalid++;
}
let seed=7307;
for(let i=0;i<512;i++) {
  seed=(Math.imul(seed,1664525)+1013904223)>>>0;
  const bad=Buffer.from(raw);bad[seed%bad.length]=0;assert.throws(()=>checkRequest(bad,binding));invalid++;
}
const checked=checkRequest(raw,binding),p=physical(q);
for(const mutate of [x=>x.response.worker={},x=>x.response.request_id='wrong',x=>x.response.terminal=true,
  x=>x.receipt.owner.operation_id='wrong',x=>x.receipt.invocation_digest='0'.repeat(64),x=>x.consumption.permit_digest='0'.repeat(64)]) {
  const bad=clone(p);mutate(bad);assert.throws(()=>checkPhysical(bad,checked));invalid++;
}
// Recompute every carrier digest. A self-consistent hash cannot fix a changed scope.
for (const mutate of [
  x=>x.retry.principal.subject='other', x=>x.retry.scope.workspace_ref='other',
  x=>x.authority.grant.host_generation='99', x=>x.bounds.run_as='other',
  x=>x.bounds.profile_digest='0'.repeat(64), x=>x.invocation.cwd.root_identity='0'.repeat(64),
  x=>x.invocation.commands[0].executable_digest=null, x=>x.invocation.commands[0].executable='tool',
  x=>x.invocation.environment.push({name:'SECRET',kind:'secret_ref',ref:'not-in-plan'}),
  x=>x.invocation.environment.push({name:'A',kind:'literal',value:'out-of-order'}),
]) {
  const plan=clone(fixtures.plan);mutate(plan);
  assert.throws(()=>checkRequest(canonical(request(plan)),binding),String(mutate));invalid++;
}
const stalePermit=JSON.parse(Buffer.from(q.permit_hex,'hex'));
stalePermit.sequence=stalePermit.t0_sequence;
assert.throws(()=>checkRequest(canonical({...q,permit_hex:canonical(stalePermit).toString('hex')}),binding));invalid++;
for (const sequence of [p.consumption.sequence,p.response.sequence+1]) {
  const bad=clone(p);bad.receipt.sequence=sequence;bad.response.receipt_digest=digest('receipt',bad.receipt);
  assert.throws(()=>checkPhysical(bad,checked));invalid++;
}
// A lost projection ACK must not expose the tentative update to another call or a restart.
for (const final of [false,true]) {
  let sent=0;
  const lost=await createWorker(clone(binding),process.cwd(),{
    reserve:async()=>{}, update:async(_r,_u,complete)=>{if(complete===final) throw Error('ack lost');},
    forward:async()=>{sent++;return physical(q);}
  });
  const signal=new AbortController().signal;
  await assert.rejects(()=>lost.call(raw,signal,()=>{}),/outcome_unknown/);
  assert.equal(lost.snapshot()[0].updates_hex.length,Number(final));
  const recovered=await createWorker(clone(binding),process.cwd(),backend,lost.snapshot());
  for (const original of [lost,recovered]) {
    const replay=[];
    await assert.rejects(()=>original.call(raw,signal,u=>replay.push(JSON.parse(u).kind)),/outcome_unknown/);
    assert.deepEqual(replay,final?['progress']:[]);
  }
  assert.equal(sent,Number(final));assert.equal(recovered.counters().toolCalls,0);
}
const retainedCollection=worker.snapshot().at(-1);
for (const mutate of [
  x=>x.kind='cancel_ack',
  x=>x.output_digest='0'.repeat(64),
  x=>{x.output.next_cursor++;x.output_digest=digest('output',x.output);},
  x=>x.receipt_digest=null,
]) {
  const bad=clone(retainedCollection);bad.ordinal=1;
  const update=JSON.parse(Buffer.from(bad.updates_hex[0],'hex'));update.sequence=2;mutate(update);
  bad.updates_hex[0]=canonical(update).toString('hex');
  await assert.rejects(()=>createWorker(clone(binding),process.cwd(),backend,[bad]));invalid++;
}
const unacknowledged=clone(first);unacknowledged.complete=false;
await assert.rejects(()=>createWorker(clone(binding),process.cwd(),backend,[unacknowledged]),/invalid_history/);invalid++;
// Even on restart, an observation with its own valid receipt must bind the original permit.
const misplaced=await createWorker(clone(binding),process.cwd(),{
  reserve:async()=>{},update:async()=>{},forward:async bytes=>physical(JSON.parse(Buffer.from(bytes,'hex')))
},history);
const firstPlan=checkRequest(Buffer.from(first.request_hex,'hex'),binding).plan;
const collectOriginal=request(firstPlan,'collect','first-collect');
await assert.rejects(()=>misplaced.call(canonical(collectOriginal),new AbortController().signal,()=>{}),/binding_mismatch/);invalid++;
// Changing the request ID cannot change retained bytes at the same original cursor.
const readPage=(reader,id)=>reader.call(canonical(request(fixtures.plan,'collect',id)),new AbortController().signal,()=>{});
const pages={reserve:async()=>{},update:async()=>{},forward:async raw=>{
  const req=JSON.parse(Buffer.from(raw,'hex')),reply=physical(req);
  const bytes=Buffer.from(req.request_id==='conflicting-page'?'y':'x');
  reply.receipt.stdout={retained_bytes:bytes.length,digest:sha(bytes)};
  reply.response.receipt_digest=digest('receipt',reply.receipt);
  reply.response.output={cursor:0,next_cursor:1,stdout_hex:bytes.toString('hex'),stderr_hex:'',eof:true};
  reply.response.output_digest=digest('output',reply.response.output);
  return reply;
}};
const pageWorker=await createWorker(clone(binding),process.cwd(),pages);
const page=JSON.parse(await readPage(pageWorker,'first-page'));
const pageReload=await createWorker(clone(binding),process.cwd(),pages,pageWorker.snapshot());
assert.deepEqual(JSON.parse(await readPage(pageReload,'identical-page')).output,page.output);
await assert.rejects(()=>readPage(pageReload,'conflicting-page'),/retry_conflict/);invalid++;
let pendingForward;
const slow=await createWorker(clone(binding),process.cwd(),{reserve:async()=>{},update:async()=>{},forward:()=>new Promise((_resolve,reject)=>{pendingForward=reject;})});
const pending=slow.call(raw,new AbortController().signal,()=>{});
while(!pendingForward)await new Promise(r=>setTimeout(r,1));
await assert.rejects(()=>slow.call(canonical(request(fixtures.plan,'cancel','saturated')),new AbortController().signal,()=>{}),/queue_full/);
pendingForward(Error('lost backend'));await assert.rejects(()=>pending,/outcome_unknown/);
const retained=slow.snapshot(),restart=await createWorker(clone(binding),process.cwd(),backend,retained);
await assert.rejects(()=>restart.call(raw,new AbortController().signal,()=>{}),/outcome_unknown/);
assert.equal(restart.counters().toolCalls,0);
assert.deepEqual(Object.fromEntries(Object.entries(worker.counters()).filter(([k])=>k!=='toolCalls')),{credentials:0,modelStore:0,forbiddenActions:0});
console.log(JSON.stringify({schema_vectors:vectors,invalid,fidelity_forms:4,dispatches,reservations,updates,replay:true,pending_restart:true,abort:true,saturation:true,counters:worker.counters()}));
