import assert from 'node:assert/strict';
import test from 'node:test';
import {readFile,mkdtemp,mkdir,chmod,writeFile,symlink,link,unlink,rm} from 'node:fs/promises';
import {join} from 'node:path';
import {fileURLToPath} from 'node:url';
import * as fs from 'node:fs/promises';
const testRoot=process.env.CLIMAX_TEST_ROOT??fileURLToPath(new URL('../../../',import.meta.url));
import {nativeDigest} from '../../carriers/src/native-v2.mjs';
import {sha,canonical} from '../dist/bytes.js';
import {localOperator,AttemptJournal} from '../dist/local-native.js';
const corpus=JSON.parse(await readFile(new URL('../../../tests/conformance/climax/v2/corpus.json',import.meta.url))).fixtures;
const clone=x=>structuredClone(x),signal=()=>new AbortController().signal;
const owner={runtime:'climax-target',broker_ref:'broker-a',broker_generation:'1',store_uuid:'store-a',store_generation:'1',operation_id:'operation-a'};
class Journal {
  rows=new Map();fail=null;
  async reserve(id,input){if(this.rows.has(id))return false;this.rows.set(id,{intent:{schema:'climax.local-attempt/1',operation_id:id,input:clone(input)}});return true;}
  async put(id,name,value){if(this.fail===name)throw Error('fault');const row=this.rows.get(id);if(row[name])assert.deepEqual(row[name],value);else row[name]=clone(value);}
  async read(id,name){return clone(this.rows.get(id)?.[name]??null);}
  async list(){return [...this.rows.keys()];}
}
function fixture(role='executable'){
 const identity=clone(corpus['public-request'].target_identity);identity.broker={ref:owner.broker_ref,generation:owner.broker_generation};
 const profile={identity,target:{host_ref:identity.host_ref,host_generation:identity.host_generation,broker_ref:owner.broker_ref,broker_generation:owner.broker_generation},bounds:clone(corpus['execution-entitlement'].bounds),workspace:'/private/workspace',shell:'/materials/sh',timeout_ms:1000,validity:{kind:'until_revoked'}};
 profile.bounds.limits.memory_bytes=16777216;
 const journal=new Journal(),calls=[],state={submits:0,controls:0,lookup:0,deny:false,controlDeny:false,lost:false,vacant:false,cancelLost:false};
 const configuration={schema:'climax.operator-client/1',operator_uid:process.getuid(),authority:{socket:'/private/authority.sock',uid:process.getuid()},broker:{socket:'/private/operator.sock',uid:process.getuid()},attempts:'/private/attempts'};
 const authority={async exchange(q){calls.push(clone(q));assert.equal(q.session,null);assert.equal(q.schema,'climax.control-service/1');const b=q.body;
  if(b.command==='inspect')return {ok:{revision:4,configuration:{desired:{profiles:{default:profile}}}}};
  if(b.command==='authorize_files'&&state.deny)return {error:'permission_denied'};
  if(['authorize_inventory','authorize_files'].includes(b.command))return {ok:{request:b.request,authorization:{native:true}}};
  if(b.command==='authorize_execution'){
   if(state.deny)return {error:'entitlement_required'};
   const request=clone(b.request);request.target_identity.principal=identity.principal;request.target_identity.principal_generation=identity.principal_generation;request.target_identity.membership_revision=identity.membership_revision;request.target_identity.authority_generation=identity.authority_generation;request.retry.principal=identity.principal;
   return {ok:{request,authorization:{native:true}}};
  }
  if(b.command==='authorize_operation'){if(state.controlDeny)return {error:'permission_denied'};return {ok:{request:b.request,authorization:{native:true}}};}
  throw Error('unexpected '+b.command);
 }};
 const transport={async exchange(q){if(q.schema==='climax.packaged-host-binding/1')return {error:null,result:{target:profile.target}};
  assert.equal(q.schema,'climax.packaged-retry-lookup/1');state.lookup++;const saved=journal.rows.get(q.retry.key).dispatch;assert.deepEqual(clone(q.retry),saved.retry);assert.equal(q.request_hex,saved.request_hex);
  return {error:null,result:state.lookupReply??(state.vacant?{result:'vacant',required_reservations:['a'.repeat(64)],runnable:false}:{result:'existing',disposition:'reference_original_owner',runnable:false,owner})};
 }};
 const broker={async inventory(q,e){assert.deepEqual(e,{native:true});return {target:q.target,profiles:[],policy:{},host_revision:4,mode:'online',executables:[{path:'/materials/sh',sha256:'a'.repeat(64),...(role===undefined?{}:{role})}],...(state.generation===undefined?{}:{execution_generation:state.generation})};},
  async submit(q,e){state.submits++;assert.deepEqual(e,{native:true});assert.ok(journal.rows.get(q.retry.key).dispatch,'durable request before dispatch');if(state.lostWithOwner)throw Object.assign(Error('lost'),{recovery:{owner:state.recoveryOwner??owner}});if(state.lost)throw Error('lost');return {owner:state.ackOwner??owner};},
  async history(q){assert.deepEqual(clone(q),owner);return {signed:true};},
  async control(q,e){state.controls++;assert.deepEqual(e,{native:true});
   if(q.action==='cancel'){assert.deepEqual(journal.rows.get('op-test').cancel.request,clone(q));if(state.cancelLost)throw Error('lost cancel');return {owner,request_id:q.request_id,cancel_requested:true,termination_proven:false};}
   if(q.action==='status')return {owner,initiator:identity.principal,outcome:'running',terminal:false,cancel_requested:false};
   return {owner,initiator:identity.principal,plan:null,settlement:null,receipt:null,cursor:q.cursor,output:null};
  }};
 const dependencies={authority,transport,broker,journal,clock:()=>10000};
 const client=()=>localOperator(configuration,dependencies);
 const input={request_id:'op-test',commands:[{kind:'exec',executable:'/materials/sh',argv:['-c','printf hello']} ]};
 return {client,input,state,calls,journal,configuration,dependencies,profile};
}
test('ordinary local actor preserves arbitrary argv and writes original bytes before one submit',async()=>{
 const f=fixture(),r=await f.client().run('default',f.input,signal());assert.equal(r.operation_id,'op-test');assert.equal(f.state.submits,1);
 const saved=f.journal.rows.get('op-test');assert.equal(saved.request.request.invocation.commands[0].argv[2],'printf hello');
 assert.equal(Object.hasOwn(saved.request.request.retry,'principal'),false);assert.deepEqual(saved.dispatch.retry.principal,corpus['public-request'].target_identity.principal);
 assert.deepEqual(saved.result.owner,owner);assert.equal(JSON.stringify(saved).includes('authorization'),false);
 const repeated=await f.client().run('default',f.input,signal());assert.equal(repeated.submitted,false);assert.equal(f.state.submits,1);
 await assert.rejects(f.client().run('default',{...f.input,commands:[{kind:'exec',executable:'/materials/sh',argv:['other']}]},signal()),/request_conflict/);
});
test('compaction racing cancellation keeps its durable intent until terminal observation',async()=>{
 const root=await mkdtemp(join(testRoot,'local-cancel-test-'));
 try {
  const journal=new AttemptJournal(root),id='op-test',intent={request_id:'cancel-'+id};
  await journal.reserve(id,{});
  await journal.put(id,'dispatch',{});
  await journal.put(id,'cancel',intent);
  await journal.compact(id,{reference:id});
  const restart=new AttemptJournal(root);
  assert.deepEqual(clone(await restart.read(id,'cancel')),intent);
  assert.deepEqual((await fs.readdir(join(root,id))).sort(),['cancel.json','reference.json']);
  await assert.rejects(restart.put(id,'cancel',{request_id:'different'}),/receipt_conflict/);
  await restart.keep(id,['reference'],true);
  assert.deepEqual(await fs.readdir(join(root,id)),['reference.json']);
 }finally{await rm(root,{recursive:true,force:true});}
});
for(const cut of ['two-links','removed-dispatch','opened-dispatch','foreign-link'])test('cancel during reference publication: '+cut,async()=>{
 const f=await realReceiptFixture();
 try{
  await f.client().run('default',f.input,signal());
  const id='op-test',path=join(f.root,id);
  const sent=await f.real.read(id,'dispatch');
  const row={schema:'climax.local-reference/1',operation_id:id,broker:f.configuration.broker,
   input_sha256:sha(canonical({profile:'default',command:f.input})),retry:sent.retry,
   request_sha256:sha(Buffer.from(sent.request_hex,'hex'))};
  const reached=Promise.withResolvers(),resume=Promise.withResolvers();
  let reads=0,queries=0,controls=0;
  const writer=new AttemptJournal(f.root,process.getuid(),{...fs,async link(src,dst){
   await fs.link(src,dst);reached.resolve();await resume.promise;
  }});
  let unlinked=false;
  const reader=new AttemptJournal(f.root,process.getuid(),{...fs,async open(name,...args){
   const file=await fs.open(name,...args);
   if(cut==='opened-dispatch'&&name===join(path,'dispatch.json')){
    await f.real.put(id,'reference',row);
    await fs.unlink(name);
    assert.equal((await file.stat()).nlink,0);unlinked=true;
   }
   return file;
  }});
  const read=reader.read.bind(reader);
  reader.read=async(key,name)=>{
   if(name!=='reference')return read(key,name);
   reads++;
   if(cut==='removed-dispatch'&&reads===1){
    assert.equal(await read(key,name),null);
    await f.real.put(key,name,row);
    await fs.unlink(join(path,'dispatch.json'));
    return null;
   }
   try{return await read(key,name);}finally{resume.resolve();}
  };
  const publishing=cut.endsWith('-dispatch')?null:writer.put(id,'reference',row);
  if(publishing)await reached.promise;
  if(cut==='foreign-link')await fs.link(join(path,'reference.json'),join(path,'untrusted'));
  const client=localOperator(f.configuration,{...f.dependencies,journal:reader,
   transport:{async exchange(q){
    assert.equal(q.schema,'climax.packaged-retry-reference/1');assert.equal(q.cancel_history,true);
    assert.equal(q.request_sha256,row.request_sha256);queries++;
    return {error:null,result:{result:'existing',owner,disposition:'reference_original_owner',runnable:false}};
   }},
   broker:{...f.dependencies.broker,async control(q){
    controls++;assert.deepEqual((await read(id,'cancel')).request.request_id,'cancel-op-test');
    return {owner,request_id:q.request_id,cancel_requested:true,termination_proven:false};
   }}});
  const cancel=client.operation('cancel',id,0,signal());
  if(cut==='foreign-link')await assert.rejects(cancel,/receipt_custody/);
  else assert.deepEqual((await cancel).owner,owner);
  await publishing;
  assert.equal(unlinked,cut==='opened-dispatch');
  assert.ok(reads>=2);assert.equal(queries,cut==='foreign-link'?0:1);
  assert.equal(controls,queries);assert.equal(f.state.submits,1);
 }finally{await f.cleanup();}
});

test('unavailable original lookup preserves the request ID and recovery direction without dispatch',async()=>{
 const f=fixture(),id=f.input.request_id;
 await f.client().run('default',f.input,signal());
 const lookup=f.dependencies.transport.exchange;
 let reads=0;
 f.dependencies.transport.exchange=async q=>{
  assert.equal(q.schema,'climax.packaged-retry-lookup/1');
  reads++;
  throw Object.assign(Error('unavailable'),{code:'unavailable'});
 };
 for(const action of ['collect','status','cancel','repeat']){
  const call=action==='repeat'?f.client().run('default',f.input,signal()):f.client().operation(action,id,0,signal());
  await assert.rejects(call,{code:'unavailable',operation_id:id,recovery:'query_original_retry'});
 }
 assert.equal(reads,4);
 assert.equal(f.state.controls,0);
 assert.equal(f.state.submits,1);
 assert.equal(f.journal.rows.get(id).cancel,undefined);
 f.dependencies.transport.exchange=lookup;
 assert.deepEqual((await f.client().operation('collect',id,0,signal())).owner,owner);
 assert.equal(f.state.submits,1);
});

test('on-disk references compact after submission and retire after confirmed delivery',async()=>{
 const f=fixture();
 const root=await mkdtemp(join(testRoot,'local-retention-test-'));
 try {
  const journal=new AttemptJournal(root);
  const generation='a'.repeat(64),id=`g-${generation}.example`;
  const input={...f.input,request_id:id};
  f.state.generation=generation;
  let spent=false;
  const transport={async exchange(q){
   if(q.schema==='climax.packaged-host-binding/1')return {error:null,result:{target:f.profile.target}};
   if(q.schema==='climax.packaged-retry-reference/1'){
    assert.match(q.request_sha256,/^[a-f0-9]{64}$/);
    return {error:null,result:{result:'existing',owner,disposition:'reference_original_owner',runnable:false}};
   }
   assert.equal(q.schema,'climax.packaged-retry-lookup/1');
   return spent?{error:'history_unavailable',result:null}:
     {error:null,result:{result:'vacant',required_reservations:['b'.repeat(64)],runnable:false}};
  }};
  const broker=f.dependencies.broker;
  broker.submit=async()=>{spent=true;f.state.submits++;return {owner};};
  const client=localOperator({...f.configuration,attempts:root},{...f.dependencies,journal,transport});
  await client.run('default',input,signal());
  assert.deepEqual(await fs.readdir(join(root,id)),['reference.json']);
  const reference=await journal.read(id,'reference');
  assert.equal(reference.retry.key,id);
  const exchange=transport.exchange;
  transport.exchange=async q=>{
   assert.equal(q.schema,'climax.packaged-retry-reference/1');
   throw Object.assign(Error('unavailable'),{code:'unavailable'});
  };
  await assert.rejects(client.operation('collect',id,0,signal()),{code:'unavailable',operation_id:id,recovery:'query_original_retry'});
  assert.deepEqual(await journal.read(id,'reference'),reference);
  assert.equal(f.state.controls,0);
  transport.exchange=exchange;
  assert.equal(JSON.stringify(reference).includes('printf hello'),false);
  await writeFile(join(root,id,'access-intent.json'),'independent approval',{mode:0o600});
  await client.operation('collect',id,0,signal());
  assert.notEqual(await journal.read(id,'reference'),null);
  const confirm=digest=>client.operation('collect',id,0,signal(),digest);
  await assert.rejects(confirm('b'.repeat(64)),{code:'delivery_unconfirmed'});
  assert.deepEqual(await journal.read(id,'reference'),reference);
  const receipt={...corpus.receipt,owner},digest=sha(canonical(receipt));
  const settlement={...corpus.t2,owner,receipt_digest:nativeDigest('receipt',receipt)};
  const collect=broker.control;
  broker.control=async(q,e)=>({...await collect(q,e),receipt,settlement,
   output:{cursor:0,next_cursor:0,stdout_hex:'',stderr_hex:'',eof:true}});
  await assert.rejects(confirm('b'.repeat(64)),{code:'delivery_unconfirmed'});
  assert.deepEqual(await journal.read(id,'reference'),reference);
  await confirm(digest);
  assert.deepEqual(await fs.readdir(join(root,id)),['access-intent.json']);
  assert.equal((await client.operation('status',id,0,signal())).reason,'history_unavailable');
  assert.equal((await client.run('default',input,signal())).submitted,false);
  await unlink(join(root,id,'access-intent.json'));
  await fs.rmdir(join(root,id));
  for(const action of ['status','collect','cancel'])
    assert.deepEqual(await client.operation(action,id,0,signal()),
      {unresolved:true,reason:'history_unavailable',operation_id:id});
  await assert.rejects(client.run('default',input,signal()),/history_unavailable/);
  assert.equal(f.state.submits,1);
 }finally{await rm(root,{recursive:true,force:true});}
});
test('absent local records are unavailable without native work and custody remains required',async()=>{
 const f=fixture(),root=await mkdtemp(join(testRoot,'local-absent-test-'));
 try {
  const journal=new AttemptJournal(root),id='g-'+('a'.repeat(64))+'.missing';
  const client=localOperator({...f.configuration,attempts:root},{...f.dependencies,journal});
  for(const action of ['status','collect','cancel'])
   assert.deepEqual(await client.operation(action,id,0,signal()),
    {unresolved:true,reason:'history_unavailable',operation_id:id});
  assert.equal(f.calls.length,0);assert.equal(f.state.controls,0);
  assert.equal(f.state.lookup,0);assert.equal(f.state.submits,0);
  await symlink(join(root,'absent-target'),join(root,id));
  await assert.rejects(journal.read(id,'reference'));
  await unlink(join(root,id));await chmod(root,0o750);
  await assert.rejects(journal.read(id,'reference'),/receipt_custody/);
 }finally{await chmod(root,0o700);await rm(root,{recursive:true,force:true});}
});
test('generation change rejects a new stale intent without changing an admitted original ID',async()=>{
 const f=fixture(),first='a'.repeat(64),second='b'.repeat(64);
 f.state.generation=first;
 const original={...f.input,request_id:`g-${first}.original`};
 const result=await f.client().run('default',original,signal());
 assert.equal(result.operation_id,original.request_id);
 f.state.generation=second;
 await assert.rejects(f.client().run('default',{...f.input,request_id:`g-${first}.delayed`},signal()),/history_unavailable/);
 await assert.rejects(f.client().run('default',f.input,signal()),/history_unavailable/);
 assert.equal(f.state.submits,1);
 assert.equal((await f.client().run('default',original,signal())).submitted,false);
 const fresh={...f.input,request_id:`g-${second}.fresh`};
 assert.equal((await f.client().run('default',fresh,signal())).operation_id,fresh.request_id);
 assert.equal(f.state.submits,2);
});
test('a retained reservation with unavailable details never dispatches the same ID again',async()=>{
 const f=fixture();
 const root=await mkdtemp(join(testRoot,'local-reservation-test-'));
 try {
  const journal=new AttemptJournal(root);
  const id=f.input.request_id;
  assert.equal(await journal.reserve(id,{profile:'default',command:f.input}),true);
  await unlink(join(root,id,'intent.json'));
  const restarted=localOperator(f.configuration,{...f.dependencies,journal:new AttemptJournal(root)});
  const unavailable={unresolved:true,reason:'history_unavailable',operation_id:id};
  assert.deepEqual(await restarted.run('default',f.input,signal()),
    {operation_id:id,repeated:true,submitted:false,owner:unavailable});
  for(const action of ['status','collect','cancel'])
    assert.deepEqual(await restarted.operation(action,id,0,signal()),unavailable);
  assert.equal(f.state.submits,0);
  assert.equal(f.state.lookup,0);
  assert.equal(f.state.controls,0);
  await f.client().run('default',{...f.input,request_id:'new-operation'},signal());
  assert.equal(f.state.submits,1);
 }finally{await rm(root,{recursive:true,force:true});}
});
test('local acknowledgment reports the effective native limits without changing the grant',async()=>{
 const f=fixture();f.profile.timeout_ms=120000;
 Object.assign(f.profile.bounds.limits,{wall_ms:120000,cpu_ms:120000,disk_bytes:67108864,stdout_bytes:1048576,stderr_bytes:1048576});
 const before=structuredClone(f.profile),r=await f.client().run('default',f.input,signal());
 assert.equal(r.effective_limits.wall_ms,10000);assert.equal(r.effective_limits.cpu_ms,10000);
 assert.equal(r.effective_limits.disk_bytes,16777216);assert.equal(r.effective_limits.stdout_bytes,65536);assert.equal(r.effective_limits.stderr_bytes,65536);
 assert.deepEqual(r.effective_limits,f.journal.rows.get('op-test').request.request.bounds.limits);
 assert.equal(r.deadline_ms,20000);assert.deepEqual(f.profile,before);assert.equal(f.state.submits,1);
});
test('no explicit grant means no submit and no borrowed application identity',async()=>{
 const f=fixture();f.state.deny=true;await assert.rejects(f.client().run('default',f.input,signal()),/entitlement_required/);
 assert.equal(f.state.submits,0);assert.equal(f.journal.rows.get('op-test').dispatch,undefined);
 assert.deepEqual(await f.client().operation('status','op-test',0,signal()),{unresolved:true,reason:'not_dispatched',operation_id:'op-test'});
 assert.ok(f.calls.every(q=>q.session===null));
});
test('lost submit discovers original owner from exact retry after client restart without another submit',async()=>{
 const f=fixture();f.state.lost=true;await assert.rejects(f.client().run('default',f.input,signal()),/outcome_unknown/);
 assert.equal(f.journal.rows.get('op-test').result,undefined);const r=await f.client().operation('status','op-test',0,signal());
 assert.deepEqual(r.owner,owner);assert.equal(f.state.lookup,1);assert.equal(f.state.submits,1);assert.equal(f.state.controls,1);
});
test('modeled lost successful submit reply recovers by original ID through EOF without resubmission',async()=>{
 const f=fixture(),broker=f.dependencies.broker,submit=broker.submit.bind(broker);
 let withheld,attempts=0;const controls=[];
 // This is a dependency-level model, not a socket fault or a live process.
 broker.submit=async(q,e)=>{const ack=await submit(q,e);attempts++;withheld=clone(ack);throw Error('reply lost after successful acknowledgement');};
 broker.control=async(q,e)=>{assert.deepEqual(e,{native:true});assert.deepEqual(q.owner,owner);controls.push([q.action,q.cursor]);
  const base={owner,initiator:corpus['public-request'].target_identity.principal};
  if(q.action==='status')return {...base,outcome:'success',terminal:true,cancel_requested:false};
  assert.equal(q.action,'collect');assert.ok(q.cursor===0||q.cursor===1);
  return {...base,plan:{attempt_id:'attempt-1'},receipt:{attempt_id:'attempt-1',facts:{cleanup:'proven'}},settlement:{outcome:'success',terminal:true},cursor:q.cursor,
   output:{cursor:q.cursor,next_cursor:1,stdout_hex:q.cursor===0?'6f6b0a':'',stderr_hex:'',eof:q.cursor===1}};
 };
 await assert.rejects(f.client().run('default',f.input,signal()),e=>e.code==='outcome_unknown'&&e.operation_id==='op-test');
 assert.equal(attempts,1);assert.equal(f.state.submits,1);assert.deepEqual(withheld.owner,owner);
 const original=clone(f.journal.rows.get('op-test'));assert.equal(original.result,undefined);
 const status=await f.client().operation('status','op-test',0,signal());assert.deepEqual(status.owner,withheld.owner);assert.equal(status.terminal,true);assert.equal(status.outcome,'success');
 const first=await f.client().operation('collect','op-test',0,signal());assert.deepEqual(first.owner,withheld.owner);assert.deepEqual(first.output,{cursor:0,next_cursor:1,stdout_hex:'6f6b0a',stderr_hex:'',eof:false});
 assert.equal(first.receipt.facts.cleanup,'proven');assert.equal(first.settlement.outcome,'success');assert.equal(first.plan.attempt_id,first.receipt.attempt_id);
 const resumed=await f.client().operation('collect','op-test',first.output.next_cursor,signal());assert.deepEqual(resumed.owner,withheld.owner);
 assert.deepEqual(resumed.output,{cursor:1,next_cursor:1,stdout_hex:'',stderr_hex:'',eof:true});
 assert.deepEqual(controls,[['status',0],['collect',0],['collect',1]]);assert.equal(f.state.lookup,3);assert.equal(f.state.submits,1);assert.equal(attempts,1);
 const saved=f.journal.rows.get('op-test');for(const key of ['intent','request','dispatch'])assert.deepEqual(saved[key],original[key]);
 assert.deepEqual(saved.result,{schema:'climax.local-operation/1',operation_id:'op-test',owner,source:'original_retry_lookup',authoritative:false});
});
test('vacant original retry remains nonrunnable and never causes automatic replay',async()=>{
 const f=fixture();f.state.lost=true;f.state.vacant=true;await assert.rejects(f.client().run('default',f.input,signal()));
 const r=await f.client().run('default',f.input,signal());assert.equal(r.owner.reason,'no_reservation_observed');assert.equal(f.state.submits,1);
});
test('failed durable dispatch barrier prevents send; failed acknowledgement barrier preserves uncertain lookup',async()=>{
 const before=fixture();before.journal.fail='dispatch';await assert.rejects(before.client().run('default',before.input,signal()));assert.equal(before.state.submits,0);
 const after=fixture();after.journal.fail='result';await assert.rejects(after.client().run('default',after.input,signal()),/outcome_unknown/);assert.equal(after.state.submits,1);
 after.journal.fail=null;await after.client().operation('status','op-test',0,signal());assert.equal(after.state.lookup,1);assert.equal(after.state.submits,1);
});
test('revocation denies original owner controls and route replacement never reroutes',async()=>{
 const f=fixture();await f.client().run('default',f.input,signal());f.state.controlDeny=true;
 await assert.rejects(f.client().operation('collect','op-test',0,signal()),/permission_denied/);assert.equal(f.state.controls,0);
 f.configuration.broker.socket='/other/operator.sock';await assert.rejects(f.client().operation('status','op-test',0,signal()),/original_route_unavailable/);
});
test('explicit cancellation uses one persisted request identity across lost acknowledgements',async()=>{
 const f=fixture();await f.client().run('default',f.input,signal());f.state.cancelLost=true;
 await assert.rejects(f.client().operation('cancel','op-test',0,signal()),e=>e.code==='outcome_unknown'&&e.operation_id==='op-test');const first=f.journal.rows.get('op-test').cancel;
 f.state.cancelLost=false;await f.client().operation('cancel','op-test',0,signal());assert.deepEqual(f.journal.rows.get('op-test').cancel,first);assert.equal(f.state.submits,1);
});
test('operator identity cannot be selected from caller JSON',()=>{const f=fixture();f.configuration.operator_uid++;assert.throws(()=>f.client(),/operator_identity/);});
test('private immutable attempt files reject unsafe modes, symlinks and corrupt previous bytes',async()=>{
 const root=await mkdtemp(join(testRoot,'local-receipt-test-'));await chmod(root,0o700);
 try{
  const journal=new AttemptJournal(root);assert.equal(await journal.reserve('op-one',{command:'safe'}),true);assert.equal(await journal.reserve('op-one',{command:'safe'}),false);
  await journal.put('op-one','result',{owner});await journal.put('op-one','result',{owner});await assert.rejects(journal.put('op-one','result',{other:true}),/receipt_conflict/);
  await chmod(join(root,'op-one','result.json'),0o644);await assert.rejects(journal.read('op-one','result'),/receipt_custody/);
  await chmod(join(root,'op-one','result.json'),0o600);await link(join(root,'op-one','result.json'),join(root,'extra-link'));await assert.rejects(journal.read('op-one','result'),/receipt_custody/);await unlink(join(root,'extra-link'));
  await symlink(join(root,'op-one'),join(root,'op-link'));await assert.rejects(journal.reserve('op-link',{}),/receipt_custody/);
  await mkdir(join(root,'op-partial'),{mode:0o700});await writeFile(join(root,'op-partial','intent.json'),'{',{mode:0o600});await assert.rejects(journal.read('op-partial','intent'));
 }finally{await rm(root,{recursive:true,force:true});}
});

test('operation list excludes access attempts in the same private receipt tree',async()=>{
 const f=fixture();await f.client().run('default',f.input,signal());
 f.journal.rows.set('access-reviewed',{'access-intent':{schema:'climax.local-access-attempt/1'}});
 f.journal.rows.set('op-partial',{});
 assert.deepEqual(await f.client().list(),{operations:['op-test']});assert.equal(f.state.submits,1);
});
test('reconciled owner is persisted once and every later status verifies the exact retry',async()=>{
 const f=fixture();f.state.lost=true;await assert.rejects(f.client().run('default',f.input,signal()),/outcome_unknown/);
 await f.client().operation('status','op-test',0,signal());
 assert.deepEqual(f.journal.rows.get('op-test').result,{schema:'climax.local-operation/1',operation_id:'op-test',owner,source:'original_retry_lookup',authoritative:false});
 await f.client().operation('status','op-test',0,signal());
 assert.equal(f.state.lookup,2);assert.equal(f.state.submits,1);assert.equal(f.state.controls,2);
});
test('native recovery reference persists only the real original broker owner',async()=>{
 const f=fixture();f.state.lostWithOwner=true;await assert.rejects(f.client().run('default',f.input,signal()),/outcome_unknown/);
 assert.equal(f.journal.rows.get('op-test').result.source,'native_recovery_reference');
 await f.client().operation('status','op-test',0,signal());assert.equal(f.state.lookup,1);
 const other=fixture();other.state.lostWithOwner=true;other.state.recoveryOwner={...owner,broker_ref:'foreign'};
 await assert.rejects(other.client().run('default',other.input,signal()),/outcome_unknown/);
 assert.equal(other.journal.rows.get('op-test').result,undefined);
});
test('malformed or runnable lookup result never becomes an owner or execution',async()=>{
 for(const lookup of [
  {result:'vacant',required_reservations:['a'.repeat(64)],runnable:true},
  {result:'vacant',runnable:false},
  {result:'existing',owner,disposition:'new_owner',runnable:false},
  {result:'existing',owner:{...owner,operation_id:0},disposition:'reference_original_owner',runnable:false},
 ]){
  const f=fixture();f.state.lost=true;await assert.rejects(f.client().run('default',f.input,signal()));
  f.state.lookupReply=lookup;await assert.rejects(f.client().operation('status','op-test',0,signal()));
  assert.equal(f.journal.rows.get('op-test').result,undefined);assert.equal(f.state.submits,1);assert.equal(f.state.controls,0);
 }
});
test('original intent request and dispatch cannot be bypassed by cache recovery',async()=>{
 const mutate=[
  row=>{row.dispatch.request_hex+='\n';},
  row=>{row.dispatch.retry.key='different';},
  row=>{row.dispatch.operation_id='different';},
  row=>{row.request.request.invocation.commands[0].argv.push('changed');},
  row=>{delete row.dispatch;},
 ];
 for(const change of mutate){const f=fixture();await f.client().run('default',f.input,signal());change(f.journal.rows.get('op-test'));
  await assert.rejects(f.client().operation('status','op-test',0,signal()));assert.equal(f.state.controls,0);assert.equal(f.state.submits,1);}
});
test('changed signed command and mismatched acknowledgement never look accepted',async()=>{
 const before=fixture(),old=before.dependencies.authority.exchange.bind(before.dependencies.authority);
 before.dependencies.authority.exchange=async q=>{const result=await old(q);if(q.body.command==='authorize_execution')result.ok.request.invocation.commands[0].argv.push('injected');return result;};
 await assert.rejects(before.client().run('default',before.input,signal()),/binding_mismatch/);assert.equal(before.state.submits,0);
 const after=fixture();after.state.ackOwner={...owner,broker_ref:'foreign'};
 await assert.rejects(after.client().run('default',after.input,signal()),/outcome_unknown/);assert.equal(after.journal.rows.get('op-test').result,undefined);
});
test('cancel denial or durable barrier failure does not call native cancellation',async()=>{
 const denied=fixture();await denied.client().run('default',denied.input,signal());denied.state.controlDeny=true;
 await assert.rejects(denied.client().operation('cancel','op-test',0,signal()),e=>e.code==='permission_denied'&&e.operation_id==='op-test');assert.equal(denied.state.controls,0);
 const failed=fixture();await failed.client().run('default',failed.input,signal());failed.journal.fail='cancel';
 await assert.rejects(failed.client().operation('cancel','op-test',0,signal()));assert.equal(failed.state.controls,0);
});
test('invalid identifiers and cursors fail without native submissions or controls',async()=>{
 for(const id of ['../op-test','op-test\n','', 'x'.repeat(97)]){
  const f=fixture();await assert.rejects(f.client().run('default',{...f.input,request_id:id},signal()),/invalid_operation_id/);assert.equal(f.state.submits,0);
 }
 const f=fixture();await f.client().run('default',f.input,signal());
 for(const [action,cursor] of [['status',1],['collect',-1],['collect',1.5],['cancel',2]])await assert.rejects(f.client().operation(action,'op-test',cursor,signal()),/invalid_request/);
 assert.equal(f.state.controls,0);
});
test('concurrent repeated run ID cannot create a second native submission',async()=>{
 const f=fixture();const results=await Promise.all([f.client().run('default',f.input,signal()),f.client().run('default',f.input,signal())]);
 assert.equal(f.state.submits,1);assert.equal(results.filter(r=>r.repeated).length,1);
});

test('real private receipt listing contains execution intents and skips access-only or uncommitted directories',async()=>{
 const root=await mkdtemp(join(testRoot,'local-list-test-'));await chmod(root,0o700);
 try {
  const journal=new AttemptJournal(root);await journal.reserve('op-real',{profile:'default',command:{request_id:'op-real'}});
  await mkdir(join(root,'access-reviewed'),{mode:0o700});await writeFile(join(root,'access-reviewed','access-intent.json'),'{}',{mode:0o600});
  await mkdir(join(root,'partial-reserve'),{mode:0o700});
  const f=fixture();const client=localOperator({...f.configuration,attempts:root},{...f.dependencies,journal});
  assert.deepEqual(await client.list(),{operations:['op-real']});assert.equal(f.state.submits,0);assert.equal(f.state.lookup,0);
 }finally{await rm(root,{recursive:true,force:true});}
});

test('packaged recovery route verifies exact retry then reads history before every fresh control authorization',async()=>{
 const f=fixture();f.state.lost=true;await assert.rejects(f.client().run('default',f.input,signal()),/outcome_unknown/);
 const trace=[],history={payload:'fixture-original-owner-history',signature:'fixture-signature'},base=f.dependencies.authority.exchange.bind(f.dependencies.authority);
 const authority={async exchange(q){assert.equal(q.session,null);assert.equal(q.body.command,'authorize_operation');
  trace.push(`authorize:${q.body.request.action}`);assert.deepEqual(q.body.history,history);assert.deepEqual(q.body.request.owner,owner);
  return base(q);
 }};
 let cancelling=false;
 const transport={async exchange(q){
  const priority=cancelling&&(q.action==='history'||q.schema==='climax.packaged-retry-lookup/1');
  assert.equal(q.cancel_history,priority?true:undefined);
  if(priority){const {cancel_history,...unsigned}=q;q=unsigned;}
  if(q.schema==='climax.packaged-retry-lookup/1'){trace.push('original-retry-lookup');return f.dependencies.transport.exchange(q);}
  assert.equal(q.schema,'climax.packaged-online-request/1');assert.deepEqual(Object.keys(q).sort(),['action','evidence','request','schema']);
  if(q.action==='history'){trace.push('history');assert.deepEqual(q.request,owner);assert.equal(q.evidence,null);return {error:null,result:history};}
  assert.equal(q.action,'control','recovery port must never submit or reserve');trace.push(`control:${q.request.action}`);assert.deepEqual(q.evidence,{native:true});
  return {error:null,result:await f.dependencies.broker.control(q.request,q.evidence)};
 }};
 const client=localOperator(f.configuration,{...f.dependencies,broker:undefined,authority,transport});
 for(const action of ['status','collect','cancel']){cancelling=action==='cancel';await client.operation(action,'op-test',0,signal());}
 assert.deepEqual(trace,['original-retry-lookup','history','authorize:status','control:status','original-retry-lookup','history','authorize:collect','control:collect','original-retry-lookup','history','authorize:cancel','control:cancel']);
 assert.equal(f.state.submits,1);assert.equal(f.state.lookup,3);assert.equal(f.state.controls,3);
});
test('recovery wrong-owner history rejection stops before authority or control',async()=>{
 const f=fixture();await f.client().run('default',f.input,signal());const trace=[];
 const client=localOperator(f.configuration,{...f.dependencies,broker:undefined,
  authority:{async exchange(){trace.push('authority');throw Error('must not authorize missing history');}},
  transport:{async exchange(q){if(q.schema==='climax.packaged-retry-lookup/1'){trace.push('original-retry-lookup');return f.dependencies.transport.exchange(q);}trace.push(q.action);assert.equal(q.action,'history');return {error:'foreign_owner',result:null};}}
 });
 await assert.rejects(client.operation('status','op-test',0,signal()),e=>e.code==='foreign_owner'&&e.operation_id==='op-test');
 assert.deepEqual(trace,['original-retry-lookup','history']);assert.equal(f.state.lookup,1);assert.equal(f.state.submits,1);assert.equal(f.state.controls,0);
});
test('readable original history never bypasses current authority denial on recovery controls',async()=>{
 for(const action of ['status','collect','cancel']){
  const f=fixture();await f.client().run('default',f.input,signal());const trace=[];
  const client=localOperator(f.configuration,{...f.dependencies,broker:undefined,
   authority:{async exchange(q){trace.push('authority');assert.equal(q.body.command,'authorize_operation');return {error:'permission_denied'};}},
   transport:{async exchange(q){if(q.schema==='climax.packaged-retry-lookup/1'){trace.push('original-retry-lookup');return f.dependencies.transport.exchange(q);}trace.push(q.action);assert.equal(q.action,'history','denied actor must never reach control');return {error:null,result:{payload:'old-history',signature:'fixture'}};}}
  });
  await assert.rejects(client.operation(action,'op-test',0,signal()),e=>e.code==='permission_denied'&&e.operation_id==='op-test');
  assert.deepEqual(trace,['original-retry-lookup','history','authority']);assert.equal(f.state.lookup,1);assert.equal(f.state.submits,1);assert.equal(f.state.controls,0);
 }
});

// Real receipt files and file handles; only the selected filesystem call is
// interrupted. No socket, native grant, workload, or execution retry is used.
function publicationFault(phase,{persistent=false}={}) {
 const state={armed:true,hit:false,linked:false};
 const failure=()=>Object.assign(Error('injected publication interruption'),{code:phase.includes('space')?'ENOSPC':'EIO'});
 function trip(at){if(state.armed&&phase===at){state.hit=true;if(!persistent)state.armed=false;throw failure();}}
 const io={
  async open(path,...args){
   const file=await fs.open(path,...args),pending=String(path).endsWith('.pending');let syncs=0;
   return new Proxy(file,{get(target,key){
    if(key==='writeFile'&&pending)return async raw=>{
     trip('empty-no-space');
     if(state.armed&&phase==='partial-no-space'){
      await target.write(raw.subarray(0,Math.max(1,Math.floor(raw.length/3))));trip('partial-no-space');
     }
     await target.writeFile(raw);trip('after-write');
    };
    if(key==='sync')return async()=>{
     if(pending){syncs++;trip(syncs===1?'before-file-sync':'before-final-file-sync');await target.sync();trip(syncs===1?'after-file-sync':'after-final-file-sync');}
     else{if(state.linked)trip('before-directory-sync');await target.sync();if(state.linked)trip('after-directory-sync');}
    };
    const value=Reflect.get(target,key,target);return typeof value==='function'?value.bind(target):value;
   }});
  },
  async link(from,to){trip('before-link');await fs.link(from,to);state.linked=true;trip('after-link');},
  async unlink(path){trip('before-unlink');await fs.unlink(path);trip('after-unlink');},
 };
 return {io,state};
}
async function realReceiptFixture(io) {
 const f=fixture(),root=await mkdtemp(join(testRoot,'local-publication-test-'));await chmod(root,0o700);
 f.configuration.attempts=root;
 const real=io?new AttemptJournal(root,process.getuid(),io):new AttemptJournal(root);
 const journalFor=actual=>({
  async reserve(id,input){const fresh=await actual.reserve(id,input);if(fresh)await f.journal.reserve(id,input);return fresh;},
  async put(id,name,value){await actual.put(id,name,value);await f.journal.put(id,name,value);},
  read:(id,name)=>actual.read(id,name),list:()=>actual.list(),
 });
 const makeClient=actual=>localOperator(f.configuration,{...f.dependencies,journal:journalFor(actual)});
 return {...f,root,real,client:()=>makeClient(real),restart:(next)=>makeClient(next??new AttemptJournal(root)),
  cleanup:()=>rm(root,{recursive:true,force:true})};
}
async function originalBytes(root){return Promise.all(['intent','request','dispatch'].map(name=>readFile(join(root,'op-test',name+'.json'))));}
for(const phase of ['empty-no-space','partial-no-space','after-write','before-file-sync','after-file-sync',
 'before-link','after-link','before-unlink','after-unlink','before-final-file-sync','after-final-file-sync',
 'before-directory-sync','after-directory-sync'])test(`real result publication interruption ${phase} preserves original-ID recovery without resubmit`,async()=>{
 const fault=publicationFault(phase),f=await realReceiptFixture(fault.io);
 try{
  await assert.rejects(f.client().run('default',f.input,signal()),/outcome_unknown/);assert.equal(fault.state.hit,true);
  assert.equal(f.state.submits,1);const before=await originalBytes(f.root),destination=join(f.root,'op-test/result.json');
  const present=await fs.lstat(destination).catch(e=>e.code==='ENOENT'?null:Promise.reject(e));
  if(['empty-no-space','partial-no-space','after-write','before-file-sync','after-file-sync','before-link'].includes(phase))assert.equal(present,null,'unfinished bytes never get the final name');
  if(phase==='partial-no-space'){
   const [temporary]=(await fs.readdir(join(f.root,'op-test'))).filter(name=>name.endsWith('.pending'));
   const partial=await readFile(join(f.root,'op-test',temporary));assert.ok(partial.length>0);assert.throws(()=>JSON.parse(partial));
  }
  const finalBefore=present?await readFile(destination):null;
  const client=f.restart(),status=await client.operation('status','op-test',0,signal());assert.deepEqual(status.owner,owner);
  await client.operation('collect','op-test',0,signal());await client.operation('cancel','op-test',0,signal());
  const repeat=await client.run('default',f.input,signal());assert.equal(repeat.submitted,false);assert.deepEqual(clone(repeat.owner),owner);
  assert.equal(f.state.submits,1);assert.equal(f.state.controls,3);assert.deepEqual(await originalBytes(f.root),before);
  if(present){assert.deepEqual(await readFile(destination),finalBefore);assert.equal((await fs.lstat(destination)).ino,present.ino);}
  if(present?.nlink===2){assert.equal(status.receipt_warning,'local_result_untrusted_preserved');assert.ok(f.state.lookup>=1);}
  else if(!present)assert.equal(f.state.lookup,4);
 }finally{await f.cleanup();}
});
test('persistent result ENOSPC cannot block oracle recovery or currently authorized original controls',async()=>{
 const fault=publicationFault('partial-no-space',{persistent:true}),f=await realReceiptFixture(fault.io);
 try{
  await assert.rejects(f.client().run('default',f.input,signal()),/outcome_unknown/);const before=await originalBytes(f.root);
  const client=f.restart(new AttemptJournal(f.root,process.getuid(),fault.io));
  for(const action of ['status','collect','cancel']){
   const result=await client.operation(action,'op-test',0,signal());assert.deepEqual(result.owner,owner);assert.equal(result.receipt_warning,'local_result_not_persisted');
  }
  assert.equal(f.state.submits,1);assert.equal(f.state.lookup,3);assert.equal(f.state.controls,3);assert.deepEqual(await originalBytes(f.root),before);
  await assert.rejects(fs.lstat(join(f.root,'op-test/result.json')),e=>e.code==='ENOENT');
 }finally{await f.cleanup();}
});
test('truncated and valid-looking foreign result caches are preserved and never trusted as the original owner',async()=>{
 for(const value of ['{',JSON.stringify({schema:'climax.local-operation/1',operation_id:'op-test',owner:{...owner,broker_ref:'foreign'},source:'submit_acknowledgement',authoritative:false})]){
  const f=await realReceiptFixture();
  try{
   f.state.lost=true;await assert.rejects(f.client().run('default',f.input,signal()),/outcome_unknown/);
   const final=join(f.root,'op-test/result.json');await writeFile(final,value,{mode:0o600});const original=await originalBytes(f.root),inode=(await fs.lstat(final)).ino;
   const result=await f.restart().operation('status','op-test',0,signal());assert.deepEqual(result.owner,owner);
   assert.equal(result.receipt_warning,'local_result_untrusted_preserved');assert.equal(await readFile(final,'utf8'),value);assert.equal((await fs.lstat(final)).ino,inode);
   assert.deepEqual(await originalBytes(f.root),original);assert.equal(f.state.submits,1);assert.equal(f.state.lookup,1);assert.equal(f.state.controls,1);
  }finally{await f.cleanup();}
 }
});
test('foreign final symlink remains untouched while exact native lookup controls the real original owner',async()=>{
 const f=await realReceiptFixture();
 try{
  f.state.lost=true;await assert.rejects(f.client().run('default',f.input,signal()),/outcome_unknown/);
  const foreign=join(f.root,'foreign-bytes'),final=join(f.root,'op-test/result.json');await writeFile(foreign,'foreign unchanged',{mode:0o600});await symlink(foreign,final);
  const result=await f.restart().operation('status','op-test',0,signal());assert.deepEqual(result.owner,owner);
  assert.equal(result.receipt_warning,'local_result_untrusted_preserved');assert.equal(await readFile(foreign,'utf8'),'foreign unchanged');assert.equal(await fs.readlink(final),foreign);
  assert.equal(f.state.submits,1);assert.equal(f.state.controls,1);assert.equal(f.state.lookup,1);
 }finally{await f.cleanup();}
});
test('concurrent result reader and recovery publisher cannot overwrite a linked in-flight final file',async()=>{
 let linked,release;const published=new Promise(resolve=>{linked=resolve;}),resume=new Promise(resolve=>{release=resolve;});let first=true;
 const io={open:fs.open,unlink:fs.unlink,async link(from,to){await fs.link(from,to);if(first){first=false;linked();await resume;}}};
 const f=await realReceiptFixture(io);
 try{
  const running=f.client().run('default',f.input,signal());await published;
  const final=join(f.root,'op-test/result.json'),before=await readFile(final),inode=(await fs.lstat(final)).ino;
  const during=await f.restart().operation('status','op-test',0,signal());assert.deepEqual(during.owner,owner);assert.equal(during.receipt_warning,'local_result_untrusted_preserved');
  assert.deepEqual(await readFile(final),before);assert.equal((await fs.lstat(final)).ino,inode);
  release();await running;assert.equal((await fs.lstat(final)).nlink,1);
  const stable=await f.restart().operation('status','op-test',0,signal());assert.equal(stable.receipt_warning,undefined);assert.deepEqual(stable.owner,owner);
  assert.equal(f.state.submits,1);assert.equal(f.state.lookup,2);assert.equal(f.state.controls,2);
 }finally{release();await f.cleanup();}
});
test('concurrent oracle result publishers keep one final owner reference and never repeat native submission',async()=>{
 const f=await realReceiptFixture();
 try{
  f.state.lost=true;await assert.rejects(f.client().run('default',f.input,signal()),/outcome_unknown/);const before=await originalBytes(f.root);
  const results=await Promise.all([f.restart().operation('status','op-test',0,signal()),f.restart().operation('collect','op-test',0,signal())]);
  for(const result of results)assert.deepEqual(clone(result.owner),owner);assert.equal(f.state.submits,1);assert.equal(f.state.controls,2);
  assert.deepEqual(clone((await f.real.read('op-test','result')).owner),owner);assert.equal((await fs.lstat(join(f.root,'op-test/result.json'))).nlink,1);
  assert.deepEqual(await originalBytes(f.root),before);
 }finally{await f.cleanup();}
});
test('invalid cached result bindings are preserved while only the native oracle supplies the original owner',async()=>{
 for(const mutate of [result=>{result.operation_id='different';},result=>{result.authoritative=true;},
  result=>{result.source='unrecognized';},result=>{result.owner.operation_id=0;}]){
  const f=fixture();await f.client().run('default',f.input,signal());mutate(f.journal.rows.get('op-test').result);
  const preserved=clone(f.journal.rows.get('op-test').result),original=clone(f.journal.rows.get('op-test').dispatch);
  const recovered=await f.client().operation('status','op-test',0,signal());assert.deepEqual(recovered.owner,owner);
  assert.equal(recovered.receipt_warning,'local_result_untrusted_preserved');assert.deepEqual(f.journal.rows.get('op-test').result,preserved);
  assert.deepEqual(f.journal.rows.get('op-test').dispatch,original);assert.equal(f.state.submits,1);assert.equal(f.state.lookup,1);assert.equal(f.state.controls,1);
 }
});

test('configured shell uses the native measured profile path and inventory digest without a caller executable',async()=>{
 const f=fixture('interpreter'),path='/var/lib/climax/materials/store/generations/material-identity/shell';f.profile.shell=path;
 const inventory=f.dependencies.broker.inventory.bind(f.dependencies.broker);
 f.dependencies.broker.inventory=async(...args)=>({...await inventory(...args),executables:[{path,sha256:'b'.repeat(64),role:'interpreter'}]});
 const command='printf "%s\\n" "$1"',args=['label','a b','$(literal);','--request-id','emoji-🦄'];
 const input={request_id:'op-test',commands:[{kind:'shell',command,args}]};
 await f.client().run('default',input,signal());
 const saved=f.journal.rows.get('op-test'),actual=saved.request.request.invocation.commands[0];
 assert.deepEqual(actual,{kind:'shell',executable:path,executable_digest:'b'.repeat(64),argv_prefix:[path,'-c'],command,argv_suffix:args});
 assert.deepEqual(saved.intent.input.command,input);assert.equal(Object.hasOwn(saved.intent.input.command.commands[0],'executable'),false);
 const authorized=f.calls.find(q=>q.body.command==='authorize_execution');assert.deepEqual(authorized.body.request.invocation.commands[0],actual);
 assert.ok(f.calls.every(q=>q.session===null));assert.equal(f.state.submits,1);
});
test('missing malformed or unregistered configured shell never falls back to an OS or PATH shell',async()=>{
 for(const shell of [undefined,null,'',0,{},[],true,'sh','/bin/sh','/materials/sh\0']){
  const f=fixture();if(shell===undefined)delete f.profile.shell;else f.profile.shell=shell;
  await assert.rejects(f.client().run('default',{request_id:'op-test',commands:[{kind:'shell',command:'printf hello',args:[]}]},signal()),/invalid_executable/);
  assert.equal(f.state.submits,0);assert.equal(f.journal.rows.get('op-test').dispatch,undefined);
  assert.equal(f.calls.some(q=>q.body.command==='authorize_execution'),false);
 }
});
test('configured shell requires one valid authenticated inventory material and preserves native denial',async()=>{
 for(const materials of [[],[{path:'/materials/sh',sha256:'broken'}],
  [{path:'/materials/sh',sha256:'a'.repeat(64)},{path:'/materials/sh',sha256:'a'.repeat(64)}]]){
  const f=fixture(),inventory=f.dependencies.broker.inventory.bind(f.dependencies.broker);
  f.dependencies.broker.inventory=async(...args)=>({...await inventory(...args),executables:materials});
  await assert.rejects(f.client().run('default',{request_id:'op-test',commands:[{kind:'shell',command:'printf hello',args:[]}]},signal()),/invalid_executable/);
  assert.equal(f.state.submits,0);assert.equal(f.calls.some(q=>q.body.command==='authorize_execution'),false);
 }
 const denied=fixture('interpreter');denied.state.deny=true;
 await assert.rejects(denied.client().run('default',{request_id:'op-test',commands:[{kind:'shell',command:'printf hello',args:[]}]},signal()),/entitlement_required/);
 assert.equal(denied.state.submits,0);assert.equal(denied.journal.rows.get('op-test').dispatch,undefined);
 assert.equal(denied.calls.filter(q=>q.body.command==='authorize_execution').length,1);
});
test('configured shell command and argument validation still belongs to the existing native builder',async()=>{
 for(const command of [
  {kind:'shell',command:null,args:[]},{kind:'shell',command:'x\0y',args:[]},
  {kind:'shell',command:'printf hello',args:'not-an-array'},
  {kind:'shell',command:'printf hello',args:['x\0y']},
  {kind:'shell',command:'printf hello',args:[7]},
 ]){
  const f=fixture('interpreter');await assert.rejects(f.client().run('default',{request_id:'op-test',commands:[command]},signal()),/invalid_command/);
  assert.equal(f.state.submits,0);assert.equal(f.calls.some(q=>q.body.command==='authorize_execution'),false);
 }
});
test('lost configured-shell submission retains the original measured bytes after profile changes and never resubmits',async()=>{
 const f=fixture('interpreter'),input={request_id:'op-test',commands:[{kind:'shell',command:'printf "%s" "$1"',args:['label','original arg']}]};
 f.state.lost=true;await assert.rejects(f.client().run('default',input,signal()),/outcome_unknown/);
 const original=clone(f.journal.rows.get('op-test').dispatch),inspections=f.calls.filter(q=>q.body.command==='inspect').length;
 f.profile.shell='/new/material/generation/shell';
 const result=await f.client().run('default',input,signal());assert.equal(result.submitted,false);assert.deepEqual(result.owner,owner);
 assert.deepEqual(f.journal.rows.get('op-test').dispatch,original);assert.equal(f.state.submits,1);assert.equal(f.state.lookup,1);
 assert.equal(f.calls.filter(q=>q.body.command==='inspect').length,inspections);
 await assert.rejects(f.client().run('default',{...input,commands:[{kind:'shell',command:'different',args:[]}]},signal()),/request_conflict/);
 assert.equal(f.state.submits,1);
});

// A valid-looking owner reference is not the original retry-to-owner binding.
for(const action of ['status','collect','cancel'])for(const change of [
 {operation_id:'different-operation'},{store_uuid:'different-store'},{store_generation:'2'},
])test(`same-broker cached ${Object.keys(change)[0]} cannot redirect ${action}`,async()=>{
 const f=fixture();await f.client().run('default',f.input,signal());
 Object.assign(f.journal.rows.get('op-test').result.owner,change);
 const preserved=clone(f.journal.rows.get('op-test').result);
 const result=await f.client().operation(action,'op-test',0,signal());
 assert.deepEqual(result.owner,owner);assert.equal(result.receipt_warning,'local_result_untrusted_preserved');
 assert.deepEqual(f.journal.rows.get('op-test').result,preserved);
 assert.equal(f.state.lookup,1);assert.equal(f.state.submits,1);assert.equal(f.state.controls,1);
 const authorized=f.calls.find(q=>q.body.command==='authorize_operation');assert.deepEqual(authorized.body.request.owner,owner);
});
test('cached owner cannot authorize cancellation when its exact retry is vacant',async()=>{
 const f=fixture();await f.client().run('default',f.input,signal());f.state.vacant=true;
 const preserved=clone(f.journal.rows.get('op-test').result);
 const result=await f.client().operation('cancel','op-test',0,signal());
 assert.equal(result.unresolved,true);assert.equal(result.reason,'no_reservation_observed');
 assert.equal(result.receipt_warning,'local_result_untrusted_preserved');
 assert.deepEqual(f.journal.rows.get('op-test').result,preserved);assert.equal(f.journal.rows.get('op-test').cancel,undefined);
 assert.equal(f.state.controls,0);assert.equal(f.state.submits,1);assert.equal(f.state.lookup,1);
});
test('unavailable exact retry lookup cannot fall back to a cached cancellation owner',async()=>{
 const f=fixture();await f.client().run('default',f.input,signal());
 f.dependencies.transport.exchange=async()=>{f.state.lookup++;throw Object.assign(Error('unavailable'),{code:'unavailable'});};
 await assert.rejects(f.client().operation('cancel','op-test',0,signal()),/unavailable/);
 assert.equal(f.state.controls,0);assert.equal(f.state.submits,1);assert.equal(f.state.lookup,1);
 assert.equal(f.journal.rows.get('op-test').cancel,undefined);
});


// Actual PackagedNativeBrokerPort failed-wire decoding -> localOperator ->
// actual immutable protected AttemptJournal. Native authorization/reply are fixtures,
// not a reproduction of the VM Supervisor's unknown physical refusal.
test('finite endpoint rejection survives uncertain local receipt without replay',async()=>{
 for(const nativeCode of ['verity_plan_binding','authority_denied','expired','unready','binding_mismatch']){
  const f=await realReceiptFixture();
  try{
   const originalTransport=f.dependencies.transport,fixtureBroker=f.dependencies.broker;
   f.dependencies.broker=undefined;
   f.dependencies.transport={async exchange(q){
    if(q.schema==='climax.packaged-online-request/1'&&q.action==='inventory')return {error:null,result:await fixtureBroker.inventory(q.request,q.evidence)};
    if(q.schema==='climax.packaged-online-request/1'&&q.action==='submit'){
     f.state.submits++;return {error:'endpoint_rejected:'+nativeCode,result:null,
      recovery:{owner,authoritative:false,action:'query_original_owner',stage:'prepare'}};
    }
    return originalTransport.exchange(q);
   }};
   await assert.rejects(f.client().run('default',f.input,signal()),e=>e.code==='outcome_unknown');
   const failure=clone(await f.real.read('op-test','failure'));
   assert.deepEqual(failure,{schema:'climax.local-failure/1',operation_id:'op-test',error:'outcome_unknown',dispatch_recorded:true,
    endpoint_rejection:{endpoint:'supervisor',code:nativeCode}});
   const path=join(f.root,'op-test/failure.json'),before=await readFile(path),stat=await fs.lstat(path);
   assert.equal(stat.mode&0o777,0o600);assert.equal(stat.uid,process.getuid());
   const repeat=await f.client().run('default',f.input,signal());assert.equal(repeat.submitted,false);
   assert.equal(f.state.submits,1);assert.deepEqual(await readFile(path),before);assert.equal((await fs.lstat(path)).ino,stat.ino);
  }finally{await f.cleanup();}
 }
});
test('unknown private endpoint rejection is omitted from protected local failure',async()=>{
 for(const nativeCode of ['secret-token-value','authority_denied\nprivate-token','',JSON.stringify({code:'expired',secret:'private-token'})]){
  const f=await realReceiptFixture();
  try{
   const originalTransport=f.dependencies.transport,fixtureBroker=f.dependencies.broker;f.dependencies.broker=undefined;
   f.dependencies.transport={async exchange(q){
    if(q.schema==='climax.packaged-online-request/1'&&q.action==='inventory')return {error:null,result:await fixtureBroker.inventory(q.request,q.evidence)};
    if(q.schema==='climax.packaged-online-request/1'&&q.action==='submit'){f.state.submits++;return {error:'endpoint_rejected:'+nativeCode,result:null};}
    return originalTransport.exchange(q);
   }};
   await assert.rejects(f.client().run('default',f.input,signal()),e=>e.code==='outcome_unknown');
   assert.deepEqual(clone(await f.real.read('op-test','failure')),{schema:'climax.local-failure/1',operation_id:'op-test',error:'outcome_unknown',dispatch_recorded:true});
   assert.equal(f.state.submits,1);
  }finally{await f.cleanup();}
 }
});

// Real command builder/local interface, modeled Authority/Broker; not native prepare proof.
test('explicit script retains measured interpreter and sealed-source commitment without shell conversion',async()=>{
 const f=fixture('interpreter'),content='-1\nprint("emoji 🦄; $literal")',args=['a b','--shell','$(literal)'];
 const input={request_id:'op-test',commands:[{kind:'script',executable:'/materials/sh',content,args}]};
 await f.client().run('default',input,signal());
 const actual=f.journal.rows.get('op-test').request.request.invocation.commands[0];
 const {createHash}=await import('node:crypto');
 assert.deepEqual(actual,{kind:'script',executable:'/materials/sh',executable_digest:'a'.repeat(64),
  argv_prefix:['/materials/sh'],content_hex:Buffer.from(content).toString('hex'),
  content_digest:createHash('sha256').update(content).digest('hex'),script_handle_role:'script-0',argv_suffix:args});
 assert.equal(f.state.submits,1);assert.deepEqual(f.journal.rows.get('op-test').intent.input.command,input);
 const repeated=await f.client().run('default',input,signal());assert.equal(repeated.submitted,false);assert.equal(f.state.submits,1);
});
test('explicit script unmeasured interpreter and malformed arguments never reach native execution admission',async()=>{
 for(const command of [{kind:'script',executable:'/unmeasured/python',content:'print(1)',args:[]},
  {kind:'script',executable:'/materials/sh',content:'x'.repeat(65537),args:[]},
  {kind:'script',executable:'/materials/sh',content:'print(1)',args:['bad\0arg']}]){
  const f=fixture('interpreter');await assert.rejects(f.client().run('default',{request_id:'op-test',commands:[command]},signal()));
  assert.equal(f.state.submits,0);assert.equal(f.calls.some(q=>q.body.command==='authorize_execution'),false);
 }
});

// Existing canonical environment contract; native authorization replies remain modeled.
test('explicit environment is canonical literal identity with no ambient inheritance or replay',async()=>{
 const f=fixture(),input={...clone(f.input),environment:[{name:'Z_VALUE',value:'a=🦄 $literal'},{name:'A_EMPTY',value:''}]};
 await f.client().run('default',input,signal());
 const invocation=f.journal.rows.get('op-test').request.request.invocation;
 assert.equal(invocation.ambient_environment,false);
 assert.deepEqual(invocation.environment,[{kind:'literal',name:'A_EMPTY',value:''},{kind:'literal',name:'Z_VALUE',value:'a=🦄 $literal'}]);
 const repeated=await f.client().run('default',input,signal());assert.equal(repeated.submitted,false);
 const changed=clone(input);changed.environment[0].value='different';
 await assert.rejects(f.client().run('default',changed,signal()),/request_conflict/);
 assert.equal(f.state.submits,1);
});
test('invalid explicit environment never reaches execution authorization',async()=>{
 for(const environment of [[{name:'BAD-NAME',value:'x'}],[{name:'A',value:'x'},{name:'A',value:'y'}],
  [{name:'A',value:'x\0y'}],Array.from({length:129},(_,n)=>({name:'V'+n,value:'x'}))]){
  const f=fixture();await assert.rejects(f.client().run('default',{...clone(f.input),environment},signal()));
  assert.equal(f.state.submits,0);assert.equal(f.calls.some(q=>q.body.command==='authorize_execution'),false);
 }
});

for(const role of [null,'interpreter','unknown'])test(`local compiler refuses role ${role} before execution authorization`,async()=>{
 const f=fixture(role);await assert.rejects(f.client().run('default',f.input,signal()),/material_role/);
 assert.equal(f.state.submits,0);assert(!f.calls.some(q=>q.body.command==='authorize_execution'));
 assert.equal(f.journal.rows.get('op-test').dispatch,undefined);
 assert.deepEqual(await f.client().operation('status','op-test',0,signal()),{unresolved:true,reason:'not_dispatched',operation_id:'op-test'});
});
test('local interpreter shell preserves exact enrolled path and command before normal authorization',async()=>{
 const f=fixture('interpreter');f.input.commands=[{kind:'shell',command:'printf safe'}];
 await f.client().run('default',f.input,signal());assert.equal(f.state.submits,1);
 const cmd=f.journal.rows.get('op-test').request.request.invocation.commands[0];
 assert.equal(cmd.kind,'shell');assert.equal(cmd.executable,'/materials/sh');assert.equal(cmd.command,'printf safe');
});

test('only a direct capacity, disabled execution or physical slot refusal with an intact vacant original lookup can be reported as refused',async()=>{
 for(const code of ['capacity_refused','physical_owner_busy','local_execution_disabled','busy'])
 for(const scenario of ['vacant','existing','lost_lookup','malformed_reply','recovery_reference','lost_reply']){
  const f=fixture(),transport=f.dependencies.transport,broker=f.dependencies.broker;
  f.dependencies.broker=undefined;
  f.state.vacant=scenario!=='existing';
  f.dependencies.transport={async exchange(q){
   if(q.action==='inventory')return {error:null,result:await broker.inventory(q.request,q.evidence)};
   if(q.action==='submit'){
    f.state.submits++;
    if(scenario==='lost_reply')throw Error(code);
    const reply={error:code,result:null};
    if(scenario==='malformed_reply')reply.extra=true;
    if(scenario==='recovery_reference')reply.recovery={owner,stage:'prepare',action:'query_original_owner',authoritative:false};
    return reply;
   }
   if(q.schema==='climax.packaged-retry-lookup/1'&&scenario==='lost_lookup')throw Error('lost lookup');
   return transport.exchange(q);
  }};
  const expected=scenario==='vacant'&&code!=='busy'?code:'outcome_unknown';
  await assert.rejects(f.client().run('default',f.input,signal()),e=>e.code===expected,scenario);
  assert.equal(f.journal.rows.get('op-test').failure.error,expected);
  if(scenario==='vacant'){
   const status=await f.client().operation('status','op-test',0,signal());
   assert.equal(status.reason,'no_reservation_observed');assert.equal(status.submission_error,code==='busy'?undefined:expected);
   const repeated=await f.client().run('default',f.input,signal());assert.equal(repeated.submitted,false);
  }
  assert.equal(f.state.submits,1);
 }
});

test('cancellation reads tolerate a closed historical broker envelope only on typed schema refusal',async()=>{
 const {cancellationRead}=await import('../dist/native-ports.js');
 for(const request of [
  {schema:'climax.packaged-online-request/1',action:'history',request:owner,evidence:null},
  {schema:'climax.packaged-retry-reference/1',retry:{key:'op-test'},request_sha256:'a'.repeat(64)},
  {schema:'climax.packaged-retry-lookup/1',retry:{key:'op-test'},request_hex:'01'}
 ]){
  const calls=[],port={async exchange(q){calls.push(clone(q));return q.cancel_history?{error:'schema_invalid',result:null}:{error:null,result:owner};}};
  assert.deepEqual(await cancellationRead(port,request,signal()),{error:null,result:owner});
  assert.deepEqual(calls,[{...request,cancel_history:true},request]);
  for(const denied of [{error:'permission_denied',result:null},{error:'schema_invalid',result:null,extra:1},{error:'timeout',result:null}]){
   let count=0;
   assert.deepEqual(await cancellationRead({async exchange(){count++;return denied;}},request,signal()),denied);
   assert.equal(count,1);
  }
  let lost=0;
  await assert.rejects(cancellationRead({async exchange(){lost++;throw Error('lost');}},request,signal()),/lost/);
  assert.equal(lost,1);
 }
 for(const action of ['submit','control']){
  await assert.rejects(cancellationRead({async exchange(){assert.fail('never dispatched');}},
    {schema:'climax.packaged-online-request/1',action,request:owner,evidence:null},signal()),e=>e.code==='invalid_request');
 }
});

test('local cancel progress follows the original and never substitutes for current control authority',async()=>{
 for(const deny of [true,false]){
  const f=fixture(), stages=[];
  const client=localOperator(f.configuration,{...f.dependencies,cancelStage:(id,stage)=>stages.push([id,stage])});
  await client.run('default',f.input,signal());
  await client.operation('status','op-test',0,signal());
  assert.deepEqual(stages,[]);
  f.state.controlDeny=deny;
  if(deny)await assert.rejects(client.operation('cancel','op-test',0,signal()),e=>e.code==='permission_denied');
  else await client.operation('cancel','op-test',0,signal());
  assert.deepEqual(stages,deny?[['op-test','lookup']]:[['op-test','lookup'],['op-test','dispatch']]);
  assert.equal(f.state.submits,1);
  assert.equal(f.calls.filter(q=>q.body.command==='authorize_operation'&&q.body.request.action==='cancel').length,1);
 }
});

test('only exact broker cancellation progress preserves a pending original without acknowledgement',async()=>{
  for(const fault of ['none','owner','id','extra','bare','lost']) {
    const f=fixture();
    await f.client().run('default',f.input,signal());
    let controls=0;
    const client=localOperator(f.configuration,{...f.dependencies,broker:undefined,transport:{
      async exchange(frame) {
        if(frame.action==='history')return {error:null,result:{signed:true}};
        if(frame.action!=='control')return f.dependencies.transport.exchange(frame);
        assert.equal(frame.request.action,'cancel');
        controls++;
        if(fault==='lost')throw Error('cancel_commit_pending');
        const pending={owner:clone(owner),request_id:frame.request.request_id};
        if(fault==='owner')pending.owner.operation_id='different';
        if(fault==='id')pending.request_id='different';
        if(fault==='extra')pending.termination_proven=true;
        return {error:'cancel_commit_pending',result:null,...(fault==='bare'?{}:{pending})};
      }
    }});
    await assert.rejects(client.operation('cancel','op-test',0,signal()),e=>{
      assert.equal(e.code,fault==='none'?'cancel_commit_pending':'outcome_unknown');
      return e.operation_id==='op-test' && e.recovery==='query_original_owner';
    });
    assert.equal(controls,1);
    assert.equal(f.state.submits,1);
    assert.equal(f.journal.rows.get('op-test').cancel.request.request_id,'cancel-op-test');
  }
});

test('a bare pending code on history, authorization, status or collect is never cancellation progress',async()=>{
  for(const hop of ['history','authority','status','collect']) {
    const f=fixture();
    await f.client().run('default',f.input,signal());
    let controls=0;
    const client=localOperator(f.configuration,{...f.dependencies,broker:undefined,authority:{
      async exchange(q,signal) {
        if(hop==='authority' && q.body.command==='authorize_operation')return {error:'cancel_commit_pending'};
        return f.dependencies.authority.exchange(q,signal);
      }
    },transport:{
      async exchange(frame) {
        if(!frame.action)return f.dependencies.transport.exchange(frame);
        if(frame.action==='history' && hop!=='history')return {error:null,result:{signed:true}};
        if(frame.action==='control')controls++;
        return {error:'cancel_commit_pending',result:null};
      }
    }});
    const read=hop==='status'||hop==='collect';
    await assert.rejects(client.operation(read?hop:'cancel','op-test',0,signal()),
      e=>e.code!=='cancel_commit_pending' && e.operation_id==='op-test');
    assert.equal(controls,read?1:0);
  }
});

test('managed directory has an independent authorization path and never resends a lost write',async()=>{
 const f=fixture(),calls=[];
 const create={op:'create',name:'notes',content_hex:'',request_id:'original'};
 let stored;
 f.dependencies.broker.files=async ({request:q,content_hex:body},signed)=>{
   calls.push(q);assert.deepEqual(signed,{native:true});
   assert.equal(q.resource.workspace_ref,f.profile.identity.workspace.ref);
   if(q.file.op==='status'){assert.equal(q.file.original,'original');return stored;}
   assert.equal(q.action,'files.write');assert.equal(body,'');assert.equal(q.file.digest,sha(Buffer.alloc(0)));
   assert(!Object.hasOwn(q.file,'content_hex'));
   stored={schema:'climax.file-receipt/1',resource:q.resource,request_id:q.request_id,name:q.file.name,
     revision:4,version:'a'.repeat(64),digest:q.file.digest,bytes:0};
   throw Error('lost');
 };
 const files=input=>f.client().files('default',input,signal());
 for(const bad of [{name:'../x'},{name:'/x'},{root:'/x'},{content_hex:'f'},{content_hex:'00'.repeat(16385)}])
   await assert.rejects(files({...create,...bad}));
 f.state.deny=true;await assert.rejects(files(create));assert.equal(calls.length,0);
 f.state.deny=false;await assert.rejects(files(create),{code:'file_unconfirmed'});
 const status={op:'status',request_id:'check-original',original:'original'};
 assert.deepEqual(await files(status),stored);
 stored.private_key='must not escape';await assert.rejects(files(status));
 assert.deepEqual(calls.map(q=>q.file.op),['create','status','status']);assert.equal(f.state.submits,0);
});
