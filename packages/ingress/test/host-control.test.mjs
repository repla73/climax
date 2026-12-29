import assert from 'node:assert/strict';
import test from 'node:test';
import { HostControlService, M01_OUTPUT_BATCH_STREAM_BYTES, ClimaxIngress } from './host-control-fixture.mjs';
import { canonical, digest, parse } from '../dist/bytes.js';

const D='0'.repeat(64);
const owner={runtime:'climax-target',broker_ref:'broker-a',broker_generation:'7',store_uuid:'store-a',store_generation:'3',operation_id:'op-a'};
const target={project_id:'project-a',host_ref:'host-a',host_generation:'3'};
const caller=(scopes=['climax:read','climax:execute','climax:control'])=>({principal:{issuer:'issuer-a',subject:'alice',tenant:'tenant-a',project:'project-a'},scopes,evidence:{ref:'evidence-a'}});
const signal=()=>new AbortController().signal;
const request=(action,extra={})=>({schema:'climax.host-control-request/1',action,request_id:'request-1',target:null,request_hex:null,owner:null,attempt_id:null,cursor:0,...extra});
const projection=(state='possible_start',settlement_digest=null,sequence=1)=>({schema:'climax.projection/1',owner,sequence,state,settlement_digest,authoritative:false});
const t0={schema:'climax.t0/1',owner,retry_slot:D,request_fingerprint:D,plan_digest:'1'.repeat(64),invocation_digest:'2'.repeat(64),identity:{},sequence:1,status:'reserved',locks:[]};
const t1={schema:'climax.t1/1',owner,t0_sequence:1,sequence:2,plan_digest:t0.plan_digest,invocation_digest:t0.invocation_digest,identity:{},attempt_id:'attempt-1',nonce:'nonce-a',endpoint:{},not_before_ms:1,expires_ms:10};
const consumption={schema:'climax.consumption/1',owner,attempt_id:'attempt-1',permit_digest:digest('permit',t1),endpoint:{},sequence:1,possible_start:true};
const facts={start:'started',exit:'zero',output:'proven',truncated:false,cleanup:'proven',residue:'none',publication:'not_applicable',semantic:'not_required',cancel:'none',absence_proof:null,transfer_receipt:null};
const receipt={schema:'climax.receipt/1',writer_role:'supervisor',writer:{},owner,attempt_id:'attempt-1',plan_digest:t0.plan_digest,invocation_digest:t0.invocation_digest,consumption_digest:digest('consumption',consumption),sequence:2,facts,stdout:{retained_bytes:3,digest:D},stderr:{retained_bytes:0,digest:D}};
const settlement={schema:'climax.t2/1',owner,t0_sequence:1,sequence:3,plan_digest:t0.plan_digest,invocation_digest:t0.invocation_digest,attempt_id:'attempt-1',receipt_digest:digest('receipt',receipt),facts,outcome:'success',terminal:true,prestart_evidence_digest:null};

function inspect(view='status',overrides={}){
  const terminal=overrides.settlement===undefined?null:overrides.settlement;
  const sd=terminal?digest('settlement',terminal):null;
  const state=terminal?(terminal.terminal?'terminal':'outcome_unknown'):'possible_start';
  return {
    schema:'climax.control-inspection-result/1',view,owner,target,
    projection:projection(state,sd,terminal?.sequence??1),plan_digest:t0.plan_digest,invocation_digest:t0.invocation_digest,
    approval:{status:'not_required',grant_ref:'grant-a',approval_evidence_ref:null},t0,
    attempt_id:'attempt-1',t1,consumption,receipt:null,prestart:null,settlement:terminal,
    output:null,output_digest:null,authoritative:false,...overrides
  };
}
function collection(cursor=0,stdout='6f6b0a',stderr='',eof=false,overrides={}){
  const nonempty=stdout!==''||stderr!=='';
  const output={cursor,next_cursor:cursor+Number(nonempty),stdout_hex:stdout,stderr_hex:stderr,eof};
  return inspect('collection',{receipt:eof?receipt:null,output,output_digest:digest('output',output),...overrides});
}
function nativeRead(view){
  const process={component:'native_read',pid:1,uid:0};
  return {schema:'climax.control-read/1',authority:'read_projection_only',view,partial:true,
    identity:{hostname:'fixture',project_id:null,repository:null,basis:'local_host_only',canonical_identity:'not_observed',host_ref:null,host_generation:null},
    components:[{id:'native_read',required:true,status:'ready',basis:'current_process'}],
    result:view==='health'?{live:true,ready:true,readiness_scope:'native_control_reads',degraded:false,execution_readiness:'not_observed'}:
      view==='inventory'?{coverage:'local_process_only',processes:[process],runtime_profile_id:null,fleet:'not_observed'}:
      {native_read:{status:'serving',...process},operations:'not_observed',receipts:'not_observed',coordinator:'not_observed'}};
}
function fixture(){
  const calls=[];
  const operations={
    async submit(input){calls.push(['submit',input]);return projection('reserved',null,1);},
    async control(input){calls.push(['control',input]);return projection('possible_start',null,1);},
    async inspect(input){calls.push(['inspect',input]);return input.view==='collection'?collection(input.cursor):inspect(input.view);}
  };
  const reads={async read(view,t,c){calls.push(['read',{view,target:t,caller:c}]);return nativeRead(view);}};
  return {calls,operations,reads,service:new HostControlService({operations,reads,targets:{'host-a':target}})};
}
const code=(promise,want)=>assert.rejects(promise,e=>e?.code===want);

test('read paths preserve unchanged control-read projection',async()=>{
  for(const action of ['health','inventory','state']){const f=fixture();const r=await f.service.dispatch(request(action,{target}),caller(),signal());assert.equal(r.read.schema,'climax.control-read/1');assert.deepEqual(r.target,target);}
});

test('submit forwards exact bytes once through existing operation path',async()=>{
  const f=fixture();await f.service.dispatch(request('submit',{target,request_hex:'00'}),caller(),signal());assert.equal(f.calls.length,1);assert.equal(f.calls[0][0],'submit');assert.equal(Buffer.from(f.calls[0][1].requestBytes).toString('hex'),'00');
});

test('status is produced by the broker inspection path, not a separate inspection store',async()=>{
  const f=fixture();const r=await f.service.dispatch(request('status',{owner}),caller(),signal());assert.equal(f.calls.length,1);assert.equal(f.calls[0][0],'inspect');assert.equal(f.calls[0][1].view,'status');assert.deepEqual(r.projection,r.inspection.projection);
});

test('HostControlService uses the real ClimaxIngress protected broker inspection path',async()=>{
  let envelope=null;
  const protectedBroker={
    async submit(){throw new Error('unused');},async control(){throw new Error('unused');},
    async inspect(raw){envelope=JSON.parse(Buffer.from(raw).toString());return canonical(inspect('status'));}
  };
  const ingress=new ClimaxIngress({broker:protectedBroker,routes:{'host-a':{host_ref:'host-a',host_generation:'1',ingress_generation:'1'}}});
  const reads={async read(){throw new Error('unused');}};
  const service=new HostControlService({operations:ingress,reads,targets:{'host-a':target}});
  const result=await service.dispatch(request('status',{owner}),caller(),signal());
  assert.equal(envelope.schema,'climax.control-inspection/1');assert.equal(envelope.view,'status');assert.deepEqual(envelope.owner,owner);assert.deepEqual(result.projection,result.inspection.projection);
});

test('operation/evidence/receipt reads require exact attempt identity',async()=>{
  for(const action of ['operation','evidence','receipt']){const f=fixture();await code(f.service.dispatch(request(action,{owner}),caller(),signal()),'attempt_required');await f.service.dispatch(request(action,{owner,attempt_id:'attempt-1'}),caller(),signal());assert.equal(f.calls.at(-1)[1].attemptId,'attempt-1');}
});

test('approval is broker-derived and cannot represent pending caller-minted authority',async()=>{
  const f=fixture();const r=await f.service.dispatch(request('approval',{owner}),caller(),signal());assert.equal(r.inspection.approval.status,'not_required');
  f.operations.inspect=async input=>inspect(input.view,{approval:{status:'satisfied',grant_ref:'grant-a',approval_evidence_ref:null}});
  await code(f.service.dispatch(request('approval',{owner,request_id:'r2'}),caller(),signal()),'binding_mismatch');
});

test('current terminal projection is cryptographically bound to exact T2',async()=>{
  const f=fixture();f.operations.inspect=async input=>inspect(input.view,{settlement,projection:projection('terminal','f'.repeat(64),3),receipt});
  await code(f.service.dispatch(request('status',{owner}),caller(),signal()),'binding_mismatch');
  f.operations.inspect=async input=>inspect(input.view,{settlement,receipt});
  const r=await f.service.dispatch(request('status',{owner,request_id:'r2'}),caller(),signal());assert.equal(r.inspection.projection.settlement_digest,digest('settlement',settlement));
});

test('physical T2 is bound to matching receipt and consumption',async()=>{
  const f=fixture();const bad={...settlement,receipt_digest:'f'.repeat(64)};f.operations.inspect=async input=>inspect(input.view,{settlement:bad,receipt,projection:projection('terminal',digest('settlement',bad),3)});
  await code(f.service.dispatch(request('receipt',{owner,attempt_id:'attempt-1'}),caller(),signal()),'binding_mismatch');
});

test('nonterminal outcome_unknown T2 remains nonterminal but digest-bound',async()=>{
  const unknownFacts={...facts,exit:'unknown',cleanup:'unknown',residue:'unknown'};const t2={...settlement,facts:unknownFacts,outcome:'outcome_unknown',terminal:false};
  const f=fixture();f.operations.inspect=async input=>inspect(input.view,{settlement:t2,receipt,projection:projection('outcome_unknown',digest('settlement',t2),3)});
  const r=await f.service.dispatch(request('operation',{owner,attempt_id:'attempt-1'}),caller(),signal());assert.equal(r.projection.state,'outcome_unknown');
});

test('collect enforces exact M01 retained-batch cursor progression',async()=>{
  const f=fixture();await f.service.dispatch(request('collect',{owner,attempt_id:'attempt-1',cursor:4}),caller(),signal());assert.equal(f.calls[0][0],'inspect');assert.equal(f.calls[0][1].cursor,4);
  f.operations.inspect=async()=>collection(4,'6f6b','',false,{output:{cursor:4,next_cursor:9,stdout_hex:'6f6b',stderr_hex:'',eof:false},output_digest:digest('output',{cursor:4,next_cursor:9,stdout_hex:'6f6b',stderr_hex:'',eof:false})});
  await code(f.service.dispatch(request('collect',{owner,attempt_id:'attempt-1',cursor:4,request_id:'r2'}),caller(),signal()),'invalid_cursor');
});

test('empty output batch is legal only at EOF and does not advance cursor',async()=>{
  const f=fixture();f.operations.inspect=async()=>collection(3,'','',true,{receipt});const r=await f.service.dispatch(request('collect',{owner,attempt_id:'attempt-1',cursor:3}),caller(),signal());assert.equal(r.inspection.output.next_cursor,3);
  f.operations.inspect=async()=>collection(3,'','',false,{receipt:null});await code(f.service.dispatch(request('collect',{owner,attempt_id:'attempt-1',cursor:3,request_id:'r2'}),caller(),signal()),'invalid_cursor');
});

test('collect enforces 8192-byte inclusive limit per stream',async()=>{
  const f=fixture();const ok='aa'.repeat(M01_OUTPUT_BATCH_STREAM_BYTES);f.operations.inspect=async()=>collection(0,ok,'',false);await f.service.dispatch(request('collect',{owner,attempt_id:'attempt-1'}),caller(),signal());
  const tooMuch='aa'.repeat(M01_OUTPUT_BATCH_STREAM_BYTES+1);f.operations.inspect=async()=>collection(0,tooMuch,'',false);await code(f.service.dispatch(request('collect',{owner,attempt_id:'attempt-1',request_id:'r2'}),caller(),signal()),'bounds_exceeded');
});

test('collect output digest binds every batch byte/cursor/EOF bit',async()=>{
  const f=fixture();const x=collection(0);x.output_digest='f'.repeat(64);f.operations.inspect=async()=>x;await code(f.service.dispatch(request('collect',{owner,attempt_id:'attempt-1'}),caller(),signal()),'binding_mismatch');
});

test('EOF requires matching receipt with output proven',async()=>{
  const f=fixture();const badReceipt={...receipt,facts:{...facts,output:'unknown'}};f.operations.inspect=async()=>collection(0,'','',true,{receipt:badReceipt});await code(f.service.dispatch(request('collect',{owner,attempt_id:'attempt-1'}),caller(),signal()),'binding_mismatch');
});

test('broker target is checked against caller project and trusted target inventory',async()=>{
  const f=fixture();f.operations.inspect=async input=>inspect(input.view,{target:{...target,host_generation:'4'}});await code(f.service.dispatch(request('status',{owner}),caller(),signal()),'stale_identity');
});

test('cancel remains existing owner-aware control and cannot manufacture settlement',async()=>{
  const f=fixture();const r=await f.service.dispatch(request('cancel',{owner}),caller(),signal());assert.equal(f.calls.length,1);assert.equal(f.calls[0][0],'control');assert.equal(r.projection.settlement_digest,null);assert.equal(r.inspection,null);
});

test('lost submit response is never retried',async()=>{
  const f=fixture();let n=0;f.operations.submit=async()=>{n++;throw Object.assign(new Error('uncertain'),{code:'broker_uncertain'});};await assert.rejects(f.service.dispatch(request('submit',{target,request_hex:'00'}),caller(),signal()));assert.equal(n,1);
});

test('client cannot inject identity/grant or redirect an owner to another host',async()=>{
  const f=fixture();await code(f.service.dispatch({...request('health',{target}),principal:{subject:'mallory'}},caller(),signal()),'schema_invalid');await code(f.service.dispatch({...request('approval',{owner}),grant_ref:'client'},caller(),signal()),'schema_invalid');await code(f.service.dispatch(request('status',{owner,target}),caller(),signal()),'schema_invalid');assert.equal(f.calls.length,0);
});

test('unknown start/T1 action is not exposed',async()=>{const f=fixture();await code(f.service.dispatch({...request('status',{owner}),action:'start'},caller(),signal()),'unsupported_version');assert.equal(f.calls.length,0);});

// Current sequence must come from the same retained broker record as its digest.
test('current projection sequence binds T0 or exact T2, for unsettled and terminal records',async()=>{
  for (const view of ['status','approval','collect']) {
    for (const terminal of [false,true]) {
      const f=fixture();
      f.operations.inspect=async()=>{
        const v=view==='collect'?collection(0):inspect(view);
        if(terminal){v.receipt=receipt;v.settlement=settlement;v.projection=projection('terminal',digest('settlement',settlement),settlement.sequence);}
        v.projection={...v.projection,sequence:v.projection.sequence+1};
        return v;
      };
      await code(f.service.dispatch(request(view,{owner,attempt_id:view==='collect'?'attempt-1':null}),caller(),signal()),'binding_mismatch');
    }
  }
});

test('read schema rejects enrolled facts, malformed observations and extra authority without rewriting',async()=>{
  for(const view of ['health','inventory','state']){
    const changes=[
      v=>{v.identity.project_id='enrolled-project';},v=>{v.identity.host_ref='enrolled-host';},
      v=>{v.identity.host_generation='1';},v=>{delete v.identity.repository;},
      v=>{v.components=[];},v=>{v.components[0].required=false;},
      v=>{v.result.extra_authority='grant';},v=>{v.result={ok:true};},
    ];
    for(const change of changes){
      const f=fixture(),value=nativeRead(view);change(value);const before=structuredClone(value);
      f.reads.read=async()=>value;
      await code(f.service.dispatch(request(view,{target}),caller(),signal()),'schema_invalid');
      assert.deepEqual(value,before);
    }
    const f=fixture(),value=nativeRead(view);f.reads.read=async()=>value;
    assert.equal((await f.service.dispatch(request(view,{target}),caller(),signal())).read,value);
  }
});
test('read projection cannot substitute the requested view or add a discovery action',async()=>{
  const f=fixture();f.reads.read=async()=>nativeRead('inventory');
  await code(f.service.dispatch(request('health',{target}),caller(),signal()),'binding_mismatch');
  await code(f.service.dispatch(request('capabilities',{target}),caller(),signal()),'unsupported_version');
});

test('strict wire-decoded observations satisfy object constants without changing payload identity',async()=>{
  for(const view of ['health','inventory','state']){
    const f=fixture(),value=parse(canonical(nativeRead(view))),before=canonical(value);
    assert.equal(Object.getPrototypeOf(value.components[0]),null);
    f.reads.read=async()=>value;
    const result=await f.service.dispatch(request(view,{target}),caller(),signal());
    assert.equal(result.read,value);
    assert.deepEqual(canonical(result.read),before);
  }
});
