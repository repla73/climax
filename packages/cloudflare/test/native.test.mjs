import test from 'node:test';
import assert from 'node:assert/strict';
import {fixture,owner,base,observation} from '../../carriers/test/fixtures/native-backend.mjs';
import {NativeBackendTransport} from '../../ingress/dist/native-backend.js';
import {nativeDigest} from '../../carriers/src/native-v2.mjs';
import {bookmarkPage,checkLegacy,nativeRoutes,rememberLegacy,nativeControl,retrySlot,submitNative} from '../src/bookmarks.mjs';
import {outputWalk} from '../src/browser.mjs';

const protect=x=>x,signal=()=>AbortSignal.timeout(15000);
const command={commands:[{kind:'exec',executable:'/usr/bin/printf',argv:['λ',' a b ','$HOME','']}]};
function memory(entries=[]){
  const rows=new Map(entries);
  const storage={rows,transaction:fn=>fn(storage),get:async key=>structuredClone(rows.get(key)),
    put:async(k,v)=>rows.set(k,structuredClone(v)),delete:async k=>rows.delete(k),
    list:async({prefix,limit,startAfter=''})=>new Map([...rows].sort(([a],[b])=>a<b?-1:1)
      .filter(([k])=>k.startsWith(prefix)&&k>startAfter).slice(0,limit))};
  return storage;
}

async function setup(options={},storage=memory()){
  const opts={policy:true,absent:true,...options};
  const f=fixture(opts);
  f.state.now=Date.now();
  await f.runtime.runtime();
  const {exchange,...route}=f.route;
  const mapping={...route,endpoint:'https://native.example.test/backend',token:'native-fixture-secret',protocol:'climax.native/2'};
  const id=nativeRoutes({native:[mapping]},[route.target])[0].id;
  const reference=crypto.randomUUID();
  const transport=new NativeBackendTransport(async()=>({...route,exchange:async(call,s)=>{
    if(opts.noLookup&&call.call.action==='recover')throw Error('lookup not implemented');
    if(call.call.request?.action==='submit'){
      assert(storage.rows.has('bookmark:native:'+reference),'durable before send');
      opts.absent=false;
    }
    return exchange(call,s);
  }}));
  // The shared synthetic broker has a static receipt. Bind it and its hashes
  // to this invocation, keeping all ordinary native response checks enabled.
  opts.alter=x=>{
    const req=f.state.starts[0],i=x.inspection;
    const {key,namespace,scope,principal}=req.retry;
    i.t0.retry_slot=retrySlot({selector:{key,namespace,scope},subject:principal});
    i.t1.identity=req.target_identity;
    for(const r of [i,i.t0,i.t1,i.receipt,i.settlement])r.invocation_digest=nativeDigest('invocation',req.invocation);
    i.consumption.permit_digest=nativeDigest('permit',i.t1);
    i.receipt.consumption_digest=nativeDigest('consumption',i.consumption);
    x.settlement.receipt_digest=i.settlement.receipt_digest=nativeDigest('receipt',i.receipt);
    x.settlement.settlement_digest=i.projection.settlement_digest=nativeDigest('settlement',i.settlement);
    opts.mutate?.(x);
  };
  const submit=(input=command)=>submitNative(storage,transport,id,route.target,{action:'submit',reference,route:id,command:input},signal(),Date.now()+15000,protect);
  const control=async(action='status',patch={})=>{
    const perform=await nativeControl(storage,transport,id,route.target,{action,route:id,reference,owner:action==='status'?null:owner,cursor:0,...patch},signal(),protect);
    return perform(0);
  };
  return {f,storage,opts,reference,submit,control,mapping};
}

test('slot digest matches the broker migration vector',()=>{
  const {scope,namespace,key,principal}=base.plan.retry;
  assert.equal(retrySlot({selector:{scope,namespace,key},subject:principal}),observation.inspection.t0.retry_slot);
});

for(const lost of [false,true])test('native original survives restart with '+(lost?'no ACK or hint':'an ACK'),async()=>{
  const {storage,submit,control,reference,f}=await setup({lost,noHint:true});
  if(lost)await assert.rejects(submit(),{code:'delivery_unconfirmed'});
  else assert.deepEqual((await submit()).owner,owner);
  const copy=structuredClone([...storage.rows]);
  assert.equal(copy[0][1].owner,null);
  for(const secret of ['native-fixture-secret','/usr/bin/printf','$HOME','stdout_hex'])assert.equal(JSON.stringify(copy).includes(secret),false);
  assert.match(copy[0][1].context.selector.key,/^g-[0-9a-f]{64}\.[a-f0-9]{32}$/);
  assert.equal((await bookmarkPage(memory(copy))).bookmarks[0].reference,reference);
  Object.assign(storage,memory(copy));
  assert.deepEqual((await control()).inspection.owner,owner);
  assert.deepEqual(f.state.starts[0].invocation.commands[0].argv,['/usr/bin/printf',...command.commands[0].argv]);
  assert.equal((await control('collect')).inspection.output.eof,true);
  assert.equal((await control('cancel')).authoritative,false);
  await assert.rejects(control('cancel',{owner:{...owner,operation_id:'another'}}),{code:'scope_changed'});
  await assert.rejects(control('cancel',{route:'moved'}),{code:'scope_changed'});
  assert.equal(f.state.starts.length,1);assert.equal(f.state.frames.filter(x=>x.call.request?.action==='cancel').length,1);
  assert.deepEqual(await control('retire'),{retired:true});assert.equal(storage.rows.size,0);
  assert.equal(f.state.frames.some(x=>x.call.request?.request?.delivery_ack),false);
});

test('scope drift, unauthorized or uncertain recovery and unproved release never cancel or forget',async()=>{
  const {submit,control,opts,f,storage}=await setup({lost:true});
  await assert.rejects(submit(),{code:'delivery_unconfirmed'});
  opts.absent=true;await assert.rejects(control());opts.absent=false;
  opts.revoked=true;await assert.rejects(control());opts.revoked=false;
  for(const change of [x=>x.inspection.t0.retry_slot='b'.repeat(64),x=>x.inspection.t0.request_fingerprint='c'.repeat(64),
    x=>x.inspection.t0.identity.policy_epoch='95',x=>x.inspection.t0.identity.principal.principal_id='d'.repeat(32)]){
    opts.mutate=change;await assert.rejects(control());assert.equal([...storage.rows.values()][0].owner,null);
  }
  opts.mutate=null;await control();
  opts.mutate=x=>{x.settlement.state='not_proven';x.settlement.basis=null;};
  await assert.rejects(control('retire'),{code:'settlement_pending'});
  opts.revoked=true;await assert.rejects(control('cancel'));
  assert.equal(storage.rows.size,1);assert.equal(f.state.starts.length,1);assert(!f.state.frames.some(x=>x.call.request?.action==='cancel'));
});

test('failed reservation and unsupported recovery endpoint prevent any native submission',async()=>{
  const a=await setup();
  a.storage.put=()=>{throw Error('storage offline');};
  await assert.rejects(a.submit(),/storage offline/);assert.equal(a.f.state.starts.length,0);
  const d=await setup({noLookup:true});
  await assert.rejects(d.submit(),{code:'lookup_unavailable'});assert.equal(d.f.state.starts.length,0);
  const b=await setup();
  b.opts.badSession=true;
  await assert.rejects(b.submit());assert.equal(b.f.state.starts.length,0);
  const c=await setup({policy:false}); // Historical inventory has no execution generation.
  await assert.rejects(c.submit(),{code:'lookup_unavailable'});assert.equal(c.f.state.starts.length,0);
});

test('128 outstanding references remain visible, the 129th can reserve after verified retirement',async()=>{
  const a=await setup(),b=await setup({},a.storage);
  await a.submit();await a.control();
  for(let n=0;n<127;n++){
    const o={...owner,operation_id:'legacy-'+n};
    await rememberLegacy(a.storage,{target:a.f.route.target,owner:o,attempt_id:'a'},'fixed');
  }
  const seen=[];let after=null;
  do{const page=await bookmarkPage(a.storage,after);seen.push(...page.bookmarks);after=page.next;}while(after);
  assert.equal(seen.length,128);assert.equal(new Set(seen.map(x=>x.owner?.operation_id??x.reference)).size,128);
  await assert.rejects(b.submit(),{code:'bookmarks_full'});assert.equal(b.f.state.starts.length,0);
  await a.control('retire');
  await b.submit();assert.equal(b.f.state.starts.length,1);assert.equal(b.storage.rows.size,128);
  await assert.rejects(checkLegacy(b.storage,{owner:{...owner,operation_id:'legacy-1'}},a.f.route.target,'elsewhere'),{code:'scope_changed'});
});

test('new exec, shell, script and sequence preserve arguments and exact bytes',async()=>{
  for(const c of [{kind:'shell',command:'printf "unseen λ"; printf err >&2',args:['π']},{kind:'script',content:'print("λ")\n',args:['a b']}]){
    const a=await setup();a.f.inventory.executables[0].role='interpreter';
    await a.submit({commands:[c,c],sequence:'continue'});
    const result=a.f.state.starts[0].invocation;
    assert.equal(result.sequence,'continue');assert.equal(result.commands.length,2);
    for(const item of result.commands){
      assert.deepEqual(item.argv_suffix,c.args);
      if(c.kind==='shell')assert.equal(item.command,c.command);else assert.equal(item.content_hex,Buffer.from(c.content).toString('hex'));
    }
  }
});

test('browser walks past 32, preserves split UTF-8 and raw invalid bytes, refuses crossed attempts and jumps',()=>{
  const walk=outputWalk({owner,attempt_id:'a'});
  const page=(cursor,hex,eof=false)=>({inspection:{owner,attempt_id:'a',plan_digest:'p',settlement:{receipt_digest:'r'},
    output:{cursor,next_cursor:cursor+1,stdout_hex:hex,stderr_hex:'ff',eof}}});
  for(let n=0;n<32;n++)walk.append(page(n,n===31?'e2':'61'));
  assert.equal(walk.cursor,32);walk.append(page(31,'e2'));
  assert.throws(()=>walk.append(page(31,'62')));assert.throws(()=>walk.append(page(33,'62')));
  const other=page(32,'82');other.inspection.attempt_id='b';assert.throws(()=>walk.append(other));
  const changed=page(32,'82');changed.inspection.settlement.receipt_digest='different';assert.throws(()=>walk.append(changed));
  walk.append(page(32,'82'));walk.append(page(33,'ac',true));
  assert.equal(walk.hex.stdout,'61'.repeat(31)+'e282ac');assert.equal(walk.hex.stderr,'ff'.repeat(34));
  assert.equal(walk.text.stdout,'a'.repeat(31)+'€');assert.equal(walk.cursor,34);assert(walk.done);
});

test('fixed native routes reject a URL credential, duplicate target, unselected generation or legacy downgrade',async()=>{
  const {mapping}=await setup(),targets=[mapping.target];
  for(const row of [{...mapping,endpoint:'https://username@example.org/mcp'},
    {...mapping,protocol:'climax.native/1'},{...mapping,target:{...mapping.target,host_generation:'9'}},
    {...mapping,endpoint:'http://example.org/mcp'},{...mapping,token:''}]){
    assert.throws(()=>nativeRoutes({native:[row]},targets));
  }
  assert.throws(()=>nativeRoutes({native:[mapping,mapping]},targets));
  assert.equal(nativeRoutes({},targets).length,0);
  const id=nativeRoutes({native:[mapping]},targets)[0].id;
  assert.equal(id,nativeRoutes({native:[{...mapping,token:'rotated'}]},targets)[0].id);
  for(const row of [{...mapping,profile_id:'moved'},{...mapping,endpoint:'https://another.example/backend'},
    {...mapping,connection:{...mapping.connection,generation:2}}]){
    assert.notEqual(id,nativeRoutes({native:[row]},targets)[0].id);
  }
});

test('browser selection follows exact targets and owners through reorder, clears on loss, continues the same watch at 32',async t=>{
  const first={project_id:'a',host_ref:'shared',host_generation:'1'},second={...first,project_id:'b'};
  const a={target:first,owner,attempt_id:'a',cursor:0},b={...a,target:second,owner:{...owner,store_uuid:'older-store'}};
  const session={targets:[first,second],bookmarks:[a,b],native:[{target:second,id:'pinned'}],tool:'legacy'};
  const cursors=[],elements=new Map(),select=id=>elements.get(id);
  for(const id of ['hosts','operations','send','reconnect','status-op','output','cancel','retire','result','status']){
    elements.set(id,{value:'',textContent:'',addEventListener(event,handler){this[event]=handler;},
      replaceChildren(...options){this.options=options;this.value=options[0]?.value??'';}});
  }
  const prior=globalThis.fetch;
  t.after(()=>{delete globalThis.document;globalThis.fetch=prior;});
  globalThis.document={getElementById:select,createElement:()=>({})};
  globalThis.fetch=async(path,init)=>{
    if(path==='/api/session')return Response.json(session);
    assert.equal(path,'/api/watch');
    const {request,target}=JSON.parse(init.body);
    assert.deepEqual(target,second);assert.deepEqual(request.owner,b.owner);
    cursors.push(request.cursor);
    const frames=[];
    for(let n=request.cursor;n<Math.min(request.cursor+32,33);n++){
      const output={cursor:n,next_cursor:n+1,stdout_hex:n===31?'c3':n===32?'a9':'61',stderr_hex:'',eof:n===32};
      frames.push(JSON.stringify({response:{inspection:{owner:b.owner,attempt_id:'a',plan_digest:'p',output}}}));
    }
    return new Response(frames.join('\n')+'\n');
  };
  await import('../src/browser.mjs?selection');
  await new Promise(r=>setImmediate(r));
  for(const id of ['hosts','operations'])select(id).value=select(id).options[1].value;
  const original=select('operations').value,originalTarget=select('hosts').value;
  session.targets.reverse();session.bookmarks.reverse();
  await select('reconnect').click();
  assert.equal(select('operations').value,original);assert.equal(select('hosts').value,originalTarget);
  await select('output').click();
  assert.deepEqual(cursors,[0,32]);assert.equal(JSON.parse(select('result').textContent).output.stdout,'a'.repeat(31)+'é');
  session.bookmarks=[a];session.targets=[first];
  await select('reconnect').click();
  assert.equal(select('operations').value,'');assert.equal(select('hosts').value,'');assert.equal(select('send').disabled,true);
  await select('cancel').click();assert.match(select('status').textContent,/Select an operation/);
});

test('signed Access separates human and service routes, verifies issuer and audience, and prevents reflection',async t=>{
  const {generateKeyPair,exportJWK,SignJWT}=await import('jose');
  const {configuration,authenticate}=await import('../src/auth.mjs');
  const {secretFree}=await import('../src/mcp.mjs');
  const {mapping}=await setup(),service={...mapping,token:'service-credential'};
  const env={PUBLIC_ORIGIN:'https://carrier.example',ACCESS_ISSUER:'https://test.cloudflareaccess.com',ACCESS_AUD:'test-worker',
    CLIMAX_MCP_URL:'https://legacy.example/mcp',CLIMAX_TARGETS:JSON.stringify([mapping.target]),CLIMAX_CARRIERS:'{"cloudflare":true}',
    CLIMAX_CREDENTIALS:JSON.stringify({alice:{native:[mapping]}}),CLIMAX_SERVICE_CREDENTIALS:JSON.stringify({alice:{native:[service]}})};
  const config=configuration(env);
  const keys=await generateKeyPair('RS256'),publicKey=await exportJWK(keys.publicKey);
  const previous=globalThis.fetch;
  t.after(()=>{globalThis.fetch=previous;});
  globalThis.fetch=async url=>{
    assert.equal(String(url),env.ACCESS_ISSUER+'/cdn-cgi/access/certs');
    return Response.json({keys:[{...publicKey,kid:'owned-fixture',alg:'RS256'}]});
  };
  const now=Math.floor(Date.now()/1000);
  const authenticateAs=async patch=>{
    const token=await new SignJWT({type:'app',iss:env.ACCESS_ISSUER,aud:[env.ACCESS_AUD],sub:'alice',iat:now,exp:now+60,...patch})
      .setProtectedHeader({alg:'RS256',kid:'owned-fixture'}).sign(keys.privateKey);
    return authenticate(new Request(env.PUBLIC_ORIGIN,{headers:{'Cf-Access-Jwt-Assertion':token}}),env,config);
  };
  const human=await authenticateAs({}),machine=await authenticateAs({sub:'',common_name:'alice'});
  assert.equal(human.sessionIdentity,'alice');assert.deepEqual(machine.sessionIdentity,['service','alice']);
  assert.deepEqual(human.credential.native,[mapping]);assert.deepEqual(machine.credential.native,[service]);
  for(const patch of [{aud:'another'},{iss:'https://another.cloudflareaccess.com'},{type:'org'},{exp:1},{sub:''},{sub:'unmapped'}]){
    await assert.rejects(authenticateAs(patch));
  }
  for(const secret of [mapping.token,Buffer.from(mapping.token).toString('hex')]){
    assert.throws(()=>secretFree({output:secret},human.credential,env,'jwt'),{code:'invalid_response'});
  }
});
