// The remote candidate's six scenarios, retained against the reconciled artifact,
// immutable M01 fixture bytes and one OAuth/forwarding implementation.
import assert from 'node:assert/strict';
import test from 'node:test';
import { Client } from '@modelcontextprotocol/sdk/client/index.js';
import { InMemoryTransport } from '@modelcontextprotocol/sdk/inMemory.js';
import { canonical, parse, createPrecheck, checkAuthorize, createIngress, callerContext, UI_URI,
  ClimaxIngress, BoundedSessionRegistry, parseBoundedJsonRpcRequest, readBoundedBody, IngressError,
  parsePublicRequestBytes, digest, createExternalEvidenceVerifier, createIdentityPrecheck,
  createIdentityIngress, identityCallerContext } from '../bundle/api.mjs';
import { material, request, fixtures, clone } from '../../../tools/climax/m08/fixtures.mjs';
import { FakeBroker } from './fake-broker.mjs';
const signal=()=>new AbortController().signal;
async function fixture() {
  const m=await material();
  const precheck=createPrecheck(m.profile,m.discoveryFor(m.profile),m.jwks);
  const broker=new FakeBroker({verify:precheck,owner:fixtures.owner});
  const route={host_ref:fixtures['public-request'].retry.scope.host_ref,host_generation:'1',ingress_generation:'1'};
  const options={profile:m.profile,broker,routes:{[route.host_ref]:route}};
  return {...m,broker,precheck,options,service:new ClimaxIngress(options),caller:await precheck('Bearer '+await m.sign())};
}
const expectCode=(fn,code)=>assert.rejects(fn,e=>e instanceof IngressError && e.code===code);

test('retained OAuth scenario: discovery, protected resource, signed token and exact callback binding',async()=>{
  const f=await fixture();assert.equal(f.caller.principal.tenant,'tenant-a');assert.equal(f.caller.principal.project,f.profile.project);
  const q=new URLSearchParams({client_id:f.profile.clientId,redirect_uri:f.profile.redirectUri,resource:f.profile.resource,
    response_type:'code',scope:'climax:read',code_challenge:'A'.repeat(43),code_challenge_method:'S256',state:'a'.repeat(32)});
  checkAuthorize(f.profile,q);q.set('redirect_uri',f.profile.redirectUri+'/other');assert.throws(()=>checkAuthorize(f.profile,q));
  for(const patch of [{aud:f.profile.resource+'/wrong'},{azp:'wrong-client'},{exp:0},{scope:'climax:read climax:read'}])
    await expectCode(async()=>f.precheck('Bearer '+await f.sign(patch)),'invalid_token');
  const d=f.discoveryFor(f.profile);d.jwks_uri='https://unconfigured.invalid/keys';
  assert.throws(()=>createPrecheck(f.profile,d,f.jwks));
});

test('retained retry scenario: replacement service/route and refreshed token preserve the exact public slot',async()=>{
  const f=await fixture();const bytes=canonical(request(f.profile));
  const first=await f.service.submit({requestBytes:bytes,caller:f.caller,signal:signal()});
  assert.equal(f.broker.lastSubmission.authorization,f.caller.evidence.authorization);
  assert.equal(f.broker.lastSubmission.e.request_hex,bytes.toString('hex'));
  const next=clone(f.options.routes);Object.values(next)[0].ingress_generation='99';
  const replacement=new ClimaxIngress({broker:f.broker,routes:next});
  const fresh=await f.precheck('Bearer '+await f.sign());
  assert.deepEqual((await replacement.submit({requestBytes:bytes,caller:fresh,signal:signal()})).owner,first.owner);
  assert.equal(f.broker.targetAllocationCount,1);
  const changed=request(f.profile);changed.target_identity.membership_generation=String(BigInt(changed.target_identity.membership_generation)+1n);
  assert.notEqual(canonical(changed).toString('hex'),bytes.toString('hex'));
  await expectCode(()=>replacement.submit({requestBytes:canonical(changed),caller:fresh,signal:signal()}),'retry_conflict');
  const parsed=parsePublicRequestBytes(bytes),r=parsed.value.retry;
  assert.equal(parsed.retrySlot,digest('retry-slot',{principal:r.principal,scope:r.scope,namespace:r.namespace,key:r.key}));
  for(const altered of [Buffer.concat([Buffer.from(' '),bytes]),canonical({...parsed.value,extra:true}),canonical({...parsed.value,invocation:{}})])
    assert.throws(()=>parsePublicRequestBytes(altered));
  assert.equal(f.broker.targetAllocationCount,1);
});

test('retained owner-control scenario: independent broker verification and foreign terminal ownership',async()=>{
  const f=await fixture();const first=await f.service.submit({requestBytes:canonical(request(f.profile)),caller:f.caller,signal:signal()});
  const input={action:'status',owner:first.owner,requestId:'status-1',cursor:0,caller:f.caller,signal:signal()};
  assert.deepEqual((await f.service.control(input)).owner,first.owner);
  const bob=await f.precheck('Bearer '+await f.sign({sub:'bob',dct:'tenant-b'}));
  await expectCode(()=>f.service.control({...input,caller:bob}),'binding_mismatch');
  const legacy={...first.owner,runtime:'legacy-python',broker_ref:'legacy-broker',operation_id:'legacy-op'};
  f.broker.seedForeignOwner({owner:legacy,principal:f.caller.principal});
  const foreign=await f.service.control({...input,owner:legacy,action:'cancel'});
  assert.equal(foreign.state,'terminal');assert.equal(canonical(foreign.owner).toString('hex'),canonical(legacy).toString('hex'));assert.equal(f.broker.targetAllocationCount,1);
  assert.equal((await f.service.control({...input,action:'cancel'})).state,'reserved');
  assert.equal('route' in f.broker.lastControl,false);
});

test('retained framing scenario: partial chunks, unknown/duplicate fields, truncation, bounds and stalled producer',async()=>{
  async function *chunks(){yield Buffer.from('{"jsonrpc":"2.0",');yield Buffer.from('"id":1,"method":"tools/list"}');}
  assert.equal(parseBoundedJsonRpcRequest(await readBoundedBody(chunks(),{maxBytes:256,maxChunks:2})).method,'tools/list');
  for(const raw of ['{"jsonrpc":"2.0","id":1,"method":"x","extra":true}','{"id":1,"id":2}','{"jsonrpc":'])
    assert.throws(()=>parseBoundedJsonRpcRequest(Buffer.from(raw)));
  await expectCode(()=>readBoundedBody(chunks(),{maxChunks:1}),'bounds_exceeded');
  const stalled={ [Symbol.asyncIterator](){return {next:()=>new Promise(()=>{})};} };
  await expectCode(()=>readBoundedBody(stalled),'body_timeout');
  const controller=new AbortController();const pending=readBoundedBody(stalled,{signal:controller.signal});controller.abort();
  await expectCode(()=>pending,'cancelled');
});

test('retained session scenario: principal isolation, bounded queue, queued cancellation and zero-queue default',async()=>{
  const f=await fixture();const sessions=new BoundedSessionRegistry({maxSessions:2,maxInFlightPerSession:1,maxQueuedPerSession:1});
  let release;const first=sessions.run('shared',f.caller.principal,()=>new Promise(r=>release=r));
  await expectCode(()=>sessions.run('shared',{...f.caller.principal,subject:'bob'},async()=>null),'session_conflict');
  const abort=new AbortController();const queued=sessions.run('shared',f.caller.principal,async()=>null,abort.signal);
  await expectCode(()=>sessions.run('shared',f.caller.principal,async()=>null),'queue_full');abort.abort();
  await expectCode(()=>queued,'cancelled');release('first');assert.equal(await first,'first');sessions.closeAll();
  const zero=new BoundedSessionRegistry({maxInFlightPerSession:1});
  let finish;const active=zero.run('zero',f.caller.principal,()=>new Promise(r=>finish=r));
  await expectCode(()=>zero.run('zero',f.caller.principal,async()=>null),'queue_full');finish();await active;zero.closeAll();
});

test('retained in-memory MCP scenario: real v1 tools/resources registration and ext-apps projection result',async()=>{
  const f=await fixture();const server=createIngress(f.options),client=new Client({name:'m08-remote-scenario',version:'1'});
  const [ct,st]=InMemoryTransport.createLinkedPair();await server.connect(st);await client.connect(ct);
  try {
    const tools=(await client.listTools()).tools;assert.equal(tools.length,4);
    assert(tools.every(t=>t._meta.ui.resourceUri===UI_URI));
    assert((await client.listResources()).resources.some(r=>r.uri===UI_URI));
    const resource=(await client.readResource({uri:UI_URI})).contents[0];assert.match(resource.mimeType,/mcp-app/);assert.match(resource.text,/script/);
    assert.match(resource.text,/<title>CLImax status<\/title>/);
    const result=await callerContext.run(f.caller,()=>client.callTool({name:'climax_execution_submit',arguments:{request_hex:canonical(request(f.profile)).toString('hex')}}));
    assert.notEqual(result.isError,true);assert.equal(result.structuredContent.projection.authoritative,false);
    assert.equal(result.structuredContent.projection.state,'reserved');assert.equal(f.broker.targetAllocationCount,1);
  } finally {await client.close();await server.close();}
});


test('external verifier keeps provider claims separate from Climax principals',async()=>{
  const f=await fixture();
  const profile={id:'synthetic-provider',issuer:f.profile.issuer,resource:f.profile.resource,
    clientClaim:'azp',workspaceClaim:null,discoveryScopes:['climax:read']};
  const verify=createExternalEvidenceVerifier(profile,f.jwks);
  const authorization='Bearer '+await f.sign();
  const verified=await verify(authorization);
  assert.equal(verified.schema,'climax.verified-external/1');
  assert.equal(verified.provider,'synthetic-provider');
  assert.equal(verified.subject,'user-a');
  assert.equal(verified.tenant,'tenant-a');
  assert.equal(verified.client,f.profile.clientId);
  assert.equal('principal' in verified,false);
  for(const patch of [{iss:'https://wrong.invalid'},{aud:f.profile.resource+'/wrong'},
    {azp:'wrong-client',client_id:f.profile.clientId},{exp:0},{nbf:9_999_999_999},
    {scope:'climax:read climax:read'}])
    await expectCode(async()=>verify('Bearer '+await f.sign(patch)),'invalid_token');
  const other=await material();
  await expectCode(async()=>verify('Bearer '+await other.sign()),'invalid_token');
});

test('identity tool is one read-only self projection and forwards original evidence',async()=>{
  const f=await fixture();
  const profile={id:'synthetic-provider',issuer:f.profile.issuer,resource:f.profile.resource,
    clientClaim:'azp',workspaceClaim:null,discoveryScopes:['climax:read']};
  const precheck=createIdentityPrecheck(profile,f.jwks);
  const authorization='Bearer '+await f.sign();
  const caller=await precheck(authorization);
  let forwarded=null;
  const projection={schema:'climax.identity-projection/1',authority:'identity_projection_only',
    provider:'synthetic-provider',mechanism:'oauth_jwt',issuer:profile.issuer,resource:profile.resource,
    fingerprint_key_id:'synthetic-key',subject:'a'.repeat(64),tenant:'b'.repeat(64),client:'c'.repeat(64),
    workspace:null,scopes:['climax:read'],missing_claims:[],mapping:'matched',
    target:{hostname:'synthetic-host',project_id:'project-a',host_ref:'host-a',host_generation:'1'}};
  const server=createIdentityIngress({profile,broker:{async whoami(evidence){forwarded=evidence;return projection;}}});
  const client=new Client({name:'test-identity',version:'1'});
  const [ct,st]=InMemoryTransport.createLinkedPair();await server.connect(st);await client.connect(ct);
  try {
    const tools=(await client.listTools()).tools;
    assert.equal(tools.length,1);assert.equal(tools[0].name,'climax_identity_whoami');
    assert.equal(tools[0].title,'CLImax identity');
    assert.equal(tools[0].annotations.readOnlyHint,true);assert.equal(tools[0].annotations.destructiveHint,false);
    const result=await identityCallerContext.run(caller,()=>client.callTool({name:'climax_identity_whoami',arguments:{}}));
    assert.notEqual(result.isError,true);assert.deepEqual(result.structuredContent.projection,projection);
    assert.equal(forwarded.authorization,authorization);assert.equal(forwarded.ref,caller.evidence.ref);
  } finally {await client.close();await server.close();}
});
