import { FakeBroker } from '../../../packages/ingress/test/fake-broker.mjs';
import assert from 'node:assert/strict';
import { createServer } from 'node:http';
import { fork } from 'node:child_process';
import { once } from 'node:events';
import { readFile } from 'node:fs/promises';
import { createHash, randomBytes } from 'node:crypto';
import { generateKeyPair, exportJWK, SignJWT } from 'jose';
import { canonical, parse, unhex, digest, equal, createPrecheck, checkAuthorize, checkCallback } from '../../../packages/ingress/bundle/api.mjs';
export const fixtures=JSON.parse(await readFile(new URL('../../../tests/conformance/climax/v1/corpus.json',import.meta.url))).fixtures;
export const clone=x=>structuredClone(x);
export const sha=x=>createHash('sha256').update(x).digest('base64url');
export async function listen(server){await new Promise(r=>server.listen(0,'127.0.0.1',r));return 'http://127.0.0.1:'+server.address().port;}
export async function close(server){server.closeAllConnections();await new Promise(r=>server.close(r));}
export async function material(){
  const pair=await generateKeyPair('RS256');const key=await exportJWK(pair.publicKey);key.kid='m08-key';key.alg='RS256';key.use='sig';
  const profile={issuer:'https://descope.invalid/fixture',resource:'https://climax.invalid/mcp',discoveryUrl:'https://descope.invalid/fixture/.well-known/openid-configuration',
    authorizationEndpoint:'https://descope.invalid/oauth2/v1/apps/authorize',tokenEndpoint:'https://descope.invalid/oauth2/v1/apps/token',jwksUri:'https://descope.invalid/keys',
    clientId:'m08-public-client',clientBindingClaim:'azp',redirectUri:'http://127.0.0.1:8765/callback',issuerResponse:true,project:'project-a'};
  const discoveryFor=p=>({issuer:p.issuer,authorization_endpoint:p.authorizationEndpoint,token_endpoint:p.tokenEndpoint,jwks_uri:p.jwksUri,
    response_types_supported:['code'],grant_types_supported:['authorization_code'],token_endpoint_auth_methods_supported:['none'],code_challenge_methods_supported:['S256'],
    scopes_supported:['climax:read','climax:execute','climax:control'],authorization_response_iss_parameter_supported:p.issuerResponse});
  const jwks={keys:[key]};
  const sign=async(overrides={},header={})=>{
    const now=Math.floor(Date.now()/1000);const payload={iss:profile.issuer,sub:'user-a',aud:profile.resource,iat:now,exp:now+300,
      azp:profile.clientId,scope:'climax:read climax:execute climax:control',dct:'tenant-a',...overrides};
    for(const k of Object.keys(payload))if(payload[k]===undefined)delete payload[k];
    return new SignJWT(payload).setProtectedHeader({alg:'RS256',kid:'m08-key',...header}).sign(pair.privateKey);
  };
  return {pair,jwks,profile,discoveryFor,sign};
}
export function request(profile,overrides={}){
  const q=clone(fixtures['public-request']);const principal={issuer:profile.issuer,subject:'user-a',tenant:'tenant-a',project:profile.project,...overrides};
  q.retry.principal=principal;q.target_identity.principal=clone(principal);return q;
}
export async function topology(t){
  const m=await material();let brokerProfile;let nextBehavior=null;let brokerRequests=0;
  const model=new FakeBroker({owner:fixtures.owner,verify:authorization=>createPrecheck(brokerProfile,m.discoveryFor(brokerProfile),m.jwks)(authorization)});
  const {claims,controls,submissions}=model;
  const broker=createServer((req,res)=>{brokerRequests++;void(async()=>{
    let raw='';for await(const b of req){raw+=b;assert(raw.length<1100000);}
    const input=JSON.parse(raw);const e=parse(unhex(input.envelope));assert.equal(e.auth_evidence_ref,input.evidence.ref);
    if(nextBehavior==='delay'||nextBehavior==='pressure'){const mode=nextBehavior;if(mode==='delay')nextBehavior=null;await new Promise(r=>setTimeout(r,1200));}
    assert(req.url==='/submit'||req.url==='/control');
    const projection=parse(await model[req.url.slice(1)](unhex(input.envelope),input.evidence,new AbortController().signal));
    if(nextBehavior==='drop'){nextBehavior=null;res.destroy();return;}
    if(nextBehavior==='forge'){nextBehavior=null;projection.authoritative=true;}
    res.writeHead(200,{'content-type':'application/json'});res.end(canonical(projection));
  })().catch(()=>{if(!res.headersSent){res.writeHead(403);res.end();}});});
  const brokerUrl=await listen(broker);
  const reserve=createServer();const ingressUrl=await listen(reserve);await close(reserve);
  m.profile.resource=ingressUrl+'/mcp';brokerProfile=clone(m.profile);
  let child;let generation=1;
  async function start(){
    child=fork(new URL('./fixture-child.mjs',import.meta.url),['--synthetic-m08'],{execPath:new URL('../../../packages/ingress/bundle/node',import.meta.url).pathname,
      execArgv:['--max-old-space-size=128'],env:{PATH:'/usr/bin:/bin',LANG:'C.UTF-8'},stdio:['ignore','ignore','pipe','ipc']});
    let stderr='';child.stderr.on('data',b=>stderr+=b);
    const ready=Promise.race([once(child,'message'),once(child,'exit').then(()=>{throw Error('fixture child failed: '+stderr);})]);
    const host=fixtures['public-request'].retry.scope.host_ref;
    child.send({marker:'climax-local-fixture',broker:brokerUrl,profile:m.profile,discovery:m.discoveryFor(m.profile),jwks:m.jwks,
      routes:{[host]:{host_ref:host,host_generation:String(generation),ingress_generation:String(generation)}}});
    await ready;
  }
  async function stop(){if(child?.exitCode===null){const exit=once(child,'exit');child.disconnect();await exit;}}
  t.after(async()=>{await stop();await close(broker);});await start();
  return {...m,ingressUrl,claims,controls,submissions,admissions:()=>model.targetAllocationCount,brokerRequests:()=>brokerRequests,behavior:b=>nextBehavior=b,
    restart:async()=>{await stop();generation++;await start();}};
}
export async function session(top,authorization){
  const header=authorization??'Bearer '+await top.sign();let id=1;let sid;
  async function rpc(method,params,extra={}){
    const notification=method.startsWith('notifications/');
    const value={jsonrpc:'2.0',...(!notification?{id:id++}:{}),method,...(params!==undefined?{params}:{})};
    const r=await fetch(top.profile.resource,{method:'POST',headers:{'content-type':'application/json',accept:'application/json, text/event-stream',authorization:header,
      ...(sid?{'mcp-session-id':sid,'mcp-protocol-version':'2025-11-25'}:{}),...(extra.headers??{})},body:extra.raw??JSON.stringify(value)});
    const body=await r.text();return {status:r.status,headers:r.headers,body:body?JSON.parse(body):null};
  }
  const initialized=await rpc('initialize',{protocolVersion:'2025-11-25',capabilities:{experimental:{'io.modelcontextprotocol/ui':{mimeTypes:['text/html;profile=mcp-app']}}},clientInfo:{name:'m08-fixture',version:'1'}});
  assert.equal(initialized.status,200,JSON.stringify(initialized.body));sid=initialized.headers.get('mcp-session-id');assert(sid);
  assert.equal(initialized.body.result.protocolVersion,'2025-11-25');assert(initialized.body.result.capabilities.tools);assert(initialized.body.result.capabilities.resources);
  assert.equal((await rpc('notifications/initialized')).status,202);
  return {rpc,header,sid,call:async(name,args,extra)=>{
    const r=await rpc('tools/call',{name,arguments:args},extra);assert.equal(r.status,200,JSON.stringify(r.body));return r.body.result;
  }};
}
