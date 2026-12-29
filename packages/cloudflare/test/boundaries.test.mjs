import test from 'node:test';
import assert from 'node:assert/strict';
import {readFile} from 'node:fs/promises';
import {build} from 'esbuild';
import {Miniflare,Log,LogLevel} from 'miniflare';
import {shape} from '../../ingress/bundle/api.mjs';
import {protectedFetch,secretFree} from '../src/mcp.mjs';
import {configuration} from '../src/auth.mjs';

test('precompiled canonical schemas agree with original shared AJV in workerd',async t=>{
  const schema=JSON.parse(await readFile(new URL('../../../schemas/climax/v1/contracts.schema.json',import.meta.url)));
  const corpus=JSON.parse(await readFile(new URL('../../../tests/conformance/climax/v1/corpus.json',import.meta.url)));
  const names=Object.fromEntries(Object.keys(schema.$defs).map((name,i)=>[name,'v'+i]));
  const source=`import * as validators from './dist/validators.mjs';
    const names=${JSON.stringify(names)};
    export default {async fetch(r){const cases=await r.json();return Response.json(cases.map(c=>!!validators[names[c.definition]](c.value)));}};`;
  const bundle=await build({stdin:{contents:source,resolveDir:new URL('../',import.meta.url).pathname},bundle:true,platform:'browser',format:'esm',write:false});
  const mf=new Miniflare({cf:false,modules:true,script:bundle.outputFiles[0].text,compatibilityDate:'2026-08-06',log:new Log(LogLevel.ERROR)});t.after(()=>mf.dispose());
  const cases=[];
  for(const [name,value] of Object.entries(corpus.fixtures)){
    const definition=schema.$defs[name]?name:Object.keys(schema.$defs).find(k=>schema.$defs[k].properties?.schema?.const===value.schema);
    if(!definition)continue;
    cases.push({definition,value},{definition,value:{...value,unexpected:true}},{definition,value:null});
    for(const key of Object.keys(value)){const missing=structuredClone(value);delete missing[key];cases.push({definition,value:missing});}
  }
  for(const mutate of [v=>v.invocation.commands[0].argv=Array(4097).fill('λ'),v=>v.invocation.commands[0].argv=['λ'.repeat(262144)],v=>v.invocation.commands[0].argv=['\u0000','"','\\','<script>']]){
    const value=structuredClone(corpus.fixtures['public-request']);mutate(value);cases.push({definition:'public-request',value});
  }
  const expected=cases.map(({definition,value})=>{try{shape(value,definition);return true;}catch{return false;}});
  const response=await mf.dispatchFetch('https://validators.example',{method:'POST',body:JSON.stringify(cases)});
  assert.deepEqual(await response.json(),expected);assert.ok(cases.length>500);t.diagnostic(`${cases.length} valid/mutated schema cases agree under Workers`);
});

test('transport credentials remain scoped, redirects/effect errors never replay, and reflected secrets fail closed',async()=>{
  const original=globalThis.fetch,seen=[],endpoint='https://owned.example/mcp',credential={bearer:'owned-bearer-secret'},env={HOST_ACCESS_CLIENT_ID:'owned-client-id',HOST_ACCESS_CLIENT_SECRET:'owned-access-secret'};
  try{
    globalThis.fetch=async r=>{seen.push(r);return new Response('sensitive diagnostic',{status:307,headers:{location:'https://evil.example'}});};
    const transport=protectedFetch(endpoint,credential,env);
    await assert.rejects(transport(endpoint,{method:'POST',body:JSON.stringify({method:'tools/call'})}),{code:'delivery_unconfirmed'});
    assert.equal(seen.length,1);assert.equal(seen[0].redirect,'manual');assert.equal(seen[0].headers.get('Authorization'),'Bearer '+credential.bearer);
    for(const url of ['https://evil.example','https://owned.example/other','https://owned.example/mcp?token=x'])await assert.rejects(transport(url),{code:'denied'});
    assert.equal(seen.length,1);
    for(const secret of [credential.bearer,env.HOST_ACCESS_CLIENT_SECRET,'owned-access-jwt']){
      for(const value of [{error:secret},{inspection:{output:{stdout_hex:Buffer.from(secret).toString('hex')}}}])assert.throws(()=>secretFree(value,credential,env,'owned-access-jwt'),{code:'invalid_response'});
    }
    const value={inspection:{output:{stdout_hex:Buffer.from('ordinary λ output').toString('hex')}}};assert.equal(secretFree(value,credential,env,'jwt'),value);
  }finally{globalThis.fetch=original;}
});

test('configuration refuses credential URLs, insecure endpoints and disabled carrier',()=>{
  const base={PUBLIC_ORIGIN:'https://carrier.example',ACCESS_ISSUER:'https://owned.cloudflareaccess.com',ACCESS_AUD:'owned',CLIMAX_MCP_URL:'https://owned.example/mcp',
    CLIMAX_TARGETS:JSON.stringify([{project_id:'p',host_ref:'h',host_generation:'1'}]),CLIMAX_CARRIERS:'{"cloudflare":true}'};
  for(const url of ['http://owned.example/mcp','https://user:password@owned.example/mcp','https://owned.example/mcp?token=secret'])assert.throws(()=>configuration({...base,CLIMAX_MCP_URL:url}));
  assert.throws(()=>configuration({...base,CLIMAX_CARRIERS:'{"chatgpt":true}'}),{code:'carrier_disabled'});
});
