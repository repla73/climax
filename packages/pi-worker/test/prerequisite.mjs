import assert from 'node:assert/strict';
import { createExtensionRuntime, ExtensionRunner, ModelRuntime, ModelRegistry,
  SessionManager, wrapRegisteredTool, createSyntheticSourceInfo } from '@earendil-works/pi-coding-agent';

const counts={credentials:0,models:0,actions:0,execute:0};
const deny=key=>(..._args)=>{counts[key]++;throw Error('denied:'+key);};
const credentials=Object.fromEntries(['read','list','modify','delete'].map(k=>[k,deny('credentials')]));
const modelsStore=Object.fromEntries(['read','write','delete'].map(k=>[k,deny('models')]));
const runtime=await ModelRuntime.create({credentials,modelsStore,modelsPath:null,
  allowModelNetwork:false,refreshOnCreate:false});
const extensionRuntime=createExtensionRuntime();
const session=SessionManager.inMemory(process.cwd());
const runner=new ExtensionRunner([],extensionRuntime,process.cwd(),session,new ModelRegistry(runtime));
const actions=Object.fromEntries(['sendMessage','sendUserMessage','appendEntry','setSessionName',
  'getSessionName','setLabel','setActiveTools','refreshTools','getCommands','setModel',
  'getThinkingLevel','setThinkingLevel'].map(k=>[k,deny('actions')]));
runner.bindCore({...actions,getActiveTools:()=>['climax_invocation'],getAllTools:()=>[]}, {
  getModel:()=>undefined,getScopedModels:()=>[],isIdle:()=>true,isProjectTrusted:()=>false,
  getSignal:()=>undefined,abort:deny('actions'),hasPendingMessages:()=>false,
  shutdown:deny('actions'),getContextUsage:()=>undefined,compact:deny('actions'),getSystemPrompt:()=>''
});
const signal=new AbortController().signal;
const updates=[];const update=x=>updates.push(x);const params=Object.freeze({carrier:'exact bytes'});
const definition={name:'climax_invocation',label:'CLImax invocation',description:'Exact CLImax invocation',
  parameters:{type:'object',properties:{carrier:{type:'string'}},required:['carrier'],additionalProperties:false},
  execute:async (id,p,s,u,ctx)=>{
    counts.execute++;assert.equal(id,'call-1');assert.equal(p,params);assert.equal(s,signal);
    assert.equal(u,update);assert.equal(ctx.sessionManager.getSessionFile(),undefined);
    u({content:[],details:{ordinal:1}});u({content:[],details:{ordinal:2}});
    return {content:[],details:{terminal:false}};
  }};
const wrapped=wrapRegisteredTool({definition,sourceInfo:createSyntheticSourceInfo('climax:deterministic/v1',{source:'climax',scope:'temporary',origin:'top-level'})},runner);
assert.deepEqual(await wrapped.execute('call-1',params,signal,update),{content:[],details:{terminal:false}});
assert.deepEqual(updates.map(u=>u.details.ordinal),[1,2]);
assert.deepEqual(counts,{credentials:0,models:0,actions:0,execute:1});
console.log(JSON.stringify({public_root:true,inert_construction:true,wrapper:true,counts}));
