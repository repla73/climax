// Qualification-only V8 observation. No Pi methods or modules are patched.
import { Session } from 'node:inspector';
const session=new Session();session.connect();
const post=(method,params={})=>new Promise((resolve,reject)=>session.post(method,params,(error,value)=>error?reject(error):resolve(value)));
await post('Profiler.enable');await post('Profiler.startPreciseCoverage',{callCount:true,detailed:true});
let emitted=false;
process.on('beforeExit',async()=>{
  if(emitted)return;emitted=true;
  const {result}=await post('Profiler.takePreciseCoverage');
  const prohibited=[],counts={credential:0,discovery:0,inference:0,localExecution:0,wrapper:0,context:0,inertRuntime:0};
  const runtimeMethods=new Set(['getAuth','checkAuth','getAvailable','refresh','stream','complete','streamSimple','completeSimple','streamDeferred','fetchDeferred','cancelDeferred','login','logout','setRuntimeApiKey','removeRuntimeApiKey','listCredentials','hasConfiguredAuth']);
  for(const script of result) {
    const url=script.url;
    for(const fn of script.functions) {
      const calls=fn.ranges[0]?.count??0,name=fn.functionName;if(!calls)continue;
      let kind;
      if(url.endsWith('/core/model-runtime.js') && runtimeMethods.has(name))kind=['stream','complete','streamSimple','completeSimple','streamDeferred','fetchDeferred','cancelDeferred'].includes(name)?'inference':'credential';
      if(url.endsWith('/core/auth-storage.js') && ['create','read','list','modify','delete','getApiKey','get','has','set','remove'].includes(name))kind='credential';
      if(url.endsWith('/core/extensions/loader.js') && ['discoverAndLoadExtensions','loadExtensions','loadExtension','loadExtensionFromFactory'].includes(name))kind='discovery';
      if(url.endsWith('/core/session-manager.js') && ['create','open','continueRecent','list','listAll','forkFrom'].includes(name))kind='discovery';
      if(url.endsWith('/core/resource-loader.js') && ['reload','load','loadExtensions','getResources'].includes(name))kind='discovery';
      if(/\/core\/tools\/(bash|powershell|read|write|edit|grep|find|ls)\.js$/.test(url) && name==='execute')kind='localExecution';
      if(url.endsWith('/core/exec.js') && name==='execCommand')kind='localExecution';
      if(kind){counts[kind]+=calls;prohibited.push({path:url.slice(url.indexOf('/node_modules/')+1),name,calls});}
      if(url.endsWith('/core/extensions/wrapper.js') && name==='execute')counts.wrapper+=calls;
      if(url.endsWith('/core/extensions/runner.js') && name==='createContext')counts.context+=calls;
      if(url.endsWith('/core/model-runtime.js') && name==='create')counts.inertRuntime+=calls;
    }
  }
  await post('Profiler.stopPreciseCoverage');session.disconnect();
  process.stderr.write('M07_V8 '+JSON.stringify({counts,prohibited})+'\n');
});
