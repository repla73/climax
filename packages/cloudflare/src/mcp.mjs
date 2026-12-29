import {CarrierError,requireCarrier} from '../../carriers/src/core.mjs';
export function protectedFetch(endpoint,credential,env){
  return async(input,init)=>{
    const request=new Request(input,init);
    requireCarrier(request.url===endpoint,'denied');
    const probe=request.method==='POST'&&(await request.clone().json().catch(()=>null))?.method==='server/discover';
    const headers=new Headers(request.headers);
    headers.set('Authorization','Bearer '+credential.bearer);
    if(env.HOST_ACCESS_CLIENT_ID&&env.HOST_ACCESS_CLIENT_SECRET){
      headers.set('CF-Access-Client-Id',env.HOST_ACCESS_CLIENT_ID);
      headers.set('CF-Access-Client-Secret',env.HOST_ACCESS_CLIENT_SECRET);
    }
    let response;
    try {response=await fetch(new Request(request,{headers,redirect:'manual'}));}
    catch {throw new CarrierError('delivery_unconfirmed');}
    // SDK diagnostics must never include an upstream error body or redirect URL.
    if(!response.ok){
      await response.body?.cancel();
      // The SDK probes server/discover before legacy initialize. Only that
      // read-only negotiation may use the SDK's fallback on a legacy 4xx.
      if([400,404,405].includes(response.status)&&(probe||request.method==='GET'))return new Response(null,{status:response.status});
      throw new CarrierError('delivery_unconfirmed');
    }
    return response;
  };
}
export async function connect(agent,config,credential){
  requireCarrier(typeof credential.bearer==='string'&&credential.bearer.length>0,'denied');
  const id='climax-'+crypto.randomUUID();
  try{
    await agent.mcp.registerServer(id,{name:'CLImax',url:config.endpoint,retry:{maxAttempts:1},
      transport:{type:'streamable-http',fetch:protectedFetch(config.endpoint,credential,agent.env),
        requestInit:{redirect:'manual'},onInsufficientScope:'throw',maxStepUpRetries:0,
        reconnectionOptions:{maxRetries:0}}});
    const connected=await agent.mcp.connectToServer(id);
    requireCarrier(connected.state==='connected','unavailable');
    // Discover the required tools surface through the SDK. CLImax advertises
    // resources but does not implement the optional resources/templates/list.
    const tools=await agent.mcp.mcpConnections[id].registerTools();
    const tool=tools.find(t=>t.name==='climax_host_control');
    requireCarrier(tool&&tool.inputSchema?.properties?.target&&tool.inputSchema?.properties?.request,'unavailable');
    return {name:tool.name,close:()=>agent.mcp.removeServer(id),port:{async exchange(request,target,signal){
      requireCarrier(request.action!=='submit','lookup_unavailable');
      const result=await agent.mcp.callTool({serverId:id,name:tool.name,arguments:{target,request}},{signal,timeout:15000});
      requireCarrier(result&&!result.isError&&result.structuredContent&&Object.keys(result.structuredContent).length===1&&Object.hasOwn(result.structuredContent,'response'),'delivery_unconfirmed');
      return result.structuredContent.response;
    }}};
  }catch(error){await agent.mcp.removeServer(id).catch(()=>{});throw error;}
}
// Fail closed if a producer reflects a carrier credential, including output hex.
// Never redact or rewrite an execution result and present it as canonical.
export function secretFree(value,credential,env,jwt){
  const raw=JSON.stringify(value),strings=[raw];
  function visit(v){if(typeof v==='string'){strings.push(v);if(/^(?:[0-9a-f]{2})+$/.test(v))strings.push(Buffer.from(v,'hex').toString('utf8'));}
    else if(v&&typeof v==='object')Object.values(v).forEach(visit);}
  visit(value);
  for(const secret of [credential.bearer,...(credential.native??[]).map(r=>r.token),env.HOST_ACCESS_CLIENT_ID,env.HOST_ACCESS_CLIENT_SECRET,jwt].filter(Boolean))
    requireCarrier(!strings.some(s=>s.includes(secret)),'invalid_response');
  return value;
}
