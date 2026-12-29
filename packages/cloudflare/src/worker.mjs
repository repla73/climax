import {Agent,getAgentByName} from 'agents';
import {hostControlClient,hostControlBinding} from '../../ingress/src/carriers.ts';
import {parseHostControlRequest} from '../../ingress/src/host-control.ts';
import {NativeBackendTransport,nativeBackendHttpExchange,workerNativeTransport} from '../../ingress/src/native-backend.ts';
import {parseJsonBytesStrict} from '../../ingress/src/strict-json.ts';
import {nativeRoutes,bookmarkPage,checkLegacy,rememberLegacy,submitNative,nativeControl} from './bookmarks.mjs';
import {exact,snapshot,sameTarget,selectedTarget,requireCarrier} from '../../carriers/src/core.mjs';
import {configuration,authenticate,safeError,json,digest} from './auth.mjs';
import {connect,secretFree} from './mcp.mjs';
import {html} from './page.mjs';

const routes=new Map([['/api/session','GET'],['/api/dispatch','POST'],['/api/watch','POST'],['/api/bookmarks','POST'],['/api/retire','POST']]);
function apiRoute(request,config){
  const url=new URL(request.url);
  requireCarrier(url.origin===config.origin&&!url.search&&!request.headers.has('Upgrade')
    &&routes.get(url.pathname)===request.method,'denied');
  if(request.method==='POST')requireCarrier(request.headers.get('Origin')===config.origin
    &&request.headers.get('Content-Type')?.split(';')[0]==='application/json','denied');
  return url.pathname;
}
export default {async fetch(request,env){
  try{
    const config=configuration(env),url=new URL(request.url);
    requireCarrier(url.origin===config.origin&&!url.search&&!request.headers.has('Upgrade'),'denied');
    const auth=await authenticate(request,env,config);
    if(request.method==='GET'&&url.pathname==='/')return new Response(html,{headers:{'Content-Type':'text/html;charset=utf-8','Cache-Control':'no-store',
      'Content-Security-Policy':"default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; base-uri 'none'; frame-ancestors 'none'; form-action 'none'"}});
    if(request.method==='GET'&&url.pathname==='/client.js')return new Response(CARRIER_BROWSER,{headers:{'Content-Type':'text/javascript','Cache-Control':'no-store'}});
    apiRoute(request,config);
    // No public /agents, RPC, state sync, OAuth callback, arbitrary endpoint or
    // client-selected Durable Object name. Bind to the verified identity namespace.
    const name=await digest(JSON.stringify([config.issuer,env.ACCESS_AUD,auth.sessionIdentity]));
    const agent=await getAgentByName(env.CARRIER,name);
    return await agent.fetch(request);
  }catch(error){const code=safeError(error);return json({error:code},code==='unauthenticated'?401:403);}
}};

export class CloudflareCarrier extends Agent {
  static options={hibernation:true};
  async onRequest(request){
    let connection;
    try{
      // Authenticate again at the object boundary and never persist credentials.
      const config=configuration(this.env),auth=await authenticate(request,this.env,config);
      const name=await digest(JSON.stringify([config.issuer,this.env.ACCESS_AUD,auth.sessionIdentity]));
      requireCarrier(this.name===name,'denied');
      const path=apiRoute(request,config),storage=this.ctx.storage;
      const routes=nativeRoutes(auth.credential,config.targets);
      const secrets=value=>secretFree(value,auth.credential,this.env,request.headers.get('Cf-Access-Jwt-Assertion'));
      const expires=Math.min(Date.now()+15000,auth.expires*1000);
      const timeout=AbortSignal.timeout(Math.max(1,expires-Date.now()));
      const stop=new AbortController();
      const signal=AbortSignal.any([request.signal,timeout,stop.signal]);
      const check=()=>{
        requireCarrier(Date.now()<auth.expires*1000,'unauthenticated');
        requireCarrier(!signal.aborted&&Date.now()<expires,'delivery_unconfirmed');
      };
      const answer=data=>{check();return json(secrets(data));};
      if(path==='/api/session'){
        // Legacy-only installations keep discovery. An unavailable MCP server
        // cannot prevent recovery of a separately configured native original.
        if(!routes.length)connection=await connect(this,config,auth.credential);
        return answer({targets:config.targets,carriers:config.carriers,tool:connection?.name??'climax.native/2',
          native:routes.map(({route,id})=>({target:route.target,id})),...await bookmarkPage(storage)});
      }
      const reader=request.body?.getReader();requireCarrier(reader,'invalid_request');
      let size=0;const chunks=[];
      try {for(;;){const {value,done}=await reader.read();if(done)break;size+=value.length;requireCarrier(size<=1048576&&chunks.length<1024,'bounds_exceeded');chunks.push(value);}}
      finally{await reader.cancel().catch(()=>{});}
      const body=snapshot(parseJsonBytesStrict(Buffer.concat(chunks)));
      if(path==='/api/bookmarks')return answer(await bookmarkPage(storage,exact(body,['after']).after));
      const {target,request:q}=exact(body,['target','request']);
      selectedTarget(target);
      requireCarrier(config.targets.some(t=>sameTarget(t,target)),'scope_changed');
      const watch=path==='/api/watch',retire=path==='/api/retire';
      if(watch)requireCarrier(q.action==='collect','invalid_request');
      let exchange;
      if(q.schema==='climax.host-control-request/1'){
        parseHostControlRequest(q);
        requireCarrier(q.action!=='submit','lookup_unavailable');
        if(retire)requireCarrier(q.action==='status','invalid_request');
        hostControlBinding.checkRequest(q,target);
        const endpoint=await digest(config.endpoint);
        await checkLegacy(storage,q,target,endpoint);
        connection=await connect(this,config,auth.credential);
        const shared=hostControlClient(config.carriers,{cloudflare:connection.port});
        const send=async request=>{
          check();
          const result=secrets(await shared.dispatch('cloudflare',target,request,signal));
          check();return result;
        };
        if(q.action==='cancel')await send({...q,action:'status',request_id:crypto.randomUUID(),attempt_id:null});
        exchange=async cursor=>{
          const result=await send({...q,cursor});
          if(retire){
            const ended=result.inspection?.settlement;
            requireCarrier(ended?.terminal===true&&ended.outcome!=='outcome_unknown'
              &&ended.facts?.cleanup==='proven'&&ended.facts?.residue==='none','settlement_pending');
            await checkLegacy(storage,q,target,endpoint,true);
            return {retired:true};
          }
          if(result.child)await rememberLegacy(storage,result.child,endpoint);
          return result;
        };
      }else{
        const configured=routes.find(r=>r.id===q.route&&sameTarget(r.route.target,target));
        requireCarrier(configured,'lookup_unavailable');
        const {route,endpoint,token,id}=configured;
        const call=nativeBackendHttpExchange(endpoint,async()=>{
          check();return {headers:{'CF-Access-Token':token}};
        },workerNativeTransport(endpoint,fetch));
        const transport=new NativeBackendTransport(async()=>({...route,exchange:call}));
        if(q.action==='submit'){
          requireCarrier(!retire);
          const response=await submitNative(storage,transport,id,target,q,signal,expires,secrets);
          return answer({response,reference:q.reference});
        }
        requireCarrier(retire===(q.action==='retire'));
        exchange=await nativeControl(storage,transport,id,target,q,signal,secrets);
      }
      if(!watch)return answer({response:await exchange(q.cursor)});
      // Backpressure-aware bounded streaming of canonical collect projections.
      // Disconnect stops reads; it never means cancel or successful execution.
      let cursor=q.cursor,count=0,closed=false;
      const current=connection;connection=null;
      const close=async()=>{if(!closed){closed=true;stop.abort();await current?.close().catch(()=>{});}};
      const stream=new ReadableStream({
        pull:async controller=>{
          try{
            check();const response=await exchange(cursor);check();
            if(closed)return;
            controller.enqueue(new TextEncoder().encode(JSON.stringify({response})+'\n'));
            const output=response.inspection?.output;
            if(!output||output.eof||++count>=32){controller.close();await close();return;}
            cursor=output.next_cursor;
            await new Promise(resolve=>setTimeout(resolve,250));
          }catch(error){if(closed)return;controller.enqueue(new TextEncoder().encode(JSON.stringify({error:safeError(error)})+'\n'));controller.close();await close();}
        },cancel:close
      });
      return new Response(stream,{headers:{'Content-Type':'application/x-ndjson','Cache-Control':'no-store','X-Content-Type-Options':'nosniff'}});
    }catch(error){return json({error:safeError(error)},400);}
    finally{await connection?.close().catch(()=>{});}
  }
}
