import { createServer, type IncomingMessage, type ServerResponse } from 'node:http';
import { randomUUID } from 'node:crypto';
import { StreamableHTTPServerTransport } from '@modelcontextprotocol/sdk/server/streamableHttp.js';
import type { McpServer } from '@modelcontextprotocol/sdk/server/mcp.js';
import { z } from 'zod';
import { createIngress, callerContext, zeroCancellationContext, toolInputs, type CarrierIngressOptions, type ToolName } from './mcp.js';
import { challenge, checkProfile, resourceMetadata, type OAuthProfile, type Prechecked } from './oauth.js';
import { readBoundedBody, parseBoundedJsonRpcRequest } from './body.js';
import { BoundedSessionRegistry } from './sessions.js';
import { equal, need } from './bytes.js';

export const MCP_VERSION = '2025-11-25';
export const HTTP_LIMITS = Object.freeze({bodyBytes:524288,active:16,perSession:4,sessions:32,requestsPerSession:512,
  bodyMs:1000,exchangeMs:5000,sessionMs:60000,sockets:64});
interface Session { server:McpServer;transport:StreamableHTTPServerTransport;principal:Prechecked['principal'];clientId:string;
  initialized:boolean;id:string;ids:Set<string>;expires:number;zeroRequest?:AbortController; }
const rpcId = z.union([z.string().min(1).max(128),z.number().int().safe()]);
const meta = z.record(z.string().max(128),z.unknown()).optional();
const envelopes = {
  initialize:z.strictObject({jsonrpc:z.literal('2.0'),id:rpcId,method:z.literal('initialize'),params:z.strictObject({
    protocolVersion:z.literal(MCP_VERSION),capabilities:z.record(z.string(),z.unknown()),clientInfo:z.strictObject({name:z.string().max(128),version:z.string().max(128)}),_meta:meta})}),
  'notifications/initialized':z.strictObject({jsonrpc:z.literal('2.0'),method:z.literal('notifications/initialized'),params:z.strictObject({_meta:meta}).optional()}),
  'notifications/cancelled':z.strictObject({jsonrpc:z.literal('2.0'),method:z.literal('notifications/cancelled'),params:z.strictObject({requestId:rpcId,reason:z.string().max(256).optional(),_meta:meta})}),
  ping:z.strictObject({jsonrpc:z.literal('2.0'),id:rpcId,method:z.literal('ping'),params:z.strictObject({_meta:meta}).optional()}),
  'tools/list':z.strictObject({jsonrpc:z.literal('2.0'),id:rpcId,method:z.literal('tools/list'),params:z.strictObject({_meta:meta}).optional()}),
  'resources/list':z.strictObject({jsonrpc:z.literal('2.0'),id:rpcId,method:z.literal('resources/list'),params:z.strictObject({_meta:meta}).optional()}),
  'resources/read':z.strictObject({jsonrpc:z.literal('2.0'),id:rpcId,method:z.literal('resources/read'),params:z.strictObject({uri:z.string().max(256),_meta:meta})}),
  'tools/call':z.strictObject({jsonrpc:z.literal('2.0'),id:rpcId,method:z.literal('tools/call'),params:z.strictObject({name:z.enum(Object.keys(toolInputs) as [ToolName,...ToolName[]]),arguments:z.unknown(),_meta:meta})}),
};
function reply(res:ServerResponse,status:number,code:string) {
  if (!res.headersSent) {res.writeHead(status,{'content-type':'application/json','cache-control':'no-store'});res.end(JSON.stringify({error:code}));}
  else res.destroy();
}
async function body(req:IncomingMessage):Promise<Buffer> {
  const timer=setTimeout(()=>req.destroy(),HTTP_LIMITS.bodyMs);
  try { return Buffer.from(await readBoundedBody(req,{maxBytes:HTTP_LIMITS.bodyBytes,maxChunks:1024})); }
  finally {clearTimeout(timer);}

}
/** Inert until its owner listens. M08 supplies only a task-marked loopback fixture launcher. */
export function createHttpIngress(options:CarrierIngressOptions & {precheck:(header:string|undefined)=>Promise<Prechecked>}) {
  const profile=checkProfile(options.profile);const sessions=new Map<string,Session>();const registry=new BoundedSessionRegistry();let active=0;
  const closeSession=async(id:string)=>{const s=sessions.get(id);if(s){sessions.delete(id);registry.close(id);await s.server.close();}};
  const http=createServer({maxHeaderSize:20000,headersTimeout:1000,requestTimeout:2000,connectionsCheckingInterval:250},(req,res)=>{
    void handle(req,res).catch(()=>reply(res,400,'invalid_request'));
  });
  http.maxConnections=HTTP_LIMITS.sockets;http.keepAliveTimeout=1000;http.maxRequestsPerSocket=64;
  const reaper=setInterval(()=>{for(const [id,s] of sessions)if(s.expires<=Date.now())void closeSession(id);},1000);reaper.unref();
  http.on('close',()=>{clearInterval(reaper);for(const id of sessions.keys())void closeSession(id);});
  async function handle(req:IncomingMessage,res:ServerResponse) {
    if(active>=HTTP_LIMITS.active){reply(res,429,'busy');return;}
    active++;let s:Session|undefined;
    const timer=setTimeout(()=>{reply(res,504,'request_timeout');req.destroy();},HTTP_LIMITS.exchangeMs);
    try {
      need(req.headers.host===new URL(profile.resource).host,'host_mismatch');
      need(req.headers.origin===undefined || req.headers.origin===new URL(profile.resource).origin,'origin_mismatch');
      for(const key of ['authorization','mcp-session-id','mcp-protocol-version','origin','host','content-type'])
        need(req.rawHeaders.filter((_,i)=>i%2===0&&req.rawHeaders[i]!.toLowerCase()===key).length<=1,'duplicate_header');
      if(req.method==='GET' && req.url==='/.well-known/oauth-protected-resource'){
        res.writeHead(200,{'content-type':'application/json','cache-control':'no-store'});res.end(JSON.stringify(resourceMetadata(profile)));return;
      }
      need(req.url===new URL(profile.resource).pathname,'unknown_path');
      let caller:Prechecked;
      try {caller=await options.precheck(req.headers.authorization);}
      catch {res.setHeader('WWW-Authenticate',challenge(profile,'climax:read',!!req.headers.authorization));reply(res,401,'invalid_token');return;}
      if(!caller.scopes.includes('climax:read')){res.setHeader('WWW-Authenticate',challenge(profile));reply(res,403,'insufficient_scope');return;}
      if(!['POST','DELETE'].includes(req.method!)){res.setHeader('Allow','POST, DELETE');reply(res,405,'method_not_allowed');return;}
      need(req.headers['last-event-id']===undefined,'unsupported_resume');
      const sid=req.headers['mcp-session-id'];need(sid===undefined||typeof sid==='string','session_invalid');
      if(sid!==undefined){s=sessions.get(sid);if(!s||s.expires<=Date.now()){reply(res,404,'session_expired');return;}
        need(equal(caller.principal,s.principal)&&caller.clientId===s.clientId,'session_caller_mismatch');
        need(req.headers['mcp-protocol-version']===MCP_VERSION,'unsupported_version');
      } else need(req.headers['mcp-protocol-version']===undefined||req.headers['mcp-protocol-version']===MCP_VERSION,'unsupported_version');
      if(req.method==='DELETE'){need(s&&sid,'session_required');await closeSession(sid);res.writeHead(200);res.end();return;}
      need(req.headers['content-type']?.split(';')[0]?.trim()==='application/json','content_type');
      const n=req.headers['content-length'];need(n===undefined||(/^[0-9]+$/.test(n)&&Number(n)<=HTTP_LIMITS.bodyBytes),'body_limit');
      const value=parseBoundedJsonRpcRequest(await body(req),true) as {method:string;id?:string|number;params?:Record<string,unknown>};
      need(value && typeof value==='object' && Object.hasOwn(envelopes,value.method),'unknown_method');
      const parsed=envelopes[value.method as keyof typeof envelopes].safeParse(value);need(parsed.success,'invalid_envelope');
      if(value.method==='tools/call'){
        const name=value.params!.name as ToolName;need(toolInputs[name].safeParse(value.params!.arguments).success,'invalid_tool_input');
      }
      if(!s){
        need(value.method==='initialize'&&sid===undefined,'initialize_required');need(sessions.size<HTTP_LIMITS.sessions,'session_limit');
        const id=randomUUID();const server=createIngress(options);
        const transport=new StreamableHTTPServerTransport({sessionIdGenerator:()=>id,enableJsonResponse:true});
        s={server,transport,principal:caller.principal,clientId:caller.clientId,initialized:false,id,ids:new Set(),expires:Date.now()+HTTP_LIMITS.sessionMs};
        sessions.set(id,s);await server.connect(transport);
      } else {need(value.method!=='initialize','already_initialized');
        if(value.method==='notifications/initialized'){need(!s.initialized,'already_initialized');s.initialized=true;}
        else need(s.initialized,'initialize_required');
      }
      const cancellation=value.method==='notifications/cancelled'||(value.method==='tools/call'&&value.params?.name==='climax_execution_cancel');
      if(value.id!==undefined){const key=typeof value.id+':'+value.id;need(!s.ids.has(key),'rpc_replay');need(s.ids.size<HTTP_LIMITS.requestsPerSession,'session_request_limit');s.ids.add(key);}
      const selected=s;await registry.run(selected.id,caller.principal,()=>{
        // Only an admitted notification from this session's authenticated caller
        // can signal its ID-0 tool. Timeout/disconnect never signal this slot.
        if(value.method==='notifications/cancelled'&&value.params?.requestId===0)
          selected.zeroRequest?.abort(value.params.reason);
        const forward=()=>callerContext.run(caller,()=>selected.transport.handleRequest(req,res,value));
        if(value.method!=='tools/call'||value.id!==0)return forward();
        const controller=new AbortController();selected.zeroRequest=controller;
        return zeroCancellationContext.run({signal:controller.signal,finished:()=>{
          // The callback can outlive a disconnected HTTP response. Release on
          // callback completion, not HTTP completion; replay protection forbids
          // reusing ID 0. A pre-callback SDK rejection leaves at most one slot.
          if(selected.zeroRequest===controller)delete selected.zeroRequest;
        }},forward);
      },undefined,cancellation);
    } catch {reply(res,400,'invalid_request');}
    finally {clearTimeout(timer);active--;}
  }
  return http;
}
