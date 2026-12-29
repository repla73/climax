import {carrierConfiguration, type CarrierConfiguration} from '../../carriers/src/core.mjs';
import {dispatchSelected} from './carriers.js';
import {parseHostControlRequest, type HostControlService} from './host-control.js';
import { AsyncLocalStorage } from 'node:async_hooks';
import { McpServer } from '@modelcontextprotocol/sdk/server/mcp.js';
import { ListToolsRequestSchema, type Tool } from '@modelcontextprotocol/sdk/types.js';
import { registerAppTool, registerAppResource, RESOURCE_MIME_TYPE } from '@modelcontextprotocol/ext-apps/server';
import { z } from 'zod';
import type { IngressControl, Projection } from '@climax/contracts';
import { need, Rejected, unhex } from './bytes.js';
import { ClimaxIngress } from './ingress.js';
import { projectionOutputJsonSchema, shape } from './contracts.js';
import type { IngressOptions } from './types.js';
export type { IngressOptions } from './types.js';
import { challenge, checkProfile, SCOPES, type OAuthProfile, type Prechecked } from './oauth.js';

declare const CLIMAX_WIDGET: string;
export const UI_URI = 'ui://climax/projection-v1.html';
export const callerContext = new AsyncLocalStorage<Prechecked>();
// SDK 1.30 ignores explicit cancellation for numeric ID 0. The authenticated
// HTTP adapter supplies only that request's signal; other IDs keep SDK handling.
export const zeroCancellationContext = new AsyncLocalStorage<{signal:AbortSignal;finished:()=>void}>();
async function withToolCancellation<T>(signal:AbortSignal,run:(signal:AbortSignal)=>Promise<T>):Promise<T> {
  const zero=zeroCancellationContext.getStore();
  try {return await run(zero ? AbortSignal.any([signal,zero.signal]) : signal);}
  finally {zero?.finished();}
}
const id = z.string().regex(/^[A-Za-z0-9][A-Za-z0-9._:/+-]{0,127}$/);
const ownerSchema = z.strictObject({ runtime:z.enum(['climax-target','legacy-python']),broker_ref:id,
  broker_generation:z.string().regex(/^(0|[1-9][0-9]{0,19})$/),store_uuid:id,store_generation:z.string().regex(/^(0|[1-9][0-9]{0,19})$/),operation_id:id });
const submitSchema = z.strictObject({ request_hex:z.string().max(262144).regex(/^(?:[0-9a-f]{2})+$/) });
const controlSchema = z.strictObject({ owner:ownerSchema,request_id:id,cursor:z.number().int().nonnegative().safe() });
// Native SDK output validation delegates to the same M01 definition published below.
const toolOutputSchema = z.strictObject({projection:z.custom<Projection>(value => {
  try { shape<Projection>(value,'projection'); return true; } catch { return false; }
})});
export const hostControlToolInput = z.strictObject({target:z.strictObject({project_id:id,host_ref:id,
      host_generation:z.string().regex(/^(0|[1-9][0-9]{0,19})$/)}),request:z.unknown()});
export const toolInputs = {climax_execution_submit:submitSchema,climax_execution_status:controlSchema,
  climax_execution_cancel:controlSchema,climax_execution_collect:controlSchema,climax_host_control:hostControlToolInput};
export type ToolName = keyof typeof toolInputs;
export type CarrierIngressOptions = IngressOptions & {profile: OAuthProfile; carriers?: Partial<CarrierConfiguration>; hostControl?: HostControlService};
export function createIngress(options: CarrierIngressOptions): McpServer {
  const profile = checkProfile(options.profile);
  const ingress = new ClimaxIngress(options);
  const server = new McpServer({name:'climax-ingress',version:'0.0.0'}, {capabilities:{tools:{},resources:{}}});
  registerAppResource(server,'climax-projection',UI_URI,{description:'CLImax operation status'},async()=>({contents:[{
    uri:UI_URI,mimeType:RESOURCE_MIME_TYPE,text:CLIMAX_WIDGET,
    _meta:{ui:{csp:{connectDomains:[],resourceDomains:[]},prefersBorder:true},'openai/widgetDescription':'Displays operation status from CLImax.'},
  }]}));
  const result = (projection: Projection) => ({content:[{type:'text' as const,text:'Operation status: '+projection.state}],
    structuredContent:{projection},_meta:{ui:{resourceUri:UI_URI}}});
  const requiredScopes = (scope: string) => scope === 'climax:read' ? ['climax:read'] : ['climax:read',scope];
  function toolFailure(error: unknown, scopes: string[], fallback?: string) {
    const code = error instanceof Rejected ? error.code : 'request_failed';
    const authentication = code === 'insufficient_scope' || code === 'invalid_token';
    const description = code === 'insufficient_scope' ? 'Authorize the required scopes to continue.' : 'Authenticate to continue.';
    return {isError:true,content:[{type:'text' as const,text:authentication ? code : fallback ?? code}],
      ...(authentication ? {_meta:{'mcp/www_authenticate':[
        challenge(profile,scopes.join(' ')) + ', error="' + code + '", error_description="' + description + '"',
      ]}} : {})};
  }
  async function invoke(scopes: string[], action: 'submit' | IngressControl['action'], args: unknown, signal: AbortSignal) {
    try {
      const caller = callerContext.getStore(); need(caller, 'invalid_token');
      need(scopes.every(scope => caller.scopes.includes(scope)), 'insufficient_scope'); signal.throwIfAborted();
      if (action === 'submit') {
        const a = submitSchema.parse(args);
        return result(await ingress.submit({requestBytes:unhex(a.request_hex),caller,signal}));
      }
      const a = controlSchema.parse(args);
      return result(await ingress.control({action,owner:a.owner,requestId:a.request_id,cursor:a.cursor,caller,signal}));
    } catch (error) {
      return toolFailure(error,scopes);
    }
  }
  const definitions = [
    ['climax_execution_submit','Submit execution','Submit an original CLImax execution request. If the response is lost, reuse the exact request_hex and public retry key. Never create a replacement key.', 'climax:execute', 'submit'],
    ['climax_execution_status','Read operation status','Use this when reading an existing operation from its recorded original owner.', 'climax:read', 'status'],
    ['climax_execution_cancel','Request cancellation','Use this when requesting cancellation from the recorded original owner. Acknowledgment is not physical termination.', 'climax:control', 'cancel'],
    ['climax_execution_collect','Collect status projection','Use this when collecting the recorded owner’s current projection at a cursor. This projection does not settle physical truth.', 'climax:read', 'collect'],
  ] as const;
  const tools: (Tool & {securitySchemes:{type:'oauth2';scopes:string[]}[]})[] = [];
  for (const [name,title,description,scope,action] of definitions) {
    const scopes = requiredScopes(scope);
    const securitySchemes = [{type:'oauth2' as const,scopes}];
    const config = {title,description,inputSchema:toolInputs[name],outputSchema:toolOutputSchema,
      annotations:{readOnlyHint:action === 'status' || action === 'collect',destructiveHint:action === 'submit' || action === 'cancel',
        idempotentHint:true,openWorldHint:action === 'submit'},
      _meta:{ui:{resourceUri:UI_URI,visibility:action === 'submit' ? ['model' as const] : ['model' as const,'app' as const]},
        securitySchemes,'openai/outputTemplate':UI_URI}};
    registerAppTool(server,name,config,
      (args: unknown,extra: {signal: AbortSignal})=>withToolCancellation(extra.signal,signal=>invoke(scopes,action,args,signal)));
    tools.push({name,...config,securitySchemes,
      inputSchema:z.toJSONSchema(config.inputSchema,{target:'draft-7',io:'input'}) as Tool['inputSchema'],
      outputSchema:projectionOutputJsonSchema});
  }
  const carriers = carrierConfiguration(options.carriers ?? {});
  // ChatGPT and Cloudflare consume the shared MCP surface independently.
  // Tailscale uses Direct and does not require this MCP tool.
  if (carriers.chatgpt || carriers.cloudflare) {
    need(options.hostControl, 'carrier_unavailable');
    const inputSchema = hostControlToolInput;
    // One generic tool advertises its supported scopes; admission/challenges
    // still require only the scopes for the validated request's existing action.
    const securitySchemes = [{type:'oauth2' as const,scopes:[...SCOPES]}];
    const config = {title:'CLImax host control',description:'Forward an existing HostControl request to one exact selected host. Execution vocabulary and authority belong to CLImax.',
      inputSchema, annotations:{readOnlyHint:false,destructiveHint:true,idempotentHint:false,openWorldHint:true},
      _meta:{securitySchemes}};
    server.registerTool('climax_host_control',config,async (args,extra) => withToolCancellation(extra.signal,async signal=>{
      let scopes = requiredScopes('climax:read');
      try {
        const request=parseHostControlRequest(args.request);
        scopes=requiredScopes(request.action === 'submit' ? 'climax:execute' : request.action === 'cancel' ? 'climax:control' : 'climax:read');
        const caller=callerContext.getStore(); need(caller,'invalid_token');
        need(scopes.every(scope=>caller.scopes.includes(scope)),'insufficient_scope');
        const response=await dispatchSelected(options.hostControl!,caller,request,args.target,signal);
        return {content:[{type:'text' as const,text:'CLImax host response'}],structuredContent:{response}};
      } catch (error) {return toolFailure(error,scopes,'request_rejected');}
    }));
    tools.push({name:'climax_host_control',...config,securitySchemes,
      inputSchema:z.toJSONSchema(inputSchema,{target:'draft-7',io:'input'}) as Tool['inputSchema']});
  }
  // SDK 1.30 registerTool drops top-level extension fields. Its public underlying
  // Server handler publishes our fixed descriptors; native tool validation/calls
  // and ext-apps resource registration remain on their supported public APIs.
  server.server.setRequestHandler(ListToolsRequestSchema,async()=>({tools}));
  return server;
}
