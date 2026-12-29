/** Adapter 1: only public Pi 0.85.1 exports; no agent session or model loop. */
import { Type } from 'typebox';
import { createExtensionRuntime, createSyntheticSourceInfo, defineTool, ExtensionRunner,
  ModelRegistry, ModelRuntime, SessionManager, wrapRegisteredTool,
  type AgentToolUpdateCallback, type ExtensionActions, type ExtensionContextActions,
  type ToolDefinition } from '@earendil-works/pi-coding-agent';
import type { PiRequest, PiUpdate } from '@climax/contracts';
import { need } from './canonical.js';

const component = Type.Object({ref:Type.String(),generation:Type.String(),build_digest:Type.String(),
  protocol:Type.Literal('climax.local/1'),store_uuid:Type.String(),store_generation:Type.String()}, {additionalProperties:false});
const parameters = Type.Object({schema:Type.Literal('climax.pi-request/1'),
  action:Type.Union([Type.Literal('execute'),Type.Literal('cancel'),Type.Literal('collect')]),
  owner:Type.Object({runtime:Type.Union([Type.Literal('climax-target'),Type.Literal('legacy-python')]),broker_ref:Type.String(),
    broker_generation:Type.String(),store_uuid:Type.String(),store_generation:Type.String(),operation_id:Type.String()}, {additionalProperties:false}),
  attempt_id:Type.String(),plan_hex:Type.String(),plan_digest:Type.String(),invocation_hex:Type.String(),
  invocation_digest:Type.String(),permit_hex:Type.Union([Type.Null(),Type.String()]),worker:component,
  cursor:Type.Integer(),request_id:Type.String()}, {additionalProperties:false});
export const ADAPTER = 'climax.pi-adapter/1:pi-0.85.1:deterministic';
export interface Counters { credentials: number; modelStore: number; forbiddenActions: number; toolCalls: number; }
export type ToolForward = (request: PiRequest, signal: AbortSignal | undefined,
  update: AgentToolUpdateCallback<PiUpdate> | undefined) => Promise<PiUpdate>;
export async function createAdapter(cwd: string, forward: ToolForward) {
  const counts: Counters = {credentials:0,modelStore:0,forbiddenActions:0,toolCalls:0};
  const deny = (kind: 'credentials' | 'modelStore' | 'forbiddenActions') => (): never => {
    counts[kind]++; throw new Error('deterministic_effect_denied:' + kind);
  };
  const credentialDeny = deny('credentials'), storeDeny = deny('modelStore'), actionDeny = deny('forbiddenActions');
  const modelRuntime = await ModelRuntime.create({
    credentials:{read:credentialDeny,list:credentialDeny,modify:credentialDeny,delete:credentialDeny},
    modelsStore:{read:storeDeny,write:storeDeny,delete:storeDeny},
    modelsPath:null,allowModelNetwork:false,refreshOnCreate:false,
  });
  const session = SessionManager.inMemory(cwd);
  const runner = new ExtensionRunner([], createExtensionRuntime(), cwd, session, new ModelRegistry(modelRuntime));
  const sourceInfo = createSyntheticSourceInfo('climax:deterministic/1', {source:ADAPTER,scope:'temporary',origin:'top-level'});
  const definition: ToolDefinition<typeof parameters, PiUpdate> = {
    name:'climax_invocation',label:'CLImax invocation',description:'Forward the exact committed general CLImax invocation.',
    parameters,executionMode:'sequential',constrainedSampling:false,
    execute:async (id, request, signal, onUpdate, context) => {
      need(id === request.request_id && context.sessionManager === session);
      counts.toolCalls++;
      return {content:[],details:await forward(request, signal, onUpdate)};
    },
  };
  const tool = defineTool(definition);
  const info = {name:tool.name,description:tool.description,parameters:tool.parameters,sourceInfo};
  const actions: ExtensionActions = {
    sendMessage:actionDeny,sendUserMessage:actionDeny,appendEntry:actionDeny,setSessionName:actionDeny,
    getSessionName:actionDeny,setLabel:actionDeny,getActiveTools:()=>[tool.name],getAllTools:()=>[info],
    setActiveTools:actionDeny,refreshTools:actionDeny,getCommands:()=>[],setModel:actionDeny,
    getThinkingLevel:()=> 'off',setThinkingLevel:actionDeny,
  };
  const context: ExtensionContextActions = {
    getModel:()=>undefined,getScopedModels:()=>[],isIdle:()=>true,isProjectTrusted:()=>false,
    getSignal:()=>undefined,abort:actionDeny,hasPendingMessages:()=>false,shutdown:actionDeny,
    getContextUsage:()=>undefined,compact:actionDeny,getSystemPrompt:()=>'',
  };
  runner.bindCore(actions, context, {registerProvider:actionDeny,registerNativeProvider:actionDeny,unregisterProvider:actionDeny});
  const wrapped = wrapRegisteredTool({definition:tool,sourceInfo}, runner);
  need(counts.credentials === 0 && counts.modelStore === 0 && counts.forbiddenActions === 0);
  return Object.freeze({
    counters:(): Counters => ({...counts}),
    execute:async (request: PiRequest, signal: AbortSignal, onUpdate: AgentToolUpdateCallback<PiUpdate>) => {
      const result = await wrapped.execute(request.request_id, request, signal, onUpdate);
      need(result.content.length === 0 && Object.keys(result).sort().join(',') === 'content,details');
      need(counts.credentials === 0 && counts.modelStore === 0 && counts.forbiddenActions === 0);
      return result.details as PiUpdate;
    },
  });
}
