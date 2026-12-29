/** Dedicated whole-tunnel principal, explicitly admitted by the native operator.
 * Native authority/brokers own permissions, execution and operation truth.
 * Historical v2 association trials remain restricted to identity.self. */
import { createHash, randomUUID } from 'node:crypto';
import { Ajv2020 } from 'ajv/dist/2020.js';
import {commandRequest} from './command.js';
import {personalCollectResult,personalResponseContent} from './response-result.js';
import { canonical, equal, need, parse, unhex } from '../../../ingress/src/bytes.js';
import { IngressError } from '../../../ingress/src/errors.js';
import { NativeOnlineInterface, inventorySelection, retryDiagnosticStages } from '../../../ingress/src/native.js';
import { SubmitTimings, submitStep } from '../../../ingress/src/submit-timing.js';
import { UnixAuthorityPort, PackagedNativeBrokerPort, protectedEndpointRejection, nativeDiagnosticCodes, protectedNativeResponseCode } from '../../../ingress/src/native-ports.js';
import {snapshot} from '../../../carriers/src/core.mjs';
import {publicReadiness} from '../../../ingress/src/readiness-diagnostic.js';

export interface PersonalConfiguration {
  authentication: {owner_principal:string;carriers:{chatgpt:{tunnel_id:string;app_id:string;boundary_ref:string}}};
  boundary:{context_digest:string};
  native:{socket:string;uid:number;application:string;application_generation:number;session_ms:number;gid?:number;request_timeout_ms?:number};
  trial?:{schema:string;scope:string};
  connection?:{schema:string;scope:string;trust_mode?:string};
  brokers?:Record<string,{socket:string;uid:number;project_id:string;host_generation:string;owner:Record<string,unknown>}>;
}
const object=(v:unknown):Record<string,any>=>{need(v!==null&&typeof v==='object'&&!Array.isArray(v),'invalid_request');return v as Record<string,any>;};
export const personalTools=[{
  name:'climax_identity_whoami',description:'Confirm the configured native principal for this whole-tunnel read-only trial. No host data, execution or writes are exposed.',
  inputSchema:{type:'object',properties:{},additionalProperties:false},
  annotations:{readOnlyHint:true,destructiveHint:false,idempotentHint:true,openWorldHint:false},
  securitySchemes:[{type:'noauth'}],_meta:{securitySchemes:[{type:'noauth'}],'climax/authentication':'whole_tunnel_read_only_trial'},
}];
const identifier={type:'string',minLength:1,maxLength:128,pattern:'^[A-Za-z0-9][A-Za-z0-9._:/+-]{0,127}(?![\\s\\S])'};
const generation={type:'string',maxLength:20,pattern:'^(0|[1-9][0-9]{0,19})(?![\\s\\S])'};
const uint={type:'integer',minimum:0,maximum:Number.MAX_SAFE_INTEGER};
const closed=(properties:Record<string,unknown>,required:string[])=>({type:'object',properties,required,additionalProperties:false});
const targetSchema=closed({project_id:identifier,host_ref:identifier,host_generation:generation},['project_id','host_ref','host_generation']);
const ownerSchema=closed({runtime:{type:'string',enum:['climax-target','legacy-python']},broker_ref:identifier,
  broker_generation:generation,store_uuid:identifier,store_generation:generation,operation_id:identifier},
  ['runtime','broker_ref','broker_generation','store_uuid','store_generation','operation_id']);
const osText={type:'string',maxLength:65536,pattern:'^[^\\u0000]*(?![\\s\\S])',description:'At most 65536 UTF-8 bytes; no NUL.'};
const strings={type:'array',items:osText,maxItems:1024};
const executable={...osText,minLength:1,description:'Exact executable path from climax_host_control inventory. Shell/script default to the configured shell when omitted.'};
const configuredRequestId={type:'string',pattern:'^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}(?![\\s\\S])',minLength:1,maxLength:128};
const commandSchema=closed({
  request_id:{...configuredRequestId,
    description:'Unique ID for this intended execution. Retain it and the returned owner; never automatically resubmit on uncertainty.'},
  commands:{type:'array',minItems:1,maxItems:32,description:'Commands run in order in the configured workspace, with no ambient environment or stdin.',items:{oneOf:[
    closed({kind:{const:'exec'},executable,argv:{...strings,description:'Arguments only; the executable is prepended automatically. Default: [].'}},['kind','executable']),
    closed({kind:{const:'shell'},executable,command:osText,args:{...strings,description:'Arguments after the shell command; default: [].'}},['kind','command']),
    closed({kind:{const:'script'},executable,content:{type:'string',maxLength:65536,description:'UTF-8 script text, at most 65536 bytes. Encoded and sealed by the existing native path.'},args:strings},['kind','content']),
  ]}},
  sequence:{type:'string',enum:['stop_on_failure','continue'],default:'stop_on_failure'},
  environment:{type:'array',maxItems:128,default:[],description:'Literal environment entries with unique names; no ambient environment is inherited.',items:closed({
    name:{type:'string',pattern:'^[A-Za-z_][A-Za-z0-9_]*(?![\\s\\S])'},value:{type:'string',pattern:'^[^\\u0000]*(?![\\s\\S])'}},['name','value'])},
  timeout_ms:{...uint,minimum:1,description:'Optional timeout in milliseconds, at most the configured profile timeout and effective wall limit. If omitted, uses the smaller of those limits; the native wall cap is 10000 ms.'},
},['request_id','commands']);
const authoritySchema={oneOf:[
  closed({command:{const:'status'}},['command']),
  {...closed({command:{const:'inspect'},view:{type:'string',enum:['connection_configuration','self','current_principal','groups','configuration','local_admissions','installation','enrollment','principals','access','providers','links','entitlements','sessions','hosts','application']},
    principal:{anyOf:[identifier,{type:'null'}],description:'Required and non-null for access (native principal ID) and application (application ID). Optional native principal filter for other views.'},
    after:{anyOf:[identifier,{type:'null'}],description:'Optional native pagination cursor; omit or use null for the first page.'}},['command','view']),
    allOf:[{if:{properties:{view:{enum:['access','application']}},required:['view']},
      then:{properties:{principal:identifier},required:['principal']}}]},
  closed({command:{const:'manage'},request_id:identifier,expected_revision:uint,
    mutation:{type:'object',description:'Advanced existing native ManagementCommand. Its operation-specific fields and permissions are validated by native authority.'}},['command','request_id','expected_revision','mutation']),
]};
const tool=(name:string,description:string,properties:Record<string,unknown>,required:string[],readOnlyHint:boolean,oneOf?:unknown[])=>({
  name,description,inputSchema:{...closed(properties,required),...(oneOf?{oneOf}:{})},
  annotations:{readOnlyHint,destructiveHint:!readOnlyHint,idempotentHint:readOnlyHint,openWorldHint:!readOnlyHint},
  securitySchemes:[{type:'noauth'}],_meta:{securitySchemes:[{type:'noauth'}],'climax/authentication':'admitted_dedicated_tunnel'},
});
const control={owner:{...ownerSchema,description:'Copy the complete original owner from submit or recovery; never construct or substitute it.'},
  request_id:{...identifier,description:'ID for this control request. Retain it for an uncertain cancellation.'},
  cursor:{...uint,description:'Start with 0; for output collection use the returned output.next_cursor.'}};
const nativeTargetSchema=closed({host_ref:identifier,host_generation:generation,broker_ref:identifier,broker_generation:generation},['host_ref','host_generation','broker_ref','broker_generation']);
const subjectSchema=closed({schema:{const:'climax.native-subject/1'},authority_id:{type:'string',pattern:'^[0-9a-f]{32}(?![\\s\\S])'},principal_id:{type:'string',pattern:'^[0-9a-f]{32}(?![\\s\\S])'}},['schema','authority_id','principal_id']);
const retryScopeSchema={oneOf:[closed({kind:{const:'host'},host_ref:identifier},['kind','host_ref']),closed({kind:{const:'workspace'},host_ref:identifier,workspace_ref:identifier},['kind','host_ref','workspace_ref'])]};
const retryQuerySchema=closed({schema:{const:'climax.retry-owner-query/1'},request_id:identifier,target:nativeTargetSchema,
  selector:closed({scope:retryScopeSchema,namespace:{const:'configured-command'},key:identifier},['scope','namespace','key']),
  expected_subject:{anyOf:[subjectSchema,{type:'null'}]}},['schema','request_id','target','selector','expected_subject']);
export const dedicatedTools=[
  tool('climax_files','Manage one file in the configured, protected host directory. Requires separate file permissions. Use list with optional prefix and after, read by name, or create with content_hex (up to 16384 bytes). Replace and delete require the exact expected version. Keep request_id. On a lost write reply use status with original set to that ID. Never resubmit uncertain changes.',
    {request_id:identifier,op:{enum:['list','read','create','replace','delete','status']},
      name:{type:'string',maxLength:128},prefix:{type:'string',maxLength:128},after:{type:'string',maxLength:128},
      original:identifier,expected:{type:'string',maxLength:64},content_hex:{type:'string',maxLength:32768}},['request_id','op'],false),
  tool('climax_execution_submit','Run argv, shell, scripts or a sequence through the configured profile. First read climax_authority_control with request {command:"inspect",view:"connection_configuration"} for workspace, shell, timeout and exact host target. Read execution_generation from climax_host_control inventory for new IDs. Use command, for example {request_id:"g-<execution_generation>.<unique-nonce>",commands:[{kind:"shell",command:"pwd"}]}. Supply exactly one of command or advanced request_hex. High-level commands use at most 10000 ms wall and CPU, 16 MiB disk and 65536 bytes per output stream; successful high-level command responses include effective_limits and deadline_ms. Explicit timeout_ms must fit the effective wall limit. Native authority supplies identity and enforces grants and bounds. A successful acknowledgement is not execution success: result.request_id is the acknowledgement/correlation ID; structuredContent.submitted_request_id retains command.request_id outside the native acknowledgement. Preserve the returned owner for status/collect/cancel; on uncertainty query the original owner and never automatically resubmit.',
    {request_hex:{type:'string',maxLength:524288,pattern:'^(?:[0-9a-f]{2})+(?![\\s\\S])',description:'Advanced compatibility input: canonical unsigned native request bytes as lowercase hex. Normal commands require no hex construction.'},command:commandSchema},[],false,[{required:['command']},{required:['request_hex']}]),
  ...['status','collect','cancel'].map(action=>tool('climax_execution_'+action,'Use the recorded original owner. Debug correlation describes this request, not proof of successful command execution. A cancellation acknowledgement does not prove termination; cancel_requested records intent and does not override a terminal outcome.'+(action==='collect'?' Collect defaults to compact owner, terminal/outcome, command_result and exact output/cursors. Set include_details:true for complete native plan/receipt/settlement/debug at their legacy paths. command_result.output_complete means capture EOF or proven prestart absence, not untruncated cumulative output; check compact output_truncated or full native facts and retain earlier batches. Start at zero and advance only by output.next_cursor. Deduplicate identical repeats, stop on a gap or conflict, and concatenate each stream’s hex before UTF-8 decoding.':''),action==='collect'?{...control,include_details:{type:'boolean',default:false,description:'Return the complete legacy native plan, receipt, settlement and debug records for evidence inspection. Omit for compact command/output results; never changes collection or execution.'}}:control,['owner','request_id','cursor'],action!=='cancel')),
  tool('climax_execution_recover','Read only. Use {query: recovery.query} unchanged for retained recovery, or {request_id: "original-command-id"} to look up this connection’s CURRENT configured slot. The latter does not prove continuity across earlier identity/configuration changes. Retain the returned query. Unconfirmed is not absence or permission to resubmit.',
    {query:retryQuerySchema,request_id:{...configuredRequestId,description:'Original command.request_id, at this top level, without a command wrapper. Current configured principal/host/workspace only; compare returned lookup_context and query with earlier observations before associating an old attempt.'}},[],true,[{required:['query']},{required:['request_id']}]),
  tool('climax_authority_control','Start with request {command:"inspect",view:"connection_configuration"} to discover this connection’s configured profile: exact target for climax_host_control, workspace, shell and timeout_ms. No target is needed for discovery. Use {command:"inspect",view:"self"} for current session or {command:"status"} for native status/revision. Configuration and execution.assigned are not current execution admission; native authorization still checks the exact request. Existing management remains subject to native permissions, exact revisions and local-only restrictions; never automatically retry mutations.',{request:authoritySchema},['request'],false),
  tool('climax_identity_whoami','Inspect the current native owner session. This does not grant execution.',{},[],true),
  tool('climax_host_control','Read capabilities or inventory for one exact configured host. Copy profile.target from climax_authority_control request {command:"inspect",view:"connection_configuration"}; do not guess IDs or generations. Capabilities evaluate host scope only (resource.kind=host; include_descendants=false); execute:false is not a configured-workspace execution verdict. Inventory includes available executable paths for command submission. Ceilings are bounds, not current grants; acquisition denial alone does not prohibit running an established executable. Discovery does not grant execution.',{target:targetSchema,action:{type:'string',enum:['capabilities','inventory']}},['target','action'],true),
];
const inputValidation=new Ajv2020({strict:true,strictRequired:false,ownProperties:true,coerceTypes:false,useDefaults:false,removeAdditional:false});
const inputValidators=new Map(dedicatedTools.map(t=>[t.name,inputValidation.compile(t.inputSchema)]));
function invalidInput(field:string,message:string):never {
  throw Object.assign(Error('invalid_request'),{code:'invalid_request',validation:{field,message}});
}
function validateInput(name:string,args:unknown) {
  const validate=inputValidators.get(name);
  if(!validate)invalidInput('/name','Use a tool name from tools/list.');
  if(validate(args))return;
  if(name==='climax_execution_recover'&&validate.errors?.some(e=>e.keyword==='oneOf'&&e.instancePath===''))
    invalidInput('/','Supply exactly one top-level form: {query: recovery.query} or {request_id: "original-command-id"}. Do not wrap request_id in command.');
  if(name==='climax_authority_control'&&validate.errors?.some(e=>e.schemaPath.includes('/then/')))
    invalidInput('/request/principal','For access, supply the native principal ID. For application, supply the application ID in principal. This selector must not be omitted or null.');
  const error=validate.errors?.[0];
  // Only schema-owned field names and numeric array indices reach the caller.
  // Never reflect additional-property names, submitted values or native errors.
  const fields=new Set(['request','command','request_id','commands','kind','executable','argv','args','content','sequence','environment','name','value','timeout_ms','request_hex','owner','runtime','broker_ref','broker_generation','store_uuid','store_generation','operation_id','cursor','include_details','target','project_id','host_ref','host_generation','action']);
  const parts=(error?.instancePath??'').split('/').slice(1).filter(p=>fields.has(p)||/^[0-9]{1,4}$/.test(p));
  const union=error?.schemaPath.includes('/oneOf/');
  if(error?.keyword==='required'&&!union&&fields.has(error.params.missingProperty))parts.push(error.params.missingProperty);
  invalidInput('/'+parts.join('/'),error?.keyword==='oneOf'&&name==='climax_execution_submit'&&parts.length===0?'Supply exactly one of command or request_hex.':
    union?'Use the matching input shape in this tool’s schema.':
    error?.keyword==='required'?'Required field is missing.':error?.keyword==='additionalProperties'?'Remove fields not defined by this tool’s schema.':
    'Value must match this field’s type, format and limits in the tool schema.');
}

// Caller-safe request metadata is not command truth or permission to read logs.
// It carries no native stage/code, owner, identity, payload or output bytes.
function requestDebug(correlation:string,phase:'acknowledged'|'observed'|'before_dispatch'|'rejected'|'dispatch_unknown',
  requestOutcome:'success'|'failure'|'unknown',executionState:'active'|'terminal'|'unknown'='unknown') {
  return {schema:'climax.request-debug/1',correlation_id:correlation,phase,request_outcome:requestOutcome,execution_state:executionState};
}
function successDebug(name:unknown,result:Record<string,any>,correlation:string) {
  if(!['climax_execution_submit','climax_execution_status','climax_execution_collect','climax_execution_cancel','climax_execution_recover'].includes(String(name)))return undefined;
  const acknowledgement=name==='climax_execution_submit'||name==='climax_execution_cancel';
  const observed=name==='climax_execution_recover'?result.status:result;
  const terminal=observed?.terminal??observed?.settlement?.terminal;
  // No receipt, output EOF, cancellation acknowledgement or successful exchange
  // proves termination. Unknown native outcome must stay unknown.
  const outcome=observed?.outcome??observed?.settlement?.outcome;
  const state=terminal===true?'terminal':terminal===false&&outcome!=='outcome_unknown'?'active':'unknown';
  return requestDebug(correlation,acknowledgement?'acknowledged':'observed','success',acknowledgement?'unknown':state);
}

// Only fixed transport facts reach protected diagnostics. Elapsed time covers
// this carrier exchange, not command runtime, and saturates at the IPC maximum.
type SubmitSelection={credential_source:'unselected'|'cached'|'issued'|'coalesced';
  continuity:'not_checked'|'all_v3'|'authority_missing'|'authority_non_v3'|'broker_missing'|'broker_non_v3'|'error'};
const continuityKind=(value:unknown)=>value==='session-continuity/3'?'v3':value===undefined?'missing':'non_v3';
type BudgetAbortSource='none'|'rpc_budget'|'credential_expiry_cap'|'unknown';
interface SubmitBudgetContext {
  abort_source:BudgetAbortSource;rpc_budget_ms:number;
  effective_remaining_ms_at_submit:number|null;
  credential_remaining_ms_at_submit:number|null;workload_remaining_ms_at_submit:number|null;
}
function submitContext(error:unknown,signal:AbortSignal,started:number,budget:SubmitBudgetContext) {
  try {
    const e=error as {submitHop?:unknown;socketFailure?:unknown;requestDispatched?:unknown;endpointRejection?:unknown};
    if(e.submitHop!=='authorize_execution'&&e.submitHop!=='broker_submit')return undefined;
    const elapsed=performance.now()-started;
    if(!Number.isFinite(elapsed))return undefined;
    const endpoint=e.submitHop==='broker_submit'?protectedEndpointRejection(e.endpointRejection):undefined;
    return {schema:'climax.submit-diagnostic/1',hop:e.submitHop,
      elapsed_ms:Math.min(120000,Math.max(0,Math.floor(elapsed))),signal_aborted:signal.aborted,
      socket_cause:typeof e.socketFailure==='string'&&['signal_aborted','socket_idle_timeout','socket_error','socket_eof','invalid_response'].includes(e.socketFailure)?e.socketFailure:null,
      request_dispatched:typeof e.requestDispatched==='boolean'?e.requestDispatched:null,
      ...(endpoint?{endpoint_rejection:endpoint}:{}),budget_context:budget};
  }catch {return undefined;} // Optional enrichment must never replace the reply.
}


// Observations only: unlike SubmitTimings this never participates in selection.
function controlContext(error:unknown,signal:AbortSignal,started:number,code:string|undefined,allowed:readonly string[],
  budget:{abortSource?:BudgetAbortSource;deadline:number;selection:SubmitSelection},rpcBudget:number,expires:number,recovery=false,configuration=false) {
  try {
    const e=error as {diagnosticFailureKind?:unknown;nativeCode?:unknown;controlRejection?:unknown;nativeRejection?:unknown;socketFailure?:unknown;requestDispatched?:unknown;diagnosticResponseCode?:unknown;configurationResponseInvalid?:unknown};
    const now=performance.now(),wall=Date.now();
    if(!Number.isFinite(now)||now<started||!Number.isSafeInteger(wall))return undefined;
    const malformedConfiguration=configuration&&e.configurationResponseInvalid===true;
    const native=!malformedConfiguration&&(e.diagnosticFailureKind==='native_rejection'||e.nativeRejection===true);
    const nativeCode=e.diagnosticFailureKind==='native_rejection'?(e.controlRejection??e.nativeCode):e.nativeRejection===true?code:undefined;
    const kind=native?'native_rejection':malformedConfiguration||e.diagnosticFailureKind==='response_validation'||recovery&&e.socketFailure==='invalid_response'
      ?'response_validation':Object.hasOwn(e,'socketFailure')?'transport':'unknown';
    const responseCode=kind==='response_validation'?protectedNativeResponseCode(e.diagnosticResponseCode):undefined;
    return {schema:'climax.control-diagnostic/1',failure_kind:kind,
      native_code:native?(typeof nativeCode==='string'&&(allowed.includes(nativeCode)||
        ['busy','ipc_timeout','history_unavailable','not_initialized','outcome_unknown','supervisor_output_pending','supervisor_rejected'].includes(nativeCode))
        ?nativeCode:'unrecognized'):null,
      ...(responseCode?{rejected_response_code:responseCode}:{}),
      elapsed_ms:Math.min(120000,Math.floor(now-started)),signal_aborted:signal.aborted,
      abort_source:signal.aborted?budget.abortSource??'unknown':'none',rpc_budget_ms:rpcBudget,
      // Samples are taken at failure observation, not admission or broker entry.
      effective_remaining_ms_at_failure:Math.max(0,Math.min(rpcBudget,Math.floor(budget.deadline-now))),
      credential_remaining_ms_at_failure:Number.isSafeInteger(expires)&&expires>0?Math.max(-86400000,Math.min(86400000,expires-wall)):null,
      socket_cause:typeof e.socketFailure==='string'&&['signal_aborted','socket_idle_timeout','socket_error','socket_eof','invalid_response'].includes(e.socketFailure)?e.socketFailure:null,
      request_dispatched:typeof e.requestDispatched==='boolean'?e.requestDispatched:null,
      selection:{...budget.selection}};
  }catch {return undefined;} // Optional diagnostics cannot change control outcome.
}

// Diagnostic labels are fixed and observation-only. Foreign/frozen errors remain unchanged.
function tagConfigurationFailure(error:unknown, stage:'configuration_preflight'|'configuration_inspect'|'configuration_projection') {
  if(error instanceof Error)try{Object.assign(error,{configurationStage:stage});}catch{}
}

interface CommandAttempt { readonly intent: string }
interface SessionObservation { context?: {
  schema:'climax.session-diagnostic/1';command:string;code:string;
  remaining_before_ms:number;remaining_after_ms:number;
} }
/** Concurrent calls only. Native retry claims own durable at-most-one admission. */
export function personalCommandAttempts() {return new Map<string,CommandAttempt>();}

export function personalCarrier(config:PersonalConfiguration, attempts=personalCommandAttempts()) {
  const full=config.connection?.scope==='provider_permitted_callers'
    &&(config.connection.schema==='climax.dedicated-tunnel/1'
      ||(config.connection.schema==='climax.dedicated-tunnel/2'&&config.connection.trust_mode==='provider_tunnel_id'));
  need(full?!config.trial:!config.connection&&config.trial?.schema==='climax.tunnel-association-trial/1'&&config.trial.scope==='whole_tunnel_read_only','configuration');
  const requestTimeout=config.native.request_timeout_ms??5000;
  need(Number.isSafeInteger(requestTimeout)&&requestTimeout>=1000&&requestTimeout<=120000,'configuration');
  const routeEntries=full?Object.entries(config.brokers??{}):[];
  need(!full||(routeEntries.length>0&&routeEntries.length<=128),'configuration');
  const application=config.native.application, applicationSession=randomUUID();
  type Credential={readonly session:unknown;readonly expires:number;readonly generation:number;valid:boolean};
  let cached:Credential|null=null,issuance:Promise<Credential>|null=null;
  let readers=0,writers=0,waiting=0,writing=false;
  const changes=new Set<()=>void>();
  const changed=()=>{for(const wake of [...changes])wake();};
  let authorityContinuity=false;
  const continuityHosts=new Set<string>();
  type Budget={controller:AbortController;readonly rpcDeadline:number;deadline:number;wall:number;monotonic:number;
    renewed:boolean;timerVersion:number;timer?:ReturnType<typeof setTimeout>;
    deadlineSource:'rpc_budget'|'credential_expiry_cap';abortSource?:BudgetAbortSource;
    submitSample?:Omit<SubmitBudgetContext,'abort_source'|'rpc_budget_ms'>;selection:SubmitSelection};
  function abortBudget(b:Budget,source:BudgetAbortSource,reason?:unknown) {
    if(!b.controller.signal.aborted)b.abortSource=source;
    b.controller.abort(reason);
  }
  function arm(b:Budget,deadline:number,source:Budget['deadlineSource']) {
    // Equal or later caps do not change the cause of the existing deadline.
    if(deadline<b.deadline)b.deadlineSource=source;
    b.deadline=Math.min(b.deadline,deadline);
    if(b.timer!==undefined)clearTimeout(b.timer);
    const timerVersion=++b.timerVersion;
    const remaining=b.deadline-performance.now();
    const deadlineSource=b.deadlineSource;
    if(!(remaining>0)){abortBudget(b,deadlineSource);return;}
    b.timer=setTimeout(()=>{
      if(b.timerVersion===timerVersion)abortBudget(b,deadlineSource);
    },Math.ceil(remaining));b.timer.unref?.();
  }
  function clock(b:Budget) {
    // Anchor the conversion before sampling wall time. A scheduling gap between
    // these reads can shorten the deadline, but cannot move it past expiry.
    const monotonic=performance.now(),wall=Date.now();
    need(Number.isSafeInteger(wall)&&wall>=b.wall&&Number.isFinite(monotonic)&&monotonic>=b.monotonic,'untrusted_time');
    b.wall=wall;b.monotonic=monotonic;
    if(monotonic>=b.deadline)abortBudget(b,b.deadlineSource);
    b.controller.signal.throwIfAborted();return {wall,monotonic};
  }
  async function waitForChange(signal:AbortSignal) {
    signal.throwIfAborted();
    await new Promise<void>((resolve,reject)=>{
      const cleanup=()=>{changes.delete(wake);signal.removeEventListener('abort',abort);};
      const wake=()=>{cleanup();resolve();},abort=()=>{cleanup();reject(signal.reason);};
      changes.add(wake);signal.addEventListener('abort',abort,{once:true});
      if(signal.aborted)abort();
    });
  }
  function hold(value:Credential,b:Budget,source:SubmitSelection['credential_source']) {
    b.selection.credential_source=source;readers++;let released=false;
    return {value,release:()=>{if(!released){released=true;readers--;changed();}}};
  }
  async function select(b:Budget,signal:AbortSignal,issue:(retryable:()=>void)=>Promise<Credential>,
    observeContinuity:(candidate:Credential)=>Promise<boolean>,timings?:SubmitTimings) {
    const sample=clock(b),observed=cached;
    const legacyRenewal=(now:{wall:number})=>!cached?.valid
      ||now.wall+Math.min(5000,Math.floor(config.native.session_ms/2))>=cached.expires;
    const needsRenewal=(now:{wall:number;monotonic:number})=>{
      // Cached broker positives only suggest a preflight. They never authorize
      // an early rotation without current protected binding observations below.
      const continuity=full&&authorityContinuity&&routeEntries.every(([host])=>continuityHosts.has(host));
      // Submit cannot depend on previously populated capability caches. A
      // short cache selects negotiation, not permission to rotate.
      const window=(continuity||full&&timings!==undefined)?Math.max(0,b.rpcDeadline-now.monotonic)+1:Math.min(5000,Math.floor(config.native.session_ms/2));
      return !cached?.valid||now.wall+window>=cached.expires;
    };
    let wantsRenewal=needsRenewal(sample);
    // Readers share only an immutable generation. A waiting writer closes the
    // reader gate, so new traffic cannot starve a necessary renewal.
    if(!issuance&&!writing&&writers===0&&!wantsRenewal)return hold(cached!,b,'cached');
    // Active command workflows retain the original 128-entry attempt bound
    // below, including same-carrier conflict checks. Bound renewal waiters too.
    need(waiting<128,'backpressure');waiting++;if(wantsRenewal)writers++;
    try {
      for(;;){
        const now=clock(b);
        // Every waiter for the same old generation consumes the one actual
        // result, even when its returned lifetime is shorter than the budget.
        if(!writing&&issuance)await issuance; // Retained uncertain failure: never reissue.
        if(!writing&&cached!==observed&&cached?.valid&&cached.expires>now.wall){b.renewed=true;return hold(cached,b,'coalesced');}
        if(!wantsRenewal&&needsRenewal(now)){wantsRenewal=true;writers++;}
        // A reader delayed by another writer does not itself force a second
        // issuance after that writer's coalesced waiters have been admitted.
        if(!writing&&!issuance&&!wantsRenewal&&writers===0)return hold(cached!,b,'cached');
        if(!writing&&wantsRenewal&&readers===0){
          need(!b.renewed,'expired');writing=true;let retryable=false;
          try {
            if(!legacyRenewal(now)) {
              // No old-generation admission is active here. Observe each route
              // at most once, under this exchange's existing deadline, before
              // consuming its positive capability for proactive rotation.
              const current=await observeContinuity(cached!);
              const fresh=clock(b);
              if(!(current&&authorityContinuity)&&!legacyRenewal(fresh))return hold(cached!,b,'cached');
            }
            issuance=submitStep(timings,'session_renewal',()=>issue(()=>{retryable=true;}));
            cached=await issuance;issuance=null;authorityContinuity=false;
            return hold(cached,b,'issued');
          }catch(error){if(retryable)issuance=null;throw error;}
          finally {writing=false;changed();}
        }
        await waitForChange(signal);
      }
    } finally {waiting--;if(wantsRenewal)writers--;changed();}
  }
  function request(correlation:string=randomUUID()) {
  // All mutable workflow state and all correlation-producing transports belong
  // to this exchange, never to another reader of the same credential generation.
  const authority=new UnixAuthorityPort(config.native.socket,config.native.uid,()=>correlation,requestTimeout);
  let activeBudget:Budget|null=null,selected:Credential|null=null,release:(()=>void)|undefined;
  // Fixed protected-only observation; never participates in dispatch or retry.
  let hostStage:'host_preflight'|'host_target'|'host_binding'|'host_capabilities'|'host_inventory'|undefined;
  let credential:unknown=null,expires=0,generation=0;
  let prechecked:{value:Credential;reply:Record<string,any>}|null=null;
  function capCredential(signal:AbortSignal) {
    const b=activeBudget;if(!b||signal!==b.controller.signal)return;
    const sample=clock(b);need(Number.isSafeInteger(expires),'expired');
    arm(b,sample.monotonic+Math.max(0,expires-sample.wall-1),'credential_expiry_cap');
    signal.throwIfAborted();
  }
  function observeSubmitBudget(request:Record<string,any>) {
    // Sample on entry to client.submit, after host check and before Execute
    // authorization, not broker dispatch or workload start. Never enforce here.
    try {
      const b=activeBudget;if(!b)return;
      const monotonic=performance.now(),wall=Date.now();
      if(!Number.isFinite(monotonic)||monotonic<b.monotonic||!Number.isSafeInteger(wall)||wall<b.wall)return;
      const remaining=(deadline:unknown)=>typeof deadline==='number'&&Number.isSafeInteger(deadline)&&deadline>=0
        ?Math.max(-86400000,Math.min(86400000,deadline-wall)):null;
      b.submitSample={effective_remaining_ms_at_submit:Math.max(0,Math.min(120000,Math.floor(b.deadline-monotonic))),
        credential_remaining_ms_at_submit:remaining(expires),
        workload_remaining_ms_at_submit:request.bounds?.lifetime?.kind==='bounded'?remaining(request.bounds.lifetime.deadline_ms):null};
    }catch {} // Optional relative-only observation must not affect admission.
  }
  let configured:Record<string,any>|null=null,sessionRevision:number|undefined;
  const routes=routeEntries.map(([host,b])=>{
    const transport=new UnixAuthorityPort(b.socket,b.uid,()=>correlation,requestTimeout);
    const broker=new PackagedNativeBrokerPort(transport,b.owner,{host_ref:host,host_generation:b.host_generation,
      broker_ref:b.owner.broker_ref,broker_generation:b.owner.broker_generation});
    return {host,b,transport,broker,client:new NativeOnlineInterface(broker,()=>{
      // Check the credential and RPC cutoffs at both workload deadline
      // samples, including when a slow signer has just returned.
      if(!activeBudget)return Date.now();
      capCredential(activeBudget.controller.signal);
      return activeBudget.wall;
    })};
  });
  async function call(body:unknown, signal:AbortSignal, session=credential, observation?:SessionObservation) {
    if(session!==null&&session===credential)capCredential(signal);
    let before:{now:number;expires:number;generation:number}|undefined;
    try {
      if(observation&&session!==null&&session===credential){
        const now=Date.now();
        if(Number.isSafeInteger(now)&&now>=0&&Number.isSafeInteger(expires)&&expires>=0)
          before={now,expires,generation};
      }
    }catch {} // Optional measurement must never replace authentication or its error.
    let received=false;
    const request=body as {command?:string;view?:string};
    const configurationRequest=request?.command==='inspect'&&request.view==='connection_configuration';
    try {
      const raw=await authority.exchange({schema:'climax.control-service/1',session,body},signal);received=true;
      const reply=object(raw);
      if(reply.error){
        const error=Object.assign(Error('native_rejection'),{code:reply.error,nativeRejection:true});
        // Observation only: do not change the existing throw or public mapping.
        if(configurationRequest&&(Object.keys(reply).length!==1||typeof reply.error!=='string'))
          Object.assign(error,{configurationResponseInvalid:true});
        throw error;
      }
      need(Object.keys(reply).length===1&&Object.hasOwn(reply,'ok'),'unavailable');return object(reply.ok);
    }catch(error){
      // A received malformed success is a response-validation observation, not
      // a native rejection. Leave the original exception and decisions intact.
      if(configurationRequest&&received&&error instanceof Error&&!Object.hasOwn(error,'nativeRejection'))
        try{Object.assign(error,{configurationResponseInvalid:true});}catch{}
      try {
        if(observation&&before){
          const reason=error as {code?:string;nativeRejection?:boolean},request=body as {command?:string;view?:string};
          const command=request?.command==='inspect'&&request.view==='connection_configuration'?'connection_configuration':request?.command;
          const now=Date.now();
          if(session===credential&&before.generation===generation&&before.expires===expires
            &&Number.isSafeInteger(now)&&now>=before.now&&reason.nativeRejection===true
            &&['authentication','expired','not_admitted'].includes(reason.code??'')
            &&['connection_configuration','authorize_retry_query','authorize_retry_owner','authorize_inventory','authorize_execution'].includes(command??'')){
            const bounded=(value:number)=>Math.max(-86400000,Math.min(86400000,value));
            observation.context={schema:'climax.session-diagnostic/1',command:command!,code:reason.code!,
              remaining_before_ms:bounded(before.expires-before.now),remaining_after_ms:bounded(before.expires-now)};
          }
        }
      }catch {} // No raw errors, identifiers or credentials enter this observation.
      throw error;
    }
  }
  async function check(signal:AbortSignal, recover=true, timings?:SubmitTimings,observation?:SessionObservation) {
    const b=activeBudget!;
    if(!selected){
      const lease=await select(b,signal,async retryable=>{
        let issuing=false;
        try {
          // select owns the writer gate and has admitted this one rotation. A
          // read-only negotiation may have used the old generation; it cannot
          // bind the replacement to that retired credential's expiry.
          if(credential!==null){
            clock(b);credential=null;expires=0;prechecked=null;
            b.deadline=b.rpcDeadline;b.deadlineSource='rpc_budget';arm(b,b.rpcDeadline,'rpc_budget');
          }
          const status=await call({command:'status'},signal,null),c=config.authentication.carriers.chatgpt;
          const next=(cached?.generation??0)+1;
          issuing=true;b.renewed=true;
          const issued=await call({command:'owner_session',application_generation:config.native.application_generation,
            connection:{schema:full?'climax.owner-connection/3':'climax.owner-connection/2',tunnel_id:c.tunnel_id,app_id:c.app_id,boundary_ref:c.boundary_ref,context_digest:config.boundary.context_digest},
            request:{request_id:randomUUID(),expected_revision:status.revision,application,
              application_session:applicationSession,session_generation:next,frontend_expires_ms:Date.now()+config.native.session_ms}},signal,null);
          need(issued.principal_id===config.authentication.owner_principal&&issued.application_generation===config.native.application_generation
            &&typeof issued.handle==='string'&&/^[0-9a-f]{64}$/.test(issued.handle),'denied');
          need(Number.isSafeInteger(issued.expires_ms)&&issued.expires_ms>Date.now(),'expired');
          return {session:{handle:issued.handle,application,application_session:applicationSession,generation:next},
            generation:next,expires:issued.expires_ms,valid:true};
        }catch(error){
          const e=error as {requestDispatched?:boolean;nativeRejection?:boolean;code?:string};
          const rejected=e.nativeRejection===true&&['revision_conflict','authentication','expired','not_admitted',
            'permission_denied','stale_generation','maintenance','unready','backpressure',
            'config_apply_pending','config_connection_denied'].includes(e.code??'');
          // Preserve uncertain issuance, including invalid success replies. Only
          // an unissued request or definite rejection permits a later attempt.
          if(!issuing||e.requestDispatched===false||rejected)retryable();
          throw error;
        }
      },async candidate=>{
        // No admissions/readers are active: select owns the writer gate. Fresh
        // submit negotiation authenticates this exact generation, never a new
        // observer family or a cached positive from another generation.
        try {
          if(timings){
            credential=candidate.session;expires=candidate.expires;generation=candidate.generation;
            const checked=await submitStep(timings,'session_check',()=>call({command:'check_session'},signal));
            prechecked={value:candidate,reply:checked};
            const kind=continuityKind(checked.session_continuity);authorityContinuity=kind==='v3';
            if(kind!=='v3'){b.selection.continuity=kind==='missing'?'authority_missing':'authority_non_v3';return false;}
          }else if(!authorityContinuity)return false;
          for(const route of routes){
            const kind=await currentHost(route,signal,false);
            if(kind!=='v3'){b.selection.continuity=kind==='missing'?'broker_missing':'broker_non_v3';return false;}
          }
          b.selection.continuity='all_v3';return true;
        }catch(error){
          b.selection.continuity='error';
          const e=error as {nativeRejection?:boolean;code?:string};
          if(e.nativeRejection&&['authentication','expired','not_admitted'].includes(e.code??'')){
            // The same definite read-only rejection already permits one
            // preflight replacement. No positive continuity is inferred.
            candidate.valid=false;authorityContinuity=false;return false;
          }
          throw error;
        }
      },timings);
      selected=lease.value;release=lease.release;
      credential=selected.session;expires=selected.expires;generation=selected.generation;
    }
    capCredential(signal);
    try {
      const checked=prechecked?.value===selected?prechecked.reply
        :await submitStep(timings,'session_check',()=>call({command:'check_session'},signal));
      prechecked=null;sessionRevision=checked.revision;
      authorityContinuity=checked.session_continuity==='session-continuity/3';
    }
    catch(error) {
      const e=error as {nativeRejection?:boolean;code?:string};
      if(e.nativeRejection && ['authentication','expired','not_admitted'].includes(e.code??'')) {
        selected!.valid=false;release?.();release=undefined;selected=null;
        credential=null;expires=0; // A read-only check definitively rejected this generation.
        authorityContinuity=false;
        if(recover&&!b.renewed){
          // This definite read-only rejection discarded the only credential used
          // here, before admission. Retire its cap, never the original RPC budget
          // or an already elapsed/aborted deadline, before the one replacement.
          clock(b);
          b.deadline=b.rpcDeadline;b.deadlineSource='rpc_budget';
          arm(b,b.rpcDeadline,'rpc_budget');
          return check(signal,false,timings,observation); // One preflight issuance, no effect replay.
        }
      }
      throw error;
    }
    if(full){
      try {configured=await submitStep(timings,'configuration_read',()=>call({command:'inspect',view:'connection_configuration',principal:null,after:null},signal,credential,observation));}
      catch(e){if((e as {code?:string}).code!=='config_missing'&&(e as {code?:string}).code!=='config_connection_denied'){tagConfigurationFailure(e,'configuration_preflight');throw e;}configured=null;}
    }
  }
  const port={command:call};
  async function currentHost(route:typeof routes[number],signal:AbortSignal,diagnose=true) {
    // Existing non-effecting discovery refreshes and acknowledges current native
    // policy after login/reconnect; never retry a submit to obtain readiness.
    continuityHosts.delete(route.host); // Failed or uncertain refresh cannot retain a positive.
    const reply=object(await route.transport.exchange({schema:'climax.packaged-host-binding/1',
      target:{host_ref:route.host,host_generation:route.b.host_generation},workspace:null},signal));
    if(reply.error!==null) {
      // Retain the pre-existing coarse error. Only a complete negative reply may
      // trigger the supplementary, independently authorized read-only query.
      const error=new IngressError('unavailable');
      if(diagnose&&Object.keys(reply).length===2&&reply.result===null)
        await route.broker.readiness?.host(error,port,signal,reply.error);
      throw error;
    }
    need(equal(object(reply.result).target,{host_ref:route.host,host_generation:route.b.host_generation,
      broker_ref:route.b.owner.broker_ref,broker_generation:route.b.owner.broker_generation}),'unavailable');
    const continuity=continuityKind(object(reply.result).session_continuity);
    if(continuity==='v3')continuityHosts.add(route.host);
    return continuity;
  }

  async function dispatchFull(method:string,params:Record<string,any>,signal:AbortSignal,timings?:SubmitTimings,
    submission?:{submitted_request_id?:string;effective_limits?:Record<string,unknown>;deadline_ms?:number},sessionObservation?:SessionObservation,
    beforeCancel?:()=>void):Promise<unknown> {
    if(method==='tools/call'&&params.name==='climax_host_control')hostStage='host_preflight';
    try{await check(signal,true,timings,sessionObservation);}
    catch(error){
      if(timings&&error instanceof Error)try{Object.assign(error,{effectDispatched:false});}catch{}
      throw error;
    }
    if(hostStage)hostStage='host_target';
    if(method==='check')return {principal_id:config.authentication.owner_principal};
    if(method==='tools/list')return {tools:dedicatedTools};
    if(method==='resources/list')return {resources:[]};
    need(method==='tools/call'&&Object.keys(params).every(k=>['name','arguments','_meta'].includes(k)),'invalid_request');
    validateInput(params.name,params.arguments??{});
    const args=object(params.arguments??{}), name=params.name;
    if(name==='climax_authority_control') {
      let result:Record<string,any>;
      try{result=await call(args.request,signal);}
      catch(error){if(args.request.command==='inspect'&&args.request.view==='connection_configuration')tagConfigurationFailure(error,'configuration_inspect');throw error;}
      if(args.request.command==='inspect'&&args.request.view==='connection_configuration') {
        let profile:Record<string,any>,target:Record<string,any>;
        try {profile=object(result.profile);target=object(profile.target);}
        catch(error){
          tagConfigurationFailure(error,'configuration_projection');
          if(error instanceof Error)try{Object.assign(error,{configurationResponseInvalid:true});}catch{}
          throw error;
        }
        const route=routes.find(r=>r.host===target.host_ref);
        // A local route mismatch is not proof of a malformed Authority reply.
        try{need(route&&target.host_generation===route.b.host_generation,'denied');}
        catch(error){tagConfigurationFailure(error,'configuration_projection');throw error;}
        // Project ID belongs to the configured route, not the authority profile.
        // Expose only this connection's usable defaults, never transport settings,
        // credentials, native identities, bounds or unrelated profiles.
        return {revision:result.revision,profile_id:result.profile_id,profile:{
          target:{project_id:route.b.project_id,host_ref:route.host,host_generation:route.b.host_generation},
          workspace:profile.workspace,shell:profile.shell,timeout_ms:profile.timeout_ms}};
      }
      return result;
    }
    if(name==='climax_identity_whoami'){need(Object.keys(args).length===0,'invalid_request');return {...await call({command:'inspect',view:'self',principal:null,after:null},signal),principal_id:config.authentication.owner_principal};}
    if(name==='climax_files') {
      const before=snapshot(await call({command:'inspect',view:'connection_configuration',principal:null,after:null},signal));
      const profile=object(before.profile),target=object(profile.target);
      const matching=routes.filter(r=>r.host===target.host_ref);
      need(matching.length===1,'denied');
      const route=matching[0];need(route,'denied');
      need(equal(target,{host_ref:route.host,host_generation:route.b.host_generation,
        broker_ref:route.b.owner.broker_ref,broker_generation:route.b.owner.broker_generation})
        &&object(object(profile.identity).principal).principal_id===config.authentication.owner_principal,'scope_changed');
      await currentHost(route,signal);
      return route.client.files(profile,args,port,signal);
    }
    if(name==='climax_host_control') {
      need(Object.keys(args).length===2&&['inventory','capabilities'].includes(args.action),'invalid_request');
      const target=object(args.target), route=routes.find(r=>r.host===target.host_ref);
      need(route&&equal(target,{project_id:route.b.project_id,host_ref:route.host,host_generation:route.b.host_generation}),'denied');
      hostStage='host_binding';
      await currentHost(route,signal);
      const selected={host_ref:route.host,host_generation:route.b.host_generation,broker_ref:route.b.owner.broker_ref,broker_generation:route.b.owner.broker_generation};
      const resource={kind:'host',host_ref:route.host,host_generation:route.b.host_generation,include_descendants:false};
      hostStage=args.action==='capabilities'?'host_capabilities':'host_inventory';
      if(args.action==='capabilities')return call({command:'capabilities',target:selected,resource},signal);
      return route.client.inventory({schema:'climax.host-action-request/1',request_id:randomUUID(),action:'inventory.read',target:selected,resource,change:null},port,signal);
    }
    if(name==='climax_execution_recover') {
      if(Object.hasOwn(args,'request_id')) {
        const requestId=args.request_id; // Capture validated input before awaiting native reads.
        // A fresh current-slot observation, not a reconstruction of an earlier
        // attempt. No compiler, inventory, dispatch or cross-route fallback.
        const before=snapshot(await call({command:'inspect',view:'connection_configuration',principal:null,after:null},signal));
        const profile=object(before.profile),target=object(profile.target),subject=object(object(profile.identity).principal);
        const matching=routes.filter(r=>r.host===target.host_ref);
        need(matching.length===1,'scope_changed');const route=matching[0]!,routeBinding=snapshot(route.b);
        need(Number.isSafeInteger(before.revision)&&before.revision>=0&&typeof before.connection==='string'
          &&typeof before.profile_id==='string'&&subject.principal_id===config.authentication.owner_principal
          &&equal(target,{host_ref:route.host,host_generation:route.b.host_generation,
            broker_ref:route.b.owner.broker_ref,broker_generation:route.b.owner.broker_generation}),'scope_changed');
        const query={schema:'climax.retry-owner-query/1',request_id:randomUUID(),target,
          selector:{scope:object(profile.bounds).scope,namespace:'configured-command',key:requestId},expected_subject:subject};
        const result=await route.client.retryOwner(query,port,signal);
        const after=snapshot(await call({command:'inspect',view:'connection_configuration',principal:null,after:null},signal));
        // Reject even a same-revision profile replacement. Do not disclose a
        // result, change defaults, or retry when the admitted context moved.
        need(['revision','connection','profile_id','profile'].every(key=>equal(before[key],after[key]))
          &&equal(routeBinding,route.b),'scope_changed');
        signal.throwIfAborted();
        return {...result,lookup_context:{kind:'current_configuration',configuration_revision:before.revision,profile_id:before.profile_id}};
      }
      // A retained query names the historical slot. Never derive its scope
      // from today's defaults. Require the exact installed route, current
      // subject and native read authorization over the original history.
      const query=object(snapshot(args.query)),target=object(query.target);
      const route=routes.find(r=>r.host===target.host_ref);
      need(route&&query.expected_subject!=null
        &&target.host_generation===route.b.host_generation&&target.broker_ref===route.b.owner.broker_ref
        &&target.broker_generation===route.b.owner.broker_generation,'scope_changed');
      return route.client.retryOwner(query,port,signal);
    }
    if(name==='climax_execution_submit') {
      // Observe only the existing post-preflight authority calls. This port has
      // no issuance/retry behavior; the same current credential is still used.
      let selection:Record<string,any>|undefined;
      const submitPort={
        get executionPolicy(){return selection?.policy;},
        command:async(body:unknown,signal:AbortSignal)=>{
          const result=await call(body,signal,credential,sessionObservation);
          if(object(body).command==='authorize_inventory'&&(sessionRevision!==undefined||result.authorization?.payload!==undefined))
            selection=inventorySelection(result.authorization,object(body).request,sessionRevision,Date.now());
          return result;
        }
      };
      need(Object.keys(args).length===1,'invalid_request');
      const command=args.command?snapshot(object(args.command)):null;
      // Caller command identity is the native retry key, not the transport
      // acknowledgement ID. Capture the exact validated snapshot used below;
      // never derive metadata from caller-owned input after awaiting dispatch.
      if(command&&submission)submission.submitted_request_id=command.request_id;
      let key:string|null=null,dispatched=false,query:Record<string,any>|undefined;
      let commandRoute:typeof routes[number]|undefined;
      try {
      let request:Record<string,any>;
      if(command){
        // check() captured this exchange's authenticated configuration.
        need(configured,'config_missing');
        const profile=object(configured.profile), route=routes.find(r=>r.host===profile.target.host_ref);
        need(route&&route.b.host_generation===profile.target.host_generation,'denied');
        commandRoute=route;
        key=JSON.stringify([config.authentication.owner_principal,profile.bounds.scope,'configured-command',command.request_id]);
        const intent=createHash('sha256').update(canonical(command)).digest('hex'),previous=attempts.get(key);
        if(previous){key=null;need(previous.intent===intent,'request_conflict');throw Object.assign(Error('backpressure'),{code:'backpressure'});}
        need(attempts.size<128,'backpressure');attempts.set(key,{intent});
        const selected={host_ref:route.host,host_generation:route.b.host_generation,broker_ref:route.b.owner.broker_ref,broker_generation:route.b.owner.broker_generation};
        need(equal(profile.target,selected),'scope_changed');
        const lookup=await route.client.retryOwner({schema:'climax.retry-owner-query/1',request_id:randomUUID(),target:selected,
          selector:{scope:profile.bounds.scope,namespace:'configured-command',key:command.request_id},expected_subject:null},submitPort,signal,false,timings);
        query=object(lookup.query);
        if(lookup.state==='existing')throw Object.assign(Error('request_conflict'),{code:'request_conflict',recovery:lookup});
        // Unconfirmed observation grants nothing. Only an explicit initial call
        // reaches ordinary Execute authorization and atomic native reservation.
        const inventoryRequest={schema:'climax.host-action-request/1',request_id:randomUUID(),action:'inventory.read',target:profile.target,
          resource:{kind:'host',host_ref:route.host,host_generation:route.b.host_generation,include_descendants:false},change:null};
        const readInventory=()=>route.client.inventory(inventoryRequest,submitPort,signal,timings);
        let inventory:Record<string,any>;
        try {inventory=object(await readInventory());}
        catch(error) {
          const e=error as {nativeRejection?:boolean;code?:string};
          // Only a definite Authority readiness rejection precedes signed inventory
          // admission. Never retry broker rejection, transport uncertainty or Execute.
          if(e.nativeRejection!==true||e.code!=='unready')throw error;
          signal.throwIfAborted();
          await submitStep(timings,'host_check',()=>currentHost(route,signal));
          inventory=object(await readInventory()); // One refresh, same request/deadline.
        }
        if(selection){
          need(inventory.mode==='online'&&equal(inventory.policy,selection.policy)
            &&equal(selection.actor.subject,query.expected_subject)&&selection.expires_ms>Date.now(),'stale_policy');
        }
        if(inventory.execution_generation!==undefined)
          need(command.request_id.startsWith('g-'+inventory.execution_generation+'.'),'expired');
        // The final host binding check below still precedes Execute authorization.
        try {
          request=snapshot(await submitStep(timings,'command_construction',()=>commandRequest(profile,command,String(inventory.host_revision),Date.now(),inventory.executables)));
          if(submission){submission.effective_limits=object(request.bounds.limits);submission.deadline_ms=request.bounds.lifetime.deadline_ms;}
        }
        catch(error) {
          const code=(error as {code?:string}).code;
          if(code==='invalid_executable')invalidInput('/command/commands','Use a unique exact material path and SHA-256 from current climax_host_control inventory.');
          if(code==='unqualified_material_role')invalidInput('/command/commands','Current inventory does not advertise a supported material role. This broker must provide role-aware inventory before high-level command submission.');
          if(code==='unsupported_material_role')invalidInput('/command/commands','Use kind exec only with inventory role executable, and shell/script only with role interpreter. Do not treat the configured interpreter as a direct executable.');
          if(code==='command_limit')invalidInput('/command','Use a positive timeout no greater than the profile timeout and the 10000 ms native wall limit; the profile must satisfy native minimum resource limits.');
          if(code==='invalid_environment')invalidInput('/command/environment','Use unique environment names with literal values and no NUL.');
          if(code==='invalid_command'||code==='invalid_request_id')invalidInput('/command','Follow the command schema and its UTF-8 byte limits.');
          throw error;
        }
      }else{
        need(typeof args.request_hex==='string'&&args.request_hex.length<=524288,'invalid_request');
        try {const raw=unhex(args.request_hex);request=object(parse(raw));need(Buffer.from(canonical(request)).equals(raw),'canonical_mismatch');}
        catch {invalidInput('/request_hex','Use canonical unsigned native request JSON encoded as lowercase hex, or use command to avoid manual encoding.');}
      }
      const target=object(request.target_identity), route=routes.find(r=>r.host===target.host_ref);
      need(route&&target.host_generation===route.b.host_generation&&object(target.broker).ref===route.b.owner.broker_ref
        &&target.broker.generation===route.b.owner.broker_generation,'denied');
      await submitStep(timings,'host_check',()=>currentHost(route,signal));
      observeSubmitBudget(request);
      // Each continuation must start under the original permit. A short
      // session could otherwise allow the first effect but fence the next.
      // Preserve original lookup above and never rotate a legacy session here.
      if(command && request.invocation.commands.length>1)
        need(request.bounds.lifetime.deadline_ms<=expires,'backpressure');
      return await route.client.submit({request_id:correlation,request},submitPort,signal,()=>{dispatched=true;},query?{
        schema:'climax.retry-context/1',subject:query.expected_subject,target:query.target,selector:query.selector}:undefined,timings);
      }catch(error) {
        const reason=error as {nativeCode?:string;code?:string;recovery?:unknown;submitHop?:unknown;socketFailure?:unknown;requestDispatched?:unknown;endpointRejection?:unknown};
        if((reason.nativeCode==='retry_conflict'||(reason.code==='request_conflict'&&dispatched))&&query&&commandRoute){
          const recovery=await commandRoute.client.retryOwner({...query,request_id:randomUUID()},submitPort,signal,false,timings);
          throw Object.assign(Error('request_conflict'),{code:'request_conflict',recovery});
        }
        if(query&&dispatched){
          const recovery={...reason.recovery?object(reason.recovery):{state:'unconfirmed',owner:null},query};
          if(!reason.nativeCode&&reason.code!=='request_conflict')throw Object.assign(Error('delivery_unconfirmed'),{code:'delivery_unconfirmed',recovery,
            submitHop:reason.submitHop,socketFailure:reason.socketFailure,requestDispatched:reason.requestDispatched,endpointRejection:reason.endpointRejection});
          Object.assign(error as object,{recovery});
        }
        // Fixed dispatch knowledge only. Never replace a frozen original error.
        if(error instanceof Error)try {Object.assign(error,{effectDispatched:dispatched});}catch {}
        throw error;
      }finally {if(key!==null)attempts.delete(key);}
    }
    const action=String(name).replace('climax_execution_','');
    need(['status','collect','cancel'].includes(action)&&Object.keys(args).every(k=>['owner','request_id','cursor'].includes(k)||action==='collect'&&k==='include_details')&&typeof args.request_id==='string'
      &&Number.isSafeInteger(args.cursor)&&args.cursor>=0,'invalid_request');
    const {operation_id:_,...domain}=object(args.owner);
    // Generated connections pin the broker pair; older routes may also pin the
    // runtime/store tuple. Match every declared constraint, never fill or alter
    // the complete supplied owner. Native history and authorization still follow.
    const matches=routes.filter(r=>domain.runtime==='climax-target'
      &&typeof r.b.owner?.broker_ref==='string'&&typeof r.b.owner?.broker_generation==='string'
      &&Object.entries(r.b.owner).every(([key,value])=>Object.hasOwn(domain,key)&&domain[key]===value));
    if(!(matches.length>0&&matches.every(r=>r.b.socket===matches[0]!.b.socket&&r.b.uid===matches[0]!.b.uid)))
      throw Object.assign(new IngressError('denied'),{controlStage:'owner_route'});
    const result=object(await matches[0]!.client.control({schema:'climax.ingress-control/2',action,owner:args.owner,
      request_id:args.request_id,cursor:args.cursor,auth_evidence_ref:'owner-connection'},port,signal,beforeCancel));
    if(action==='collect') {
      const output=result.output, settlement=result.settlement, terminalFacts=settlement?.facts;
      // A native pre-start settlement has no process receipt or output cursor.
      // Project its proven absence without fabricating physical output or EOF.
      const prestart=result.receipt===null&&output==null&&settlement?.schema==='climax.t2/2'
        &&settlement.terminal===true&&equal(settlement.owner,result.owner)&&settlement.attempt_id===null
        &&settlement.receipt_digest===null&&typeof settlement.prestart_evidence_digest==='string'
        &&/^[0-9a-f]{64}(?![\s\S])/.test(settlement.prestart_evidence_digest)
        &&terminalFacts?.start==='not_started'&&terminalFacts.exit==='not_applicable'
        &&terminalFacts.output==='proven'&&terminalFacts.cleanup==='proven'&&terminalFacts.residue==='none'
        &&terminalFacts.truncated===false&&terminalFacts.command_exit_codes===undefined
        &&typeof terminalFacts.absence_proof==='string'&&/^[0-9a-f]{64}(?![\s\S])/.test(terminalFacts.absence_proof);
      const facts=result.receipt?.facts??(prestart?terminalFacts:undefined);
      return {...result,command_result:{exit: facts?.exit??'unknown',command_exit_codes:facts?.command_exit_codes??null,
        stdout:output?Buffer.from(output.stdout_hex,'hex').toString('utf8'):null,
        stderr:output?Buffer.from(output.stderr_hex,'hex').toString('utf8'):null,
        // Hex/cursors and receipt remain authoritative for binary output.
        output_complete:output?.eof===true||prestart,cleanup:facts?.cleanup??'unknown'}};
    }
    return result;
  }
  return {
    call,
    async exchange(method:string,params:Record<string,unknown>,correlationId?:string,remainingMs=requestTimeout) {
    const started=performance.now();
    need(Number.isSafeInteger(remainingMs)&&remainingMs>0,'closed');
    const rpcBudget=Math.min(remainingMs,requestTimeout);
    params=snapshot(params,1048576) as Record<string,unknown>;
    const requestCorrelation=typeof correlationId==='string'&&/^[0-9a-f-]{36}$/.test(correlationId)?correlationId:randomUUID();
    // The explicitly selected historical trial rejects privileged methods
    // before native IPC. Full connections use the existing general contracts.
    if(!full&&(!['check','tools/list','tools/call','resources/list'].includes(method)
      || (method==='tools/call'&&(params.name!=='climax_identity_whoami'
        || Object.keys(object(params.arguments??{})).length!==0
        || Object.keys(params).some(k=>!['name','arguments','_meta'].includes(k)))))) {
      return {failure:'trial_read_only',http_status:403};
    }
    const budget:Budget={controller:new AbortController(),rpcDeadline:started+rpcBudget,deadline:started+rpcBudget,
      wall:Date.now(),monotonic:started,renewed:false,timerVersion:0,deadlineSource:'rpc_budget',
      selection:{credential_source:'unselected',continuity:'not_checked'}};
    const originalTimeout=AbortSignal.timeout(rpcBudget);
    const abortOriginal=()=>abortBudget(budget,'rpc_budget',originalTimeout.reason);
    originalTimeout.addEventListener('abort',abortOriginal,{once:true});
    if(originalTimeout.aborted)abortOriginal();
    arm(budget,budget.deadline,'rpc_budget');const signal=budget.controller.signal;
    // The original deadline includes renewal contention. Shared workflows do
    // not queue behind other readers of the same credential generation. Native
    // timing stages omit time waiting for another exchange to finish renewal.
    const timings=full&&method==='tools/call'&&params.name==='climax_execution_submit'?new SubmitTimings(started):undefined;
    const sessionObservation:SessionObservation|undefined=timings?{}:undefined;
    let cancelDispatched=false;
    try {
      activeBudget=budget;clock(budget);
      if(full) {
        const submission:{submitted_request_id?:string;effective_limits?:Record<string,unknown>;deadline_ms?:number}={};
        const includeDetails=params.name==='climax_execution_collect'&&object(params.arguments??{}).include_details===true;
        const result=await dispatchFull(method,params,signal,timings,submission,sessionObservation,()=>{cancelDispatched=true;});
        const debug=method==='tools/call'?successDebug(params.name,object(result),requestCorrelation):undefined;
        const nativePresented=debug?{...object(result),debug}:result;
        const presented=params.name==='climax_execution_collect'?personalCollectResult(object(nativePresented),includeDetails):nativePresented;
        const reply=method==='tools/call'?{content:personalResponseContent(object(presented)),
          // Metadata is outside the closed native acknowledgement. The existing
          // result.request_id, owner and recovery contract are unchanged.
          structuredContent:{result:presented,...submission}}:object(result);
        return {...reply,...(debug?{diagnostic:{code:'request_succeeded',stage:'native',correlation_id:requestCorrelation,
          configuration_revision:configured?.revision??null,request_debug:debug,...(timings?{submit_timings:timings.snapshot(),submit_selection:{...budget.selection}}:{})}}:{}),
          ...(configured?{diagnostic_settings:{...configured.diagnostics,revision:configured.revision}}:{})};
      }
      await check(signal);
      if(method==='check')return {principal_id:config.authentication.owner_principal};
      if(method==='tools/list')return {tools:personalTools};
      if(method==='resources/list')return {resources:[]};
      // Native inspect enforces the existing active principal/session. Return a
      // narrow confirmation, never permissions, login metadata or host inventory.
      await call({command:'inspect',view:'self',principal:null,after:null},signal);
      const result={principal_id:config.authentication.owner_principal,mode:'whole_tunnel_read_only_trial'};
      return {content:[{type:'text',text:JSON.stringify(result)}],structuredContent:{result}};
    } catch(error) {
      const reason=error as Error & {code?:string;nativeCode?:string;recovery?:unknown;validation?:{field:string;message:string};controlStage?:string;effectDispatched?:boolean;retryStage?:unknown;configurationStage?:unknown};
      const code=reason.nativeCode??reason.code;
      const readiness=method==='tools/call'&&['climax_host_control','climax_execution_status','climax_execution_collect','climax_execution_cancel'].includes(String(params.name))
        ?publicReadiness((reason as {readinessDiagnostic?:unknown}).readinessDiagnostic):undefined;
      if(reason.validation)return {failure:'invalid_request',http_status:400,correlation_id:requestCorrelation,validation:reason.validation,
        debug:requestDebug(requestCorrelation,'before_dispatch','failure'),
        guidance:'Correct the indicated input using tools/list. For the configured target and defaults, call climax_authority_control with request {command:"inspect",view:"connection_configuration"}.',
        diagnostic:{code:'invalid_request',stage:'native',correlation_id:requestCorrelation,configuration_revision:configured?.revision??null,...(timings?{submit_timings:timings.snapshot(),submit_selection:{...budget.selection}}:{})}};
      // The detailed stage is protected-only. History availability and authority
      // progression must not become an operation-existence oracle on MCP.
      const controlStage=['owner_route','control_history','control_authorization','control_broker'].includes(reason.controlStage??'')?reason.controlStage:'native';
      const retryStage=typeof reason.retryStage==='string'&&(retryDiagnosticStages as readonly string[]).includes(reason.retryStage)?reason.retryStage:undefined;
      const isControl=method==='tools/call'&&['climax_execution_status','climax_execution_collect','climax_execution_cancel'].includes(String(params.name));
      const failureContext=isControl?controlStage==='owner_route'
        ?{stage:'route_selection',code:'owner_route_unavailable'}
        :{stage:'native_control',code:'native_control_rejected'}:undefined;
      // Intentional narrow compatibility change: missing/foreign history must
      // not reveal existence relative to a later principal-authorization denial.
      // The native rejection stays protected; no native check or retry changes.
      const historyOwnerDenied=isControl&&controlStage==='control_history'&&reason.nativeCode==='foreign_owner';
      const failure=historyOwnerDenied?'denied':['authentication','expired','not_admitted','unauthenticated'].includes(code??'')?'unauthenticated':
        ['permission_denied','entitlement_required','entitlement_expired','entitlement_ceiling','config_profile_ceiling','config_profile_target','config_profile_workspace','config_connection_denied','authority_denied','denied','local_operator_required','unaffected_authentication_required','ambiguous_entitlement'].includes(code??'')?'denied':'unavailable';
      const allowed=['file_conflict','file_unconfirmed','file_missing','file_scope','file_capacity','file_identity','file_custody','file_storage','foreign_owner','authentication','expired','not_admitted','permission_denied','entitlement_required','entitlement_expired','entitlement_ceiling','config_profile_ceiling','config_profile_target','config_profile_workspace','ambiguous_entitlement','authority_denied','host_ceiling','denied','unready','unavailable','config_missing','config_apply_pending','config_connection_denied','config_conflict','invalid_command','invalid_request','invalid_environment','invalid_executable','executable_changed','command_limit','delivery_unconfirmed','request_conflict','retry_conflict','retry_unverifiable','scope_changed','backpressure','stale_policy','binding_mismatch','revision_conflict','local_operator_required',...nativeDiagnosticCodes];
      const submitting=method==='tools/call'&&params.name==='climax_execution_submit';
      const protectedSubmit=submitting?submitContext(error,signal,started,{
        abort_source:signal.aborted?budget.abortSource??'unknown':'none',rpc_budget_ms:rpcBudget,
        effective_remaining_ms_at_submit:null,credential_remaining_ms_at_submit:null,workload_remaining_ms_at_submit:null,
        ...budget.submitSample}):undefined;
      // Recovery observes the existing request budget only. Do not enable its
      // SubmitTimings collector: selection currently uses its presence.
      const recovering=method==='tools/call'&&params.name==='climax_execution_recover';
      const configArgs=params.arguments as {request?:{command?:unknown;view?:unknown}}|undefined;
      const configRequest=method==='tools/call'&&params.name==='climax_authority_control'
        &&configArgs?.request?.command==='inspect'&&configArgs?.request?.view==='connection_configuration';
      const configStage=configRequest&&(reason.configurationStage==='configuration_preflight'||reason.configurationStage==='configuration_inspect'||reason.configurationStage==='configuration_projection')
        ?reason.configurationStage:undefined;
      const protectedControl=isControl||recovering||configStage||hostStage?controlContext(error,signal,started,code,allowed,budget,rpcBudget,expires,recovering||!!configStage||!!hostStage,!!configStage):undefined;
      // Native control marks this call after owner and authorization checks,
      // immediately before dispatch. Losing the reply cannot prove rejection.
      const cancelUnknown=cancelDispatched&&failure==='unavailable';
      const uncertain=cancelUnknown||code==='file_unconfirmed'||submitting&&(reason.effectDispatched===true||code==='delivery_unconfirmed');
      const debug=requestDebug(requestCorrelation,uncertain?'dispatch_unknown':submitting&&reason.effectDispatched===false?'before_dispatch':'rejected',uncertain?'unknown':'failure');
      return {failure,http_status:failure==='unauthenticated'?401:failure==='denied'?403:503,
        correlation_id:requestCorrelation,debug,...(readiness?{readiness_diagnostic:{...readiness,correlation_id:requestCorrelation}}:{}),...(failureContext&&!cancelUnknown?{failure_context:failureContext}:{}),...(reason.recovery?{recovery:reason.recovery}:{}),diagnostic:{code:allowed.includes(code??'')?code:'unavailable',stage:retryStage??configStage??hostStage??controlStage,correlation_id:requestCorrelation,configuration_revision:configured?.revision??null,request_debug:debug,...(protectedSubmit?{submit_context:protectedSubmit}:{}),...(protectedControl?{control_context:protectedControl}:{}),...(timings?{submit_timings:timings.snapshot(),submit_selection:{...budget.selection}}:{}),...(sessionObservation?.context&&sessionObservation.context.code===code?{session_context:sessionObservation.context}:{})},
        guidance:code==='file_unconfirmed'?'Query climax_files with op status and original set to the original write ID. Do not resubmit.':
          cancelUnknown?'Check status and collect by original owner to verify cancellation. Do not resubmit.':
          code==='delivery_unconfirmed'||(code==='request_conflict'&&reason.recovery)?'Query the original operation; do not resubmit.':'Inspect the protected diagnostic using the correlation ID.'};
    } finally {
      if(activeBudget===budget)activeBudget=null;
      if(budget.timer!==undefined)clearTimeout(budget.timer);
      originalTimeout.removeEventListener('abort',abortOriginal);
      release?.();
    }
  }};
  }
  return {
    // Application-lane lifecycle reads neither select nor rotate a credential.
    async runtime(adoption?:{revision:number;settings_digest:string;error:string|null},remainingMs=requestTimeout) {
      return request().call(adoption?{command:'configuration_adopted',application_generation:config.native.application_generation,
        desired_revision:adoption.revision,settings_digest:adoption.settings_digest,error:adoption.error}
        :{command:'configuration_runtime',application_generation:config.native.application_generation},AbortSignal.timeout(Math.min(remainingMs,requestTimeout)),null);
    },
    async observe(if_observation:unknown,remainingMs=requestTimeout) {
      need(if_observation===null||(typeof if_observation==='string'&&/^[0-9a-f]{64}$/.test(if_observation)),'invalid_request');
      return request().call({command:'configuration_observe',application_generation:config.native.application_generation,
        if_observation},AbortSignal.timeout(Math.min(remainingMs,requestTimeout)),null);
    },
    async exchange(method:string,params:Record<string,unknown>,correlationId?:string,remainingMs=requestTimeout) {
      const correlation=typeof correlationId==='string'&&/^[0-9a-f-]{36}$/.test(correlationId)?correlationId:randomUUID();
      return request(correlation).exchange(method,params,correlation,remainingMs);
    },
  };
}
