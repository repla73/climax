import type { Owner, Projection } from '@climax/contracts';
import type { Prechecked } from './oauth.js';
import type { ControlInput, InspectInput, SubmitInput, TargetSelection } from './types.js';
import { digest as domainDigest, equal, unhex } from './bytes.js';
import { IngressError } from './errors.js';
import { validNativeRead } from './native-read.js';
export type { TargetSelection } from './types.js';

export const HOST_CONTROL_REQUEST_SCHEMA = 'climax.host-control-request/1' as const;
export const HOST_CONTROL_RESPONSE_SCHEMA = 'climax.host-control-response/1' as const;
export const CONTROL_INSPECTION_SCHEMA = 'climax.control-inspection/1' as const;
export const CONTROL_INSPECTION_RESULT_SCHEMA = 'climax.control-inspection-result/1' as const;
export const MAX_HOST_CONTROL_RESPONSE_BYTES = 524_288;
export const M01_OUTPUT_BATCH_STREAM_BYTES = 8_192;

const ID = /^[A-Za-z0-9][A-Za-z0-9._:/+-]{0,127}$/;
const GENERATION = /^(0|[1-9][0-9]{0,19})$/;
const DIGEST = /^[0-9a-f]{64}$/;
const HEX = /^(?:[0-9a-f]{2})*$/;
const REQUEST_HEX_MAX = 262_144;
const ACTIONS = new Set<HostControlAction>([
  'health','inventory','state','submit','status','cancel','collect','operation','approval','evidence','receipt',
]);

export type HostControlAction = 'health' | 'inventory' | 'state' | 'submit' | 'status' | 'cancel' | 'collect'
  | 'operation' | 'approval' | 'evidence' | 'receipt';
export type InspectionView = 'status' | 'operation' | 'approval' | 'evidence' | 'receipt' | 'collection';

export interface HostControlRequest {
  readonly schema: typeof HOST_CONTROL_REQUEST_SCHEMA;
  readonly action: HostControlAction;
  readonly request_id: string;
  readonly target: TargetSelection | null;
  readonly request_hex: string | null;
  readonly owner: Owner | null;
  readonly attempt_id: string | null;
  readonly cursor: number;
}

export interface ControlInspectionRequest {
  readonly schema: typeof CONTROL_INSPECTION_SCHEMA;
  readonly view: InspectionView;
  readonly owner: Owner;
  readonly attempt_id: string | null;
  readonly auth_evidence_ref: string;
  readonly request_id: string;
  readonly cursor: number;
}

export interface ApprovalProjection {
  readonly status: 'not_required' | 'satisfied';
  readonly grant_ref: string;
  readonly approval_evidence_ref: string | null;
}

export interface OutputBatchProjection {
  readonly cursor: number;
  readonly next_cursor: number;
  readonly stdout_hex: string;
  readonly stderr_hex: string;
  readonly eof: boolean;
}

/**
 * Broker-produced projection over exact M01 records. This object contains no
 * independently-settable outcome/progress truth: progress is the unchanged M01
 * projection, settlement is the exact T2, and collection is the exact retained
 * output batch authenticated by its M01 output digest.
 */
export interface ControlInspectionResult {
  readonly schema: typeof CONTROL_INSPECTION_RESULT_SCHEMA;
  readonly view: InspectionView;
  readonly owner: Owner;
  readonly target: TargetSelection;
  readonly projection: Projection;
  readonly plan_digest: string;
  readonly invocation_digest: string;
  readonly approval: ApprovalProjection;
  readonly t0: Readonly<Record<string, unknown>>;
  readonly attempt_id: string | null;
  readonly t1: Readonly<Record<string, unknown>> | null;
  readonly consumption: Readonly<Record<string, unknown>> | null;
  readonly receipt: Readonly<Record<string, unknown>> | null;
  readonly prestart: Readonly<Record<string, unknown>> | null;
  readonly settlement: Readonly<Record<string, unknown>> | null;
  readonly output: OutputBatchProjection | null;
  readonly output_digest: string | null;
  readonly authoritative: false;
}

export interface NativeReadPort {
  /** Must independently bind this exact configured target to the native endpoint. */
  read(view: 'health' | 'inventory' | 'state', target: TargetSelection, caller: Prechecked, signal: AbortSignal): Promise<unknown>;
}

export interface OperationPort {
  /** Existing M08/M01 submit path. */
  submit(input: SubmitInput): Promise<Projection>;
  /** Only cancellation takes this control path. */
  control(input: ControlInput): Promise<Projection>;
  /**
   * Broker-owned read path. The protected broker implementation produces this
   * from its existing Operation/T0/T1/T2 and physical receipt/collect records;
   * ingress does not own another operation or evidence store.
   */
  inspect(input: InspectInput): Promise<unknown>;
}

export interface HostControlOptions {
  readonly operations: OperationPort;
  readonly reads: NativeReadPort;
  /** Trusted adapter routing inventory only; never authority or durable operation state. */
  readonly targets: Readonly<Record<string, TargetSelection>>;
}

export interface HostControlResponse {
  readonly schema: typeof HOST_CONTROL_RESPONSE_SCHEMA;
  readonly action: HostControlAction;
  readonly request_id: string;
  readonly authoritative: false;
  readonly target: TargetSelection | null;
  readonly projection: Projection | null;
  readonly read: unknown | null;
  readonly inspection: ControlInspectionResult | null;
  readonly child: Readonly<{target: TargetSelection; owner: Owner; attempt_id: string | null}> | null;
}

function reject(code: string): never { throw new IngressError(code); }
function need(value: unknown, code = 'binding_mismatch'): asserts value { if (!value) reject(code); }
function record(value: unknown): Record<string, unknown> {
  need(value !== null && typeof value === 'object' && !Array.isArray(value), 'schema_invalid');
  return value as Record<string, unknown>;
}
function exact(value: Record<string, unknown>, keys: readonly string[]): void {
  const actual = Object.keys(value).sort(); const wanted = [...keys].sort();
  need(actual.length === wanted.length && actual.every((x, i) => x === wanted[i]), 'schema_invalid');
}
function id(value: unknown): value is string { return typeof value === 'string' && ID.test(value); }
function generation(value: unknown): value is string { return typeof value === 'string' && GENERATION.test(value); }
function uint(value: unknown): value is number { return Number.isSafeInteger(value) && Number(value) >= 0; }
function positive(value: unknown): value is number { return Number.isSafeInteger(value) && Number(value) > 0; }
function isDigest(value: unknown): value is string { return typeof value === 'string' && DIGEST.test(value); }
function nullableDigest(value: unknown): value is string | null { return value === null || isDigest(value); }
function nullableId(value: unknown): value is string | null { return value === null || id(value); }
function target(value: unknown): TargetSelection {
  const v = record(value); exact(v, ['project_id','host_ref','host_generation']);
  need(id(v.project_id) && id(v.host_ref) && generation(v.host_generation), 'schema_invalid');
  return Object.freeze({project_id:v.project_id,host_ref:v.host_ref,host_generation:v.host_generation});
}
function owner(value: unknown): Owner {
  const v = record(value); exact(v, ['runtime','broker_ref','broker_generation','store_uuid','store_generation','operation_id']);
  need(v.runtime === 'climax-target' || v.runtime === 'legacy-python', 'schema_invalid');
  need(id(v.broker_ref) && generation(v.broker_generation) && id(v.store_uuid) && generation(v.store_generation) && id(v.operation_id), 'schema_invalid');
  return Object.freeze({...v}) as unknown as Owner;
}
function ownersEqual(a: Owner, b: Owner): boolean { return equal(a,b); }
function targetsEqual(a: TargetSelection, b: TargetSelection): boolean {
  return a.project_id === b.project_id && a.host_ref === b.host_ref && a.host_generation === b.host_generation;
}
function projection(value: unknown, expectedOwner?: Owner): Projection {
  const v = record(value); exact(v, ['schema','owner','sequence','state','settlement_digest','authoritative']);
  need(v.schema === 'climax.projection/1' && positive(v.sequence) && v.authoritative === false, 'binding_mismatch');
  need(['reserved','possible_start','running','terminal','outcome_unknown'].includes(String(v.state)) && nullableDigest(v.settlement_digest), 'schema_invalid');
  const gotOwner = owner(v.owner); if (expectedOwner) need(ownersEqual(gotOwner,expectedOwner), 'owner_mismatch');
  return Object.freeze({schema:'climax.projection/1',owner:gotOwner,sequence:v.sequence,state:v.state,settlement_digest:v.settlement_digest,authoritative:false}) as Projection;
}
export function parseHostControlRequest(value: unknown): HostControlRequest {
  const v = record(value); exact(v, ['schema','action','request_id','target','request_hex','owner','attempt_id','cursor']);
  need(v.schema === HOST_CONTROL_REQUEST_SCHEMA && typeof v.action === 'string' && ACTIONS.has(v.action as HostControlAction), 'unsupported_version');
  need(id(v.request_id) && uint(v.cursor) && nullableId(v.attempt_id), 'schema_invalid');
  const parsedTarget = v.target === null ? null : target(v.target);
  const parsedOwner = v.owner === null ? null : owner(v.owner);
  need(v.request_hex === null || (typeof v.request_hex === 'string' && v.request_hex.length > 0 && v.request_hex.length <= REQUEST_HEX_MAX && HEX.test(v.request_hex)), 'schema_invalid');
  return Object.freeze({schema:HOST_CONTROL_REQUEST_SCHEMA,action:v.action as HostControlAction,request_id:v.request_id,
    target:parsedTarget,request_hex:v.request_hex as string | null,owner:parsedOwner,attempt_id:v.attempt_id as string | null,cursor:v.cursor as number});
}
function m01Record(value: unknown, schema: string, expectedOwner: Owner): Readonly<Record<string, unknown>> {
  const v = record(value); need(v.schema === schema, 'unsupported_version');
  need(ownersEqual(owner(v.owner), expectedOwner), 'owner_mismatch');
  return Object.freeze({...v});
}
function outputBatch(value: unknown, expectedCursor: number): OutputBatchProjection {
  const v = record(value); exact(v, ['cursor','next_cursor','stdout_hex','stderr_hex','eof']);
  need(uint(v.cursor) && uint(v.next_cursor) && v.cursor === expectedCursor && typeof v.eof === 'boolean', 'schema_invalid');
  need(typeof v.stdout_hex === 'string' && HEX.test(v.stdout_hex) && typeof v.stderr_hex === 'string' && HEX.test(v.stderr_hex), 'schema_invalid');
  const stdout = unhex(v.stdout_hex), stderr = unhex(v.stderr_hex);
  need(stdout.length <= M01_OUTPUT_BATCH_STREAM_BYTES && stderr.length <= M01_OUTPUT_BATCH_STREAM_BYTES, 'bounds_exceeded');
  const nonempty = stdout.length !== 0 || stderr.length !== 0;
  need(v.next_cursor === v.cursor + Number(nonempty) && (nonempty || v.eof === true), 'invalid_cursor');
  return Object.freeze({cursor:v.cursor,next_cursor:v.next_cursor,stdout_hex:v.stdout_hex,stderr_hex:v.stderr_hex,eof:v.eof});
}
function approval(value: unknown): ApprovalProjection {
  const v = record(value); exact(v, ['status','grant_ref','approval_evidence_ref']);
  need((v.status === 'not_required' || v.status === 'satisfied') && id(v.grant_ref) && nullableId(v.approval_evidence_ref), 'schema_invalid');
  need((v.status === 'satisfied') === (v.approval_evidence_ref !== null), 'binding_mismatch');
  return Object.freeze({status:v.status,grant_ref:v.grant_ref,approval_evidence_ref:v.approval_evidence_ref}) as ApprovalProjection;
}
function inspection(value: unknown, expected: ControlInspectionRequest): ControlInspectionResult {
  const v = record(value); exact(v, ['schema','view','owner','target','projection','plan_digest','invocation_digest','approval','t0','attempt_id','t1','consumption','receipt','prestart','settlement','output','output_digest','authoritative']);
  need(v.schema === CONTROL_INSPECTION_RESULT_SCHEMA && v.view === expected.view && v.authoritative === false, 'binding_mismatch');
  const gotOwner = owner(v.owner); need(ownersEqual(gotOwner, expected.owner), 'owner_mismatch');
  const gotTarget = target(v.target);
  const projected = projection(v.projection,gotOwner);
  need(isDigest(v.plan_digest) && isDigest(v.invocation_digest) && nullableId(v.attempt_id) && nullableDigest(v.output_digest), 'schema_invalid');
  if (expected.attempt_id !== null) need(v.attempt_id === expected.attempt_id, 'attempt_mismatch');
  const t0 = m01Record(v.t0,'climax.t0/1',gotOwner);
  need(t0.plan_digest === v.plan_digest && t0.invocation_digest === v.invocation_digest && positive(t0.sequence), 'binding_mismatch');

  const t1 = v.t1 === null ? null : m01Record(v.t1,'climax.t1/1',gotOwner);
  const consumption = v.consumption === null ? null : m01Record(v.consumption,'climax.consumption/1',gotOwner);
  const receipt = v.receipt === null ? null : m01Record(v.receipt,'climax.receipt/1',gotOwner);
  const prestart = v.prestart === null ? null : m01Record(v.prestart,'climax.prestart-evidence/1',gotOwner);
  const settlement = v.settlement === null ? null : m01Record(v.settlement,'climax.t2/1',gotOwner);

  if (v.attempt_id === null) need(t1 === null && consumption === null && receipt === null, 'attempt_mismatch');
  if (t1 !== null) {
    need(t1.attempt_id === v.attempt_id && t1.t0_sequence === t0.sequence && t1.plan_digest === v.plan_digest && t1.invocation_digest === v.invocation_digest, 'binding_mismatch');
  }
  if (consumption !== null) {
    need(t1 !== null && consumption.attempt_id === v.attempt_id && consumption.permit_digest === domainDigest('permit',t1), 'binding_mismatch');
  }
  if (receipt !== null) {
    need(t1 !== null && receipt.attempt_id === v.attempt_id && receipt.plan_digest === v.plan_digest && receipt.invocation_digest === v.invocation_digest, 'binding_mismatch');
    if (consumption !== null) need(receipt.consumption_digest === domainDigest('consumption',consumption), 'binding_mismatch');
  }
  if (prestart !== null) {
    need(v.attempt_id === null && t1 === null && consumption === null && receipt === null, 'binding_mismatch');
    need(prestart.t0_sequence === t0.sequence && prestart.plan_digest === v.plan_digest && prestart.invocation_digest === v.invocation_digest, 'binding_mismatch');
  }
  if (settlement !== null) {
    need(settlement.t0_sequence === t0.sequence && settlement.plan_digest === v.plan_digest && settlement.invocation_digest === v.invocation_digest, 'binding_mismatch');
    if (receipt !== null) need(settlement.attempt_id === v.attempt_id && settlement.receipt_digest === domainDigest('receipt',receipt) && settlement.prestart_evidence_digest === null, 'binding_mismatch');
    if (prestart !== null) need(settlement.attempt_id === null && settlement.receipt_digest === null && settlement.prestart_evidence_digest === domainDigest('prestart',prestart), 'binding_mismatch');
    need(receipt !== null || prestart !== null, 'binding_mismatch');
  }
  // Current status/approval/collection bind their broker projection to the same
  // current T2. Exact historical attempt reads may legitimately expose an older
  // attempt T2 while projection reports the operation's newer current state.
  const currentView = expected.view === 'status' || expected.view === 'approval' || expected.view === 'collection';
  if (currentView) {
    need(projected.sequence === (settlement === null ? t0.sequence : settlement.sequence), 'binding_mismatch');
    if (settlement === null) need(projected.settlement_digest === null && projected.state !== 'terminal', 'binding_mismatch');
    else {
      need(projected.settlement_digest === domainDigest('settlement',settlement), 'binding_mismatch');
      const terminal = settlement.terminal === true;
      need((projected.state === 'terminal') === terminal, 'binding_mismatch');
      if (!terminal) need(settlement.outcome === 'outcome_unknown' && projected.state === 'outcome_unknown', 'binding_mismatch');
    }
  }

  let output: OutputBatchProjection | null = null;
  if (v.output !== null) {
    need(expected.view === 'collection' && v.attempt_id !== null, 'binding_mismatch');
    output = outputBatch(v.output,expected.cursor);
    need(v.output_digest === domainDigest('output',output), 'binding_mismatch');
    if (output.eof) {
      need(receipt !== null, 'binding_mismatch');
      const facts = record(receipt.facts); need(facts.output === 'proven', 'binding_mismatch');
    }
  } else need(v.output_digest === null, 'binding_mismatch');
  if (expected.view === 'collection') need(output !== null, 'binding_mismatch');
  else need(output === null, 'binding_mismatch');

  const result = Object.freeze({schema:CONTROL_INSPECTION_RESULT_SCHEMA,view:v.view as InspectionView,owner:gotOwner,target:gotTarget,
    projection:projected,plan_digest:v.plan_digest,invocation_digest:v.invocation_digest,approval:approval(v.approval),t0,
    attempt_id:v.attempt_id as string|null,t1,consumption,receipt,prestart,settlement,output,output_digest:v.output_digest as string|null,authoritative:false}) as ControlInspectionResult;
  need(Buffer.byteLength(JSON.stringify(result)) <= MAX_HOST_CONTROL_RESPONSE_BYTES, 'projection_limit');
  return result;
}
function nativeRead(value: unknown, view: 'health' | 'inventory' | 'state'): unknown {
  const v = record(value); exact(v, ['schema','authority','view','partial','identity','components','result']);
  need(v.schema === 'climax.control-read/1' && v.authority === 'read_projection_only' && v.view === view && v.partial === true, 'binding_mismatch');
  need(validNativeRead(v), 'schema_invalid');
  need(Buffer.byteLength(JSON.stringify(v)) <= 16_384, 'projection_limit');
  return value;
}
function scope(caller: Prechecked, required: string): void { need(caller.scopes.includes(required), 'insufficient_scope'); }

function responseChild(value: unknown): Readonly<{target: TargetSelection; owner: Owner; attempt_id: string | null}> {
  const v = record(value); exact(v, ['target','owner','attempt_id']);
  need(nullableId(v.attempt_id), 'schema_invalid');
  return Object.freeze({target:target(v.target),owner:owner(v.owner),attempt_id:v.attempt_id});
}

/** Strict consumer for the existing public HostControl response. It validates the
 * same owner/target/attempt/output relationships as HostControlService and never
 * turns transport success into operation success. */
export function parseHostControlResponse(value: unknown, expectedInput: unknown): HostControlResponse {
  const q = parseHostControlRequest(expectedInput);
  const v = record(value); exact(v, ['schema','action','request_id','authoritative','target','projection','read','inspection','child']);
  need(v.schema === HOST_CONTROL_RESPONSE_SCHEMA && v.action === q.action && v.request_id === q.request_id
    && v.authoritative === false, 'binding_mismatch');
  const responseTarget = v.target === null ? null : target(v.target);
  if (q.action === 'health' || q.action === 'inventory' || q.action === 'state') {
    need(q.target !== null && responseTarget !== null && targetsEqual(q.target,responseTarget)
      && v.projection === null && v.inspection === null && v.child === null, 'binding_mismatch');
    const read = nativeRead(v.read,q.action);
    return Object.freeze({schema:HOST_CONTROL_RESPONSE_SCHEMA,action:q.action,request_id:q.request_id,authoritative:false,
      target:responseTarget,projection:null,read,inspection:null,child:null});
  }
  if (q.action === 'submit') {
    need(q.target !== null && responseTarget !== null && targetsEqual(q.target,responseTarget)
      && v.read === null && v.inspection === null && v.child !== null, 'binding_mismatch');
    const projected = projection(v.projection), child = responseChild(v.child);
    need(targetsEqual(child.target,responseTarget) && ownersEqual(child.owner,projected.owner)
      && child.attempt_id === null, 'binding_mismatch');
    return Object.freeze({schema:HOST_CONTROL_RESPONSE_SCHEMA,action:q.action,request_id:q.request_id,authoritative:false,
      target:responseTarget,projection:projected,read:null,inspection:null,child});
  }
  if (q.action === 'cancel') {
    need(q.owner !== null && responseTarget === null && v.read === null && v.inspection === null && v.child === null,
      'binding_mismatch');
    const projected = projection(v.projection,q.owner);
    return Object.freeze({schema:HOST_CONTROL_RESPONSE_SCHEMA,action:q.action,request_id:q.request_id,authoritative:false,
      target:null,projection:projected,read:null,inspection:null,child:null});
  }
  need(q.owner !== null && responseTarget !== null && v.read === null && v.inspection !== null && v.child !== null,
    'binding_mismatch');
  const view: InspectionView = q.action === 'collect' ? 'collection' : q.action as InspectionView;
  const inspected = inspection(v.inspection,{schema:CONTROL_INSPECTION_SCHEMA,view,owner:q.owner,attempt_id:q.attempt_id,
    auth_evidence_ref:'direct-consumer',request_id:q.request_id,cursor:q.cursor});
  const projected = projection(v.projection,q.owner), child = responseChild(v.child);
  need(targetsEqual(responseTarget,inspected.target) && targetsEqual(child.target,inspected.target)
    && ownersEqual(projected.owner,inspected.owner) && equal(projected,inspected.projection)
    && ownersEqual(child.owner,inspected.owner) && child.attempt_id === inspected.attempt_id, 'binding_mismatch');
  return Object.freeze({schema:HOST_CONTROL_RESPONSE_SCHEMA,action:q.action,request_id:q.request_id,authoritative:false,
    target:responseTarget,projection:projected,read:null,inspection:inspected,child});
}

export class HostControlService {
  readonly #operations: OperationPort;
  readonly #reads: NativeReadPort;
  readonly #targets: Readonly<Record<string, TargetSelection>>;
  constructor(options: HostControlOptions) {
    this.#operations = options.operations; this.#reads = options.reads;
    const targets: Record<string,TargetSelection> = Object.create(null);
    for (const [key, value] of Object.entries(options.targets)) {
      need(id(key), 'schema_invalid'); const parsed = target(value); need(key === parsed.host_ref && targets[key] === undefined, 'binding_mismatch');
      targets[key] = parsed;
    }
    need(Object.keys(targets).length > 0 && Object.keys(targets).length <= 128, 'bounds_exceeded');
    this.#targets = Object.freeze(targets);
  }
  #resolveTarget(input: TargetSelection, caller: Prechecked): TargetSelection {
    need(input.project_id === caller.principal.project, 'caller_mismatch');
    const configured = this.#targets[input.host_ref]; need(configured, 'route_unavailable');
    need(targetsEqual(configured,input), 'stale_identity');
    return configured;
  }
  #response(action: HostControlAction, requestId: string, fields: Omit<HostControlResponse,'schema'|'action'|'request_id'|'authoritative'>): HostControlResponse {
    const value: HostControlResponse = Object.freeze({schema:HOST_CONTROL_RESPONSE_SCHEMA,action,request_id:requestId,authoritative:false as const,...fields});
    need(Buffer.byteLength(JSON.stringify(value)) <= MAX_HOST_CONTROL_RESPONSE_BYTES, 'projection_limit');
    return value;
  }
  #inspectionRequest(view: InspectionView, q: HostControlRequest, caller: Prechecked): ControlInspectionRequest {
    need(q.owner, 'schema_invalid');
    if (view === 'operation' || view === 'evidence' || view === 'receipt' || view === 'collection') need(q.attempt_id !== null, 'attempt_required');
    return Object.freeze({schema:CONTROL_INSPECTION_SCHEMA,view,owner:q.owner,attempt_id:q.attempt_id,
      auth_evidence_ref:caller.evidence.ref,request_id:q.request_id,cursor:q.cursor});
  }
  async #inspect(view: InspectionView, q: HostControlRequest, caller: Prechecked, signal: AbortSignal): Promise<ControlInspectionResult> {
    const req = this.#inspectionRequest(view,q,caller);
    const value = await this.#operations.inspect({view:req.view,owner:req.owner,attemptId:req.attempt_id,requestId:req.request_id,cursor:req.cursor,caller,signal});
    const checked = inspection(value,req);
    need(checked.target.project_id === caller.principal.project, 'caller_mismatch');
    const configured = this.#targets[checked.target.host_ref]; need(configured && targetsEqual(configured,checked.target), 'stale_identity');
    return checked;
  }
  async dispatch(input: unknown, caller: Prechecked, signal: AbortSignal): Promise<HostControlResponse> {
    signal.throwIfAborted(); const q = parseHostControlRequest(input);
    if (q.action === 'health' || q.action === 'inventory' || q.action === 'state') {
      scope(caller,'climax:read'); need(q.target && q.owner === null && q.request_hex === null && q.attempt_id === null && q.cursor === 0, 'schema_invalid');
      const resolved = this.#resolveTarget(q.target,caller);
      const read = nativeRead(await this.#reads.read(q.action,resolved,caller,signal),q.action);
      return this.#response(q.action,q.request_id,{target:resolved,projection:null,read,inspection:null,child:null});
    }
    if (q.action === 'submit') {
      scope(caller,'climax:execute'); need(q.target && q.request_hex !== null && q.owner === null && q.attempt_id === null && q.cursor === 0, 'schema_invalid');
      const resolved = this.#resolveTarget(q.target,caller);
      const projected = projection(await this.#operations.submit({requestBytes:Buffer.from(q.request_hex,'hex'),caller,signal,target:resolved}));
      return this.#response(q.action,q.request_id,{target:resolved,projection:projected,read:null,inspection:null,
        child:Object.freeze({target:resolved,owner:projected.owner,attempt_id:null})});
    }
    need(q.target === null && q.request_hex === null && q.owner !== null, 'schema_invalid');
    if (q.action === 'cancel') {
      scope(caller,'climax:control'); need(q.cursor === 0, 'invalid_cursor');
      const projected = projection(await this.#operations.control({action:'cancel',owner:q.owner,requestId:q.request_id,cursor:0,caller,signal}),q.owner);
      return this.#response(q.action,q.request_id,{target:null,projection:projected,read:null,inspection:null,child:null});
    }
    scope(caller,'climax:read');
    const view: InspectionView = q.action === 'collect' ? 'collection' : q.action as InspectionView;
    if (q.action !== 'collect') need(q.cursor === 0, 'invalid_cursor');
    const inspected = await this.#inspect(view,q,caller,signal);
    return this.#response(q.action,q.request_id,{target:inspected.target,projection:inspected.projection,read:null,inspection:inspected,
      child:Object.freeze({target:inspected.target,owner:inspected.owner,attempt_id:inspected.attempt_id})});
  }
}
