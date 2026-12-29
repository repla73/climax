import { parseGitBinding, type GitBinding } from '../project/contracts.js';
/** Workspace presentation contracts, never a host authority/lifecycle implementation. */
import type { Identity, Owner, OutputBatch, Projection, T2, Receipt } from '../../../contracts/src/schema.generated.js';
export type { Identity, Owner, OutputBatch, Projection, T2, Receipt };
export const WORKSPACE_CONTRACT = 'climax.workspace/1' as const;
export const LIMITS = Object.freeze({ envelopeBytes: 65536, textBytes: 8192, page: 100,
  contributions: 32, streamCount: 4, streamBytes: 2 * 1024 * 1024, aggregateBytes: 8 * 1024 * 1024,
  streamItems: 512, notificationMs: 50 });
export type Json = null | boolean | number | string | readonly Json[] | { readonly [key: string]: Json };
export type PresentationKind = 'loading' | 'ready' | 'stale' | 'unreachable' | 'denied' | 'unsupported' | 'error' | 'uncertain';
export interface ScopeRef {
  readonly workspace: string; readonly home: string; readonly home_generation: string;
  /** Opaque authenticated visibility partition supplied by the adapter, NOT a principal/grant. */
  readonly visibility: string;
}
export interface ProjectRef {
  readonly schema: 'climax.workspace-project/1' | 'climax.workspace-project/2'; readonly id: string; readonly workspace: string;
  readonly repository: string; readonly revision: string; readonly title: string;
  readonly git?: GitBinding;
}
export interface SessionRef {
  readonly schema: 'climax.work-session/1'; readonly id: string; readonly workspace: string;
  readonly project: ProjectRef; readonly revision: number; readonly conversation: string; readonly branch: string;
}
export interface OperationRef {
  readonly schema: 'climax.operation-ref/1'; readonly target_identity: Identity;
  readonly owner: Owner; readonly attempt_id: string | null;
}
export interface ArtifactRef {
  readonly schema: 'climax.artifact-ref/1'; readonly id: string; readonly workspace: string;
  readonly media_type: string; readonly byte_length: number | null; readonly sha256: string | null;
  readonly state: 'pending' | 'finalized' | 'missing' | 'unavailable';
  readonly backend_ref: string; readonly locator: string; readonly access_policy_ref: string;
  readonly provenance: Provenance; readonly operation: OperationRef | null;
}
export interface Provenance {
  readonly kind: 'fixture' | 'workspace' | 'provider' | 'climax' | 'connector';
  readonly source_ref: string; readonly observed_at: string;
}
export interface ConversationEvent {
  readonly schema: 'climax.conversation-event/1'; readonly id: string; readonly session: string;
  readonly branch: string; readonly segment: string; readonly position: number;
  readonly kind: 'user_message' | 'assistant_message' | 'tool_proposal' | 'tool_result' | 'checkpoint' | 'segment_boundary';
  readonly text: string; readonly durability: 'persisted' | 'partial' | 'unsent';
  readonly provenance: Provenance; readonly artifacts: readonly ArtifactRef[];
  readonly operations: readonly OperationRef[];
}
export interface Availability { readonly supported: boolean; readonly reason: string }
export type Action = 'submit' | 'cancel' | 'collect';
export interface Capabilities {
  readonly schema: 'climax.workspace-capabilities/1'; readonly scope: ScopeRef;
  readonly mode: 'synthetic_fixture' | 'qualified'; readonly contracts: readonly string[];
  readonly read: Availability; readonly actions: Readonly<Record<Action, Availability>>;
  readonly features: Readonly<Record<'fleet' | 'providers' | 'extensions' | 'artifacts' | 'conversations', Availability>>;
  readonly subscription: 'snapshot_only' | 'resumable_projection'; readonly max_page: number;
}
export interface ReadState<T> {
  readonly kind: PresentationKind; readonly data: T | null; readonly reason: string;
  readonly provenance: Provenance | null;
}
export interface Inspection {
  readonly reference: OperationRef;
  /** Original typed canonical payloads. A projection is expressly non-authoritative. */
  readonly projection: Projection;
  readonly settlement: T2 | null; readonly receipt: Receipt | null;
  readonly verification: 'synthetic_unverified' | 'verified_by_existing_ingress';
  readonly evidence_ref: string | null;
  readonly transport: 'observed' | 'delivery_unconfirmed';
}
export interface Page<T> { readonly items: readonly T[]; readonly after: number | null; readonly total: number }
export interface ViewDescriptor {
  readonly schema: 'climax.view/1'; readonly id: string; readonly publisher: string;
  readonly version: string; readonly digest: string; readonly contract: typeof WORKSPACE_CONTRACT;
  readonly contribution: 'navigation' | 'result_renderer' | 'interactive_view';
  readonly renderer: 'text' | 'metadata' | 'table' | 'isolated';
  readonly title: string; readonly input_type: string; readonly configuration_revision: number;
  readonly permissions: readonly ('context.read' | 'artifact.read' | 'view.display')[];
  readonly fallback: string; readonly license: string;
}
export type ExtensionStatus = 'available' | 'absent' | 'incompatible' | 'revoked' | 'crashed';
export type ResultEnvelope =
  | { readonly schema: 'climax.result/1'; readonly kind: 'control_projection'; readonly value: Inspection; readonly provenance: Provenance }
  | { readonly schema: 'climax.result/1'; readonly kind: 'artifact'; readonly value: ArtifactRef; readonly provenance: Provenance }
  | { readonly schema: 'climax.result/1'; readonly kind: 'workspace_record'; readonly value: ProjectRef | SessionRef; readonly provenance: Provenance }
  | { readonly schema: 'climax.result/1'; readonly kind: 'connector_native'; readonly value: Json; readonly provenance: Provenance };
export class ContractError extends Error {
  constructor(readonly code: 'unsupported_version' | 'bounds_exceeded' | 'invalid' | 'scope_mismatch', message: string) {
    super(message); this.name = 'ContractError';
  }
}
const encoder = new TextEncoder();
export const byteLength = (value: string): number => encoder.encode(value).byteLength;
export function object(value: unknown): Record<string, unknown> {
  if (value === null || typeof value !== 'object' || Array.isArray(value)) throw new ContractError('invalid', 'Expected object');
  return value as Record<string, unknown>;
}
export function text(value: unknown, max = 256): string {
  if (typeof value !== 'string' || !value.length || byteLength(value) > max || /[\u0000-\u0008\u000b\u000c\u000e-\u001f]/u.test(value))
    throw new ContractError('invalid', 'Invalid bounded text');
  return value;
}
export function integer(value: unknown, max = Number.MAX_SAFE_INTEGER): number {
  if (typeof value !== 'number' || !Number.isSafeInteger(value) || value < 0 || value > max) throw new ContractError('invalid', 'Invalid integer');
  return value;
}
export function choice<T extends string>(value: unknown, choices: readonly T[]): T {
  if (typeof value !== 'string' || !choices.includes(value as T)) throw new ContractError('invalid', 'Unknown value');
  return value as T;
}
export function keys(value: Record<string, unknown>, permitted: readonly string[]): void {
  if (Object.keys(value).some(key => !permitted.includes(key))) throw new ContractError('invalid', 'Unknown field');
}
export function version(value: unknown, expected: string): void {
  if (value !== expected) throw new ContractError('unsupported_version', `Unsupported contract; expected ${expected}`);
}
export function parseEnvelope(raw: string): Record<string, unknown> {
  if (byteLength(raw) > LIMITS.envelopeBytes) throw new ContractError('bounds_exceeded', 'Envelope exceeds 64 KiB');
  // New workspace contracts only. Canonical Climax bytes MUST use the existing ingress parser.
  try { return object(JSON.parse(raw)); } catch (error) {
    if (error instanceof ContractError) throw error;
    throw new ContractError('invalid', 'Invalid JSON');
  }
}
export function parseScope(value: unknown): ScopeRef {
  const v = object(value); keys(v, ['workspace', 'home', 'home_generation', 'visibility']);
  return { workspace: text(v.workspace), home: text(v.home), home_generation: text(v.home_generation), visibility: text(v.visibility) };
}
export function scopeKey(scope: ScopeRef): string {
  return JSON.stringify([scope.workspace, scope.home, scope.home_generation, scope.visibility]);
}
export function parseProject(value: unknown): ProjectRef {
  const v = object(value); keys(v, v.schema==='climax.workspace-project/2' ? ['schema', 'id', 'workspace', 'repository', 'revision', 'title', 'git'] : ['schema', 'id', 'workspace', 'repository', 'revision', 'title']);
  const schema=choice(v.schema,['climax.workspace-project/1','climax.workspace-project/2'] as const);
  const revision = text(v.revision, 40);
  if (!/^[0-9a-f]{40}$/.test(revision)) throw new ContractError('invalid', 'Project revision must be an exact Git SHA');
  const git = schema==='climax.workspace-project/2' ? parseGitBinding(v.git) : undefined;
  if(git && (git.workspace!==v.workspace||git.project!==v.id||git.observed.head!==revision)) throw new ContractError('scope_mismatch','Git/project binding mismatch');
  return { ...(git ? {git} : {}), schema, id: text(v.id), workspace: text(v.workspace), repository: text(v.repository), revision, title: text(v.title) };
}
function availability(value: unknown): Availability {
  const v = object(value); keys(v, ['supported', 'reason']);
  if (typeof v.supported !== 'boolean') throw new ContractError('invalid', 'Availability must be explicit');
  return { supported: v.supported, reason: text(v.reason, 1024) };
}
export function parseCapabilities(value: unknown): Capabilities {
  const v = object(value); keys(v, ['schema', 'scope', 'mode', 'contracts', 'read', 'actions', 'features', 'subscription', 'max_page']);
  version(v.schema, 'climax.workspace-capabilities/1');
  if (!Array.isArray(v.contracts) || v.contracts.length > 16) throw new ContractError('bounds_exceeded', 'Contract list exceeds bound');
  const contracts = v.contracts.map(x => text(x));
  if (!contracts.includes(WORKSPACE_CONTRACT)) throw new ContractError('unsupported_version', 'Workspace contract unavailable');
  const a = object(v.actions); keys(a, ['submit', 'cancel', 'collect']);
  const f = object(v.features); keys(f, ['fleet', 'providers', 'extensions', 'artifacts', 'conversations']);
  const max_page = integer(v.max_page, LIMITS.page);
  if (!max_page) throw new ContractError('invalid', 'Page limit must be positive');
  return { schema: 'climax.workspace-capabilities/1', scope: parseScope(v.scope),
    mode: choice(v.mode, ['synthetic_fixture', 'qualified']), contracts, read: availability(v.read),
    actions: { submit: availability(a.submit), cancel: availability(a.cancel), collect: availability(a.collect) },
    features: { fleet: availability(f.fleet), providers: availability(f.providers), extensions: availability(f.extensions),
      artifacts: availability(f.artifacts), conversations: availability(f.conversations) },
    subscription: choice(v.subscription, ['snapshot_only', 'resumable_projection']), max_page };
}
export function parseView(value: unknown): ViewDescriptor {
  const v = object(value); keys(v, ['schema','id','publisher','version','digest','contract','contribution','renderer','title','input_type','configuration_revision','permissions','fallback','license']);
  version(v.schema, 'climax.view/1'); version(v.contract, WORKSPACE_CONTRACT);
  const digest = text(v.digest, 64), release = text(v.version, 64);
  if (!/^[0-9a-f]{64}$/.test(digest) || !/^\d+\.\d+\.\d+$/.test(release)) throw new ContractError('invalid', 'Exact package identity required');
  if (!Array.isArray(v.permissions) || v.permissions.length > 3) throw new ContractError('bounds_exceeded', 'Permission bound');
  const permissions = v.permissions.map(x => choice(x, ['context.read','artifact.read','view.display'] as const));
  if (new Set(permissions).size !== permissions.length) throw new ContractError('invalid', 'Duplicate permission');
  const id = text(v.id, 96); if (!/^[a-z0-9][a-z0-9.-]*$/.test(id)) throw new ContractError('invalid', 'Unsafe contribution ID');
  return { schema: 'climax.view/1', id, publisher: text(v.publisher), version: release, digest, contract: WORKSPACE_CONTRACT,
    contribution: choice(v.contribution, ['navigation','result_renderer','interactive_view']),
    renderer: choice(v.renderer, ['text','metadata','table','isolated']), title: text(v.title), input_type: text(v.input_type),
    configuration_revision: integer(v.configuration_revision), permissions, fallback: text(v.fallback, 1024), license: text(v.license) };
}
/** UI affordance only. A true result is not invocation permission. No effect implementation is supplied. */
export function actionGate(action: Action, capabilities: Capabilities, state: ReadState<Inspection>, scope: ScopeRef): Availability {
  if (scopeKey(scope) !== scopeKey(capabilities.scope)) return { supported: false, reason: 'Visibility/home scope changed; reload discovery.' };
  if (capabilities.mode !== 'qualified') return { supported: false, reason: 'Synthetic fixture: live actions are never sent.' };
  if (state.kind !== 'ready' || !state.data) return { supported: false, reason: 'Fresh, confirmed inspection is required.' };
  if (state.data.transport === 'delivery_unconfirmed') return { supported: false, reason: 'Original delivery is unconfirmed; reconcile without replay.' };
  if (state.data.verification !== 'verified_by_existing_ingress') return { supported: false, reason: 'Existing ingress verification is required.' };
  return capabilities.actions[action];
}
