import { LIMITS, ContractError, byteLength, choice, integer, keys, object, parseProject, text, version,
  type ArtifactRef, type ConversationEvent, type OperationRef, type Provenance, type ReadState, type SessionRef } from './contracts.js';
/** Canonical references are validated by the selected existing canonical adapter, never by new workspace authority logic. */
export type OperationReader = (value: unknown) => OperationRef;
function bounded(value: unknown): Record<string, unknown> {
  const v = object(value);
  try { if (byteLength(JSON.stringify(v)) > LIMITS.envelopeBytes) throw new ContractError('bounds_exceeded', 'Record exceeds 64 KiB'); }
  catch (error) { if (error instanceof ContractError) throw error; throw new ContractError('invalid', 'Record must be JSON-compatible'); }
  return v;
}
export function parseProvenance(value: unknown): Provenance {
  const v = object(value); keys(v, ['kind', 'source_ref', 'observed_at']);
  const observed_at = text(v.observed_at, 32), date = new Date(observed_at);
  if (!Number.isFinite(date.getTime()) || date.toISOString() !== observed_at) throw new ContractError('invalid', 'Exact UTC observation timestamp required');
  return { kind: choice(v.kind, ['fixture','workspace','provider','climax','connector']), source_ref: text(v.source_ref, 1024), observed_at };
}
export function parseSession(value: unknown): SessionRef {
  const v = bounded(value); keys(v, ['schema','id','workspace','project','revision','conversation','branch']); version(v.schema, 'climax.work-session/1');
  const project = parseProject(v.project), workspace = text(v.workspace);
  if (project.workspace !== workspace) throw new ContractError('scope_mismatch', 'Project/work-session workspace mismatch');
  return { schema: 'climax.work-session/1', id: text(v.id), workspace, project, revision: integer(v.revision), conversation: text(v.conversation), branch: text(v.branch) };
}
export function parseArtifact(value: unknown, operation: OperationReader): ArtifactRef {
  const v = bounded(value); keys(v, ['schema','id','workspace','media_type','byte_length','sha256','state','backend_ref','locator','access_policy_ref','provenance','operation']);
  version(v.schema, 'climax.artifact-ref/1');
  const sha256 = v.sha256 === null ? null : text(v.sha256, 64);
  if (sha256 !== null && !/^[0-9a-f]{64}$/.test(sha256)) throw new ContractError('invalid', 'Invalid artifact digest');
  return { schema: 'climax.artifact-ref/1', id: text(v.id), workspace: text(v.workspace), media_type: text(v.media_type),
    byte_length: v.byte_length === null ? null : integer(v.byte_length), sha256,
    state: choice(v.state, ['pending','finalized','missing','unavailable']), backend_ref: text(v.backend_ref), locator: text(v.locator, 2048),
    access_policy_ref: text(v.access_policy_ref), provenance: parseProvenance(v.provenance), operation: v.operation === null ? null : operation(v.operation) };
}
export function parseConversationEvent(value: unknown, operation: OperationReader): ConversationEvent {
  const v = bounded(value); keys(v, ['schema','id','session','branch','segment','position','kind','text','durability','provenance','artifacts','operations']);
  version(v.schema, 'climax.conversation-event/1');
  if (!Array.isArray(v.artifacts) || v.artifacts.length > 16 || !Array.isArray(v.operations) || v.operations.length > 32)
    throw new ContractError('bounds_exceeded', 'Event reference lists exceed bounds');
  if (typeof v.text !== 'string' || byteLength(v.text) > LIMITS.textBytes) throw new ContractError('bounds_exceeded', 'Visible event body exceeds 8 KiB');
  return { schema: 'climax.conversation-event/1', id: text(v.id), session: text(v.session), branch: text(v.branch), segment: text(v.segment), position: integer(v.position),
    kind: choice(v.kind, ['user_message','assistant_message','tool_proposal','tool_result','checkpoint','segment_boundary']), text: v.text,
    durability: choice(v.durability, ['persisted','partial','unsent']), provenance: parseProvenance(v.provenance),
    artifacts: v.artifacts.map(a => parseArtifact(a, operation)), operations: v.operations.map(operation) };
}
/** New workspace read envelope. This does not validate or confer authority on its nested canonical payload. */
export function parseReadEnvelope<T>(value: unknown, data: (value: unknown) => T): ReadState<T> {
  const v = bounded(value); keys(v, ['schema','kind','data','reason','provenance']); version(v.schema, 'climax.workspace-read/1');
  const kind = choice(v.kind, ['loading','ready','stale','unreachable','denied','unsupported','error','uncertain'] as const);
  if (kind === 'ready' && v.data === null) throw new ContractError('invalid', 'Ready requires data');
  if (kind === 'denied' && v.data !== null) throw new ContractError('invalid', 'Denied scope must not expose cached data');
  return { kind, data: v.data === null ? null : data(v.data), reason: text(v.reason, 1024), provenance: v.provenance === null ? null : parseProvenance(v.provenance) };
}
