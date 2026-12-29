import { byteLength, integer, keys, object, parseProject, parseScope, text, version,
  type ScopeRef, type ProjectRef, type SessionRef, type ArtifactRef, type ConversationEvent, type OperationRef, type Provenance } from './domain/contracts.js';
import { parseArtifact, parseConversationEvent, parseProvenance, parseSession, type OperationReader } from './domain/records.js';
export { parseProject, parseScope, parseArtifact, parseConversationEvent, parseProvenance, parseSession };
export type { ScopeRef, ProjectRef, SessionRef, ArtifactRef, ConversationEvent, OperationRef, Provenance, OperationReader };
export const BOUNDS = Object.freeze({ recordBytes:65536, page:50, pageBytes:262144, artifacts:1048576, exportRows:20000, exportBytes:16777216, checkpointHistory:32 });
export type Failure = 'denied' | 'conflict' | 'scope_changed' | 'not_found' | 'invalid' | 'cursor_expired' | 'unavailable' | 'quota';
export class WorkspaceError extends Error {
  constructor(readonly code: Failure, message: string, readonly currentRevision: number | null = null) { super(message); this.name='WorkspaceError'; }
}
export function invalid(message: string): never { throw new WorkspaceError('invalid',message); }
export function id(value: unknown): string {
  const s=text(value,96); if (!/^[a-zA-Z0-9][a-zA-Z0-9_.:-]*$/.test(s)) invalid('Unsafe workspace record identifier'); return s;
}
export function bounded<T>(value:T, limit:number=BOUNDS.recordBytes):T {
  let raw:string; try { raw=JSON.stringify(value); } catch { return invalid('JSON record required'); }
  if (typeof raw !== 'string' || byteLength(raw)>limit) invalid('Record byte limit exceeded');
  return JSON.parse(raw) as T;
}
export interface Access { readonly scope: ScopeRef; readonly read: boolean; readonly write: boolean }
/** Trusted application injection, never request JSON identity or a fail-open default. */
export type AccessProvider = () => Access | null;
export interface Home {
  schema:'climax.workspace-home/1'; workspace:string; home:string; home_generation:string; revision:number;
  title:string; feed_limit:number; event_limit:number; restored_from:string|null;
}
export interface Checkpoint {
  schema:'climax.workspace-checkpoint/1'; session:SessionRef; accepted_context:string; proposals:string;
  task_refs:readonly string[]; host_refs:readonly string[]; operations:readonly OperationRef[];
  artifacts:readonly string[]; provenance:Provenance; source_range:{ branch:string; first:number; last:number }|null;
}
export interface Branch {
  schema:'climax.conversation-branch/1'; id:string; session:string; conversation:string; revision:number;
  parent:{branch:string;position:number}|null; provenance:Provenance;
}
export interface Segment {
  schema:'climax.provider-segment/1'; id:string; branch:string; provider_ref:string; provenance:Provenance;
}
export interface Cursor { schema:'climax.workspace-cursor/1'; scope:ScopeRef; kind:string; record:string; after:number }
export interface Page<T> { items:T[]; cursor:Cursor|null; watermark:number }
export const encode = (value:unknown):string => JSON.stringify(bounded(value));
export function parseCheckpoint(value:unknown,operation:OperationReader):Checkpoint {
  const v=object(bounded(value)); keys(v,['schema','session','accepted_context','proposals','task_refs','host_refs','operations','artifacts','provenance','source_range']); version(v.schema,'climax.workspace-checkpoint/1');
  const list=<T>(x:unknown,max:number,parse:(x:unknown)=>T):T[]=>{if(!Array.isArray(x)||x.length>max)invalid('Reference list bound');return x.map(parse);};
  const content=(x:unknown)=>{if(typeof x!=='string'||byteLength(x)>8192)invalid('Checkpoint context bound');return x;};
  let source_range:Checkpoint['source_range']=null;
  if(v.source_range!==null){const s=object(v.source_range);keys(s,['branch','first','last']);source_range={branch:id(s.branch),first:integer(s.first),last:integer(s.last)};if(source_range.last<source_range.first)invalid('Reversed source range');}
  return {schema:'climax.workspace-checkpoint/1',session:parseSession(v.session),accepted_context:content(v.accepted_context),proposals:content(v.proposals),
    task_refs:list(v.task_refs,32,x=>text(x)),host_refs:list(v.host_refs,16,x=>text(x)),operations:list(v.operations,32,operation),artifacts:list(v.artifacts,16,id),
    provenance:parseProvenance(v.provenance),source_range};
}
export function parseBranch(value:unknown):Branch {
  const v=object(bounded(value));keys(v,['schema','id','session','conversation','revision','parent','provenance']);version(v.schema,'climax.conversation-branch/1');
  let parent:Branch['parent']=null;if(v.parent!==null){const p=object(v.parent);keys(p,['branch','position']);parent={branch:id(p.branch),position:integer(p.position)};}
  return {schema:'climax.conversation-branch/1',id:id(v.id),session:id(v.session),conversation:id(v.conversation),revision:integer(v.revision),parent,provenance:parseProvenance(v.provenance)};
}
export function parseSegment(value:unknown):Segment {
  const v=object(bounded(value));keys(v,['schema','id','branch','provider_ref','provenance']);version(v.schema,'climax.provider-segment/1');
  return {schema:'climax.provider-segment/1',id:id(v.id),branch:id(v.branch),provider_ref:text(v.provider_ref),provenance:parseProvenance(v.provenance)};
}
export function parseHome(value:unknown):Home {
  const v=object(bounded(value));keys(v,['schema','workspace','home','home_generation','revision','title','feed_limit','event_limit','restored_from']);version(v.schema,'climax.workspace-home/1');
  const feed_limit=integer(v.feed_limit,4096),event_limit=integer(v.event_limit,100000);
  if(!feed_limit||!event_limit)invalid('Positive retention required');
  return {schema:'climax.workspace-home/1',workspace:id(v.workspace),home:id(v.home),home_generation:id(v.home_generation),revision:integer(v.revision),title:text(v.title),
    feed_limit,event_limit,restored_from:v.restored_from===null?null:text(v.restored_from,2048)};
}
