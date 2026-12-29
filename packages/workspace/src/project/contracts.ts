/** Pure, bounded project contracts. A persisted binding is data, never an access grant. */
export const GIT_LIMITS = Object.freeze({ files:32, fileBytes:32768, changeBytes:131072, treeEntries:1000, responseBytes:262144, refs:8, scopes:16, pathBytes:512 });
export type GitFailure = 'invalid'|'denied'|'unsupported'|'conflict'|'stale'|'rate_limited'|'unavailable'|'not_found'|'partial_publication';
export class ProjectError extends Error {
  constructor(readonly code:GitFailure,message:string,readonly retryAt:number|null=null) {super(message);this.name='ProjectError';}
}
export function fail(code:GitFailure,message:string):never {throw new ProjectError(code,message);}
export function boundedText(v:unknown,max:number):string {
  if(typeof v!=='string'||!v.length||new TextEncoder().encode(v).length>max||/[\x00-\x1f\x7f]/.test(v))fail('invalid','Invalid bounded text');return v;
}
export function oid(v:unknown):string {if(typeof v!=='string'||! /^[0-9a-f]{40}$/.test(v))fail('invalid','Exact SHA-1 Git object identity required');return v;}
export function refName(v:unknown):string {
  const s=boundedText(v,200);
  if(!s.startsWith('refs/heads/')||/[ ~^:?*\[\\]/.test(s)||s.includes('..')||s.includes('@{')||s.endsWith('.')||s.split('/').some(x=>!x||x.startsWith('.')||x.endsWith('.lock')))fail('invalid','Explicit branch ref required');return s;
}
export function pathName(v:unknown):string {
  const s=boundedText(v,GIT_LIMITS.pathBytes);
  if(s.includes('\\')||s.split('/').length>16||s.split('/').some(x=>!x||x==='.'||x==='..'||x.toLowerCase()==='.git')||s.startsWith('-'))fail('invalid','Unsafe repository path');return s;
}
export function object(v:unknown,allowed:readonly string[]):Record<string,unknown> {
  if(!v||typeof v!=='object'||Array.isArray(v)||Object.keys(v).some(k=>!allowed.includes(k)))fail('invalid','Unknown project field');return v as Record<string,unknown>;
}
export interface GitBinding {
  schema:'climax.project-git/1'; provider:'local'|'github'; instance:string; repository_id:string; repository_name:string;
  workspace:string; project:string; home:string; home_generation:string;
  refs:string[]; paths:string[]; observed:{ref:string;head:string}; credential_ref:string|null;
  capabilities:{read:boolean;propose:boolean;publish:boolean;pull_requests:boolean};
}
export function parseGitBinding(value:unknown):GitBinding {
  const v=object(value,['schema','provider','instance','repository_id','repository_name','workspace','project','home','home_generation','refs','paths','observed','credential_ref','capabilities']);
  if(v.schema!=='climax.project-git/1'||!['local','github'].includes(String(v.provider)))fail('unsupported','Unsupported project binding');
  const list=(x:unknown,max:number,parse:(v:unknown)=>string)=>{if(!Array.isArray(x)||!x.length||x.length>max)fail('invalid','Binding list bounds');const a=(x as unknown[]).map(parse);if(new Set(a).size!==a.length)fail('invalid','Duplicate scope');return a;};
  const refs=list(v.refs,GIT_LIMITS.refs,refName),paths=list(v.paths,GIT_LIMITS.scopes,x=>x===''?'':pathName(x));
  const o=object(v.observed,['ref','head']),observed={ref:refName(o.ref),head:oid(o.head)};
  if(!refs.includes(observed.ref))fail('denied','Observed ref outside binding');
  const c=object(v.capabilities,['read','propose','publish','pull_requests']);for(const k of ['read','propose','publish','pull_requests'])if(typeof c[k]!=='boolean')fail('invalid','Explicit capability required');
  const b:GitBinding={schema:'climax.project-git/1',provider:v.provider as GitBinding['provider'],instance:boundedText(v.instance,256),repository_id:boundedText(v.repository_id,200),repository_name:boundedText(v.repository_name,200),workspace:boundedText(v.workspace,96),project:boundedText(v.project,96),home:boundedText(v.home,96),home_generation:boundedText(v.home_generation,96),refs,paths,observed,credential_ref:v.credential_ref===null?null:boundedText(v.credential_ref,200),capabilities:c as GitBinding['capabilities']};
  if(b.provider==='local'&&b.credential_ref!==null)fail('invalid','Local Git has no remote credential');return b;
}
export interface Change {path:string;content:string|null}
export interface Proposal {schema:'climax.git-proposal/1';ref:string;expected_head:string;message:string;changes:Change[]}
export function parseProposal(value:unknown,b:GitBinding):Proposal {
  const v=object(value,['schema','ref','expected_head','message','changes']);if(v.schema!=='climax.git-proposal/1')fail('unsupported','Unsupported proposal');
  const ref=refName(v.ref);if(!b.refs.includes(ref))fail('denied','Ref outside binding');
  if(!Array.isArray(v.changes)||!v.changes.length||v.changes.length>GIT_LIMITS.files)fail('invalid','Change count bound');
  let bytes=0;const changes=(v.changes as unknown[]).map(x=>{const c=object(x,['path','content']),path=pathName(c.path);assertPath(b,path,true);
    if(c.content!==null&&(typeof c.content!=='string'||new TextEncoder().encode(c.content).length>GIT_LIMITS.fileBytes||c.content.includes('\0')))fail('invalid','Text file bound');
    if(typeof c.content==='string'&&new TextDecoder().decode(new TextEncoder().encode(c.content))!==c.content)fail('invalid','Malformed Unicode file content');
    bytes+=c.content===null?0:new TextEncoder().encode(c.content as string).length;return {path,content:c.content as string|null};});
  if(bytes>GIT_LIMITS.changeBytes||new Set(changes.map(c=>c.path)).size!==changes.length)fail('invalid','Duplicate path or change byte bound');
  for(const a of changes)for(const c of changes)if(a!==c&&c.path.startsWith(a.path+'/'))fail('invalid','Overlapping file paths');
  return {schema:'climax.git-proposal/1',ref,expected_head:oid(v.expected_head),message:boundedText(v.message,1000),changes};
}
export function assertPath(b:GitBinding,path:string,write=false):void {
  pathName(path);if(!b.paths.some(p=>p===''||path===p||path.startsWith(p+'/')))fail('denied','Path outside binding');
  if(write&&(path.split('/').some(p=>p.toLowerCase()==='.state')||path==='.github/workflows'||path.startsWith('.github/workflows/')))fail('denied','Governed state requires its task-bound semantic publisher; workflows are excluded');
}
export interface TreeEntry {path:string;oid:string;mode:'100644'|'100755'|'040000'|'120000'|'160000'}
export interface Snapshot {repository_id:string;instance:string;repository_name:string;ref:string;head:string}
export interface Publication {kind:'connector_native';status:'published'|'partial_publication';ref:string;parent:string;commit:string|null;observed_head:string|null;reason:string}
export interface PullRequest {kind:'connector_native';number:number;url:string;head:string;base:string;state:string}
export interface ProjectRepository {
  readonly binding:GitBinding;
  /** One exact ref observation and bounded immutable file set, with a final moved-ref check. */
  readFiles?(ref:string,paths:string[]):Promise<{snapshot:Snapshot;files:{path:string;oid:string;content:string}[]}>;
  inspect(ref:string):Promise<Snapshot>;
  tree(revision:string,path?:string):Promise<TreeEntry[]>;
  file(revision:string,path:string):Promise<{oid:string;content:string}>;
  prepare(value:unknown):Promise<Proposal>;
  publish(value:unknown):Promise<Publication>;
  verify(result:Publication,proposal:Proposal):Promise<void>;
  pullRequest(number:number):Promise<PullRequest>;
  createPullRequest(head:string,base:string,title:string):Promise<PullRequest>;
}
