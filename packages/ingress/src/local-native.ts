/** Ordinary operator client. Existing native Local login, grants and engine only.
 * No provider, application session, OS executor, transport retry or failover. */
import {randomUUID} from 'node:crypto';
import {setTimeout as delay} from 'node:timers/promises';
import {constants} from 'node:fs';
import {open, mkdir, lstat, realpath, readdir, link, unlink, rmdir} from 'node:fs/promises';
import {dirname, isAbsolute, join} from 'node:path';
import {canonical, equal, need, parse, sha} from './bytes.js';
import {NativeOnlineInterface, type NativeBrokerPort} from './native.js';
import {CancelCommitPending, UnixAuthorityPort, PackagedNativeBrokerPort, cancellationRead, protectedEndpointRejection, type AuthorityPort} from './native-ports.js';
import {commandRequest} from './command.js';
import {nativeDigest} from '../../carriers/src/native-v2.mjs';
import {nativeOwner, checkNativeResponse} from '../../carriers/src/native.mjs';

const ID=/^[A-Za-z0-9][A-Za-z0-9._-]{0,95}(?![\s\S])/;
const PROFILE=/^[A-Za-z0-9][A-Za-z0-9._:/+-]{0,127}(?![\s\S])/;
const DIGEST=/^[0-9a-f]{64}(?![\s\S])/;
const object=(v:unknown):Record<string,any>=>{need(v!==null&&typeof v==='object'&&!Array.isArray(v),'invalid_request');return v as Record<string,any>;};
function exact(v:unknown,fields:string[],code='receipt_invalid') {
  const r=object(v);need(Object.keys(r).sort().join()===fields.sort().join(),code);return r;
}
function unsigned(request:Record<string,any>) {
  const value=structuredClone(request);
  need(equal(object(value.retry).principal,object(value.target_identity).principal),'receipt_invalid');
  for(const k of ['principal','principal_generation','membership_revision','authority_generation'])delete value.target_identity[k];
  delete value.retry.principal;return value;
}
export interface LocalConfiguration {
  schema:'climax.operator-client/1'; operator_uid:number;
  authority:{socket:string;uid:number}; broker:{socket:string;uid:number}; attempts:string;
}
export interface Journal {
  reserve(id:string,input:unknown):Promise<boolean>;
  put(id:string,name:string,value:unknown):Promise<void>;
  read(id:string,name:string):Promise<any|null>;
  list():Promise<string[]>;
  compact?(id:string,reference:unknown):Promise<void>;
  retire?(id:string):Promise<void>;
  keep?(id:string,names:string[],terminal?:boolean):Promise<void>;
}
const submitRefusals=new Set(['capacity_refused','physical_owner_busy','local_execution_disabled']);
const names=new Set(['intent','request','dispatch','result','failure','cancel','reference']);
const journalIO={open,link,unlink};
/** Original request stages are immutable dispatch barriers. The result is only
 * an optional original-owner reference cache, published complete or absent.
 * Failed/foreign bytes are never replaced and never justify another submit. */
export class AttemptJournal implements Journal {
  constructor(private root:string, private uid=process.getuid!(),private io=journalIO) {need(isAbsolute(root)&&uid>0,'receipt_custody');}
  async #directory(path:string) {
    need(await realpath(path)===path,'receipt_custody');
    for(let p=path;;p=dirname(p)) {
      const st=await lstat(p);need(st.isDirectory()&&!st.isSymbolicLink()&&[0,this.uid].includes(st.uid)&&(st.mode&0o022)===0,'receipt_custody');
      if(p===path)need(st.uid===this.uid&&(st.mode&0o777)===0o700,'receipt_custody');
      if(dirname(p)===p)break;
    }
  }
  #path(id:string) {need(ID.test(id),'invalid_operation_id');return join(this.root,id);}
  async #sync(path:string) {const f=await this.io.open(path,constants.O_RDONLY|constants.O_DIRECTORY|constants.O_NOFOLLOW);try{await f.sync();}finally{await f.close();}}
  async reserve(id:string,input:unknown) {
    await this.#directory(this.root);const path=this.#path(id);
    try{await mkdir(path,{mode:0o700});}catch(e){if((e as NodeJS.ErrnoException).code!=='EEXIST')throw e;await this.#directory(path);return false;}
    await this.#sync(this.root);
    await this.put(id,'intent',{schema:'climax.local-attempt/1',operation_id:id,input});return true;
  }
  async #existing(id:string,name:string,value:unknown,path:string) {
    need(equal(await this.read(id,name),value),'receipt_conflict');
    const held=await this.io.open(join(path,name+'.json'),constants.O_RDONLY|constants.O_NOFOLLOW);
    try{await held.sync();}finally{await held.close();}await this.#sync(path);
  }
  async #publish(id:string,name:string,path:string,value:unknown,raw:Buffer) {
    const pending=join(path,'.'+name+'-'+randomUUID()+'.pending'),destination=join(path,name+'.json');
    const file=await this.io.open(pending,constants.O_WRONLY|constants.O_CREAT|constants.O_EXCL|constants.O_NOFOLLOW,0o600);
    const removePublisher=async()=>{
      const held=await file.stat({bigint:true}),named=await lstat(pending,{bigint:true});
      need(named.isFile()&&named.dev===held.dev&&named.ino===held.ino&&named.uid===BigInt(this.uid)
        &&(named.mode&0o777n)===0o600n,'receipt_custody');
      await this.io.unlink(pending);
    };
    try {
      // A partial write or failed fsync cannot expose the final cache name.
      await file.writeFile(raw);await file.sync();
      try{await this.io.link(pending,destination);}
      catch(error){
        if((error as NodeJS.ErrnoException).code!=='EEXIST')throw error;
        await removePublisher();await this.#existing(id,name,value,path);return;
      }
      // link is atomic and never replaces an existing final object. A crash
      // before unlink leaves two links and is deliberately rejected by read().
      // Exact native retry lookup remains usable if this optional cache fails.
      await removePublisher();await file.sync();await this.#sync(path);
    }finally{await file.close();}
  }
  async put(id:string,name:string,value:unknown) {
    need(names.has(name),'receipt_stage');const path=this.#path(id);await this.#directory(this.root);await this.#directory(path);
    const raw=canonical(value);
    if(name==='result'||name==='reference'){await this.#publish(id,name,path,value,raw);return;}
    let file;try{file=await this.io.open(join(path,name+'.json'),constants.O_WRONLY|constants.O_CREAT|constants.O_EXCL|constants.O_NOFOLLOW,0o600);}
    catch(error){if((error as NodeJS.ErrnoException).code!=='EEXIST')throw error;await this.#existing(id,name,value,path);return;}
    try{await file.writeFile(raw);await file.sync();}finally{await file.close();}
    await this.#sync(path);
  }
  async read(id:string,name:string) {
    need(names.has(name),'receipt_stage');const path=this.#path(id);await this.#directory(this.root);
    // Confirmed delivery and bounded cleanup remove the whole operation leaf.
    // Only an absent name is empty history; a dangling link or foreign object
    // must still pass the existing directory custody checks below.
    try{await lstat(path);}catch(error){if((error as NodeJS.ErrnoException).code==='ENOENT')return null;throw error;}
    await this.#directory(path);
    let file;try{file=await this.io.open(join(path,name+'.json'),constants.O_RDONLY|constants.O_NOFOLLOW|constants.O_NONBLOCK);}catch(e){if((e as NodeJS.ErrnoException).code==='ENOENT')return null;throw e;}
    try {const before=await file.stat({bigint:true});need(before.isFile()&&before.uid===BigInt(this.uid)&&before.nlink===1n&&(before.mode&0o777n)===0o600n&&before.size<=1048576n,'receipt_custody');
      // Bound the read itself, including a file concurrently growing after stat.
      const bytes=Buffer.alloc(Number(before.size)+1);let length=0;
      while(length<bytes.length){const r=await file.read(bytes,length,bytes.length-length,length);if(r.bytesRead===0)break;length+=r.bytesRead;}
      const after=await file.stat({bigint:true});need(BigInt(length)===before.size&&before.size===after.size&&before.mtimeNs===after.mtimeNs&&before.ctimeNs===after.ctimeNs,'receipt_changed');return parse(bytes.subarray(0,length));
    }finally{await file.close();}
  }
  async list(){await this.#directory(this.root);return (await readdir(this.root,{withFileTypes:true})).filter(x=>x.isDirectory()&&ID.test(x.name)).map(x=>x.name).sort();}
  async keep(id:string,retained:string[],terminal=false) {
    const path=this.#path(id);await this.#directory(this.root);await this.#directory(path);
    const remove:string[]=[];
    let created=Infinity;
    for(const entry of await readdir(path)) {
      // A concurrent cancellation has independent durable intent. Neither
      // reference compaction nor dispatch publication resolves that intent.
      if(entry==='cancel.json'&&!terminal)continue;
      if(![...names].some(name=>entry===name+'.json')&&!/^\.(?:result|reference)-[a-f0-9-]{36}\.pending$/.test(entry))continue;
      const file=join(path,entry),info=await lstat(file);
      need(info.isFile()&&info.uid===this.uid&&(info.mode&0o777)===0o600,'receipt_custody');
      created=Math.min(created,info.mtimeMs,info.ctimeMs);
      if(!retained.some(name=>entry===name+'.json'))remove.push(file);
    }
    // Complete the durable recovery reference, including its original age,
    // before removing the stages it supersedes. Lookups cannot renew it.
    if(Number.isFinite(created)) {
      for(const name of retained) {
        const kept=await this.io.open(join(path,name+'.json'),constants.O_RDONLY|constants.O_NOFOLLOW|constants.O_NONBLOCK);
        try {
          const info=await kept.stat();
          need(info.isFile()&&info.uid===this.uid&&info.nlink===1&&(info.mode&0o777)===0o600,'receipt_custody');
          await kept.utimes(info.atimeMs/1000,created/1000);await kept.sync();
        }finally{await kept.close();}
      }
    }
    for(const file of remove)await this.io.unlink(file);
    await this.#sync(path);
    if(!retained.length) {
      try{await rmdir(path);}catch(error){if((error as NodeJS.ErrnoException).code!=='ENOTEMPTY')throw error;}
      await this.#sync(this.root);
    }
  }
  async compact(id:string,reference:unknown) {await this.put(id,'reference',reference);await this.keep(id,['reference']);}
  async retire(id:string) {await this.keep(id,[],true);}
}
export interface LocalDependencies {
  cancelStage?:(id:string,stage:'lookup'|'dispatch')=>void;
  authority?:AuthorityPort;broker?:NativeBrokerPort;transport?:AuthorityPort;journal?:Journal;clock?:()=>number}
export function localOperator(config:LocalConfiguration,dependencies:LocalDependencies={}) {
  config=structuredClone(config);
  need(Object.keys(config).sort().join()===['schema','operator_uid','authority','broker','attempts'].sort().join()&&config.schema==='climax.operator-client/1','configuration');
  need(Number.isSafeInteger(config.operator_uid)&&config.operator_uid>0&&config.operator_uid===process.getuid!()&&process.geteuid!()===config.operator_uid,'operator_identity');
  for(const p of [config.authority,config.broker])need(Object.keys(p).sort().join()==='socket,uid'&&p.uid===config.operator_uid&&isAbsolute(p.socket),'configuration');
  need(config.authority.socket!==config.broker.socket,'configuration');
  const authority=dependencies.authority??new UnixAuthorityPort(config.authority.socket,config.authority.uid);
  const transport=dependencies.transport??new UnixAuthorityPort(config.broker.socket,config.broker.uid);
  const broker=dependencies.broker??new PackagedNativeBrokerPort(transport);
  const clock=dependencies.clock??Date.now,native=new NativeOnlineInterface(broker,clock),journal=dependencies.journal??new AttemptJournal(config.attempts);
  async function call(body:unknown,signal:AbortSignal) {
    const result=object(await authority.exchange({schema:'climax.control-service/1',session:null,body},signal));
    if(typeof result.error==='string')throw Object.assign(Error(result.error),{code:result.error,nativeRejection:true});
    need(Object.keys(result).length===1&&Object.hasOwn(result,'ok'),'invalid_response');return object(result.ok);
  }
  const port={command:call};
  async function profile(name:string,signal:AbortSignal) {
    need(typeof name==='string'&&PROFILE.test(name),'invalid_profile');const current=await call({command:'inspect',view:'configuration',principal:null,after:null},signal);
    const p=current.configuration?.desired?.profiles?.[name];need(p,'config_profile');return {profile:object(p),revision:current.revision,profile_sha256:sha(canonical(p))};
  }
  async function refresh(p:Record<string,any>,signal:AbortSignal) {
    const result=object(await transport.exchange({schema:'climax.packaged-host-binding/1',target:{host_ref:p.target.host_ref,host_generation:p.target.host_generation},workspace:null},signal));
    need(result.error===null&&equal(object(result.result).target,p.target),'unready');
  }
  async function inventory(name:string,signal:AbortSignal) {
    const selected=await profile(name,signal),p=selected.profile;
    await refresh(p,signal);
    const observed=object(await native.inventory({schema:'climax.host-action-request/1',request_id:randomUUID(),action:'inventory.read',target:p.target,
      resource:{kind:'host',host_ref:p.target.host_ref,host_generation:p.target.host_generation,include_descendants:false},change:null},port,signal));
    return {selected,observed};
  }
  async function intent(id:string) {
    need(typeof id==='string'&&ID.test(id),'invalid_operation_id');
    const value=await journal.read(id,'intent');
    if(value===null)return null;
    const saved=exact(value,['schema','operation_id','input']);
    need(saved.schema==='climax.local-attempt/1'&&saved.operation_id===id,'receipt_invalid');
    const input=exact(saved.input,['profile','command']);
    need(typeof input.profile==='string'&&PROFILE.test(input.profile)&&object(input.command).request_id===id,'receipt_invalid');return saved;
  }
  async function dispatch(id:string,original:Record<string,any>|null) {
    const saved=await journal.read(id,'dispatch');if(saved===null)return null;
    const compact=saved.schema==='climax.local-dispatch/2';
    const d=exact(saved,['schema','operation_id','broker','retry','request_hex',...(compact?['input_sha256']:[])]);
    need((compact||d.schema==='climax.local-dispatch/1')&&d.operation_id===id,'receipt_invalid');
    need(equal(d.broker,config.broker),'original_route_unavailable');
    need(typeof d.request_hex==='string'&&d.request_hex.length<=524288&&/^(?:[0-9a-f]{2})+(?![\s\S])/.test(d.request_hex),'receipt_invalid');
    const q=object(parse(Buffer.from(d.request_hex,'hex')));
    need(equal(q.retry,d.retry)&&q.retry.key===id&&q.schema===q.retry.request_contract,'receipt_invalid');
    if(compact) {
      need(typeof d.input_sha256==='string'&&DIGEST.test(d.input_sha256)
        &&(original===null||d.input_sha256===sha(canonical(original.input))),'receipt_invalid');
      return d;
    }
    if(original===null)return null;
    const r=exact(await journal.read(id,'request'),['schema','operation_id','profile','profile_sha256','request']);
    need(r.schema==='climax.local-request/1'&&r.operation_id===id&&r.profile===original.input.profile
      &&typeof r.profile_sha256==='string'&&DIGEST.test(r.profile_sha256)&&equal(unsigned(q),r.request),'receipt_invalid');
    return d;
  }
  const receiptWarnings=new Map<string,string>();
  const warning=(id:string)=>receiptWarnings.has(id)?{receipt_warning:receiptWarnings.get(id)}:{};
  async function reference(id:string) {
    const saved=await journal.read(id,'reference');if(saved===null)return null;
    const row=exact(saved,['schema','operation_id','broker','input_sha256','retry','request_sha256']);
    need(row.schema==='climax.local-reference/1'&&row.operation_id===id
      &&typeof row.input_sha256==='string'&&DIGEST.test(row.input_sha256)
      &&typeof row.request_sha256==='string'&&DIGEST.test(row.request_sha256)
      &&object(row.retry).key===id,'receipt_invalid');
    need(equal(row.broker,config.broker),'original_route_unavailable');
    return row;
  }
  async function compact(id:string,inputSha:string,sent:Record<string,any>,owner:unknown,signal:AbortSignal) {
    if(!journal.compact)return;
    try{
      const saved={schema:'climax.local-reference/1',operation_id:id,broker:config.broker,input_sha256:inputSha,
        retry:sent.retry,request_sha256:sha(Buffer.from(sent.request_hex,'hex'))};
      need(equal(await referenceOwner(saved,signal),owner),'receipt_invalid');
      await journal.compact(id,saved);
    }
    catch{receiptWarnings.set(id,'local_result_not_persisted');}
  }
  async function referenceOwner(reference:Record<string,any>,signal:AbortSignal,forCancel=false) {
    const frame={schema:'climax.packaged-retry-reference/1',retry:reference.retry,request_sha256:reference.request_sha256};
    if(forCancel)dependencies.cancelStage?.(reference.operation_id,'lookup');
    const reply=exact(await (forCancel?cancellationRead(transport,frame,signal):transport.exchange(frame,signal)),
      ['error','result'],'invalid_response');
    if(reply.error==='history_unavailable')return {unresolved:true,reason:'history_unavailable',operation_id:reference.operation_id};
    need(reply.error===null,'retry_unverifiable');
    const result=exact(reply.result,['result','owner','disposition','runnable'],'invalid_response');
    need(result.result==='existing'&&result.disposition==='reference_original_owner'&&result.runnable===false,'invalid_response');
    nativeOwner(result.owner);return result.owner;
  }
  async function originalLookup(retry:unknown,requestHex:string,signal:AbortSignal,forCancel=false) {
    const frame={schema:'climax.packaged-retry-lookup/1',retry,request_hex:requestHex};
    const reply=exact(await (forCancel?cancellationRead(transport,frame,signal):transport.exchange(frame,signal)),
      ['error','result'],'invalid_response');
    if(reply.error!==null) {
      need(typeof reply.error==='string'&&/^[a-z_]{1,80}(?![\s\S])/.test(reply.error),'invalid_response');
      need(reply.error!=='cancel_commit_pending','invalid_response');
      throw Object.assign(Error(reply.error),{code:reply.error});
    }
    const lookup=object(reply.result);need(lookup.runnable===false,'invalid_response');return lookup;
  }
  async function findOwner(id:string,signal:AbortSignal,forCancel=false) {
    try {
      return await lookupOwner(id,signal,forCancel);
    } catch(error) {
      // The original lookup failed before a control could be issued. Keep
      // the retry identity, never promote a cached hint to a verified owner.
      if(error instanceof Error && 'code' in error && error.code==='unavailable')
        throw Object.assign(error,{operation_id:id,recovery:'query_original_retry'});
      throw error;
    }
  }
  async function lookupOwner(id:string,signal:AbortSignal,forCancel:boolean) {
    // Never recover around malformed original bytes or a changed route. The
    // result cache is a hint. Exact native lookup binds every returned owner.
    receiptWarnings.delete(id);
    // The normal writer may be between link and unlink or stamping the
    // reference when cancellation arrives. Retry only that private local
    // read, never a native exchange. Every attempt requires full custody.
    async function readReference() {
      for(let i=0;;i++) {
        try{return await reference(id);}
        catch(error){
          if(!forCancel||i>=4||!['receipt_custody','receipt_changed'].includes((error as {code:string}).code))throw error;
          await delay(5*(i+1),undefined,{signal});
        }
      }
    }
    if(journal.compact) {
      const row=await readReference();
      if(row)return referenceOwner(row,signal,forCancel);
    }
    let original,sent;
    try {
      original=await intent(id);
      sent=await dispatch(id,original);
    }catch(error) {
      // A reader may have opened a retired inode just before unlink. A
      // damaged or still-named dispatch cannot be bypassed by this path.
      if(forCancel&&journal.compact&&['receipt_custody','receipt_changed','ENOENT'].includes((error as {code:string}).code)){
        const row=await readReference();
        if(row&&await journal.read(id,'dispatch')===null)return referenceOwner(row,signal,true);
      }
      throw error;
    }
    if(!sent&&forCancel&&journal.compact) {
      // The old dispatch may already be gone while the result remains.
      const row=await readReference();
      if(row)return referenceOwner(row,signal,true);
    }
    let cachedOwner:Record<string,unknown>|null=null;
    try {
      const acknowledged=await journal.read(id,'result');
      if(acknowledged){
        const result=exact(acknowledged,['schema','operation_id','owner','source','authoritative']);
        need(sent&&result.schema==='climax.local-operation/1'&&result.operation_id===id&&result.authoritative===false
          &&['submit_acknowledgement','original_retry_lookup','native_recovery_reference'].includes(result.source),'receipt_invalid');
        const owner=nativeOwner(result.owner),target=object(parse(Buffer.from(sent.request_hex,'hex'))).target_identity.broker;
        need(owner.broker_ref===target.ref&&owner.broker_generation===target.generation,'receipt_invalid');
        cachedOwner=result.owner;
      }
    }catch(error){
      if(!sent)throw error;
      receiptWarnings.set(id,'local_result_untrusted_preserved');
    }
    if(!sent) {
      const failure=await journal.read(id,'failure');
      const notDispatched=original!==null||(failure?.operation_id===id&&failure?.dispatch_recorded===false);
      return {unresolved:true,reason:notDispatched?'not_dispatched':'history_unavailable',operation_id:id};
    }
    const inputSha=sent.schema==='climax.local-dispatch/2'?sent.input_sha256:sha(canonical(original!.input));
    if(forCancel)dependencies.cancelStage?.(id,'lookup');
    const lookup=await originalLookup(sent.retry,sent.request_hex,signal,forCancel);
    if(lookup.result==='vacant') {
      if(cachedOwner)receiptWarnings.set(id,'local_result_untrusted_preserved');
      exact(lookup,['result','required_reservations','runnable'],'invalid_response');
      need(Array.isArray(lookup.required_reservations)&&lookup.required_reservations.length>0&&lookup.required_reservations.every((v:unknown)=>typeof v==='string'&&DIGEST.test(v)),'invalid_response');
      // The local failure can explain an earlier reply. Only the native lookup
      // establishes current vacancy; the hint never supplies an owner or outcome.
      let submission_error:string|undefined;
      try {
        const failure=await journal.read(id,'failure');
        if(failure!==null&&submitRefusals.has(failure.error)
          &&equal(failure,{schema:'climax.local-failure/1',operation_id:id,
            error:failure.error,dispatch_recorded:true}))submission_error=failure.error;
      }catch { /* A damaged optional hint must not hide a valid native lookup. */ }
      return {unresolved:true,reason:'no_reservation_observed',operation_id:id,...(submission_error?{submission_error}:{})};
    }
    exact(lookup,['result','owner','disposition','runnable'],'invalid_response');
    need(lookup.result==='existing'&&['route_foreign_owner','reference_original_owner'].includes(lookup.disposition),'invalid_response');nativeOwner(lookup.owner);
    // Cancellation may run concurrently with the normal writer. Only the
    // latter compacts the dispatch or publishes recovery cache entries.
    if(forCancel) {
      if(cachedOwner&&!equal(cachedOwner,lookup.owner))receiptWarnings.set(id,'local_result_untrusted_preserved');
      if(!cachedOwner&&!receiptWarnings.has(id))receiptWarnings.set(id,'local_result_not_persisted');
      return lookup.owner;
    }
    if(cachedOwner&&equal(cachedOwner,lookup.owner)) {
      await compact(id,inputSha,sent,lookup.owner,signal);return lookup.owner;
    }
    if(cachedOwner)receiptWarnings.set(id,'local_result_untrusted_preserved');
    try{await journal.put(id,'result',{schema:'climax.local-operation/1',operation_id:id,owner:lookup.owner,source:'original_retry_lookup',authoritative:false});}
    catch{if(!receiptWarnings.has(id))receiptWarnings.set(id,'local_result_not_persisted');}
    // Current history/authority checks still guard every control. A failed
    // reference-cache write cannot turn this read-only lookup into a submit.
    await compact(id,inputSha,sent,lookup.owner,signal);
    return lookup.owner;
  }
  return {
    profile,
    async files(name:string,input:unknown,signal:AbortSignal){
      const frozen=structuredClone(input);
      const {profile:p}=await profile(name,signal);
      await refresh(p,signal);
      return native.files(p,frozen,port,signal);
    },
    async executionGeneration(name:string,signal:AbortSignal) {
      const {observed}=await inventory(name,signal);
      need(typeof observed.execution_generation==='string'&&DIGEST.test(observed.execution_generation),'unavailable');
      return {execution_generation:observed.execution_generation};
    },
    async list(){
      const operations=[];
      for(const id of await journal.list()){
        // Access approvals share private storage, but are not executions.
        if((journal.compact&&(await reference(id)!==null||await journal.read(id,'dispatch')!==null
          ||await journal.read(id,'failure')!==null))||await intent(id)!==null)operations.push(id);
      }
      return {operations};
    },
    async run(name:string,input:Record<string,any>,signal:AbortSignal) {
      const id=input.request_id;need(typeof id==='string'&&ID.test(id),'invalid_operation_id');
      const intended={profile:name,command:input};
      const inputSha=sha(canonical(intended));
      if(!await journal.reserve(id,intended)) {
        if(journal.compact) {
          const row=await reference(id);
          const sent=row===null?await dispatch(id,await intent(id)):null;
          if(row!==null||sent?.schema==='climax.local-dispatch/2')
            need((row??sent)!.input_sha256===inputSha,'request_conflict');
        }
        const original=await intent(id);
        if(original!==null)need(equal(original.input,intended),'request_conflict');
        const owner=await findOwner(id,signal);return {operation_id:id,repeated:true,submitted:false,owner,...warning(id)};
      }
      let dispatchSaved=false;
      try {
        const {selected,observed}=await inventory(name,signal);
        if(typeof observed.execution_generation==='string'){
          need(id.startsWith('g-'+observed.execution_generation+'.'),'history_unavailable');
        }
        const request=await commandRequest(selected.profile,input,String(observed.host_revision),clock(),observed.executables);
        await journal.put(id,'request',{schema:'climax.local-request/1',operation_id:id,profile:name,profile_sha256:selected.profile_sha256,request});
        const audited={command:async(body:unknown,s:AbortSignal)=>{
          const signed=await call(body,s);
          if(object(body).command==='authorize_execution') {
            const exact=object(signed.request);need(exact.retry.key===id&&equal(unsigned(exact),request),'binding_mismatch');
            const requestHex=canonical(exact).toString('hex');
            if(journal.compact&&typeof observed.execution_generation==='string') {
              const check=await originalLookup(exact.retry,requestHex,s);
              need(check.result==='vacant','history_unavailable');
            }
            await journal.put(id,'dispatch',{schema:journal.keep?'climax.local-dispatch/2':'climax.local-dispatch/1',
              operation_id:id,broker:config.broker,retry:exact.retry,request_hex:requestHex,
              ...(journal.keep?{input_sha256:inputSha}:{})});dispatchSaved=true;
            if(journal.keep) {
              try{await journal.keep(id,['dispatch']);}catch{receiptWarnings.set(id,'local_result_not_persisted');}
            }
          }
          return signed;
        }};
        const result=object(await native.submit({request_id:id,request},audited,signal));
        checkNativeResponse(result,{action:'submit',request:{request_id:id,request}});
        await journal.put(id,'result',{schema:'climax.local-operation/1',operation_id:id,owner:result.owner,source:'submit_acknowledgement',authoritative:false});
        if(journal.compact) {
          const sent=await dispatch(id,await intent(id));
          if(sent)await compact(id,inputSha,sent,result.owner,signal);
        }
        return {operation_id:id,acknowledgement:result,effective_limits:request.bounds.limits,
          deadline_ms:request.bounds.lifetime.deadline_ms};
      }catch(error){
        const e=error as {code?:string;nativeCode?:string;recovery?:any;endpointRejection?:unknown;submitHop?:string;diagnosticFailureKind?:string;diagnosticEligible?:boolean};
        if(dispatchSaved&&e.recovery?.owner){
          try {
            const owner=nativeOwner(e.recovery.owner),saved=await intent(id);
            const sent=await dispatch(id,saved);
            need(sent,'receipt_invalid');
            const original=object(parse(Buffer.from(sent.request_hex,'hex')));
            need(owner.broker_ref===original.target_identity.broker.ref&&owner.broker_generation===original.target_identity.broker.generation,'binding_mismatch');
            await journal.put(id,'result',{schema:'climax.local-operation/1',operation_id:id,owner:e.recovery.owner,
              source:'native_recovery_reference',authoritative:false});
          } catch { /* An unavailable reference cannot justify another submit. */ }
        }
        // Even a failed receipt write after dispatch is outcome-unknown. Never
        // turn a lost reply into another submit, even with a caller repetition.
        let code=dispatchSaved?'outcome_unknown':e.nativeCode??e.code??'unavailable';
        // Distinguish the broker's occupied physical slot from storage pressure.
        // Neither a generic busy signal nor a vacant lookup alone proves refusal.
        const refusal=e.nativeCode;
        if(dispatchSaved&&e.submitHop==='broker_submit'&&typeof refusal==='string'&&submitRefusals.has(refusal)
          &&e.diagnosticFailureKind==='native_rejection'&&e.diagnosticEligible===true&&!e.recovery) {
          try {
            const lookup=await findOwner(id,signal);
            if(lookup.unresolved&&lookup.reason==='no_reservation_observed'&&!receiptWarnings.has(id))code=refusal;
          }catch { /* A lost or inconclusive lookup leaves the outcome unknown. */ }
        }
        // Protected finite metadata only; uncertainty and original-owner recovery remain unchanged.
        const endpointRejection=dispatchSaved?protectedEndpointRejection(e.endpointRejection):undefined;
        try{await journal.put(id,'failure',{schema:'climax.local-failure/1',operation_id:id,error:code,dispatch_recorded:dispatchSaved,
          ...(endpointRejection?{endpoint_rejection:endpointRejection}:{})});
          if(!dispatchSaved&&journal.keep)await journal.keep(id,['failure']);
        }catch{}
        throw Object.assign(Error(code),{code,operation_id:id,recovery:'query_original_retry'});
      }
    },
    async operation(action:string,id:string,cursor:number,signal:AbortSignal,deliveryAck?:string) {
      need(['status','collect','cancel'].includes(action)&&Number.isSafeInteger(cursor)&&cursor>=0&&(action==='collect'||cursor===0),'invalid_request');
      need(deliveryAck===undefined||(action==='collect'&&/^[0-9a-f]{64}$/.test(deliveryAck)),'invalid_request');
      const owner=await findOwner(id,signal,action==='cancel');if(owner.unresolved)return {...owner,...warning(id)};
      const request={schema:'climax.ingress-control/2',action,owner,request_id:action==='cancel'?'cancel-'+id:randomUUID(),cursor,auth_evidence_ref:'native-local-operator',
        ...(deliveryAck===undefined?{}:{delivery_ack:deliveryAck})};
      if(action==='cancel')await journal.put(id,'cancel',{schema:'climax.local-cancel/1',operation_id:id,request});
      let dispatched=false;
      try {
        const result=object(await native.control(request,port,signal,()=>{
          dispatched=true;
          dependencies.cancelStage?.(id,'dispatch');
        }));
        checkNativeResponse(result,{action,request});
        if(journal.keep&&deliveryAck===undefined&&(result.terminal===true||result.settlement?.terminal===true)){
          try{
            // A compact, authenticated original supersedes its cancel intent
            // only after observing a terminal result for that same owner.
            if(await reference(id)!==null&&await journal.read(id,'cancel')!==null)
              await journal.keep(id,['reference'],true);
          }catch{receiptWarnings.set(id,'local_result_not_retired');}
        }
        if(deliveryAck!==undefined) {
          // A successful transport or an ordinary page cannot retire an
          // original. Native confirm_delivery binds this separate final read.
          const {settlement,receipt,output}=result;
          need(settlement?.terminal===true&&settlement.outcome==='success'
            &&receipt?.facts?.output==='proven'&&equal(receipt.owner,owner)&&equal(settlement.owner,owner)
            &&typeof receipt.attempt_id==='string'&&receipt.attempt_id===settlement.attempt_id
            &&settlement.receipt_digest===nativeDigest('receipt',receipt)&&sha(canonical(receipt))===deliveryAck
            &&output?.eof===true&&output.next_cursor===cursor,'delivery_unconfirmed');
          if(journal.retire)try{await journal.retire(id);}catch{receiptWarnings.set(id,'local_result_not_retired');}
        }
        return {operation_id:id,...result,...warning(id)};
      }catch(error){
        const e=error as {code?:string;nativeCode?:string};
        const pending=action==='cancel' && dispatched && error instanceof CancelCommitPending;
        if(pending)throw Object.assign(error,{code:'cancel_commit_pending',operation_id:id,recovery:'query_original_owner'});
        const reason=e.nativeCode??e.code??'unavailable';
        const code=dispatched?'outcome_unknown':reason==='cancel_commit_pending'?'unavailable':reason;
        throw Object.assign(Error(code),{code,operation_id:id,recovery:'query_original_owner'});
      }
    },
  };
}
