import {sameOwner} from '../../carriers/src/native.mjs';
import {sameTarget} from '../../carriers/src/core.mjs';
const el=id=>document.getElementById(id);
const host=t=>JSON.stringify([t.project_id,t.host_ref,t.host_generation]);
const label=t=>t.project_id+' / '+t.host_ref+' @ '+t.host_generation;
const identity=o=>o&&[o.runtime,o.broker_ref,o.broker_generation,o.store_uuid,o.store_generation,o.operation_id];
const operationKey=b=>JSON.stringify([host(b.target),b.route,b.reference,identity(b.owner)]);
const headers={'Content-Type':'application/json'};
let session,bookmarks=[],watching,walk,version=0,sending=false;

async function call(path,body){
  const response=await fetch(path,{method:body?'POST':'GET',credentials:'same-origin',redirect:'error',
    headers:body?headers:{},body:body?JSON.stringify(body):undefined});
  const data=await response.json();if(!response.ok||data.error)throw Error(data.error||'Connection failed');return data;
}

function show(value){el('result').textContent=JSON.stringify(value,null,2);}
function stop(){
  watching?.abort();watching=null;walk=null;version++;
  el('result').textContent='';
}
function choices(id,items,key,describe,prior){
  const menu=el(id);
  menu.replaceChildren(...items.map(item=>{
    const option=document.createElement('option');
    option.value=key(item);option.textContent=describe(item);return option;
  }));
  // Preserve the selected identity only. A vanished option must not fall
  // through to the element now occupying its former array index.
  if(prior!==undefined)menu.value=items.some(item=>key(item)===prior)?prior:'';
}
function selected(){return session?.targets.find(t=>host(t)===el('hosts').value);}
function enabled(){
  const t=selected();
  el('send').disabled=sending||!t||!session.native.some(r=>sameTarget(r.target,t));
}
function list(prior){
  choices('operations',bookmarks,operationKey,
    b=>label(b.target)+' / '+(b.owner?identity(b.owner).join(' · '):b.command_id+' (check status)'),prior);
}
async function refresh(reference){
  const before=session&&el('hosts').value,prior=session&&el('operations').value;
  stop();const epoch=version;
  const data=await call('/api/session');
  const rows=[...data.bookmarks];let after=data.next;
  while(after){
    const page=await call('/api/bookmarks',{after});
    if(page.next&&page.next<=after)throw Error('Invalid bookmark page');
    rows.push(...page.bookmarks);after=page.next;
  }
  if(epoch!==version)return;
  session=data;bookmarks=rows;
  choices('hosts',session.targets,host,label,before);
  const added=reference&&rows.find(b=>b.reference===reference);
  list(added?operationKey(added):prior);
  enabled();
  el('status').textContent='Connected — '+session.tool+(el('send').disabled?' · No recoverable submit route selected':'');
}

async function readBatch(body,signal,receive){
  const response=await fetch('/api/watch',{method:'POST',credentials:'same-origin',redirect:'error',headers,body:JSON.stringify(body),signal});
  if(!response.ok)throw Error((await response.json()).error||'Collection unavailable');
  const reader=response.body.pipeThrough(new TextDecoderStream()).getReader();let pending='';
  try{
    for(;;){
      const {done,value}=await reader.read();if(done)break;
      pending+=value;let end;
      while((end=pending.indexOf('\n'))>=0){
        const item=JSON.parse(pending.slice(0,end));pending=pending.slice(end+1);
        if(item.error)throw Error(item.error);
        signal.throwIfAborted();receive(item.response);
      }
    }
    if(pending)throw Error('Incomplete stream');
  }finally{await reader.cancel().catch(()=>{});}
}

// Only the selected walk lives in memory. A page boundary may split a UTF-8
// sequence. Preserve authoritative bytes even for invalid sequences.
export function outputWalk(bookmark){
  const streams={stdout:new TextDecoder(),stderr:new TextDecoder()};
  const hex={stdout:'',stderr:''},text={stdout:'',stderr:''};
  let cursor=0,receipt=null,attempt=bookmark.attempt_id,plan=null,done=false,last;
  return {get cursor(){return cursor;},get done(){return done;},hex,text,
    append(response){
      const i=response.inspection,o=i?.output;
      if(!i||!sameOwner(i.owner,bookmark.owner)||attempt&&attempt!==i.attempt_id
        ||plan&&plan!==i.plan_digest||receipt&&receipt!==i.settlement?.receipt_digest)
        throw Error('Changed operation');
      if(!o)throw Error('Output unavailable');
      const page=[o.cursor,o.next_cursor,o.stdout_hex,o.stderr_hex,o.eof].join('/');
      if(last===page)return;
      const data=o.stdout_hex.length+o.stderr_hex.length;
      if(done||o.cursor!==cursor||o.next_cursor!==cursor+Number(data>0)||!data&&!o.eof)
        throw Error('Invalid output cursor');
      for(const name of Object.keys(streams)){
        const part=o[name+'_hex'];
        if(!/^(?:[0-9a-f]{2})*$/.test(part)||hex[name].length+part.length>16777216)throw Error('Invalid output bytes');
      }
      for(const [name,decoder] of Object.entries(streams)){
        const part=o[name+'_hex'];
        hex[name]+=part;
        text[name]+=decoder.decode(Uint8Array.from(part.match(/../g)??[],x=>parseInt(x,16)),{stream:!o.eof});
      }
      attempt=i.attempt_id;plan=i.plan_digest;receipt=i.settlement?.receipt_digest??null;
      cursor=o.next_cursor;done=o.eof;last=page;
    }};
}

async function operation(action){
  const b=bookmarks.find(item=>operationKey(item)===el('operations').value);
  if(!b)throw Error('Select an operation');
  if(!b.owner&&action!=='status')throw Error('Check status to resolve the original owner first');
  const request=b.reference?{action,route:b.route,reference:b.reference,owner:b.owner,cursor:0}
    :{schema:'climax.host-control-request/1',action:action==='retire'?'status':action,request_id:crypto.randomUUID(),target:null,request_hex:null,
      owner:b.owner,attempt_id:action==='collect'?b.attempt_id:null,cursor:0};
  const body={target:b.target,request};
  if(action!=='collect'){
    stop();const epoch=version;
    const result=await call(action==='retire'?'/api/retire':'/api/dispatch',body);
    if(epoch!==version)return;
    if(action==='retire')return refresh();
    if(action==='status'){
      const {owner,attempt_id}=result.response.inspection;
      if(b.owner&&!sameOwner(b.owner,owner))throw Error('Changed operation');
      b.owner=owner;b.attempt_id=attempt_id;list(operationKey(b));
    }
    show(result);return;
  }
  if(!walk||walk.done)walk=outputWalk(b);
  const controller=new AbortController();watching=controller;
  try{
    while(!walk.done){
      request.cursor=walk.cursor;
      await readBatch(body,controller.signal,response=>{
        walk.append(response);
        show({output:walk.text,exact_hex:walk.hex,next_cursor:walk.cursor,eof:walk.done,observation:response});
      });
      controller.signal.throwIfAborted();
      if(!walk.done&&walk.cursor===request.cursor)throw Error('No progress. Collect again to resume.');
    }
  }finally{if(watching===controller)watching=null;}
}

function bind(id,fn){
  el(id).addEventListener('click',async()=>{
    if(id==='send')sending=true;
    el(id).disabled=true;
    try{await fn();}
    catch(e){
      if(e.name!=='AbortError')el('status').textContent=e.message+' — refresh and check the original. A failed send is never retried automatically.';
    }finally{if(id==='send')sending=false;el(id).disabled=false;enabled();}
  });
}
if(typeof document!=='undefined'){
  el('send').disabled=true;
  el('hosts').addEventListener('change',enabled);
  el('operations').addEventListener('change',stop);
  bind('send',async()=>{
    const target=selected(),route=session.native.find(r=>sameTarget(r.target,target))?.id;
    if(!route)throw Error('This host has no recoverable submission route');
    const reference=crypto.randomUUID(),command=JSON.parse(el('request').value);
    stop();show({reference});
    let result;
    try{result=await call('/api/dispatch',{target,request:{action:'submit',reference,route,command}});}
    finally{
      await refresh(reference).catch(()=>{el('status').textContent='Refresh unavailable. Keep the original reference.';});
      show(result??{reference});
    }
  });
  bind('reconnect',()=>refresh());bind('status-op',()=>operation('status'));bind('output',()=>operation('collect'));
  bind('cancel',()=>operation('cancel'));bind('retire',()=>operation('retire'));
  refresh().catch(e=>{el('status').textContent=e.message;});
}
