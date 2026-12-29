/** Fixed one-shot entry; private stdin is provided by the installed facade. */
import {writeSync} from 'node:fs';
import {CancelCommitPending} from './native-ports.js';
import {localOperator} from './local-native.js';
import {parseReadJsonBytes} from './strict-json.js';
const chunks:Buffer[]=[];let length=0;let operationId:string|undefined;
try {
  for await(const chunk of process.stdin){length+=chunk.length;if(length>1048576)throw Error('request_limit');chunks.push(chunk);}
  const input=parseReadJsonBytes(Buffer.concat(chunks)) as any;
  const id=input.action==='run'?input.command?.request_id:input.operation_id;
  if(typeof id==='string'&&/^[A-Za-z0-9][A-Za-z0-9._-]{0,95}(?![\s\S])/.test(id))operationId=id;
  // Only a private progress indication to the waiting parent. Neither
  // lookup nor dispatch means that a cancellation has been acknowledged.
  const cancel=input.action==='cancel';
  // The packaged Linux client and Node both use CLOCK_MONOTONIC. Never
  // restart the processing window on spawn, after input, or after lookup.
  const now=()=>Number(process.hrtime.bigint()/1000000n);
  const until=cancel?Number(process.env.CLIMAX_CANCEL_BY_MS):0;
  const budget=cancel?until-now():30000;
  if(cancel&&(!Number.isSafeInteger(until)||budget<=0||budget>10000))
    throw Object.assign(Error('timeout'),{code:'timeout'});
  const signal=AbortSignal.timeout(budget);
  if(cancel) {
    // A stalled local write can outlast its socket. Bound this one client
    // and its locks even if the waiting parent has already exited.
    setTimeout(()=>process.exit(2),budget).unref();
    process.stdout.on('error',()=>process.exit(2));
  }
  const client=localOperator(input.configuration,{cancelStage(id,stage) {
    if(!cancel||id!==operationId||now()>=until)
      throw Object.assign(Error('timeout'),{code:'timeout'});
    try {writeSync(2,stage+' '+id+'\n');}
    catch {} // A departed reader cannot withdraw this one original stop.
  }});
  let result;
  if(input.action==='run')result=await client.run(input.profile,input.command,signal);
  else if(input.action==='files')result=await client.files(input.profile,input.file,signal);
  else if(input.action==='list')result=await client.list();
  else if(input.action==='profile')result=await client.profile(input.profile,signal);
  else if(input.action==='execution-generation')result=await client.executionGeneration(input.profile,signal);
  else result=await client.operation(input.action,input.operation_id,input.cursor??0,signal,input.delivery_ack);
  process.stdout.write(JSON.stringify({ok:result})+'\n');
}catch(error){const e=error as {code?:string;operation_id?:string;recovery?:string};
  const code=e.code==='cancel_processing'?'unavailable':e.code==='cancel_commit_pending' && !(error instanceof CancelCommitPending)?'unavailable':
    typeof e.code==='string'&&/^[a-z_]{1,80}(?![\s\S])/.test(e.code)?e.code:'unavailable';
  process.stdout.write(JSON.stringify({error:code,...(e.operation_id??operationId?{operation_id:e.operation_id??operationId}:{}),...(e.recovery?{recovery:e.recovery}:{})})+'\n');process.exitCode=2;
}
