/** Private response JSON cap; LF is a separate one-byte frame delimiter.
 * This does not change native IPC/schema or either bridge's request limits. */
export const PRIVATE_RESPONSE_PAYLOAD_BYTES = 1_048_576;
export function privateResponseLine(value:unknown):string {
  const body=JSON.stringify(value);
  if(typeof body!=='string'||Buffer.byteLength(body)>PRIVATE_RESPONSE_PAYLOAD_BYTES)throw Error('response_limit');
  return body+'\n';
}

/** Each private pipe has a single reader and writer. The frame nonce is
 * independent of the operation and its diagnostic correlation. */
export interface PrivateFrame {remaining_ms?:number; frame_id?:string}
export function frameBudget(value:PrivateFrame,started:number) {
  if(value.remaining_ms===undefined&&value.frame_id===undefined)return undefined;
  if(typeof value.frame_id!=='string'||!/^[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}$/.test(value.frame_id)
    ||typeof value.remaining_ms!=='number'||!Number.isSafeInteger(value.remaining_ms)||value.remaining_ms<=0||value.remaining_ms>120000)
    throw Error('invalid_frame');
  const left=Math.floor(value.remaining_ms-(performance.now()-started));
  if(left<=0)throw Error('frame_expired');
  return left;
}

export async function servePrivatePipe(input:NodeJS.ReadableStream,output:NodeJS.WritableStream,limit:number,
  handle:(line:Buffer,started:number)=>Promise<{value:PrivateFrame;reply:unknown}>) {
  let chunks:Buffer[]=[],size=0,started=0;
  for await(const data of input){
    if(!Buffer.isBuffer(data))throw Error('invalid_frame');
    if(!size)started=performance.now();
    const end=data.indexOf(10);
    size+=end<0?data.length:end;
    if(size>limit||end>=0&&end!==data.length-1)throw Error('invalid_frame');
    chunks.push(end<0?data:data.subarray(0,end));
    if(end<0)continue;
    const {value,reply}=await handle(Buffer.concat(chunks,size),started);
    chunks=[];size=0;
    const line=privateResponseLine(reply);
    const remaining=frameBudget(value,started);
    const response=remaining===undefined?line:value.frame_id+' '+line;
    await new Promise<void>((resolve,reject)=>{
      const timer=setTimeout(()=>reject(Error('frame_expired')),remaining??120000);
      output.write(response,error=>{clearTimeout(timer);if(error)reject(error);else resolve();});
    });
  }
  if(size)throw Error('truncated_frame');
}
