import {CarrierError, requireCarrier} from './core.mjs';

/** Transport only: a fixed adapter-owned endpoint and fresh adapter-owned auth.
 * No retries or redirects, and no credential/configuration in the shared model. */
export function directHttpCarrier(carrier, endpoint, authenticate, fetcher = globalThis.fetch) {
  let url;
  try { url = new URL(endpoint); } catch { throw new CarrierError('invalid_configuration'); }
  requireCarrier(!url.username && !url.password && !url.hash && !url.search
    && url.pathname === '/api/direct/carrier'
    && (url.protocol === 'https:' || (url.protocol === 'http:' && ['127.0.0.1','[::1]','localhost'].includes(url.hostname))), 'invalid_configuration');
  requireCarrier(typeof authenticate === 'function' && typeof fetcher === 'function', 'invalid_configuration');
  return Object.freeze({async exchange(request, target, signal) {
    let auth;
    try { auth = await authenticate(signal); }
    catch { throw new CarrierError('unauthenticated'); }
    if (signal.aborted) throw new CarrierError('not_sent');
    const headers = new Headers(auth?.headers);
    headers.set('Content-Type', 'application/json');
    const response = await fetcher(url.href, {method:'POST', redirect:'error', cache:'no-store',
      credentials:auth?.credentials ?? 'omit', headers, signal, body:JSON.stringify({carrier, target, request})});
    requireCarrier(response.body, 'delivery_unconfirmed');
    const reader = response.body.getReader(), chunks = []; let size = 0;
    try {
      for (;;) {
        const {done, value} = await reader.read(); if (done) break;
        size += value.byteLength;
        requireCarrier(size <= 1048576, 'delivery_unconfirmed'); chunks.push(value);
      }
    } finally { await reader.cancel().catch(() => {}); reader.releaseLock(); }
    const bytes = new Uint8Array(size); let offset = 0;
    for (const chunk of chunks) { bytes.set(chunk, offset); offset += chunk.length; }
    const value = JSON.parse(new TextDecoder('utf-8', {fatal:true}).decode(bytes));
    if (!response.ok) {
      const code = response.status === 401 && value?.error === 'unauthenticated' ? 'unauthenticated'
        : response.status === 403 && value?.error === 'denied' ? 'denied' : 'delivery_unconfirmed';
      throw new CarrierError(code);
    }
    return value;
  }});
}

/** JSON syntax plus duplicate-key rejection before response binding. The scan
 * skips complete quoted strings, so escaped keys and braces in output bytes do
 * not acquire a different interpretation from the parsed object. */
function namedResponse(text) {
  let value;
  try {value=JSON.parse(text);} catch {throw new CarrierError('invalid_response');}
  const stack=[];
  for(let i=0;i<text.length;i++) {
    const c=text[i];
    if(c==='{'||c==='['){stack.push(c==='{'?new Set():null);requireCarrier(stack.length<=64,'invalid_response');}
    else if(c==='}'||c===']')stack.pop();
    else if(c==='"') {
      const start=i;let escaped=false;
      while(++i<text.length){if(text[i]==='"'&&!escaped)break;if(text[i]==='\\'&&!escaped)escaped=true;else escaped=false;}
      let next=i+1;while(/\s/.test(text[next]??'')&&next<text.length)next++;
      if(text[next]===':') {const keys=stack.at(-1),key=JSON.parse(text.slice(start,i+1));
        requireCarrier(keys&&!keys.has(key),'invalid_response');keys.add(key);}
    }
  }
  return value;
}

/** Named backend endpoint. The configured URL is immutable and caller JSON
 * cannot substitute provider identity, endpoint, authentication or a retry key. */
function namedHttpExchange(endpoint, authenticate, fetcher, maxRequest) {
  let url;
  try { url=new URL(endpoint); } catch { throw new CarrierError('invalid_configuration'); }
  requireCarrier(url.protocol==='https:'&&!url.username&&!url.password&&!url.hash&&!url.search
    &&url.pathname.startsWith('/')&&typeof authenticate==='function'&&typeof fetcher==='function','invalid_configuration');
  return async (body,signal) => {
    if(maxRequest!==undefined)requireCarrier(new TextEncoder().encode(body).length<=maxRequest,'request_limit');
    const bounded=AbortSignal.any([signal,AbortSignal.timeout(120000)]);
    let auth;
    try { auth=await authenticate(bounded); }
    catch { throw new CarrierError(signal.aborted?'not_sent':'unauthenticated'); }
    if(bounded.aborted)throw new CarrierError('not_sent');
    const headers=new Headers(auth?.headers);headers.set('Content-Type','application/json');
    const response=await fetcher(url.href,{method:'POST',redirect:'error',cache:'no-store',credentials:'omit',headers,
      signal:bounded,body});
    requireCarrier(!(response.status>=300&&response.status<400)&&!response.redirected&&(response.url===''||response.url===url.href),'delivery_unconfirmed');
    requireCarrier(response.body,'delivery_unconfirmed');
    const reader=response.body.getReader(),parts=[];let length=0;
    try {
      for(;;){const {done,value}=await reader.read();if(done)break;length+=value.byteLength;
        requireCarrier(length<=1048576,'delivery_unconfirmed');parts.push(value);}
    }finally{await reader.cancel().catch(()=>{});reader.releaseLock();}
    const bytes=new Uint8Array(length);let offset=0;
    for(const part of parts){bytes.set(part,offset);offset+=part.length;}
    const value=namedResponse(new TextDecoder('utf-8',{fatal:true}).decode(bytes));
    if(!response.ok)throw new CarrierError(response.status===401?'unauthenticated':response.status===403?'denied':'delivery_unconfirmed');
    return value;
  };
}

export function namedHttpCarrier(endpoint,authenticate,fetcher=globalThis.fetch){
  const send=namedHttpExchange(endpoint,authenticate,fetcher);
  return Object.freeze({exchange(request,target,signal,connection){return send(JSON.stringify({connection,target,request}),signal);}});
}
/** Full explicit backend envelope; the legacy three-key envelope is unchanged. */
export function nativeBackendHttpExchange(endpoint,authenticate,fetcher=globalThis.fetch){
  const send=namedHttpExchange(endpoint,authenticate,fetcher,262144);
  return (call,signal)=>send(JSON.stringify(call),signal);
}
/** workerd adaptation preserves redirect refusal; it never follows Location. */
export function workerNativeTransport(endpoint,transport){
  return async(input,init={})=>{
    requireCarrier(typeof input==='string'&&input===endpoint&&init.method==='POST'&&init.redirect==='error'
      &&init.credentials==='omit'&&init.cache==='no-store','unavailable');
    const response=await transport(input,{...init,redirect:'manual'});
    if(response.status>=300&&response.status<400||response.redirected||response.url!==''&&response.url!==endpoint){
      await response.body?.cancel().catch(()=>{});throw new CarrierError('delivery_unconfirmed');
    }
    return response;
  };
}
