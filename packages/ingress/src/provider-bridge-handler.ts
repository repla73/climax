/** Private host pipe handler. Only the fixed backend call is public; the
 * injected factory is installation/test composition, never JSON authority. */
import {providerNative,withProviderTrace} from './provider-native.js';
import type {PrivateFrame} from './private-pipe.js';
interface Frame extends PrivateFrame {projection?:unknown;correlation_id?:unknown;method:string;params:any}
function originalControl({method,params}:Frame) {
  const op=method==='backend/call'?params.input?.call:undefined;
  if(op?.action==='recover')return true;
  const request=method==='dispatch'?params.input?.request:op?.action==='dispatch'?op.request:undefined;
  return request?.action==='status'||request?.action==='cancel';
}
export function providerBridge(create:typeof providerNative=providerNative){
 let runtime:ReturnType<typeof providerNative>|undefined;
 let timeout=120000;
 return {close(){runtime?.close();},async handle(value:Frame,controls=false,remaining=value.remaining_ms):Promise<unknown>{
    if(controls&&(!runtime||value.projection||!originalControl(value)))throw Error('control_frame');
    if(!runtime){
      if(!value.projection)throw Error('configuration');
      runtime=create(value.projection);
      timeout=(value.projection as any).settings.native.request_timeout_ms;
    }else if(value.projection)throw Error('reconfiguration');
    const budget=Math.min(timeout,remaining??timeout,value.params.timeout_ms??timeout);
    if(!Number.isSafeInteger(budget)||budget<=0)throw Error('invalid_frame');
    const signal=AbortSignal.timeout(budget);
    let reply:unknown;
    try {
      if(value.method==='configuration/read')reply=await runtime.runtime(undefined,signal);
      else if(value.method==='configuration/observe')reply=await runtime.observe(value.params.if_observation,signal);
      else if(value.method==='configuration/adopted')reply=await runtime.runtime(value.params,signal);
      else if(value.method==='backend/call'||value.method==='dispatch'){
        const native=runtime;
        return await withProviderTrace(value.correlation_id,value.params.input,signal,()=>value.method==='backend/call'
          ?native.backend(value.params.input,value.params.evidence,signal)
          :native.dispatch(value.params.input,value.params.evidence,signal,value.params.recovery_context??null),budget);
      }
      else throw Error('invalid_request');
      reply={ok:reply};
    }catch(error){const e=error as {code?:string;recovery?:unknown;requestDispatched?:boolean;providerDiagnostic?:unknown};
      reply={error:typeof e.code==='string'&&/^[a-z_]{1,80}$/.test(e.code)?e.code:'delivery_unconfirmed',
        ...(e.providerDiagnostic?{diagnostic:e.providerDiagnostic}:{}),...(e.recovery?{recovery:e.recovery}:{}),...(e.requestDispatched===false?{request_dispatched:false}:{})};}
    return reply;
 }};
}
