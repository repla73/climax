/** Inherited private pipes only; no network listener, credentials on stdout, or retries. */
import { parseReadJsonBytes } from '../../../ingress/src/strict-json.js';
import { equal } from '../../../ingress/src/bytes.js';
import { servePrivatePipe,frameBudget,type PrivateFrame } from '../../../ingress/src/private-pipe.js';
import { personalCarrier, personalCommandAttempts, type PersonalConfiguration } from './personal.js';
let carrier:ReturnType<typeof personalCarrier>|undefined;
const attempts=personalCommandAttempts();
try {
  await servePrivatePipe(process.stdin,process.stdout,2097152,async (line,started)=>{
    const value=parseReadJsonBytes(line) as PrivateFrame & {deadline_monotonic_ms?:number;config?:PersonalConfiguration;method:string;params:Record<string,unknown>;correlation_id?:string};
    if(!carrier){if(!value.config)throw Error('configuration');carrier=personalCarrier(value.config,attempts);}
    else if(value.config && value.method!=='configuration/configure')throw Error('reconfiguration');
    // Keep time inside the caller's deadline for the nonce, audit and stdio
    // reply. If native abort and pipe expiry coincide the owner cannot even
    // return the original lookup information. Never extend the outer frame.
    let left=frameBudget(value,started);
    if(value.deadline_monotonic_ms!==undefined){
      // Linux process.hrtime and the Python parent use CLOCK_MONOTONIC.
      // A delayed first read may shorten the relative budget, never extend it.
      if(left===undefined||!Number.isSafeInteger(value.deadline_monotonic_ms))throw Error('invalid_frame');
      left=Math.min(left,value.deadline_monotonic_ms-Math.ceil(Number(process.hrtime.bigint())/1e6));
      if(left<=0)throw Error('frame_expired');
    }
    const remaining=left===undefined?undefined:Math.max(1,left-Math.min(200,Math.ceil(left/10)));
    let reply:unknown;
    if(value.method.startsWith('configuration/')) {
      try {
        if(value.method==='configuration/read')reply=await carrier.runtime(undefined,remaining);
        else if(value.method==='configuration/observe')reply=await carrier.observe(value.params.if_observation,remaining);
        else if(value.method==='configuration/configure') {
          if(!value.config)throw Error('configuration');
          // This sequential private pipe finishes the previous request before
          // replacing credentials/ports. It never replays pending commands.
          const candidate=personalCarrier(value.config,attempts), desired=await candidate.runtime(undefined,remaining);
          if(!desired.apply_requested || desired.revision!==value.params.revision
            || desired.settings_digest!==value.params.settings_digest || !equal(desired.settings,value.config))
            throw Error('configuration');
          carrier=candidate;
          reply={revision:desired.revision,settings_digest:desired.settings_digest,
            context_digest:value.config.boundary.context_digest,
            request_timeout_ms:value.config.native.request_timeout_ms??5000};
        } else if(value.method==='configuration/adopted') {
          reply=await carrier.runtime(value.params as {revision:number;settings_digest:string;error:string|null},remaining);
        } else throw Error('configuration');
      } catch(error) {
        const code=(error as {code?:string}).code;
        reply={configuration_error:['config_missing','config_connection_denied','config_conflict','authentication'].includes(code??'')?code:'runtime_reload_failed'};
      }
    } else reply=await carrier.exchange(value.method,value.params,value.correlation_id,remaining);
    return {value,reply};
  });
} catch {process.exitCode=1;process.stdin.destroy();}
