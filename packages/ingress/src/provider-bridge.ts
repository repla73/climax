/** Each inherited lane has exactly one frame owner. The optional control
 * socket shares this generation's projection and session issuance. */
import {Socket} from 'node:net';
import {parseReadJsonBytes} from './strict-json.js';
import {providerBridge} from './provider-bridge-handler.js';
import {frameBudget,servePrivatePipe} from './private-pipe.js';
const bridge=providerBridge();
const fd=process.argv[2]===undefined?undefined:Number(process.argv[2]);
if(fd!==undefined&&(!Number.isSafeInteger(fd)||fd<3))throw Error('control_fd');
const control=fd===undefined?undefined:new Socket({fd,readable:true,writable:true});
function serve(input:NodeJS.ReadableStream,output:NodeJS.WritableStream,controls:boolean) {
  return servePrivatePipe(input,output,1048576,async (line,started)=>{
    const value=parseReadJsonBytes(line) as Parameters<typeof bridge.handle>[0];
    const budget=frameBudget(value,started);
    if(controls&&budget===undefined)throw Error('control_frame');
    const reply=await bridge.handle(value,controls,budget);
    return {value,reply};
  });
}
try {
  const primary=serve(process.stdin,process.stdout,false);
  if(control)await Promise.race([primary,serve(control,control,true)]);
  else await primary;
} catch {process.exitCode=1;}
finally {bridge.close();control?.destroy();process.stdin.destroy();}
