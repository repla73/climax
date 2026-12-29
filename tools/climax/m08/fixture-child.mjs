// Only a task-owned synthetic fixture. No production configuration entrance.
import { createHttpIngress, createPrecheck } from '../../../packages/ingress/bundle/api.mjs';
if(process.argv[2]!=='--synthetic-m08'||!process.send)throw Error('M08 fixture marker and IPC required');
const life=setTimeout(()=>process.exit(2),120000);life.unref();
let server;
process.once('message',async c=>{
  if(c.marker!=='climax-local-fixture'||new URL(c.broker).hostname!=='127.0.0.1'||new URL(c.profile.resource).hostname!=='127.0.0.1')throw Error('Fixture-only endpoints');
  const exchange=async(action,envelope,evidence,signal)=>{
    const response=await fetch(c.broker+'/'+action,{method:'POST',redirect:'error',signal,
      headers:{'content-type':'application/json'},body:JSON.stringify({envelope:Buffer.from(envelope).toString('hex'),evidence})});
    if(!response.ok)throw Error('broker_rejected');
    const reader=response.body.getReader();let size=0;const chunks=[];
    for(;;){const {done,value}=await reader.read();if(done)break;size+=value.length;if(size>16384){await reader.cancel();throw Error('projection_limit');}chunks.push(value);}
    return Buffer.concat(chunks);
  };
  server=createHttpIngress({profile:c.profile,precheck:createPrecheck(c.profile,c.discovery,c.jwks),routes:c.routes,
    broker:{submit:(...a)=>exchange('submit',...a),control:(...a)=>exchange('control',...a)}});
  await new Promise(resolve=>server.listen(Number(new URL(c.profile.resource).port),'127.0.0.1',resolve));
  process.send({ready:true,pid:process.pid});
});
process.on('disconnect',()=>{server?.closeAllConnections();server?.close();process.exit(0);});
