import { App } from '@modelcontextprotocol/ext-apps';
const app=new App({name:'climax-projection',version:'0.0.0'},{},{autoResize:false});
const status=document.getElementById('status')!;
let ownerKey:string|undefined;let sequence=0;
app.ontoolresult=result=>{
  const p=result.structuredContent?.projection as {schema?:string;authoritative?:boolean;state?:string;sequence?:number;owner?:unknown}|undefined;
  if(!p||p.schema!=='climax.projection/1'||p.authoritative!==false||!Number.isSafeInteger(p.sequence)||!['reserved','possible_start','running','terminal','outcome_unknown'].includes(p.state!))return;
  const nextOwner=JSON.stringify(p.owner);
  if(ownerKey!==undefined&&ownerKey!==nextOwner)return;
  if(p.sequence!<=sequence)return;ownerKey=nextOwner;sequence=p.sequence!;
  status.textContent='Operation status: '+p.state;
};
app.ontoolcancelled=()=>{status.textContent='Request interrupted. Operation status remains with its original owner.';};
void app.connect().catch(()=>{status.textContent='Status connection unavailable.';});
