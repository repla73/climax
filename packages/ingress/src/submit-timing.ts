/** Protected per-exchange measurements, not command runtime or outcome evidence.
 * Stages are sequential (never nested). Repeated awaits aggregate duration/count;
 * absent stages were not reached, including when a prior await failed. */
export const submitTimingStages = [
  'session_renewal', 'session_check', 'configuration_read',
  'retry_owner_authority', 'retry_owner_broker', 'host_check',
  'inventory_authority', 'inventory_broker', 'command_construction',
  'authorize_execution', 'broker_submit',
] as const;
export type SubmitTimingStage = typeof submitTimingStages[number];
const bounded = (ms:number) => Math.min(120000, Math.floor(ms));
export class SubmitTimings {
  private valid = true;
  private active = false;
  private last:number;
  private readonly stages = new Map<SubmitTimingStage,{elapsed:number;count:number}>();
  constructor(private readonly started:number, private readonly now=()=>performance.now()) {this.last=started;}
  private clock():number {
    try {const value=this.now();if(Number.isFinite(value)&&value>=this.last){this.last=value;return value;}}catch {}
    this.valid=false;return this.started;
  }
  async measure<T>(stage:SubmitTimingStage,run:()=>Promise<T>):Promise<T> {
    const start=this.clock();
    if(this.active||!submitTimingStages.includes(stage))this.valid=false;
    this.active=true;
    try {return await run();}
    finally {
      const elapsed=this.clock()-start;this.active=false;
      if(elapsed<0)this.valid=false;
      const previous=this.stages.get(stage)??{elapsed:0,count:0};
      this.stages.set(stage,{elapsed:previous.elapsed+elapsed,count:previous.count+1});
    }
  }
  snapshot() {
    const elapsed=this.clock()-this.started;
    if(!this.valid||this.active||!Number.isFinite(elapsed)||elapsed<0
      ||[...this.stages.values()].some(v=>v.count>128))return undefined;
    return {schema:'climax.submit-timings/1',elapsed_ms:bounded(elapsed),
      stages:Object.fromEntries([...this.stages].map(([stage,v])=>[stage,{elapsed_ms:bounded(v.elapsed),count:v.count}]))};
  }
}
/** Calls without a collector preserve all other native entrances. */
export function submitStep<T>(timings:SubmitTimings|undefined,stage:SubmitTimingStage,run:()=>Promise<T>):Promise<T> {
  return timings?timings.measure(stage,run):run();
}

/** Private preparation trace. No request, token or exception text is retained.
 * A reached binding is not an Applied acknowledgement. */
export type PreparationStage='configuration'|'provider_status'|'provider_issuance'|'provider_session'
  |'configuration_inspect'|'host_binding'|'inventory_authority'|'inventory_broker'
  |'command_construction'|'retry_query_authority'|'disclosure';
export class PreparationTimings {
  private last:number;
  private readonly stages=new Map<PreparationStage,{elapsed_ms:number;count:number}>();
  private stage:PreparationStage='configuration';
  private exchanges=0;
  issuance:'none'|'possible'|'confirmed'|'refused'='none';
  refresh:'none'|'possible'|'confirmed'='none';
  constructor(private readonly started:number,private readonly budget:number){this.last=started;}
  private close(now:number) {
    const row=this.stages.get(this.stage)??{elapsed_ms:0,count:0};
    row.elapsed_ms+=Math.max(0,now-this.last);row.count++;
    this.stages.set(this.stage,row);this.last=now;
  }
  enter(stage:PreparationStage){
    if(this.last!==this.started||stage!==this.stage)this.close(performance.now());
    this.stage=stage;
  }
  exchange(){this.exchanges++;}
  snapshot(){
    const now=performance.now(),elapsed=Math.max(0,now-this.started);
    this.close(now);
    return {schema:'climax.preparation-timings/1',elapsed_ms:bounded(elapsed),
      remaining_ms:bounded(Math.max(0,this.budget-elapsed)),exchanges:this.exchanges,
      session_issuance:this.issuance,policy_refresh:this.refresh,
      stages:Object.fromEntries([...this.stages].map(([key,row])=>[key,{...row,elapsed_ms:bounded(row.elapsed_ms)}]))};
  }
}
