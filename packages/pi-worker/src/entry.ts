/** Bounded inherited-pipe entrance. Production uses the same denial controls. */
import { fstatSync, readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { canonical, MAX_FRAME, need, parse, Rejected, sha, unhex } from './canonical.js';
import { ADAPTER } from './pi-adapter.js';
import { createWorker, MAX_HISTORY, MAX_RECORDS, type Backend, type History } from './worker.js';
import { shape, type Binding, type Physical } from './protocol.js';

type Message = Record<string, unknown>;
function keys(v: Message, names: string[]): void {
  need(Object.keys(v).sort().join(',') === names.sort().join(','), 'schema_invalid');
}
class Frames {
  private partial = Buffer.alloc(0);
  private inputBytes=0; private outputBytes=0; private frames=0;
  private queue: Message[] = [];
  private wake: (() => void) | undefined;
  private error: Error | undefined;
  private frameTimer: ReturnType<typeof setTimeout> | undefined;
  constructor() {
    process.stdin.on('data',(raw: Buffer)=>{
      try {
        this.inputBytes+=raw.length;need(this.inputBytes<=67108864,'bounds_exceeded');
        need(this.partial.length + raw.length <= MAX_FRAME + 65540, 'bounds_exceeded');
        this.partial = Buffer.concat([this.partial,raw]);
        while (this.partial.length >= 4) {
          const n = this.partial.readUInt32BE(0); need(n > 0 && n <= MAX_FRAME, 'bounds_exceeded');
          if (this.partial.length < n + 4) break;
          need(++this.frames<=4096,'bounds_exceeded');
          need(this.queue.length < 8, 'queue_full');
          const v = parse(this.partial.subarray(4,n+4));
          need(v !== null && typeof v === 'object' && !Array.isArray(v), 'schema_invalid');
          this.queue.push(v); this.partial = this.partial.subarray(n+4);
          if (this.frameTimer) clearTimeout(this.frameTimer); this.frameTimer=undefined;
        }
        if (this.partial.length && !this.frameTimer) this.frameTimer=setTimeout(()=>this.stop(new Rejected('frame_timeout')),500);
        this.wake?.();
      } catch (e) { this.stop(e as Error); }
    });
    process.stdin.on('end',()=>this.stop(new Rejected(this.partial.length ? 'truncated_frame' : 'ipc_eof')));
    process.stdin.on('error',()=>this.stop(new Rejected('ipc_error')));
    process.stdout.on('error',()=>this.stop(new Rejected('ipc_error')));
  }
  stop(e: Error): void { this.error=e; if (this.frameTimer) clearTimeout(this.frameTimer); this.wake?.(); }
  async read(timeout = 3000): Promise<Message> {
    const end=Date.now()+timeout;
    while (!this.queue.length) {
      if(this.error) throw this.error;
      need(Date.now()<end,'ipc_timeout');
      await new Promise<void>(resolve=>{const timer=setTimeout(resolve,end-Date.now());this.wake=()=>{clearTimeout(timer);resolve();};});
    }
    if(this.error) throw this.error;
    return this.queue.shift()!;
  }
  async write(v: unknown): Promise<void> {
    const raw=canonical(v);this.outputBytes+=raw.length+4;need(this.outputBytes<=67108864,'bounds_exceeded');
    const frame=Buffer.alloc(raw.length+4);frame.writeUInt32BE(raw.length);raw.copy(frame,4);
    await new Promise<void>((resolve,reject)=>{
      const timer=setTimeout(()=>reject(new Rejected('write_timeout')),500);
      process.stdout.write(frame,e=>{clearTimeout(timer);e?reject(e):resolve();});
    });
  }
}
async function main(): Promise<void> {
  need(process.getuid?.() !== 0 && process.platform === 'linux' && process.arch === 'arm64', 'unsupported_profile');
  const production=process.argv[2] === '--production-pi';
  need(process.argv.length === 4 && (production || process.argv[2] === '--synthetic-pi'), 'unsupported_mode');
  need(fstatSync(0).isFIFO() && fstatSync(1).isFIFO(), 'inherited_pipes_required');
  const root=process.argv[3]!;
  need(root === process.cwd() && root.startsWith('/'), 'binding_mismatch');
  const allowed=['HOME','PI_CODING_AGENT_DIR','PI_OFFLINE','PI_PACKAGE_DIR'];
  need(Object.keys(process.env).every(k=>allowed.includes(k)) && process.env.PI_OFFLINE === '1', 'ambient_environment');
  need(process.permission !== undefined && !process.permission.has('child') && !process.permission.has('worker') && !process.permission.has('addons') && !process.permission.has('fs.write'), 'node_restrictions_required');
  const frames=new Frames();
  const bootstrap=await frames.read(180000);
  keys(bootstrap,['kind','mode','worker','endpoint','records','history_digest']);
  need(bootstrap.kind === 'bootstrap' && bootstrap.mode === 'deterministic','unsupported_version');
  const binding: Binding = {worker:shape(bootstrap.worker,'component'),endpoint:shape(bootstrap.endpoint,'component')};
  need(binding.worker.build_digest === sha(readFileSync(fileURLToPath(import.meta.url))), 'stale_identity');
  need(Number.isSafeInteger(bootstrap.records) && Number(bootstrap.records)>=0 && Number(bootstrap.records)<=MAX_RECORDS,'bounds_exceeded');
  await frames.write({kind:'history_ready'});
  const retained: History[]=[];let size=0;const pieces: Buffer[]=[];
  for(let i=0;i<Number(bootstrap.records);i++) {
    const item=await frames.read();keys(item,['kind','record']);need(item.kind==='history');
    const raw=canonical(item.record);size+=raw.length;need(size<=2*MAX_HISTORY,'bounds_exceeded');pieces.push(raw);
    retained.push(item.record as History);await frames.write({kind:'history_ack'});
  }
  need(bootstrap.history_digest === sha(Buffer.concat(pieces)), 'stale_history');
  const exchange=async (v: unknown, kind: string): Promise<Message> => {
    await frames.write(v);const r=await frames.read();need(r.kind===kind,'binding_mismatch');return r;
  };
  const ack=async (v: unknown): Promise<void>=>{const r=await exchange(v,'ack');keys(r,['kind']);};
  const backend: Backend={
    reserve:record=>ack({kind:'reserve',record}),
    update:(request_hex,update_hex,complete)=>ack({kind:'update',request_hex,update_hex,complete}),
    forward:async (request_hex,_signal)=>{
      const r=await exchange({kind:'forward',request_hex},'physical');keys(r,['kind','result','error']);
      need(r.error===null && r.result!==null,'outcome_unknown');return r.result as Physical;
    },
  };
  const worker=await createWorker(binding,root,backend,retained);
  await frames.write({kind:'ready',worker:binding.worker,adapter:ADAPTER,counters:worker.counters()});
  for (;;) {
    let call: Message;
    try { call=await frames.read(60000); }
    catch(e) { if(e instanceof Rejected && e.code==='ipc_eof')return; if(production && e instanceof Rejected && e.code==='ipc_timeout')continue; throw e; }
    keys(call,['kind','request_hex','deadline_ms']);need(call.kind==='call' && typeof call.request_hex==='string','schema_invalid');
    need(Number.isSafeInteger(call.deadline_ms) && Number(call.deadline_ms)>=0,'schema_invalid');
    const controller=new AbortController();
    const delay=Math.max(0,Math.min(3000,Number(call.deadline_ms)-Date.now()));
    if(delay===0)controller.abort();
    const timer=setTimeout(()=>controller.abort(),delay);
    try {
      const result=await worker.call(unhex(call.request_hex),controller.signal,()=>{});
      await frames.write({kind:'done',update_hex:result.toString('hex'),error:null,counters:worker.counters()});
    } catch(e) {
      await frames.write({kind:'done',update_hex:null,error:e instanceof Rejected?e.code:'outcome_unknown',counters:worker.counters()});
    } finally { clearTimeout(timer); }
  }
}
main().catch(e=>{process.stderr.write('M07 '+(e instanceof Rejected?e.code:'worker_failure')+'\n');process.exitCode=1;process.stdin.destroy();});
