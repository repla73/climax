import type { PiUpdate } from '@climax/contracts';
import { canonical, digest, freeze, need, parse, Rejected, unhex } from './canonical.js';
import { createAdapter } from './pi-adapter.js';
import { checkProjection, checkRequest, project, shape, type Binding, type Checked, type Physical } from './protocol.js';

export const MAX_RECORDS = 256;
export const MAX_HISTORY = 8 * 1024 * 1024;
export interface History { request_hex: string; ordinal: number; updates_hex: string[]; complete: boolean; }
/** Broker-side durable projection journal; this interface conveys no authority. */
export interface Backend {
  reserve(record: History): Promise<void>;
  update(requestHex: string, updateHex: string, complete: boolean): Promise<void>;
  forward(requestHex: string, signal: AbortSignal): Promise<Physical>;
}
function key(q: Checked): string { return canonical([q.request.owner,q.request.attempt_id,q.request.request_id]).toString(); }
function attemptKey(q: Checked): string { return canonical([q.request.owner,q.request.attempt_id]).toString(); }
function update(q: Checked, sequence: number, kind: 'progress' | 'rejected'): PiUpdate {
  const r = q.request;
  return shape<PiUpdate>({schema:'climax.pi-update/1',owner:r.owner,attempt_id:r.attempt_id,sequence,kind,
    receipt_digest:null,output_digest:null,terminal:false,action:r.action,request_id:r.request_id,
    plan_digest:r.plan_digest,cursor:r.cursor,worker:r.worker,output:null}, 'pi-update');
}
export async function createWorker(binding: Binding, cwd: string, backend: Backend, retained: readonly History[] = []) {
  shape(binding.worker,'component'); shape(binding.endpoint,'component'); freeze(binding);
  const attempts = new Map<string,string>(); const owners = new Map<string,string>();
  const records = new Map<string, History>(); let historyBytes = 0, busy = false, poisoned = false;
  const pending = new WeakMap<object, {q: Checked; record: History; signal: AbortSignal; drain: () => Promise<void>}>();
  // Different poll IDs can read the same immutable page. The broker alone
  // decides contiguous coverage, delivery and settlement.
  const pages = new Map<string,string>();
  function validateProjection(value: PiUpdate, q: Checked, ordinal: number, complete: boolean): void {
    checkProjection(value, q, ordinal, complete);
    if (value.kind === 'collected') {
      const page = canonical([value.owner, value.attempt_id, value.cursor]).toString();
      need(value.output_digest && (!pages.has(page) || pages.get(page) === value.output_digest), 'retry_conflict');
      pages.set(page, value.output_digest);
    }
  }
  for (const original of retained) {
    const h: History = {request_hex:original.request_hex,ordinal:original.ordinal,updates_hex:[...original.updates_hex],complete:original.complete};
    const q = checkRequest(unhex(h.request_hex), binding);
    need(!records.has(key(q)) && h.ordinal === records.size + 1 && typeof h.complete === 'boolean' && h.updates_hex.length <= 2, 'invalid_history');
    need(h.complete ? h.updates_hex.length > 0 : h.updates_hex.length <= 1, 'invalid_history');
    for (const [i, u] of h.updates_hex.entries()) {
      const value = shape<PiUpdate>(parse(unhex(u)), 'pi-update');
      validateProjection(value, q, h.ordinal, h.complete && i === h.updates_hex.length - 1);
    }
    const owner=canonical(q.request.owner).toString();
    need(!owners.has(owner) || owners.get(owner)===q.request.plan_hex,'invalid_history');owners.set(owner,q.request.plan_hex);
    if (q.permit) {
      need(!attempts.has(attemptKey(q)), 'invalid_history');
      attempts.set(attemptKey(q), digest('permit', q.permit));
    }
    records.set(key(q), h); historyBytes += h.request_hex.length / 2 + h.updates_hex.reduce((n,u)=>n+u.length/2,0);
  }
  need(records.size <= MAX_RECORDS && historyBytes <= MAX_HISTORY, 'bounds_exceeded');
  const adapter = await createAdapter(cwd, async (request, signal, onUpdate) => {
    const active = pending.get(request); need(active, 'unexpected_tool_call');
    need(signal === active.signal && onUpdate !== undefined);
    pending.delete(request); // Consume the one wrapper call before the first await.
    const {q,record} = active;
    if (request.action === 'execute') {
      onUpdate({content:[],details:update(q,record.ordinal*2-1,'progress')});
      await active.drain();
      need(record.updates_hex.length === 1, 'invalid_history');
    }
    if (signal.aborted) return update(q,record.ordinal*2,'rejected');
    const physical = await backend.forward(record.request_hex, signal);
    // Controls carry no permit. When the journal knows the original execute,
    // bind its physical consumption even after an interrupted exchange/restart.
    const permitDigest = attempts.get(attemptKey(q));
    if (permitDigest && physical.consumption) need(physical.consumption.permit_digest === permitDigest);
    // Signal/promise state never substitutes for the supervisor's evidence.
    return project(q,physical,record.ordinal*2);
  });
  return Object.freeze({
    counters:adapter.counters,
    snapshot:(): History[] => [...records.values()].map(h=>({...h,updates_hex:[...h.updates_hex]})),
    async call(bytes: Uint8Array, signal: AbortSignal, onUpdate: (bytes: Buffer) => void): Promise<Buffer> {
      const q = checkRequest(bytes,binding), id = key(q), old = records.get(id);
      if (old) {
        need(old.request_hex === q.raw.toString('hex'), 'retry_conflict');
        for (const u of old.updates_hex) { try { onUpdate(unhex(u)); } catch { /* projection consumer only */ } }
        need(old.complete, 'outcome_unknown');
        return unhex(old.updates_hex.at(-1)!);
      }
      const owner=canonical(q.request.owner).toString(),attempt=attemptKey(q);
      need(!owners.has(owner) || owners.get(owner)===q.request.plan_hex,'retry_conflict');
      need(q.request.action!=='execute' || !attempts.has(attempt),'outcome_unknown');
      need(!poisoned, 'worker_poisoned'); need(!busy, 'queue_full');
      need(records.size < MAX_RECORDS && historyBytes + q.raw.length + 131072 <= MAX_HISTORY, 'bounds_exceeded');
      busy = true;
      const h: History = {request_hex:q.raw.toString('hex'),ordinal:records.size+1,updates_hex:[],complete:false};
      owners.set(owner,q.request.plan_hex);
      if (q.permit) attempts.set(attempt, digest('permit', q.permit));
      records.set(id,h); historyBytes += q.raw.length;
      let publication = Promise.resolve();
      const publish = (v: PiUpdate, complete: boolean): void => {
        validateProjection(v, q, h.ordinal, complete);
        const raw = canonical(v), hex = raw.toString('hex');
        publication = publication.then(async () => {
          need(!h.complete && h.updates_hex.length < 2 && (complete || h.updates_hex.length === 0), 'invalid_history');
          await backend.update(h.request_hex,hex,complete);
          // A concurrent replay or snapshot must only see acknowledged bytes.
          h.updates_hex.push(hex); historyBytes += raw.length; h.complete = complete;
          try { onUpdate(Buffer.from(raw)); } catch { /* cannot erase a durable projection */ }
        });
      };
      try {
        // The durable bridge acknowledges reservation before any wrapper dispatch.
        await backend.reserve({...h,updates_hex:[]});
        pending.set(q.request,{q,record:h,signal,drain:()=>publication});
        const result = await adapter.execute(q.request,signal,u=>{
          need(u.content.length === 0); publish(shape<PiUpdate>(u.details,'pi-update'),false);
        });
        publish(result,true); await publication;
        return canonical(result);
      } catch (e) {
        poisoned = true; await publication.catch(()=>undefined);
        throw e instanceof Rejected ? e : new Rejected('outcome_unknown');
      } finally { pending.delete(q.request); busy=false; }
    },
  });
}
