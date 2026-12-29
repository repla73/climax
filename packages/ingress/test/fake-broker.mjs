// Task-owned synthetic broker only. Kept outside the ingress runtime closure.
// Reconciles the remote independently-verifying FakeBroker with the local HTTP fixture.
import { canonical, parse, shape, equal, parsePublicRequestBytes, IngressError } from '../bundle/api.mjs';
function check(ok, code='binding_mismatch') { if (!ok) throw new IngressError(code); }
export class FakeBroker {
  #verify;
  #owner;
  #allocations=0;
  #foreign=[];
  claims=new Map();
  submissions=[];
  controls=[];
  constructor({verify, owner}) { this.#verify=verify; this.#owner=structuredClone(owner); }
  async #authenticate(envelope,evidence,signal) {
    signal?.throwIfAborted();
    check(envelope.auth_evidence_ref===evidence.ref);
    shape(evidence.ref,'id');
    return await this.#verify(evidence.authorization,signal);
  }
  async submit(raw,evidence,signal) {
    const envelope=shape(parse(raw),'ingress-request');
    const caller=await this.#authenticate(envelope,evidence,signal);
    const parsed=parsePublicRequestBytes(Buffer.from(envelope.request_hex,'hex'));
    check(equal(parsed.value.retry.principal,caller.principal));
    check(caller.scopes.includes('climax:execute'));
    // The M01 slot excludes request_contract. Original bytes/contract are compared
    // before any new allocation; ingress/session/route identity never participates.
    const slot=parsed.retrySlot;
    this.submissions.push({e:envelope,authorization:evidence.authorization,slot});
    let record=this.claims.get(slot);
    if(record) {
      check(equal(record.principal,caller.principal));
      check(record.hex===envelope.request_hex && record.contract===parsed.value.retry.request_contract,'retry_conflict');
    } else {
      this.#allocations++;
      record={hex:envelope.request_hex,contract:parsed.value.retry.request_contract,
        owner:{...this.#owner,operation_id:'m08-operation-'+this.#allocations},principal:caller.principal,state:'reserved'};
      this.claims.set(slot,record);
    }
    return canonical(this.#projection(record));
  }
  async control(raw,evidence,signal) {
    const envelope=shape(parse(raw),'ingress-control');
    const caller=await this.#authenticate(envelope,evidence,signal);
    const record=[...this.claims.values(),...this.#foreign].find(r=>equal(r.owner,envelope.owner));
    check(record && equal(record.principal,caller.principal));
    check(caller.scopes.includes(envelope.action==='cancel'?'climax:control':'climax:read'));
    check(envelope.action==='collect'||envelope.cursor===0);
    this.controls.push(structuredClone(envelope));
    // A cancellation acknowledgment does not synthesize physical termination/T2.
    return canonical(this.#projection(record));
  }
  seedForeignOwner({owner,principal,requestBytes}) {
    check(owner.runtime==='legacy-python');
    shape(owner,'owner');shape(principal,'principal');
    const record={owner:structuredClone(owner),principal:structuredClone(principal),state:'terminal'};
    if(requestBytes) {
      const p=parsePublicRequestBytes(requestBytes);check(equal(p.value.retry.principal,principal));
      check(!this.claims.has(p.retrySlot));
      this.claims.set(p.retrySlot,{...record,hex:p.requestHex,contract:p.value.retry.request_contract});
    } else this.#foreign.push(record);
    return this.#projection(record);
  }
  #projection(record) {
    return shape({schema:'climax.projection/1',owner:structuredClone(record.owner),sequence:1,state:record.state,settlement_digest:null,authoritative:false},'projection');
  }
  get targetAllocationCount() {return this.#allocations;}
  get lastSubmission() {return this.submissions.at(-1);}
  get lastControl() {return this.controls.at(-1);}
}
