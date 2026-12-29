import { randomUUID } from 'node:crypto';
import type { IngressRequest, IngressControl, Projection } from '@climax/contracts';
import { canonical, equal, freeze, need, parse, Rejected } from './bytes.js';
import { shape } from './contracts.js';
import { parsePublicRequestBytes, principalsEqual } from './request.js';
import type { IngressOptions, SubmitInput, ControlInput, InspectInput, ProtectedBrokerPort } from './types.js';

/** Non-authoritative forwarding service. The HTTP/MCP layer owns transient sessions;
 * the injected protected broker owns all durable retry/owner/authority decisions. */
export class ClimaxIngress {
  readonly #broker: ProtectedBrokerPort;
  readonly #routes: IngressOptions['routes'];
  #unavailable = false;
  constructor(options: IngressOptions) {
    this.#broker = options.broker;
    this.#routes = freeze(structuredClone(options.routes));
  }
  async #exchangeRaw(run: (signal: AbortSignal) => Promise<Uint8Array>, original: AbortSignal, maxBytes: number): Promise<Uint8Array> {
    need(!this.#unavailable, 'broker_unavailable');
    original.throwIfAborted();
    const signal = AbortSignal.any([original, AbortSignal.timeout(4000)]);
    let onAbort: () => void = () => {};
    try {
      const raw = await Promise.race([run(signal), new Promise<never>((_, reject) => {
        onAbort = () => { this.#unavailable = true; reject(new Rejected('broker_uncertain')); };
        if (signal.aborted) onAbort(); else signal.addEventListener('abort', onAbort, {once:true});
      })]);
      need(raw.byteLength <= maxBytes, 'projection_limit');
      return raw;
    } finally { signal.removeEventListener('abort', onAbort); }
  }
  async #exchange(run: (signal: AbortSignal) => Promise<Uint8Array>, original: AbortSignal): Promise<Projection> {
    const raw = await this.#exchangeRaw(run,original,16384);
    return freeze(shape<Projection>(parse(raw), 'projection'));
  }
  async submit(input: SubmitInput): Promise<Projection> {
    need(input.caller.scopes.includes('climax:execute'), 'insufficient_scope');
    input.signal.throwIfAborted();
    const parsed = parsePublicRequestBytes(input.requestBytes);
    need(principalsEqual(parsed.value.retry.principal,input.caller.principal), 'caller_mismatch');
    const route = this.#routes[parsed.value.retry.scope.host_ref];
    need(route, 'route_unavailable');
    need(route.host_ref === parsed.value.retry.scope.host_ref, 'binding_mismatch');
    // Route generations can change on reconnect. Check the host target separately.
    if (input.target) {
      need(input.target.project_id === input.caller.principal.project, 'caller_mismatch');
      need(input.target.host_ref === parsed.value.retry.scope.host_ref, 'binding_mismatch');
      need(input.target.host_generation === parsed.value.target_identity.host_generation, 'stale_identity');
      need(input.target.host_ref === route.host_ref, 'binding_mismatch');
    }
    const envelope = shape<IngressRequest>({schema:'climax.ingress-request/1',request_hex:parsed.requestHex,
      auth_evidence_ref:input.caller.evidence.ref,route,correlation_id:'rpc-'+randomUUID()},'ingress-request');
    // Serialize only the new envelope. The committed request and incoming evidence stay exact.
    return await this.#exchange(s=>this.#broker.submit(canonical(envelope),input.caller.evidence,s),input.signal);
  }
  async control(input: ControlInput): Promise<Projection> {
    need(input.caller.scopes.includes(input.action === 'cancel' ? 'climax:control' : 'climax:read'), 'insufficient_scope');
    input.signal.throwIfAborted();
    need(input.action === 'collect' || input.cursor === 0, 'invalid_cursor');
    const envelope = shape<IngressControl>({schema:'climax.ingress-control/1',action:input.action,owner:input.owner,
      auth_evidence_ref:input.caller.evidence.ref,request_id:input.requestId,cursor:input.cursor},'ingress-control');
    const projection = await this.#exchange(s=>this.#broker.control(canonical(envelope),input.caller.evidence,s),input.signal);
    need(equal(projection.owner,input.owner), 'owner_mismatch');
    return projection;
  }
  async inspect(input: InspectInput): Promise<unknown> {
    need(input.caller.scopes.includes('climax:read'), 'insufficient_scope');
    input.signal.throwIfAborted();
    need(input.view === 'collection' || input.cursor === 0, 'invalid_cursor');
    const envelope = {schema:'climax.control-inspection/1',view:input.view,owner:input.owner,
      attempt_id:input.attemptId,auth_evidence_ref:input.caller.evidence.ref,request_id:input.requestId,cursor:input.cursor};
    const raw = await this.#exchangeRaw(s=>this.#broker.inspect(canonical(envelope),input.caller.evidence,s),input.signal,524288);
    return freeze(parse(raw));
  }

}
export function assertProjectionCannotAuthorize(projection: Projection): void {
  shape(projection,'projection');
}
