/** Named transport selection. Native authority remains the only grant, retry,
 * operation and effect owner; connection names never enter native retry bytes. */
import {CarrierError, exact, object, requireCarrier, sameTarget, selectedTarget, snapshot} from './core.mjs';
const label = /^[A-Za-z0-9][A-Za-z0-9._:/+-]{0,127}(?![\s\S])/;
const providers = new Set(['openai_tunnel', 'cloudflare_tunnel', 'tailscale']);
const protocols = new Set(['climax.native/1', 'climax.native/2', 'climax.host-control/1']);
export function connectionSelection(value) {
  const v = exact(snapshot(value), ['id', 'generation', 'route']);
  requireCarrier(typeof v.id==='string'&&typeof v.route==='string'&&label.test(v.id) && label.test(v.route) && Number.isSafeInteger(v.generation) && v.generation > 0, 'invalid_configuration');
  return v;
}
export class NamedConnectionClient {
  #rows; #ports; #bindings;
  constructor(configuration, ports, binding) {
    const v = object(snapshot(configuration));
    requireCarrier(v.schema === 'climax.configuration/3', 'invalid_configuration');
    this.#rows = object(v.connections); this.#ports = new Map(); this.#bindings = new Map();
    // Trusted bindings declare their own wire protocol and extraction. A route
    // cannot opt a HostControl envelope into the native-only validator.
    for (const b of Array.isArray(binding) ? binding : [binding]) {
      requireCarrier(b && protocols.has(b.protocol) && typeof b.checkRequest === 'function'
        && typeof b.checkResponse === 'function' && typeof b.routing === 'function'
        && !this.#bindings.has(b.protocol), 'invalid_configuration');
      this.#bindings.set(b.protocol, Object.freeze({protocol:b.protocol,checkRequest:b.checkRequest,
        checkResponse:b.checkResponse,routing:b.routing}));
    }
    for (const [id, row] of Object.entries(this.#rows)) {
      requireCarrier(label.test(id) && providers.has(row.transport) && typeof row.enabled === 'boolean'
        && Number.isSafeInteger(row.instance?.generation) && row.instance.generation > 0, 'invalid_configuration');
      for (const route of Object.values(object(row.instance.routes))) {
        requireCarrier(protocols.has(route.protocol) && this.#bindings.has(route.protocol), 'unsupported_contract');
        selectedTarget({project_id:route.project_id, host_ref:route.target.host_ref, host_generation:route.target.host_generation});
        requireCarrier(typeof route.target.broker_ref==='string'&&label.test(route.target.broker_ref)
          &&typeof route.target.broker_generation==='string'&&/^(0|[1-9][0-9]{0,19})(?![\s\S])/.test(route.target.broker_generation),'invalid_configuration');
      }
    }
    for (const [id, port] of Object.entries(object(ports))) {
      requireCarrier(Object.hasOwn(this.#rows, id) && typeof port?.exchange === 'function', 'invalid_configuration');
      this.#ports.set(id, port.exchange.bind(port));
    }
  }
  async dispatch(selection, target, input, signal) {
    const selected = connectionSelection(selection), row = this.#rows[selected.id];
    requireCarrier(row && row.enabled, 'carrier_disabled');
    requireCarrier(row.instance.generation === selected.generation, 'scope_changed');
    const route = row.instance.routes[selected.route];
    requireCarrier(route, 'scope_changed');
    const pinned = selectedTarget({project_id:route.project_id, host_ref:route.target.host_ref, host_generation:route.target.host_generation});
    requireCarrier(sameTarget(pinned, selectedTarget(target)), 'scope_changed');
    const binding = this.#bindings.get(route.protocol);
    requireCarrier(binding, 'unsupported_contract');
    const request = snapshot(input); binding.checkRequest(request, pinned);
    // Route owner checks happen before the first transport side effect.
    const extracted = exact(snapshot(binding.routing(request,pinned)), ['target','broker']);
    if (extracted.target !== null) requireCarrier(sameTarget(pinned,selectedTarget(extracted.target)), 'scope_changed');
    if (extracted.broker !== null) {
      const broker = exact(extracted.broker,['ref','generation']);
      requireCarrier(broker.ref === route.target.broker_ref && broker.generation === route.target.broker_generation, 'scope_changed');
    }
    const exchange = this.#ports.get(selected.id); requireCarrier(exchange, 'carrier_unavailable');
    requireCarrier(signal && typeof signal.throwIfAborted === 'function');
    if (signal.aborted) throw new CarrierError('not_sent');
    let result;
    try { result = await exchange(request, pinned, signal, selected); }
    catch (e) {
      if (e instanceof CarrierError && ['not_sent','denied','unauthenticated','scope_changed','carrier_disabled'].includes(e.code)) throw e;
      throw new CarrierError('delivery_unconfirmed');
    }
    if (signal.aborted) throw new CarrierError('delivery_unconfirmed');
    try { result = snapshot(result); binding.checkResponse(result, request, pinned); return result; }
    catch { throw new CarrierError('invalid_response'); }
  }
}
