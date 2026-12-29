/** In-process carrier selection. Execution, authorization, retries and physical
 * results remain with the existing CLImax service behind each port. */
const names = Object.freeze(['chatgpt', 'cloudflare', 'tailscale']);
const own = (v, key) => Object.prototype.hasOwnProperty.call(v, key);
const id = /^[A-Za-z0-9][A-Za-z0-9._:/+-]{0,127}$/;
const generation = /^(0|[1-9][0-9]{0,19})$/;
export class CarrierError extends Error {
  constructor(code) { super(code); this.name = 'CarrierError'; this.code = code; }
}
export function requireCarrier(condition, code = 'invalid_request') {
  if (!condition) throw new CarrierError(code);
}
export function object(value) {
  requireCarrier(value !== null && typeof value === 'object' && !Array.isArray(value));
  return value;
}
export function exact(value, fields) {
  const v = object(value);
  const descriptors = Object.getOwnPropertyDescriptors(v);
  requireCarrier(Object.getOwnPropertySymbols(v).length === 0
    && Object.keys(descriptors).length === fields.length
    && fields.every(k => own(descriptors, k) && descriptors[k].enumerable && own(descriptors[k], 'value')));
  return v;
}
/** Existing public request values are JSON. Reject lossy serialization rather
 * than silently changing argv, target, retry keys, or opaque request_hex. */
export function snapshot(value, maxBytes = 1048576) {
  let count = 0;
  function visit(v, depth) {
    requireCarrier(depth <= 64 && ++count <= 65536, 'bounds_exceeded');
    if (v === null || typeof v === 'boolean' || typeof v === 'string') return v;
    if (typeof v === 'number') {
      requireCarrier(Number.isSafeInteger(v) && !Object.is(v, -0)); return v;
    }
    requireCarrier(typeof v === 'object');
    const array = Array.isArray(v), prototype = Object.getPrototypeOf(v);
    requireCarrier(prototype === null || prototype === (array ? Array.prototype : Object.prototype));
    if (array) requireCarrier(v.length <= 65536, 'bounds_exceeded');
    const descriptors = Object.getOwnPropertyDescriptors(v);
    requireCarrier(Object.getOwnPropertySymbols(v).length === 0);
    if (array) {
      requireCarrier(Object.keys(descriptors).length === v.length + 1);
      const copy = [];
      for (let i = 0; i < v.length; i++) {
        const d = descriptors[i];
        requireCarrier(d && d.enumerable && own(d, 'value'));
        copy.push(visit(d.value, depth + 1));
      }
      return copy;
    }
    const copy = Object.create(null);
    for (const [key, d] of Object.entries(descriptors)) {
      requireCarrier(d.enumerable && own(d, 'value'));
      copy[key] = visit(d.value, depth + 1);
    }
    return copy;
  }
  // Serialize only copied data descriptors, never caller-owned toJSON hooks.
  const text = JSON.stringify(visit(value, 0));
  requireCarrier(new TextEncoder().encode(text).length <= maxBytes, 'bounds_exceeded');
  const copy = JSON.parse(text);
  function freeze(v) {
    if (v && typeof v === 'object') { for (const x of Object.values(v)) freeze(x); Object.freeze(v); }
    return v;
  }
  return freeze(copy);
}
export function carrierConfiguration(value) {
  const v = object(snapshot(value));
  requireCarrier(Object.keys(v).every(k => names.includes(k)), 'invalid_configuration');
  const result = {};
  for (const name of names) {
    requireCarrier(!own(v, name) || typeof v[name] === 'boolean', 'invalid_configuration');
    result[name] = own(v, name) ? v[name] : false;
  }
  return Object.freeze(result);
}
export function selectedTarget(value) {
  const t = exact(value, ['project_id', 'host_ref', 'host_generation']);
  requireCarrier(typeof t.project_id === 'string' && id.test(t.project_id)
    && typeof t.host_ref === 'string' && id.test(t.host_ref)
    && typeof t.host_generation === 'string' && generation.test(t.host_generation));
  return Object.freeze({...t});
}
export function sameTarget(a, b) {
  return a.project_id === b.project_id && a.host_ref === b.host_ref && a.host_generation === b.host_generation;
}
/** All ports in one client consume the SAME existing contract. A carrier cannot
 * select a different validator or rewrite requests. Authentication is closed
 * over by its port; configuration has no grants, commands, or credentials. */
export class CarrierClient {
  #configuration; #ports; #binding;
  constructor(configuration, ports, binding) {
    this.#configuration = carrierConfiguration(configuration);
    requireCarrier(binding && typeof binding.checkRequest === 'function' && typeof binding.checkResponse === 'function');
    this.#binding = Object.freeze({checkRequest: binding.checkRequest, checkResponse: binding.checkResponse});
    this.#ports = new Map();
    for (const [name, port] of Object.entries(object(ports))) {
      requireCarrier(names.includes(name) && port && typeof port.exchange === 'function', 'invalid_configuration');
      this.#ports.set(name, port.exchange.bind(port));
    }
  }
  get configuration() { return this.#configuration; }
  #prepare(carrier, target, input) {
    requireCarrier(names.includes(carrier) && this.#configuration[carrier], 'carrier_disabled');
    const exchange = this.#ports.get(carrier);
    requireCarrier(exchange, 'carrier_unavailable');
    const selected = selectedTarget(target), request = snapshot(input);
    this.#binding.checkRequest(request, selected);
    return {selected, request, exchange};
  }
  async #exchange(prepared, signal) {
    requireCarrier(signal && typeof signal.throwIfAborted === 'function');
    if (signal.aborted) throw new CarrierError('not_sent');
    let value;
    try {
      value = await prepared.exchange(prepared.request, prepared.selected, signal);
    } catch (error) {
      if (error instanceof CarrierError && ['denied', 'unauthenticated', 'scope_changed', 'not_sent'].includes(error.code)) throw error;
      // Do not repeat a possibly delivered effect or disclose transport errors.
      throw new CarrierError('delivery_unconfirmed');
    }
    if (signal.aborted) throw new CarrierError('delivery_unconfirmed');
    try {
      const response = snapshot(value);
      this.#binding.checkResponse(response, prepared.request, prepared.selected);
      return response; // A validated reply is not a claim of execution success.
    } catch { throw new CarrierError('invalid_response'); }
  }
  async dispatch(carrier, target, input, signal) {
    return this.#exchange(this.#prepare(carrier, target, input), signal);
  }
  /** Validate the entire selection before dispatching any child. Every child
   * supplies its own already-formed request; no retargeting, failover or retry. */
  async dispatchMany(carrier, entries, signal) {
    requireCarrier(Array.isArray(entries) && entries.length > 0 && entries.length <= 128);
    const descriptors = Object.getOwnPropertyDescriptors(entries);
    requireCarrier(Object.getOwnPropertySymbols(entries).length === 0
      && Object.keys(descriptors).length === entries.length + 1);
    const prepared = Array.from({length: entries.length}, (_, i) => {
      const d = descriptors[i];
      requireCarrier(d && d.enumerable && own(d, 'value'));
      const entry = exact(d.value, ['target', 'request']);
      return this.#prepare(carrier, entry.target, entry.request);
    });
    const keys = prepared.map(({selected: t}) => JSON.stringify([t.project_id, t.host_ref, t.host_generation]));
    requireCarrier(new Set(keys).size === keys.length, 'duplicate_target');
    return Promise.all(prepared.map(async p => {
      try { return Object.freeze({target: p.selected, response: await this.#exchange(p, signal), error: null}); }
      catch (error) { return Object.freeze({target: p.selected, response: null,
        error: error instanceof CarrierError ? error.code : 'delivery_unconfirmed'}); }
    }));
  }
}
