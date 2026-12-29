import { createHash } from 'node:crypto';
import { IngressError as Rejected } from './errors.js';
import { parseJsonBytesStrict } from './strict-json.js';
export { IngressError as Rejected } from './errors.js';
export function need(ok: unknown, code = 'binding_mismatch'): asserts ok {
  if (!ok) throw new Rejected(code);
}
export const MAX_FRAME = 1_048_576;
export type Json = null | boolean | number | string | Json[] | { [key: string]: Json };
function inspect(v: unknown, depth = 0, count = { n: 0 }): asserts v is Json {
  need(depth <= 32 && ++count.n <= 16_384, 'bounds_exceeded');
  if (typeof v === 'string') {
    need(Buffer.byteLength(v) <= 262_144, 'bounds_exceeded');
    for (let i = 0; i < v.length; i++) {
      const c = v.charCodeAt(i);
      if (c >= 0xd800 && c <= 0xdbff) {
        const low = v.charCodeAt(++i);
        need(low >= 0xdc00 && low <= 0xdfff, 'unicode_invalid');
      } else need(c < 0xdc00 || c > 0xdfff, 'unicode_invalid');
    }
  } else if (Array.isArray(v)) {
    need(v.length <= 1024, 'bounds_exceeded');
    for (const x of v) inspect(x, depth + 1, count);
  } else if (v !== null && typeof v === 'object') {
    const entries = Object.entries(v);
    need(entries.length <= 128, 'bounds_exceeded');
    for (const [k, x] of entries) {
      need(/^[\x00-\x7f]*$/.test(k), 'canonical_mismatch');
      inspect(k, depth + 1, count); inspect(x, depth + 1, count);
    }
  } else if (typeof v === 'number') {
    need(Number.isSafeInteger(v) && !Object.is(v, -0), 'number_forbidden');
  } else need(v === null || typeof v === 'boolean', 'schema_invalid');
}
export function canonical(v: unknown): Buffer {
  inspect(v);
  const emit = (x: Json): string => Array.isArray(x) ? '[' + x.map(emit).join(',') + ']' :
    x !== null && typeof x === 'object' ? '{' + Object.keys(x).sort().map(k => JSON.stringify(k) + ':' + emit(x[k]!)).join(',') + '}' : JSON.stringify(x);
  const raw = Buffer.from(emit(v));
  need(raw.length <= MAX_FRAME, 'bounds_exceeded'); return raw;
}
export function parse(raw: Uint8Array, exact = true): Json {
  need(raw.byteLength <= MAX_FRAME, 'bounds_exceeded');
  const value = parseJsonBytesStrict(raw);
  const bytes = canonical(value);
  if (exact) need(bytes.equals(raw), 'canonical_mismatch');
  return value as Json;
}
export const equal = (a: unknown, b: unknown): boolean => canonical(a).equals(canonical(b));
export const sha = (raw: Uint8Array): string => createHash('sha256').update(raw).digest('hex');
export function digest(domain: string, v: unknown): string {
  need(['plan', 'invocation', 'request', 'retry-slot', 'permit', 'consumption', 'receipt', 'settlement', 'export', 'prestart', 'dependencies', 'output'].includes(domain), 'unsupported_version');
  return sha(Buffer.concat([Buffer.from('Climax\0' + domain + '\0v1\0'), canonical(v)]));
}
export function unhex(v: string): Buffer {
  need(v.length <= 2 * MAX_FRAME && /^(?:[0-9a-f]{2})*$/.test(v), 'schema_invalid');
  return Buffer.from(v, 'hex');
}
export function freeze<T>(v: T): T {
  if (v !== null && typeof v === 'object') { for (const x of Object.values(v)) freeze(x); Object.freeze(v); }
  return v;
}
