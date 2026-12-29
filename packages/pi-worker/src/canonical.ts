import { createHash } from 'node:crypto';
import { TextDecoder } from 'node:util';
export class Rejected extends Error {
  constructor(readonly code: string) { super(code); }
}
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
  let text: string;
  try { text = new TextDecoder('utf-8', { fatal: true, ignoreBOM: true }).decode(raw); }
  catch { throw new Rejected('unicode_invalid'); }
  let at = 0, nodes = 0;
  const ws = () => { while (at < text.length && /[\x20\x09\x0a\x0d]/.test(text[at]!)) at++; };
  function string(): string {
    const start = at++; let escaped = false;
    while (at < text.length) {
      const c = text[at++];
      if (c === '"' && !escaped) {
        try { return JSON.parse(text.slice(start, at)) as string; }
        catch { throw new Rejected('json_invalid'); }
      }
      escaped = !escaped && c === '\\';
    }
    throw new Rejected('json_invalid');
  }
  function value(depth: number): Json {
    need(depth <= 32 && ++nodes <= 16_384, 'bounds_exceeded'); ws();
    const c = text[at];
    if (c === '"') return string();
    if (c === '{') {
      at++; ws(); const out: { [key: string]: Json } = Object.create(null); let members = 0;
      if (text[at] === '}') { at++; return out; }
      for (;;) {
        need(++members <= 128, 'bounds_exceeded'); ws(); need(text[at] === '"', 'json_invalid');
        const key = string(); need(!Object.hasOwn(out, key), 'duplicate_key');
        ws(); need(text[at++] === ':', 'json_invalid'); out[key] = value(depth + 1); ws();
        const end = text[at++]; if (end === '}') return out; need(end === ',', 'json_invalid');
      }
    }
    if (c === '[') {
      at++; ws(); const out: Json[] = [];
      if (text[at] === ']') { at++; return out; }
      for (;;) {
        need(out.length < 1024, 'bounds_exceeded'); out.push(value(depth + 1)); ws();
        const end = text[at++]; if (end === ']') return out; need(end === ',', 'json_invalid');
      }
    }
    for (const [token, v] of [['true', true], ['false', false], ['null', null]] as const) {
      if (text.startsWith(token, at)) { at += token.length; return v; }
    }
    const rest = text.slice(at);
    need(!/^(NaN|Infinity|-Infinity)/.test(rest), 'number_forbidden');
    const m = /^-?(?:0|[1-9][0-9]*)(?:\.[0-9]+)?(?:[eE][+-]?[0-9]+)?/.exec(rest);
    need(m, 'json_invalid'); const token = m[0]; at += token.length;
    need(!/[.eE]/.test(token) && token !== '-0' && Number.isSafeInteger(Number(token)), 'number_forbidden');
    return Number(token);
  }
  const v = value(0); ws(); need(at === text.length, 'json_invalid');
  const bytes = canonical(v); if (exact) need(bytes.equals(raw), 'canonical_mismatch'); return v;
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
