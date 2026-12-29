import { createHash, timingSafeEqual } from 'node:crypto';
import { IngressError, ingressAssert } from './errors.js';

export function sha256Hex(value: Uint8Array | string): string {
  return createHash('sha256').update(value).digest('hex');
}

export function bytesToHex(value: Uint8Array): string {
  return Buffer.from(value).toString('hex');
}

export function hexToBytes(value: string, maxBytes: number): Uint8Array {
  ingressAssert(value.length % 2 === 0, 'protocol_invalid', 'hex carrier has odd length');
  ingressAssert(value.length <= maxBytes * 2, 'bounds_exceeded', 'hex carrier exceeds byte limit');
  ingressAssert(/^(?:[0-9a-f]{2})*$/.test(value), 'protocol_invalid', 'hex carrier is not canonical lowercase hex');
  return Uint8Array.from(Buffer.from(value, 'hex'));
}

export function utf8(value: string): Uint8Array {
  return new TextEncoder().encode(value);
}

export function decodeBase64Url(value: string, maxBytes: number): Uint8Array {
  ingressAssert(value.length > 0, 'auth_invalid', 'empty JWT segment');
  ingressAssert(value.length <= maxBytes * 2, 'bounds_exceeded', 'JWT segment exceeds limit');
  ingressAssert(/^[A-Za-z0-9_-]+$/.test(value), 'auth_invalid', 'invalid base64url JWT segment');
  const output = Uint8Array.from(Buffer.from(value, 'base64url'));
  ingressAssert(output.length <= maxBytes, 'bounds_exceeded', 'decoded JWT segment exceeds limit');
  ingressAssert(Buffer.from(output).toString('base64url') === value, 'auth_invalid', 'non-canonical base64url JWT segment');
  return output;
}

export function constantTimeTextEqual(left: string, right: string): boolean {
  const a = Buffer.from(left, 'utf8');
  const b = Buffer.from(right, 'utf8');
  if (a.length !== b.length) return false;
  return timingSafeEqual(a, b);
}

export function stableDigest(parts: readonly string[]): string {
  const hash = createHash('sha256');
  hash.update('climax.ingress.stable-digest/1\0', 'utf8');
  for (const part of parts) {
    if (part.includes('\0')) throw new IngressError('protocol_invalid', 'digest part contains NUL');
    hash.update(String(Buffer.byteLength(part, 'utf8')), 'utf8');
    hash.update(':', 'utf8');
    hash.update(part, 'utf8');
    hash.update('\0', 'utf8');
  }
  return hash.digest('hex');
}
