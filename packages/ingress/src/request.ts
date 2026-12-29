import type { Principal, PublicRequest } from '@climax/contracts';
import { bytesToHex, sha256Hex, stableDigest } from './crypto.js';
import { ingressAssert } from './errors.js';
import { INGRESS_LIMITS } from './limits.js';
import { parse, digest, equal } from './bytes.js';
import { shape } from './contracts.js';
import type { ParsedPublicRequest } from './types.js';

export function principalKey(principal: Principal): string {
  return stableDigest(['principal', principal.issuer, principal.subject, principal.tenant, principal.project]);
}

export function principalsEqual(left: Principal, right: Principal): boolean {
  return left.issuer === right.issuer
    && left.subject === right.subject
    && left.tenant === right.tenant
    && left.project === right.project;
}

export function parsePublicRequestBytes(bytes: Uint8Array): ParsedPublicRequest {
  ingressAssert(bytes.length > 0, 'protocol_invalid', 'public request is empty');
  ingressAssert(bytes.length <= INGRESS_LIMITS.maxRequestBytes, 'bounds_exceeded', 'public request exceeds contract limit');
  const root = shape<PublicRequest>(parse(bytes), 'public-request');
  const retry = root.retry;
  ingressAssert(principalsEqual(retry.principal, root.target_identity.principal), 'binding_mismatch');
  ingressAssert(retry.request_contract === root.schema && retry.scope.host_ref === root.target_identity.host_ref, 'binding_mismatch');
  ingressAssert(retry.scope.kind === 'host' ? root.target_identity.workspace === null :
    retry.scope.workspace_ref === root.target_identity.workspace?.ref, 'binding_mismatch');
  ingressAssert(equal(root.bounds.scope, retry.scope), 'binding_mismatch');
  const originalBytes = Uint8Array.from(bytes);
  const value = root as unknown as PublicRequest;
  return Object.freeze({
    value,
    originalBytes,
    requestHex: bytesToHex(originalBytes),
    requestFingerprint: sha256Hex(originalBytes),
    retrySlot: digest('retry-slot', {principal:retry.principal,scope:retry.scope,namespace:retry.namespace,key:retry.key}),
  });
}
