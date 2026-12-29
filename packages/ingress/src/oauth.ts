import { decodeBase64Url } from './crypto.js';
import { randomUUID } from 'node:crypto';
import { createLocalJWKSet, jwtVerify, type JSONWebKeySet } from 'jose';
import type { Principal } from '@climax/contracts';
import { canonical, freeze, need, parse, Rejected } from './bytes.js';
import { shape } from './contracts.js';

export const SCOPES = ['climax:read', 'climax:execute', 'climax:control'] as const;
export interface OAuthProfile {
  issuer: string;
  resource: string;
  discoveryUrl: string;
  authorizationEndpoint: string;
  tokenEndpoint: string;
  jwksUri: string;
  clientId: string;
  clientBindingClaim: 'azp' | 'client_id';
  redirectUri: string;
  issuerResponse: boolean;
  /** One explicit local project, never derived from UI/session/request metadata. */
  project: string;
}
export interface Evidence {
  readonly ref: string;
  /** Original incoming header; only a protected broker boundary may receive it. */
  readonly authorization: string;
}
export interface Prechecked {
  readonly principal: Principal;
  readonly clientId: string;
  readonly scopes: readonly string[];
  readonly evidence: Evidence;
}
export interface ExternalVerificationProfile {
  readonly id: string;
  readonly issuer: string;
  readonly resource: string;
  readonly clientClaim: 'azp' | 'client_id';
  readonly workspaceClaim: string | null;
  readonly discoveryScopes: readonly string[];
}
export interface VerifiedExternalEvidence {
  readonly schema: 'climax.verified-external/1';
  readonly provider: string;
  readonly issuer: string;
  readonly resource: string;
  readonly subject: string;
  readonly tenant: string | null;
  readonly client: string | null;
  readonly workspace: string | null;
  readonly scopes: readonly string[];
}
export function checkProfile(input: OAuthProfile): Readonly<OAuthProfile> {
  const p = structuredClone(input);
  for (const k of ['issuer','resource','discoveryUrl','authorizationEndpoint','tokenEndpoint','jwksUri','redirectUri'] as const) {
    const u = new URL(p[k]);
    need(u.href === p[k] && !u.username && !u.password && !u.hash && !u.search, 'oauth_configuration');
    need(u.protocol === 'https:' || (u.protocol === 'http:' && u.hostname === '127.0.0.1'), 'oauth_configuration');
  }
  for (const k of ['discoveryUrl','authorizationEndpoint','tokenEndpoint','jwksUri'] as const)
    need(new URL(p[k]).origin === new URL(p.issuer).origin, 'oauth_configuration');
  need(p.clientBindingClaim === 'azp' || p.clientBindingClaim === 'client_id', 'oauth_configuration');
  shape(p.project, 'id'); shape(p.issuer, 'id');
  need(typeof p.clientId === 'string' && p.clientId.length > 0 && p.clientId.length <= 2048, 'oauth_configuration');
  need(typeof p.issuerResponse === 'boolean', 'oauth_configuration');
  return freeze(p);
}
/** Discovery is data, never permission to select a new issuer, key URL or client. */
export function checkDiscovery(p: OAuthProfile, value: unknown): void {
  const d = value as Record<string, unknown>;
  need(d && d.issuer === p.issuer && d.authorization_endpoint === p.authorizationEndpoint &&
    d.token_endpoint === p.tokenEndpoint && d.jwks_uri === p.jwksUri, 'oauth_discovery');
  const contains = (key: string, item: string) => Array.isArray(d[key]) && (d[key] as unknown[]).includes(item);
  need(contains('code_challenge_methods_supported','S256') && contains('response_types_supported','code') &&
    contains('grant_types_supported','authorization_code') && contains('token_endpoint_auth_methods_supported','none'), 'oauth_discovery');
  need(SCOPES.every(s => contains('scopes_supported',s)), 'oauth_discovery');
  need((d.authorization_response_iss_parameter_supported === true) === p.issuerResponse, 'oauth_discovery');
}
export function resourceMetadata(p: OAuthProfile) {
  return { resource: p.resource, authorization_servers: [p.issuer], scopes_supported: [...SCOPES], bearer_methods_supported: ['header'] };
}
export function challenge(p: OAuthProfile, scope = 'climax:read', invalid = false): string {
  return 'Bearer resource_metadata="' + new URL('/.well-known/oauth-protected-resource', p.resource).href +
    '", scope="' + scope + '"' + (invalid ? ', error="invalid_token"' : '');
}
/** Pure client/AS qualification predicates; ingress neither registers clients nor exchanges codes. */
export function checkAuthorize(p: OAuthProfile, q: URLSearchParams): void {
  const keys = ['client_id','redirect_uri','response_type','scope','resource','state','code_challenge','code_challenge_method'];
  need([...q.keys()].every(k => keys.includes(k)) && keys.every(k => q.getAll(k).length === 1), 'oauth_request');
  need(q.get('client_id') === p.clientId && q.get('redirect_uri') === p.redirectUri && q.get('resource') === p.resource &&
    q.get('response_type') === 'code' && q.get('code_challenge_method') === 'S256', 'oauth_request');
  need(/^[A-Za-z0-9_-]{43}$/.test(q.get('code_challenge')!) && /^[A-Za-z0-9_-]{32,128}$/.test(q.get('state')!), 'oauth_request');
  const scopes = q.get('scope')!.split(' ');
  need(scopes.length > 0 && new Set(scopes).size === scopes.length && scopes.every(s => (SCOPES as readonly string[]).includes(s)), 'oauth_scope');
}
export function checkCallback(p: OAuthProfile, callback: string, state: string): string {
  const u = new URL(callback); const q = new URLSearchParams(u.search); u.search = '';
  need(u.href === p.redirectUri && q.getAll('state').length === 1 && q.get('state') === state, 'oauth_callback');
  need([...q.keys()].every(k => ['state','iss','code','error','error_description'].includes(k)), 'oauth_callback');
  need(q.getAll('iss').length <= 1 && (!p.issuerResponse || q.get('iss') === p.issuer) &&
    (!q.has('iss') || q.get('iss') === p.issuer), 'oauth_callback');
  need(!q.has('error') && !q.has('error_description') && q.getAll('code').length === 1 && /^[A-Za-z0-9_-]{1,256}$/.test(q.get('code')!), 'oauth_callback');
  return q.get('code')!;
}
export function createPrecheck(profile: OAuthProfile, discovery: unknown, jwks: JSONWebKeySet, clock = () => Date.now()) {
  const p = checkProfile(profile); checkDiscovery(p, discovery);
  // Keys are a bounded authenticated/configured snapshot. No token-driven or ambient JWKS fetch.
  need(canonical(jwks).length <= 65536 && Array.isArray(jwks.keys) && jwks.keys.length > 0 && jwks.keys.length <= 8, 'oauth_jwks');
  const ids = new Set<string>();
  for (const k of jwks.keys) {
    need(k.kty === 'RSA' && typeof k.kid === 'string' && k.kid.length <= 128 && !ids.has(k.kid) &&
      !['d','p','q','dp','dq','qi','oth','k'].some(x => Object.hasOwn(k,x)) &&
      (k.alg === undefined || k.alg === 'RS256') && (k.use === undefined || k.use === 'sig'), 'oauth_jwks');
    ids.add(k.kid);
  }
  const keyset = createLocalJWKSet(structuredClone(jwks));
  return async (authorization: string | undefined): Promise<Prechecked> => {
    try {
      need(typeof authorization === 'string' && authorization.length <= 16384 && /^Bearer [A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+$/.test(authorization), 'invalid_token');
      const token = authorization.slice(7);
      // Reject ambiguous JSON before JOSE parses it; retain the signed compact bytes unchanged.
      for (const part of token.split('.').slice(0,2)) parse(decodeBase64Url(part!, 16384), false);
      const {payload, protectedHeader} = await jwtVerify(token, keyset, { issuer:p.issuer, audience:p.resource,
        algorithms:['RS256'], requiredClaims:['iss','sub','aud','exp','iat'], clockTolerance:0, currentDate:new Date(clock()) });
      need(typeof protectedHeader.kid === 'string' && !protectedHeader.jku && !protectedHeader.jwk && !protectedHeader.x5u, 'invalid_token');
      need(payload.iat! <= clock()/1000 && payload.exp! > payload.iat! && payload.exp! - payload.iat! <= 3600, 'invalid_token');
      need(payload.resource === undefined || payload.resource === p.resource, 'invalid_token');
      need(payload.azp === undefined || payload.client_id === undefined || payload.azp === payload.client_id, 'invalid_token');
      need(payload[p.clientBindingClaim] === p.clientId, 'invalid_token');
      need(typeof payload.scope === 'string', 'invalid_token');
      const scopes = payload.scope.split(' ');
      need(scopes.length <= 32 && scopes.every(s => /^[A-Za-z0-9:._-]{1,128}$/.test(s)) && new Set(scopes).size === scopes.length, 'invalid_token');
      // dct is Descope's active tenant claim. No default tenant or caller-chosen project.
      const principal = shape<Principal>({issuer:payload.iss,subject:payload.sub,tenant:payload.dct,project:p.project}, 'principal');
      return freeze({principal,clientId:p.clientId,scopes,evidence:{ref:'auth-'+randomUUID(),authorization}});
    } catch { throw new Rejected('invalid_token'); }
  };
}


/** Shared strict signed-JWT primitive. Keys/issuer/audience are configured
 * snapshots, never selected from a token or a discovery/network response. */
function configuredJwt(issuer: string, audience: string, jwks: JSONWebKeySet, clock: () => number) {
  need(canonical(jwks).length <= 65536 && Array.isArray(jwks.keys) && jwks.keys.length > 0 && jwks.keys.length <= 8, 'oauth_jwks');
  const ids = new Set<string>();
  for (const k of jwks.keys) {
    need(k.kty === 'RSA' && typeof k.kid === 'string' && k.kid.length <= 128 && !ids.has(k.kid) &&
      !['d','p','q','dp','dq','qi','oth','k'].some(x => Object.hasOwn(k,x)) &&
      (k.alg === undefined || k.alg === 'RS256') && (k.use === undefined || k.use === 'sig'), 'oauth_jwks');
    ids.add(k.kid);
  }
  const keyset = createLocalJWKSet(structuredClone(jwks));
  return async (token: string) => {
    need(typeof token === 'string' && token.length <= 16377 && /^[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+$/.test(token), 'invalid_token');
    for (const part of token.split('.').slice(0, 2)) parse(decodeBase64Url(part!, 16384), false);
    const now = clock();
    need(Number.isSafeInteger(now) && now >= 0, 'invalid_token');
    const { payload, protectedHeader } = await jwtVerify(token, keyset, {
      issuer, audience, algorithms: ['RS256'], requiredClaims: ['iss','sub','aud','exp','iat'],
      clockTolerance: 0, currentDate: new Date(now),
    });
    need(typeof protectedHeader.kid === 'string' && !protectedHeader.jku && !protectedHeader.jwk && !protectedHeader.x5u, 'invalid_token');
    need(typeof payload.sub === 'string' && payload.sub.length > 0 && payload.sub.length <= 2048, 'invalid_token');
    need(Number.isSafeInteger(payload.iat) && Number.isSafeInteger(payload.exp)
      && payload.iat! <= now / 1000 && payload.exp! > payload.iat! && payload.exp! - payload.iat! <= 3600, 'invalid_token');
    return payload;
  };
}

/** Broker-owned external verifier profile. This verifies original bearer bytes but
 * deliberately does not choose a CLImax principal; host policy mapping remains in
 * the protected broker authority domain. */
export function createExternalEvidenceVerifier(
  profile: ExternalVerificationProfile,
  jwks: JSONWebKeySet,
  clock = () => Date.now(),
) {
  const p = structuredClone(profile);
  need(typeof p.id === 'string' && /^[A-Za-z0-9][A-Za-z0-9._:/+-]{0,127}$/.test(p.id), 'oauth_configuration');
  for (const key of ['issuer','resource'] as const) {
    const u = new URL(p[key]);
    need(u.href === p[key] && u.protocol === 'https:' && !u.username && !u.password && !u.hash && !u.search, 'oauth_configuration');
  }
  need(p.clientClaim === 'azp' || p.clientClaim === 'client_id', 'oauth_configuration');
  need(p.workspaceClaim === null || /^[A-Za-z][A-Za-z0-9_]{0,63}$/.test(p.workspaceClaim), 'oauth_configuration');
  need(Array.isArray(p.discoveryScopes) && p.discoveryScopes.length > 0 && p.discoveryScopes.length <= 8 &&
    new Set(p.discoveryScopes).size === p.discoveryScopes.length &&
    p.discoveryScopes.every(s => /^[A-Za-z0-9:._-]{1,128}$/.test(s)), 'oauth_configuration');
  const verifyJwt = configuredJwt(p.issuer, p.resource, jwks, clock);
  const optionalString = (value: unknown) =>
    value === undefined ? null : (typeof value === 'string' && value.length > 0 && value.length <= 2048 ? value : (() => { throw new Rejected('invalid_token'); })());
  return async (authorization: string | undefined): Promise<Readonly<VerifiedExternalEvidence>> => {
    try {
      need(typeof authorization === 'string' && authorization.length <= 16384 &&
        /^Bearer [A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+$/.test(authorization), 'invalid_token');
      const token = authorization.slice(7);
      const payload = await verifyJwt(token);
      need(payload.resource === undefined || payload.resource === p.resource, 'invalid_token');
      need(payload.azp === undefined || payload.client_id === undefined || payload.azp === payload.client_id, 'invalid_token');
      need(typeof payload.scope === 'string', 'invalid_token');
      const scopes = payload.scope.split(' ');
      need(scopes.length <= 32 && scopes.every(s => /^[A-Za-z0-9:._-]{1,128}$/.test(s)) &&
        new Set(scopes).size === scopes.length && p.discoveryScopes.some(s => scopes.includes(s)), 'invalid_token');
      const client = optionalString(payload[p.clientClaim]);
      const tenant = optionalString(payload.dct);
      const workspace = p.workspaceClaim === null ? null : optionalString(payload[p.workspaceClaim]);
      return freeze({
        schema:'climax.verified-external/1' as const,provider:p.id,issuer:p.issuer,resource:p.resource,
        subject:payload.sub!,tenant,client,workspace,scopes,
      });
    } catch {
      throw new Rejected('invalid_token');
    }
  };
}

/** Browser login identity only. No principal, grant, host mapping or bearer is
 * returned. The resource token and OIDC ID token must name the same subject. */
export function createWorkspaceIdentityVerifier(profile: ExternalVerificationProfile & { readonly clientId: string },
  jwks: JSONWebKeySet, clock = () => Date.now()) {
  need(typeof profile.clientId === 'string' && profile.clientId.length > 0 && profile.clientId.length <= 2048, 'oauth_configuration');
  const clientId = profile.clientId, clientClaim = profile.clientClaim, resourceId = profile.resource;
  const external = createExternalEvidenceVerifier(profile, jwks, clock);
  const verifyIdentity = configuredJwt(profile.issuer, clientId, jwks, clock);
  const verifyResource = configuredJwt(profile.issuer, profile.resource, jwks, clock);
  return async (accessToken: string, idToken: string, nonce: string): Promise<Readonly<{ subject: string; expiresAt: number }>> => {
    try {
      const evidence = await external('Bearer ' + accessToken);
      need(evidence.client === clientId, 'invalid_token');
      const identity = await verifyIdentity(idToken), resource = await verifyResource(accessToken);
      need(identity.sub === evidence.subject && identity.aud === clientId && identity.nonce === nonce
        && typeof nonce === 'string' && /^[A-Za-z0-9_-]{43}$/.test(nonce), 'invalid_token');
      need(identity.azp === undefined || identity.azp === clientId, 'invalid_token');
      need(identity.client_id === undefined || identity.client_id === clientId, 'invalid_token');
      need(resource[clientClaim] === clientId && resource.aud === resourceId, 'invalid_token');
      return Object.freeze({ subject: evidence.subject, expiresAt: Math.min(identity.exp!, resource.exp!) * 1000 });
    } catch { throw new Rejected('invalid_token'); }
  };
}
