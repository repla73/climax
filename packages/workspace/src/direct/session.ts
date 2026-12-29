import { createHmac, randomBytes, timingSafeEqual } from 'node:crypto';
import type { Access } from '../model.js';
import type { ScopeRef } from '../domain/contracts.js';
import { DirectError, requireDirect } from './errors.js';
import { BoundedWork } from './work.js';

export const SESSION_LIMITS = Object.freeze({ credentialBytes: 4_096, cookieBytes: 8_192,
  projects: 32, targets: 16, pending: 16, verifyMs: 4_000, lifetimeMs: 3_600_000,
  csrfMs: 300_000 });

/** Verifier output is workspace authentication, never a Climax principal/grant. */
export interface VerifiedWorkspaceSession {
  readonly session_id: string;
  readonly subject: string;
  readonly revision: string;
  readonly expires_at: number;
}

export interface WorkspaceSessionVerifier {
  /** Verify original session material each time. Honor abort and release I/O. */
  verify(credential: string, signal: AbortSignal): Promise<VerifiedWorkspaceSession | null>;
}

/** Trusted, current workspace policy. These flags grant no host authority. */
export interface WorkspaceRule {
  readonly revision: string;
  readonly read: boolean;
  readonly write: boolean;
  readonly projects: readonly string[];
  readonly targets: readonly string[];
}

export interface SessionConfiguration {
  readonly home: Readonly<{ workspace: string; home: string; home_generation: string }>;
  readonly projects: readonly string[];
  readonly targets: readonly string[];
  /** Own application cookie only; never infer identity from another application. */
  readonly cookie: string;
}

export interface WorkspaceSession {
  readonly scope: ScopeRef;
  readonly projects: readonly string[];
  readonly targets: readonly string[];
  readonly write: boolean;
  /** Backend-only identity. Public DTOs must not serialize this object. */
  readonly verified: VerifiedWorkspaceSession;
  access(): Access | null;
  revalidate(signal: AbortSignal): Promise<void>;
  revoke(): void;
}

function exact(value: unknown, fields: readonly string[]): Record<string, unknown> {
  requireDirect(value !== null && typeof value === 'object' && !Array.isArray(value));
  const record = value as Record<string, unknown>;
  requireDirect(Object.keys(record).length === fields.length && fields.every(key => Object.hasOwn(record, key)));
  return record;
}

function label(value: unknown): string {
  requireDirect(typeof value === 'string' && /^[A-Za-z0-9][A-Za-z0-9_.:/+-]{0,127}(?![\s\S])/.test(value));
  return value;
}

function recordId(value: unknown): string {
  requireDirect(typeof value === 'string' && /^[A-Za-z0-9][A-Za-z0-9_.:-]{0,95}(?![\s\S])/.test(value));
  return value;
}

function identifiers(value: unknown, maximum: number, parse = label): readonly string[] {
  requireDirect(Array.isArray(value) && value.length <= maximum);
  const result = value.map(parse).sort();
  requireDirect(new Set(result).size === result.length);
  return Object.freeze(result);
}

function verified(value: unknown, now: number): VerifiedWorkspaceSession {
  const v = exact(value, ['session_id', 'subject', 'revision', 'expires_at']);
  requireDirect(Number.isSafeInteger(v.expires_at) && Number(v.expires_at) > now
    && Number(v.expires_at) <= now + SESSION_LIMITS.lifetimeMs, 'unauthenticated');
  return Object.freeze({ session_id: label(v.session_id), subject: label(v.subject),
    revision: label(v.revision), expires_at: Number(v.expires_at) });
}

function rule(value: unknown, configuration: SessionConfiguration): WorkspaceRule {
  const v = exact(value, ['revision', 'read', 'write', 'projects', 'targets']);
  requireDirect(typeof v.read === 'boolean' && typeof v.write === 'boolean');
  requireDirect(v.read === true, 'denied');
  const projects = identifiers(v.projects, SESSION_LIMITS.projects, recordId);
  const targets = identifiers(v.targets, SESSION_LIMITS.targets);
  requireDirect(projects.every(id => configuration.projects.includes(id))
    && targets.every(id => configuration.targets.includes(id)), 'denied');
  return Object.freeze({ revision: label(v.revision), read: true, write: v.write, projects, targets });
}

/**
 * Owns credential verification and request-scoped leases. There is no login,
 * default identity, durable session store, host grant or background refresh.
 */
export class WorkspaceAuthentication {
  readonly #configuration: SessionConfiguration;
  readonly #verifier: WorkspaceSessionVerifier;
  readonly #policy: (session: VerifiedWorkspaceSession) => WorkspaceRule | null;
  readonly #clock: () => number;
  readonly #work: BoundedWork;
  readonly #key = randomBytes(32);
  readonly #bindings = new WeakMap<WorkspaceSession, string>();
  #lastTime = 0;
  #closed = false;

  constructor(configuration: SessionConfiguration, verifier: WorkspaceSessionVerifier,
    policy: (session: VerifiedWorkspaceSession) => WorkspaceRule | null,
    clock: () => number = Date.now,
    limits: Readonly<{ pending: number; verifyMs: number }> = { pending: SESSION_LIMITS.pending, verifyMs: SESSION_LIMITS.verifyMs }) {
    exact(configuration, ['home', 'projects', 'targets', 'cookie']);
    const home = exact(configuration.home, ['workspace', 'home', 'home_generation']);
    const projects = identifiers(configuration.projects, SESSION_LIMITS.projects, recordId);
    const targets = identifiers(configuration.targets, SESSION_LIMITS.targets);
    requireDirect(typeof configuration.cookie === 'string'
      && /^(?:__Host-)?[A-Za-z][A-Za-z0-9_-]{0,63}(?![\s\S])/.test(configuration.cookie));
    requireDirect(typeof verifier?.verify === 'function' && typeof policy === 'function' && typeof clock === 'function');
    exact(limits, ['pending', 'verifyMs']);
    requireDirect(limits.pending <= SESSION_LIMITS.pending && limits.verifyMs <= SESSION_LIMITS.verifyMs);
    this.#configuration = Object.freeze({ home: Object.freeze({ workspace: recordId(home.workspace),
      home: recordId(home.home), home_generation: recordId(home.home_generation) }), projects, targets, cookie: configuration.cookie });
    this.#verifier = verifier;
    this.#policy = policy;
    this.#clock = clock;
    this.#work = new BoundedWork(limits.pending, limits.verifyMs);
  }

  get pendingVerifications(): number { return this.#work.pending; }

  close(): void {
    if (this.#closed) return;
    this.#closed = true;
    this.#work.close();
    this.#key.fill(0);
  }

  #now(): number {
    const current = this.#clock();
    requireDirect(Number.isSafeInteger(current) && current >= 0, 'unavailable');
    // A wall-clock rollback cannot revive a previously expired lease.
    this.#lastTime = Math.max(this.#lastTime, current);
    return this.#lastTime;
  }

  #mac(value: string): string { return createHmac('sha256', this.#key).update(value).digest('base64url'); }

  /** rawHeaders is deliberate: Node's merged header map hides duplicate Cookie fields. */
  credential(rawHeaders: readonly string[]): string {
    return ownCookie(rawHeaders, this.#configuration.cookie, true)!;
  }

  async #resolve(credential: string, signal: AbortSignal): Promise<{ session: VerifiedWorkspaceSession; policy: WorkspaceRule; binding: string }> {
    requireDirect(!this.#closed, 'closed');
    let input: unknown;
    try { input = await this.#work.run(signal, inner => this.#verifier.verify(credential, inner)); }
    catch (error) {
      if (error instanceof DirectError) throw error;
      throw new DirectError('unavailable');
    }
    requireDirect(!this.#closed && !signal.aborted, 'closed');
    requireDirect(input !== null, 'unauthenticated');
    let session: VerifiedWorkspaceSession, policy: WorkspaceRule;
    try {
      session = verified(input, this.#now());
      const allowed = this.#policy(session);
      requireDirect(allowed !== null, 'denied');
      policy = rule(allowed, this.#configuration);
    } catch (error) {
      if (error instanceof DirectError && ['denied', 'unauthenticated'].includes(error.code)) throw error;
      throw new DirectError('unauthenticated');
    }
    const binding = this.#mac(JSON.stringify([session, policy, this.#configuration.home]));
    return { session, policy, binding };
  }

  async open(rawHeaders: readonly string[], signal: AbortSignal): Promise<WorkspaceSession> {
    const credential = this.credential(rawHeaders);
    const initial = await this.#resolve(credential, signal);
    const scope = Object.freeze({ ...this.#configuration.home, visibility: initial.binding });
    let revoked = false;
    const access = (): Access | null => {
      if (revoked || this.#closed || this.#now() >= initial.session.expires_at) return null;
      // Existing repositories call their synchronous AccessProvider before and
      // after I/O. A current policy change must invalidate those checks too.
      try {
        const allowed = this.#policy(initial.session);
        requireDirect(allowed !== null, 'denied');
        const current = rule(allowed, this.#configuration);
        const binding = this.#mac(JSON.stringify([initial.session, current, this.#configuration.home]));
        requireDirect(binding === initial.binding, 'scope_changed');
      } catch {
        revoked = true;
        return null;
      }
      return { scope, read: true, write: initial.policy.write };
    };
    const session: WorkspaceSession = Object.freeze({ scope, projects: initial.policy.projects,
      targets: initial.policy.targets, write: initial.policy.write, verified: initial.session, access,
      revoke: (): void => { revoked = true; },
      revalidate: async (currentSignal: AbortSignal): Promise<void> => {
        requireDirect(access() !== null, 'denied');
        try {
          const current = await this.#resolve(credential, currentSignal);
          requireDirect(!revoked && current.binding === initial.binding, 'scope_changed');
          requireDirect(access() !== null, 'denied');
        } catch (error) {
          revoked = true;
          throw error;
        }
      } });
    this.#bindings.set(session, initial.binding);
    return session;
  }

  assertOwned(session: WorkspaceSession): void {
    requireDirect(this.#bindings.has(session) && session.access() !== null, 'denied');
  }

  owns(session: WorkspaceSession): boolean { return this.#bindings.has(session); }

  csrf(session: WorkspaceSession): string {
    this.assertOwned(session);
    const expiry = Math.min(session.verified.expires_at, this.#now() + SESSION_LIMITS.csrfMs);
    const payload = String(expiry);
    return payload + '.' + this.#mac('csrf\0' + this.#bindings.get(session)! + '\0' + payload);
  }

  checkCsrf(session: WorkspaceSession, token: unknown): void {
    this.assertOwned(session);
    requireDirect(typeof token === 'string' && /^[0-9]{1,16}\.[A-Za-z0-9_-]{43}(?![\s\S])/.test(token), 'csrf_invalid');
    const [expiry, signature] = token.split('.');
    const until = Number(expiry);
    requireDirect(Number.isSafeInteger(until) && until > this.#now()
      && until <= session.verified.expires_at && until <= this.#now() + SESSION_LIMITS.csrfMs, 'csrf_invalid');
    const expected = this.#mac('csrf\0' + this.#bindings.get(session)! + '\0' + expiry!);
    requireDirect(timingSafeEqual(Buffer.from(signature!), Buffer.from(expected)), 'csrf_invalid');
  }
}

/** Same strict own-cookie parsing for APIs and the login transport. */
export function ownCookie(rawHeaders: readonly string[], name: string, required = false): string | null {
    requireDirect(Array.isArray(rawHeaders) && rawHeaders.length % 2 === 0 && rawHeaders.length <= 128
      && rawHeaders.every(value => typeof value === 'string'), 'unauthenticated');
    let cookie: string | undefined;
    for (let i = 0; i < rawHeaders.length; i += 2) {
      if (rawHeaders[i]!.toLowerCase() !== 'cookie') continue;
      requireDirect(cookie === undefined, 'unauthenticated');
      cookie = rawHeaders[i + 1]!;
    }
    if (cookie === undefined && !required) return null;
    requireDirect(typeof cookie === 'string' && Buffer.byteLength(cookie) <= SESSION_LIMITS.cookieBytes
      && !/[^\x20-\x7e]/.test(cookie), 'unauthenticated');
    let credential: string | undefined;
    for (const entry of cookie.split(';')) {
      const part = entry.trim();
      const offset = part.indexOf('=');
      requireDirect(offset > 0, 'unauthenticated');
      if (part.slice(0, offset) !== name) continue;
      requireDirect(credential === undefined, 'unauthenticated');
      credential = part.slice(offset + 1);
    }
    if (credential === undefined && !required) return null;
    requireDirect(typeof credential === 'string' && credential.length > 0
      && credential.length <= SESSION_LIMITS.credentialBytes
      && /^[\x21\x23-\x2b\x2d-\x3a\x3c-\x5b\x5d-\x7e]+(?![\s\S])/.test(credential), 'unauthenticated');
    return credential;
}
