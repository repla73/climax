import type { Principal } from '@climax/contracts';
import { IngressError, ingressAssert, throwIfAborted } from './errors.js';
import { INGRESS_LIMITS } from './limits.js';
import { principalKey } from './request.js';

interface PendingOperation {
  readonly execute: (signal: AbortSignal) => Promise<unknown>;
  readonly resolve: (value: unknown) => void;
  readonly reject: (reason: unknown) => void;
  readonly externalSignal: AbortSignal | undefined;
  readonly reserved: boolean;
  onExternalAbort: (() => void) | undefined;
}

interface SessionState {
  readonly principal: string;
  readonly controller: AbortController;
  readonly queue: PendingOperation[];
  inFlight: number;
}

export class BoundedSessionRegistry {
  readonly #sessions = new Map<string, SessionState>();
  readonly #maxSessions: number;
  readonly #maxInFlight: number;
  readonly #maxQueued: number;

  constructor(options: {
    readonly maxSessions?: number;
    readonly maxInFlightPerSession?: number;
    readonly maxQueuedPerSession?: number;
  } = {}) {
    this.#maxSessions = options.maxSessions ?? INGRESS_LIMITS.maxSessions;
    this.#maxInFlight = options.maxInFlightPerSession ?? INGRESS_LIMITS.maxInFlightPerSession;
    this.#maxQueued = options.maxQueuedPerSession ?? INGRESS_LIMITS.maxQueuedPerSession;
    for (const [name, value] of Object.entries({
      maxSessions: this.#maxSessions,
      maxInFlight: this.#maxInFlight,
      maxQueued: this.#maxQueued,
    })) {
      ingressAssert(Number.isSafeInteger(value) && value >= (name === 'maxQueued' ? 0 : 1) && value <= 4_096,
        'bounds_exceeded', `${name} is outside supported bounds`);
    }
  }

  async run<T>(
    sessionId: string,
    principal: Principal,
    operation: (signal: AbortSignal) => Promise<T>,
    externalSignal?: AbortSignal,
    reserved = false,
  ): Promise<T> {
    ingressAssert(/^[A-Za-z0-9][A-Za-z0-9._:/+-]{0,127}$/.test(sessionId),
      'protocol_invalid', 'session id is invalid');
    throwIfAborted(externalSignal);
    const key = principalKey(principal);
    let current = this.#sessions.get(sessionId);
    if (current === undefined) {
      ingressAssert(this.#sessions.size < this.#maxSessions, 'queue_full', 'session limit reached');
      current = { principal: key, controller: new AbortController(), queue: [], inFlight: 0 };
      this.#sessions.set(sessionId, current);
    } else if (current.principal !== key) {
      throw new IngressError('session_conflict', 'session is already bound to another principal');
    }
    const session = current;

    return await new Promise<T>((resolve, reject) => {
      const pending: PendingOperation = {
        execute: async (signal) => await operation(signal),
        resolve: (value) => resolve(value as T),
        reject,
        externalSignal, reserved,
        onExternalAbort: undefined,
      };
      if (session.inFlight < this.#maxInFlight + (reserved ? 1 : 0)) {
        this.#start(session, pending);
        return;
      }
      if (session.queue.length >= this.#maxQueued) {
        reject(new IngressError('queue_full', 'session queue is full', true));
        return;
      }
      if (externalSignal !== undefined) {
        pending.onExternalAbort = (): void => {
          const index = session.queue.indexOf(pending);
          if (index >= 0) session.queue.splice(index, 1);
          reject(new IngressError('cancelled', 'queued request cancelled'));
        };
        externalSignal.addEventListener('abort', pending.onExternalAbort, { once: true });
      }
      session.queue.push(pending);
    });
  }

  close(sessionId: string): void {
    const session = this.#sessions.get(sessionId);
    if (session === undefined) return;
    this.#sessions.delete(sessionId);
    session.controller.abort();
    for (const pending of session.queue.splice(0)) {
      if (pending.externalSignal !== undefined && pending.onExternalAbort !== undefined) {
        pending.externalSignal.removeEventListener('abort', pending.onExternalAbort);
      }
      pending.reject(new IngressError('cancelled', 'session closed'));
    }
  }

  closeAll(): void {
    for (const sessionId of [...this.#sessions.keys()]) this.close(sessionId);
  }

  get size(): number {
    return this.#sessions.size;
  }

  #start(session: SessionState, pending: PendingOperation): void {
    if (pending.externalSignal !== undefined && pending.onExternalAbort !== undefined) {
      pending.externalSignal.removeEventListener('abort', pending.onExternalAbort);
    }
    session.inFlight += 1;
    const signal = pending.externalSignal ? AbortSignal.any([session.controller.signal, pending.externalSignal]) : session.controller.signal;
    void pending.execute(signal).then(pending.resolve, pending.reject).finally(() => {
      session.inFlight -= 1;
      this.#drain(session);
    });
  }

  #drain(session: SessionState): void {
    while (!session.controller.signal.aborted && session.inFlight < this.#maxInFlight) {
      const pending = session.queue.shift();
      if (pending === undefined) return;
      if (pending.externalSignal?.aborted) {
        pending.reject(new IngressError('cancelled', 'queued request cancelled'));
        continue;
      }
      this.#start(session, pending);
    }
  }
}
