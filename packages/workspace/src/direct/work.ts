import { DirectError, requireDirect } from './errors.js';

/** A bounded I/O owner, not a scheduler or retry queue. */
export class BoundedWork {
  readonly #active = new Set<AbortController>();
  #closed = false;

  constructor(readonly capacity: number, readonly timeoutMs: number) {
    requireDirect(Number.isSafeInteger(capacity) && capacity >= 1 && capacity <= 32);
    requireDirect(Number.isSafeInteger(timeoutMs) && timeoutMs >= 1 && timeoutMs <= 30_000);
  }

  /** Includes non-cooperative work which has not acknowledged cancellation. */
  get pending(): number { return this.#active.size; }

  close(): void {
    if (this.#closed) return;
    this.#closed = true;
    for (const controller of this.#active) controller.abort(new DirectError('closed'));
  }

  async run<T>(signal: AbortSignal, operation: (signal: AbortSignal) => Promise<T>): Promise<T> {
    requireDirect(!this.#closed, 'closed');
    requireDirect(!signal.aborted, 'closed');
    requireDirect(this.#active.size < this.capacity, 'busy');
    const controller = new AbortController();
    this.#active.add(controller);
    let rejectAbort: (error: DirectError) => void = () => {};
    const cancelled = new Promise<never>((_, reject) => { rejectAbort = reject; });
    void cancelled.catch(() => {});
    const aborted = (): void => {
      const reason: unknown = controller.signal.reason;
      rejectAbort(reason instanceof DirectError ? reason : new DirectError('closed'));
    };
    controller.signal.addEventListener('abort', aborted, { once: true });
    const abortParent = (): void => controller.abort(new DirectError('closed'));
    signal.addEventListener('abort', abortParent, { once: true });
    const timer = setTimeout(() => controller.abort(new DirectError('timeout')), this.timeoutMs);
    if (signal.aborted) abortParent();

    // Reserve before starting. A public timeout never frees an unacknowledged
    // operation's slot or starts a replacement in the background.
    const work = Promise.resolve().then(() => {
      if (controller.signal.aborted) throw new DirectError('closed');
      return operation(controller.signal);
    });
    const release = (): void => { this.#active.delete(controller); };
    void work.then(release, release);
    try {
      const value = await Promise.race([work, cancelled]);
      if (controller.signal.aborted) {
        const reason: unknown = controller.signal.reason;
        throw reason instanceof DirectError ? reason : new DirectError('closed');
      }
      return value;
    } finally {
      clearTimeout(timer);
      controller.signal.removeEventListener('abort', aborted);
      signal.removeEventListener('abort', abortParent);
    }
  }
}
