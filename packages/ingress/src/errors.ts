/** Closed public error messages; details stay inside the local caller/test boundary. */
export class IngressError extends Error {
  constructor(readonly code: string, message = code, readonly retryable = false) {
    super(message); this.name = 'IngressError';
  }
}
export function ingressAssert(condition: unknown, code: string, message = code): asserts condition {
  if (!condition) throw new IngressError(code, message);
}
export function throwIfAborted(signal?: AbortSignal): void {
  if (signal?.aborted) throw new IngressError('cancelled');
}
