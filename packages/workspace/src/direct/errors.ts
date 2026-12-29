/** Closed transport/application failures. Never forward backend exception text. */
export type DirectFailure =
  | 'unauthenticated' | 'denied' | 'scope_changed' | 'csrf_invalid'
  | 'invalid' | 'unavailable' | 'busy' | 'timeout' | 'closed'
  | 'delivery_unconfirmed';

export class DirectError extends Error {
  constructor(readonly code: DirectFailure) {
    super(code);
    this.name = 'DirectError';
  }
}

export function requireDirect(condition: unknown, code: DirectFailure = 'invalid'): asserts condition {
  if (!condition) throw new DirectError(code);
}
