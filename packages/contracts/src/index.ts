/** M02 data projections only; schema/prose and original committed bytes control. */
export type * from './schema.generated.js';
export type * from './native-observations.generated.js';
export type * from './native-backend.generated.js';
export const schemaId = 'urn:climax:contracts:1' as const;
export const canonicalVersion = 'climax-canonical-json/1' as const;

/** Opaque unverified bytes. Construction does not parse, validate or authorize. */
export class UnverifiedBytes {
  readonly #bytes: Uint8Array;
  constructor(bytes: Uint8Array) { this.#bytes = Uint8Array.from(bytes); }
  copyBytes(): Uint8Array { return Uint8Array.from(this.#bytes); }
}
