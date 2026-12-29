import type { IngressRequest, Owner, Principal, PublicRequest } from '@climax/contracts';
import type { Evidence, Prechecked } from './oauth.js';
import type { TargetSelection } from './target.js';
export type { TargetSelection } from './target.js';
export interface ParsedPublicRequest {
  readonly value: PublicRequest;
  readonly originalBytes: Uint8Array;
  readonly requestHex: string;
  readonly requestFingerprint: string;
  /** M01 digest excludes request_contract, which is compared in the existing slot. */
  readonly retrySlot: string;
}
export interface ProtectedBrokerPort {
  /** Protected public broker API: independently verify original evidence and bytes;
   * resolve the durable retry fence BEFORE new admission. No ingress-owned claims. */
  submit(envelope: Uint8Array, evidence: Evidence, signal: AbortSignal): Promise<Uint8Array>;
  /** Resolve recorded owner and caller access; no current route or native stores. */
  control(envelope: Uint8Array, evidence: Evidence, signal: AbortSignal): Promise<Uint8Array>;
  /** Broker-owned read projection over exact M01 operation/physical records. */
  inspect(envelope: Uint8Array, evidence: Evidence, signal: AbortSignal): Promise<Uint8Array>;
}
export interface IngressOptions {
  broker: ProtectedBrokerPort;
  routes: Readonly<Record<string, IngressRequest['route']>>;
}
export interface SubmitInput {
  requestBytes: Uint8Array; caller: Prechecked; signal: AbortSignal;
  /** Optional for older callers. Host control always supplies the explicit target. */
  target?: TargetSelection;
}
export interface ControlInput {
  action: 'status' | 'cancel' | 'collect'; owner: Owner; requestId: string;
  cursor: number; caller: Prechecked; signal: AbortSignal;
}
export interface InspectInput {
  view: 'status' | 'operation' | 'approval' | 'evidence' | 'receipt' | 'collection';
  owner: Owner; attemptId: string | null; requestId: string; cursor: number;
  caller: Prechecked; signal: AbortSignal;
}
export type { Principal };
