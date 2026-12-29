export type Carrier = 'chatgpt' | 'cloudflare' | 'tailscale';
export type CarrierConfiguration = Readonly<Record<Carrier, boolean>>;
export interface Target {readonly project_id: string; readonly host_ref: string; readonly host_generation: string}
export interface Binding<Q = unknown, R = unknown> {
  checkRequest(request: Q, selected: Target): void;
  checkResponse(response: R, request: Q, selected: Target): void;
}
export interface CarrierPort<Q = unknown, R = unknown> {
  exchange(request: Q, selected: Target, signal: AbortSignal): Promise<R>;
}
export class CarrierError extends Error {readonly code: string; constructor(code: string)}
export function requireCarrier(condition: unknown, code?: string): asserts condition;
export function object(value: unknown): Record<string, unknown>;
export function exact(value: unknown, fields: readonly string[]): Record<string, unknown>;
export function snapshot<T>(value: T, maxBytes?: number): Readonly<T>;
export function carrierConfiguration(value: unknown): CarrierConfiguration;
export function selectedTarget(value: unknown): Target;
export function sameTarget(a: Target, b: Target): boolean;
export class CarrierClient<Q = unknown, R = unknown> {
  constructor(configuration: Partial<Record<Carrier, boolean>>, ports: Partial<Record<Carrier, CarrierPort<Q, R>>>, binding: Binding<Q, R>);
  readonly configuration: CarrierConfiguration;
  dispatch(carrier: Carrier, target: Target, input: Q, signal: AbortSignal): Promise<R>;
  dispatchMany(carrier: Carrier, entries: readonly {target: Target; request: Q}[], signal: AbortSignal): Promise<ReadonlyArray<{
    target: Target; response: R | null; error: string | null;
  }>>;
}
