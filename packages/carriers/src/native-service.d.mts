import type {Carrier, CarrierConfiguration, CarrierClient, Target} from './core.mjs';
export function nativeServiceClient<S extends {revalidate(signal: AbortSignal): Promise<unknown>}>(
 configuration: Partial<CarrierConfiguration>, carrier: Carrier,
 service: {handle(input: unknown, session: S, signal: AbortSignal, beforeDispatch: () => void): Promise<{body: string}>},
 openSession: (signal: AbortSignal) => Promise<{session: S; release(): void | Promise<void>}>, targets: readonly Target[]
): CarrierClient;
