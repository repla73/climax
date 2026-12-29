export const INGRESS_LIMITS = Object.freeze({
  maxRequestBytes: 131072, maxMessageBytes: 524288, maxSessions: 32,
  maxInFlightPerSession: 4, maxQueuedPerSession: 0, bodyMs: 1000,
});
export type IngressLimits = typeof INGRESS_LIMITS;
