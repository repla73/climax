/** Inert metadata/types. The separately bundled api.mjs is the M08 library entrance. */
export { schemaId, UnverifiedBytes } from '@climax/contracts';
export type { PublicRequest, IngressRequest, IngressControl, Projection, RetryClaim } from '@climax/contracts';
export const component = 'climax-ingress' as const;
