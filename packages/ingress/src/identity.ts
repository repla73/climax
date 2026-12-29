import { AsyncLocalStorage } from 'node:async_hooks';
import { randomUUID } from 'node:crypto';
import { McpServer } from '@modelcontextprotocol/sdk/server/mcp.js';
import { ListToolsRequestSchema, type Tool } from '@modelcontextprotocol/sdk/types.js';
import { z } from 'zod';
import { canonical, freeze, need, Rejected } from './bytes.js';
import {
  createExternalEvidenceVerifier,
  type Evidence,
  type ExternalVerificationProfile,
  type VerifiedExternalEvidence,
} from './oauth.js';
import type { JSONWebKeySet } from 'jose';

const fingerprint = z.string().regex(/^[0-9a-f]{64}$/);
const id = z.string().regex(/^[A-Za-z0-9][A-Za-z0-9._:/+-]{0,127}$/);
const generation = z.string().regex(/^(0|[1-9][0-9]{0,19})$/);
const projectionSchema = z.strictObject({
  schema:z.literal('climax.identity-projection/1'),
  authority:z.literal('identity_projection_only'),
  provider:id,
  mechanism:z.literal('oauth_jwt'),
  issuer:z.string().url().max(2048),
  resource:z.string().url().max(2048),
  fingerprint_key_id:id,
  subject:fingerprint,
  tenant:fingerprint.nullable(),
  client:fingerprint.nullable(),
  workspace:fingerprint.nullable(),
  scopes:z.array(z.string().regex(/^[A-Za-z0-9:._-]{1,128}$/)).max(32),
  missing_claims:z.array(z.enum(['tenant','client'])).max(2),
  mapping:z.enum(['matched','not_admitted','configuration_unavailable']),
  target:z.strictObject({
    hostname:id,
    project_id:id.nullable(),
    host_ref:id.nullable(),
    host_generation:generation.nullable(),
  }),
});
const emptyInput = z.strictObject({});
const identityOutput = z.strictObject({projection:projectionSchema});

export interface IdentityCaller {
  readonly verified: VerifiedExternalEvidence;
  readonly evidence: Evidence;
}
export interface ProtectedIdentityPort {
  /** Must independently verify evidence and derive only this caller's projection. */
  whoami(evidence: Evidence, signal: AbortSignal): Promise<unknown>;
}
export const identityCallerContext = new AsyncLocalStorage<Readonly<IdentityCaller>>();

export function createIdentityPrecheck(
  profile: ExternalVerificationProfile,
  jwks: JSONWebKeySet,
  clock = () => Date.now(),
) {
  const verify = createExternalEvidenceVerifier(profile,jwks,clock);
  return async (authorization: string | undefined): Promise<Readonly<IdentityCaller>> => {
    const verified = await verify(authorization);
    need(typeof authorization === 'string','invalid_token');
    return freeze({
      verified,
      evidence:{ref:'auth-'+randomUUID(),authorization},
    });
  };
}

/** One-tool discovery surface. It cannot submit/control operations or select a
 * CLImax principal. Original bearer evidence crosses only the protected port. */
export function createIdentityIngress(options: {
  profile: ExternalVerificationProfile;
  broker: ProtectedIdentityPort;
}): McpServer {
  const server = new McpServer(
    {name:'climax-identity',version:'0.0.0'},
    {capabilities:{tools:{}}},
  );
  const scopes=[...options.profile.discoveryScopes];
  const securitySchemes=[{type:'oauth2' as const,scopes}];
  const config={
    title:'CLImax identity',
    description:'Show only the authenticated caller’s verified CLImax identity projection.',
    inputSchema:emptyInput.shape,
    outputSchema:identityOutput.shape,
    annotations:{readOnlyHint:true,destructiveHint:false,idempotentHint:true,openWorldHint:false},
  };
  server.registerTool('climax_identity_whoami',config,async (_args: unknown,extra:{signal:AbortSignal})=>{
    try {
      const caller=identityCallerContext.getStore();need(caller,'invalid_token');
      extra.signal.throwIfAborted();
      const raw=await options.broker.whoami(caller.evidence,extra.signal);
      const projection=freeze(projectionSchema.parse(raw));
      need(canonical(projection).length<=8192,'projection_limit');
      return {
        content:[{type:'text' as const,text:'Authenticated identity projection available.'}],
        structuredContent:{projection},
      };
    } catch (error) {
      const code=error instanceof Rejected?error.code:'request_failed';
      return {isError:true,content:[{type:'text' as const,text:code}]};
    }
  });
  const descriptor:Tool & {securitySchemes:{type:'oauth2';scopes:string[]}[]}={
    name:'climax_identity_whoami',
    title:config.title,
    description:config.description,
    inputSchema:z.toJSONSchema(emptyInput,{target:'draft-7',io:'input'}) as Tool['inputSchema'],
    outputSchema:z.toJSONSchema(identityOutput,{target:'draft-7',io:'output'}) as Tool['outputSchema'],
    annotations:config.annotations,
    securitySchemes,
  };
  server.server.setRequestHandler(ListToolsRequestSchema,async()=>({tools:[descriptor]}));
  return server;
}
