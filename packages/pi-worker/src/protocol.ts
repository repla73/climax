import { Ajv2020 } from 'ajv/dist/2020.js';
import type { Component, PiRequest, PiUpdate, Plan, T1, Receipt, SupervisorResponse, Consumption } from '@climax/contracts';
import { canonical, digest, equal, freeze, need, parse, Rejected, sha, unhex } from './canonical.js';
import { CLIMAX_SCHEMA } from './contracts-schema.generated.js';

// The exact committed M01 schema also works in plain TypeScript output.
const ajv = new Ajv2020({ strict: true, strictTypes: false, ownProperties: true,
  coerceTypes: false, useDefaults: false, removeAdditional: false, allErrors: false });
ajv.addKeyword({ keyword: 'x-climax-canonical-max-bytes', schemaType: 'number',
  validate: (max: number, value: unknown) => canonical(value).length <= max });
ajv.addKeyword({ keyword: 'x-climax-argv-max-items', schemaType: 'number',
  validate: (max: number, v: {kind: string; argv: unknown[]; argv_prefix: unknown[]; argv_suffix: unknown[]}) =>
    (v.kind === 'exec' ? v.argv.length : v.argv_prefix.length + 1 + v.argv_suffix.length) <= max });
ajv.addSchema(CLIMAX_SCHEMA);
export function shape<T>(v: unknown, definition: string): T {
  canonical(v);
  const version = CLIMAX_SCHEMA.$defs[definition]?.properties?.schema?.const;
  if (version && v !== null && typeof v === 'object' && Object.hasOwn(v, 'schema'))
    need((v as {schema: unknown}).schema === version, 'unsupported_version');
  const check = ajv.getSchema(CLIMAX_SCHEMA.$id + '#/$defs/' + definition);
  need(check, 'unsupported_version');
  if (!check(v)) throw new Rejected(check.errors?.some(e => e.keyword.startsWith('x-climax-')) ? 'bounds_exceeded' : 'schema_invalid');
  return v as T;
}
export interface Binding { worker: Component; endpoint: Component; }
export interface Checked { request: PiRequest; plan: Plan; permit: T1 | null; raw: Buffer; }
export function checkRequest(bytes: Uint8Array, binding: Binding): Checked {
  const raw = Buffer.from(bytes), request = shape<PiRequest>(parse(raw), 'pi-request');
  const p = shape<Plan>(parse(unhex(request.plan_hex)), 'plan');
  need(request.owner.runtime === 'climax-target', 'foreign_owner');
  need(equal(request.owner, p.owner) && p.operation_id === p.owner.operation_id);
  need(p.owner.broker_ref === p.components.broker.ref && p.owner.broker_generation === p.components.broker.generation && p.owner.store_uuid === p.components.broker.store_uuid && p.owner.store_generation === p.components.broker.store_generation);
  need(p.identity.broker.ref === p.components.broker.ref && p.identity.broker.generation === p.components.broker.generation);
  need(equal(request.worker, binding.worker) && equal(request.worker, p.components.pi), 'stale_identity');
  need(equal(p.components.supervisor, binding.endpoint), 'stale_identity');
  // The broker owns authorization. Reject crossed frozen identities even if the
  // incoming plan and permit have been rehashed together.
  const { identity, bounds, authority: { grant } } = p;
  need(equal(p.retry.principal, identity.principal) && equal(p.retry.scope, bounds.scope));
  need(bounds.scope.host_ref === identity.host_ref && bounds.run_as === identity.run_as.ref
    && bounds.profile_digest === identity.profile.policy_digest);
  if (bounds.scope.kind === 'workspace') {
    need(identity.workspace?.ref === bounds.scope.workspace_ref
      && identity.workspace.root_identity === p.invocation.cwd.root_identity);
  } else need(identity.workspace === null);
  need(equal(grant.principal, identity.principal) && grant.host_ref === identity.host_ref
    && grant.host_generation === identity.host_generation && grant.policy_epoch === identity.policy_epoch, 'authority_denied');
  // M07 consumes only the accepted nonprivileged supervisor path.
  need(['restricted','host_user'].includes(p.bounds.native_privilege), 'authority_denied');
  need(request.action === 'collect' || request.cursor === 0, 'invalid_transition');
  need(request.plan_digest === digest('plan', p));
  const invocation = parse(unhex(request.invocation_hex));
  need(equal(invocation, p.invocation) && request.invocation_digest === p.invocation_digest && p.invocation_digest === digest('invocation', invocation));
  const roles = new Set<string>();
  for (const cmd of p.invocation.commands) {
    need(cmd.executable.startsWith('/') && cmd.executable_digest !== null, 'unready');
    if (cmd.kind === 'script') {
      need(sha(unhex(cmd.content_hex)) === cmd.content_digest);
      need(!roles.has(cmd.script_handle_role)); roles.add(cmd.script_handle_role);
    }
  }
  let previous: string | undefined;
  for (const env of p.invocation.environment) {
    need(previous === undefined || previous < env.name);
    previous = env.name;
    if (env.kind === 'secret_ref') need(bounds.secrets.includes(env.ref), 'authority_denied');
  }
  if (p.invocation.stdin.kind === 'sealed') need(!roles.has(p.invocation.stdin.handle_role));
  need((request.permit_hex !== null) === (request.action === 'execute'), 'invalid_transition');
  let permit: T1 | null = null;
  if (request.permit_hex !== null) {
    permit = shape<T1>(parse(unhex(request.permit_hex)), 't1');
    need(equal(permit.owner, p.owner) && equal(permit.identity, p.identity) && equal(permit.endpoint, binding.endpoint));
    need(permit.sequence > permit.t0_sequence && permit.not_before_ms < permit.expires_ms);
    need(permit.attempt_id === request.attempt_id && permit.plan_digest === request.plan_digest && permit.invocation_digest === request.invocation_digest);
  }
  // Original carriers remain untouched. These parsed values only constrain them.
  return { request: freeze(request), plan: freeze(p), permit: freeze(permit), raw };
}
export interface Physical { response: SupervisorResponse; receipt: Receipt | null; consumption: Consumption | null; }
function checkPage(value: SupervisorResponse | PiUpdate, q: Checked): void {
  const o = value.output;
  need(o !== null && o.cursor === q.request.cursor);
  const nonempty = o.stdout_hex !== '' || o.stderr_hex !== '';
  need(o.next_cursor === o.cursor + Number(nonempty) && (nonempty || o.eof));
  need(!o.eof || value.receipt_digest !== null);
  need(value.output_digest === digest('output', o));
  for (const stream of ['stdout','stderr'] as const)
    need(unhex(o[`${stream}_hex`]).length <= q.plan.bounds.limits[`${stream}_bytes`], 'bounds_exceeded');
}
/** A retained update is a projection only. Revalidate the original action and
 * payload before exposing even a nonterminal replay to a consumer. */
export function checkProjection(value: PiUpdate, q: Checked, ordinal: number, complete: boolean): void {
  const r = q.request;
  for (const k of ['owner','attempt_id','request_id','action','plan_digest','cursor','worker'] as const)
    need(equal(value[k], r[k]), 'invalid_history');
  need(value.sequence === ordinal * 2 - Number(!complete), 'invalid_history');
  if (!complete) need(r.action === 'execute' && value.kind === 'progress', 'invalid_history');
  const allowed = { execute:['progress','result','rejected'], cancel:['cancel_ack','rejected'], collect:['collected','rejected'] };
  need(allowed[r.action].includes(value.kind), 'invalid_history');
  if (value.kind === 'collected') checkPage(value, q);
  else {
    need(value.output === null && (value.kind === 'result' || value.output_digest === null), 'invalid_history');
    if (value.kind === 'progress') need(value.receipt_digest === null, 'invalid_history');
  }
}
export function checkPhysical(v: Physical, q: Checked): Physical {
  const {request: r, plan: p} = q;
  const response = shape<SupervisorResponse>(v.response, 'supervisor-response');
  for (const k of ['owner','attempt_id','request_id','plan_digest','cursor'] as const) need(equal(response[k], r[k]));
  need(response.action === (r.action === 'execute' ? 'start' : r.action));
  need(equal(response.writer, p.components.supervisor));
  const allowed = {execute:['start_observed','rejected'],cancel:['cancel_requested','cancel_absent','rejected'],collect:['collected','rejected']};
  need(allowed[r.action].includes(response.disposition), 'invalid_transition');
  if (v.receipt === null) need(response.receipt_digest === null && v.consumption === null);
  else {
    const receipt = shape<Receipt>(v.receipt, 'receipt');
    need(response.receipt_digest === digest('receipt', receipt));
    need(equal(receipt.owner, r.owner) && receipt.attempt_id === r.attempt_id && receipt.plan_digest === r.plan_digest && receipt.invocation_digest === r.invocation_digest);
    need(receipt.writer_role === 'supervisor' && equal(receipt.writer, p.components.supervisor));
    need(receipt.facts.start !== 'not_started' && receipt.consumption_digest !== null);
    for (const stream of ['stdout','stderr'] as const) need(receipt[stream].retained_bytes <= p.bounds.limits[`${stream}_bytes`], 'bounds_exceeded');
    need(v.consumption !== null && receipt.consumption_digest === digest('consumption', v.consumption));
    need(v.consumption.sequence < receipt.sequence && receipt.sequence <= response.sequence);
  }
  if (v.consumption !== null) {
    const c = shape<Consumption>(v.consumption, 'consumption');
    need(equal(c.owner, r.owner) && c.attempt_id === r.attempt_id && equal(c.endpoint, p.components.supervisor));
    if (q.permit !== null) need(c.permit_digest === digest('permit', q.permit));
  }
  if (response.state === 'exited') need(v.receipt?.facts.start === 'started' && ['zero','nonzero','signal'].includes(v.receipt.facts.exit));
  need(response.state !== 'destroyed', 'authority_denied');
  if (response.disposition === 'start_observed') need(['possible_start','running','exited'].includes(response.state));
  if (response.disposition === 'cancel_absent') need(response.state === 'absent' && v.receipt === null);
  if (response.disposition === 'collected') {
    checkPage(response, q);
    if (response.output?.eof) need(v.receipt?.facts.output === 'proven');
  } else need(response.output === null && response.output_digest === null);
  return freeze(v);
}
export function project(q: Checked, physical: Physical, sequence: number): PiUpdate {
  const v = checkPhysical(physical, q), r = q.request;
  const kind = v.response.disposition === 'rejected' ? 'rejected' : r.action === 'collect' ? 'collected' : r.action === 'cancel' ? 'cancel_ack' : v.receipt === null ? 'progress' : 'result';
  return shape<PiUpdate>({schema:'climax.pi-update/1',owner:r.owner,attempt_id:r.attempt_id,sequence,kind,
    receipt_digest:v.response.receipt_digest,output_digest:kind === 'result' ? digest('output',{stdout:v.receipt!.stdout,stderr:v.receipt!.stderr}) : kind === 'collected' ? v.response.output_digest : null,
    terminal:false,action:r.action,request_id:r.request_id,plan_digest:r.plan_digest,cursor:r.cursor,worker:r.worker,
    output:kind === 'collected' ? v.response.output : null}, 'pi-update');
}
