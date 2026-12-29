"""Ordinary, selected-operator administration over native management APIs.

Plans are presentation plus exact native requests, never an authority. Native
CAS, delegation, overlap, last-owner checks and historical receipts remain the
only decision makers. The existing private local-attempts directory retains
original intents; no root service, extra database or background worker exists.
"""
from __future__ import annotations

from copy import deepcopy
from datetime import datetime, timezone
import getpass
import hashlib
import os
from pathlib import Path
import re
import stat
import sys
import time
import unicodedata
import uuid



def _pin_package_imports():
    """Keep this entrypoint's siblings available through lazy operation scopes.

    -I still excludes cwd, PYTHONPATH and user site packages. Only this executing
    file's directory is admitted; a requested target release never selects code.
    Mixing sibling modules from another release in one interpreter fails closed.
    """
    package=Path(__file__).absolute().parent
    for sibling in package.glob('*.py'):
        if sibling.stem not in sys.modules:continue
        origin=getattr(sys.modules[sibling.stem],'__file__',None)
        if not isinstance(origin,str) or Path(origin).absolute()!=sibling:
            raise ValueError('package_module_conflict')
    location=str(package)
    sys.path[:]=[location,*[item for item in sys.path if item!=location]]
    return package


_PACKAGE=_pin_package_imports()

import local_cli as local

SCHEMA = 'climax.guided-access-plan/1'
MAX_STEPS = 192
MAX_ROWS = 16384
OWNER_STEPS = frozenset(('access-local-plan', 'access-local-apply', 'access-local-status',
                         'access-local-resume', 'access-local-replan-proof', 'access-catalog'))
ACTIONS = {
    'files.read': 'List and read files in the selected managed directory',
    'files.write': 'Create, replace and delete files in the selected managed directory',
    'identity.self': 'See own identity', 'inventory.read': 'Read host inventory',
    'execution.submit': 'Run commands within an execution profile',
    'operation.read': 'Read operation status', 'operation.output.read': 'Read operation output',
    'operation.cancel': 'Cancel operations', 'users.manage': 'Manage people and logins',
    'access.assign': 'Assign access', 'policy.manage': 'Manage policy and connections',
    'hosts.enroll': 'Enroll hosts',
}
CONTROL = ('operation.read', 'operation.output.read', 'operation.cancel')


def need(condition, code):
    local.need(condition, code)


def digest(value):
    return hashlib.sha256(local.canonical(value)).hexdigest()


def clean(value):
    """All labels are data; never allow terminal control or bidi instructions."""
    return ''.join(c if unicodedata.category(c) not in ('Cc', 'Cf', 'Cs') else '?' for c in str(value))


def validity(choice, *, now_ms=None):
    """Resolve a duration exactly once, before review. Resume uses these bytes."""
    now_ms = int(time.time() * 1000) if now_ms is None else now_ms
    if choice == 'until_revoked' or choice == {'kind': 'until_revoked'}:
        return {'kind': 'until_revoked'}
    if isinstance(choice, dict) and set(choice) == {'duration_ms'}:
        duration = choice['duration_ms']
        need(type(duration) is int and 0 < duration <= 31_536_000_000, 'invalid_duration')
        return {'kind': 'expires_at', 'expires_ms': now_ms + duration}
    need(isinstance(choice, dict) and set(choice) == {'kind', 'expires_ms'}
         and choice['kind'] == 'expires_at' and type(choice['expires_ms']) is int
         and now_ms < choice['expires_ms'] <= 9_007_199_254_740_991, 'invalid_validity')
    return deepcopy(choice)


def validity_label(value):
    if value['kind'] == 'until_revoked':
        return 'until explicitly revoked'
    try:
        return 'until ' + datetime.fromtimestamp(value['expires_ms'] / 1000, timezone.utc).strftime('%Y-%m-%d %H:%M:%S UTC')
    except (OverflowError, ValueError, OSError):
        return 'until UTC epoch millisecond ' + str(value['expires_ms'])


def native_client(config):
    from arch_gpt.configuration import ControlClient
    local.operator(config)
    return ControlClient(Path(config['authority']['socket']))


def pages(client, view, revision, principal=None):
    rows, after, seen = {}, None, set()
    while True:
        page = client.request({'command': 'inspect', 'view': view, 'principal': principal, 'after': after})
        need(isinstance(page, dict) and set(page) == {'items', 'next', 'revision'}
             and page['revision'] == revision, 'revision_conflict')
        need(isinstance(page['items'], list) and len(page['items']) <= 16, 'invalid_response')
        previous = after
        for row in page['items']:
            need(isinstance(row, dict) and set(row) == {'id', 'value'}
                 and isinstance(row['id'], str) and row['id'] not in rows
                 and (previous is None or row['id'] > previous), 'invalid_response')
            rows[row['id']] = deepcopy(row['value']); previous = row['id']
        need(len(rows) <= MAX_ROWS, 'inspection_limit')
        after = page['next']
        if after is None:
            return rows
        need(isinstance(after, str) and page['items'] and after == previous
             and after not in seen, 'invalid_response')
        seen.add(after)


def current_principal(client, revision):
    row = client.request({'command': 'inspect', 'view': 'current_principal', 'principal': None, 'after': None})
    need(isinstance(row, dict) and set(row) == {'revision', 'principal', 'membership'}
         and row['revision'] == revision and isinstance(row['principal'], dict)
         and row['principal']['subject'] == row['membership']['subject'], 'revision_conflict')
    return deepcopy(row['principal']['subject'])


def catalog(config, *, client=None):
    """Paginated revision-consistent native inventory; no files are created."""
    client = client or native_client(config)
    current = client.inspect(); revision = current['revision']
    need(type(revision) is int and 0 <= revision < 9_007_199_254_740_991, 'invalid_response')
    result = {'revision': revision, 'actor': current_principal(client, revision),
              'configuration': deepcopy(current['configuration'])}
    for view in ('principals', 'links', 'hosts', 'providers', 'entitlements', 'groups'):
        result[view] = pages(client, view, revision)
    result['access'] = {}
    for principal in result['principals']:
        result['access'].update(pages(client, 'access', revision, principal))
    need(client.inspect()['revision'] == revision, 'revision_conflict')
    return result


def profiles(snapshot):
    return (snapshot['configuration'] or {}).get('desired', {}).get('profiles', {})


def connections(snapshot):
    return (snapshot['configuration'] or {}).get('desired', {}).get('connections', {})


def person_label(snapshot, principal):
    row = snapshot['principals'].get(principal)
    return clean(row['principal']['display_name']) if row else 'Unavailable person'


def resource(profile):
    identity, target = profile['identity'], profile['target']
    if identity['workspace'] is None:
        return {'kind': 'host', 'host_ref': target['host_ref'], 'host_generation': target['host_generation'], 'include_descendants': False}
    return {'kind': 'workspace', 'host_ref': target['host_ref'], 'host_generation': target['host_generation'],
            'workspace_ref': identity['workspace']['ref'], 'workspace_generation': identity['workspace']['generation']}


def profile_lines(snapshot, name, profile):
    b = profile['bounds']
    return [
        'Profile: ' + clean(name) + '; person: ' + person_label(snapshot, profile['identity']['principal']['principal_id']) + '.',
        'Workspace: ' + clean(profile['workspace']) + '; measured executable: ' + clean(profile['shell']) + '.',
        'Target: enrolled host for this workspace; run-as profile: ' + clean(b['run_as']) + '.',
        'Privilege: ' + clean(b['native_privilege']) + '; trust: ' + clean(b['trust']) + '.',
        *[label + ': ' + (', '.join(clean(v) for v in b[key]) or 'none') + '.' for key, label in
          [('effects', 'Effects'), ('filesystem', 'Filesystem scopes'), ('network', 'Network scopes'), ('secrets', 'Secret scopes')]],
        'Resource limits: ' + ', '.join(clean(k) + '=' + str(v) for k, v in sorted(b['limits'].items())) + '.',
        'Command timeout: ' + str(profile['timeout_ms']) + ' ms; validity: ' + validity_label(profile['validity']) + '.',
        'Interruption: ' + clean(b['interruption']) + '; acquisition: ' + clean(b['acquisition']) + '.',
        'Required evidence: ' + ', '.join(clean(v) for v in b['required_evidence']) + '.',
        'Recovery class: ' + clean(b['recovery']['classification']) + '; execution lifetime: ' + clean(b['lifetime']['kind']) + '.',
    ]


def _provider_owners(snapshot):
    owned = {}
    for name, component in (snapshot['configuration'] or {}).get('components', {}).items():
        auth = component.get('authorization')
        if auth:
            for key in ('identity', 'submit', 'read'):
                owned[auth[key]] = name
    return owned


def local_owned(snapshot, name):
    """Native-derived provenance, not matching labels or coincidental rights."""
    profile = profiles(snapshot)[name]; sha = digest(profile); selected = {}
    for bid, row in snapshot['access'].items():
        binding = row['binding']; revision = binding['revision']
        if not isinstance(revision, str) or not revision.isdigit() or str(int(revision)) != revision:
            continue
        prefix = hashlib.sha256(('climax.local-profile-grant/1\0' + name + '\0' + sha + '\0' + revision).encode()).hexdigest()
        guided = hashlib.sha256(('climax.guided-profile-grant/1\0' + name + '\0' + sha + '\0' + revision).encode()).hexdigest()
        if bid in (prefix + '-submit', guided + '-submit') and binding['subject'] == profile['identity']['principal'] \
                and binding['actions'] == ['execution.submit'] and binding['resource'] == resource(profile) \
                and binding['initiator'] == 'any' and binding['assignable_actions'] == []:
            selected[bid] = row
    return selected


def guided_id(name, profile, revision, suffix):
    return hashlib.sha256(('climax.guided-profile-grant/1\0' + name + '\0' + digest(profile) + '\0' + str(revision)).encode()).hexdigest() + '-' + suffix


def exact_profile_consent(snapshot, profile, *, now_ms=None):
    now = int(time.time() * 1000) if now_ms is None else now_ms
    expected = {'schema': 'climax.execution-entitlement/2', 'subject': profile['identity']['principal'],
                'target': profile['target'], 'resource': resource(profile), 'bounds': profile['bounds'],
                'approval': 'standing', 'validity': profile['validity']}
    ids = {eid for eid, row in snapshot['entitlements'].items() if not row['revoked']
           and all(row['contract'].get(k) == v for k, v in expected.items())
           and row['contract'].get('not_before_ms', now + 1) <= now
           and (profile['validity']['kind'] == 'until_revoked' or profile['validity']['expires_ms'] > now)}
    return any(not row['revoked'] and not row['requires_revalidation']
               and row['binding']['subject'] == profile['identity']['principal']
               and 'execution.submit' in row['binding']['actions']
               and ids.intersection(row['binding']['entitlement_ids']) for row in snapshot['access'].values())


def _plan(config, snapshot, mutation_list, title, summary, consequences, *, request_id=None):
    rid = local.identifier(request_id) if request_id is not None else 'manage-' + uuid.uuid4().hex
    need(len(rid) <= 85 and len(mutation_list) <= MAX_STEPS, 'management_plan_limit')
    requests = []
    for index, mutation in enumerate(mutation_list):
        requests.append({'command': 'manage', 'request_id': rid if len(mutation_list) == 1 else rid + '-' + str(index + 1),
                         'expected_revision': snapshot['revision'] + index, 'mutation': deepcopy(mutation)})
    plan = {'schema': SCHEMA, 'request_id': rid, 'authority': deepcopy(config['authority']),
            'actor': deepcopy(snapshot['actor']), 'expected_revision': snapshot['revision'], 'desired_view': config.get('desired_view'),
            'requests': requests, 'presentation': {'title': title, 'summary': summary, 'consequences': consequences}}
    need(len(local.canonical(plan)) <= local.MAX_ACCESS_RECEIPT, 'management_plan_limit')
    return {'plan': plan, 'review': review(plan)}


def review(plan):
    return dict(deepcopy(plan['presentation']), approval_token=digest(plan))


def _validation(client, desired, revision):
    result = client.validate(desired)
    need(isinstance(result, dict) and result.get('valid') is True, 'invalid_response')
    need(result.get('revision') == revision, 'revision_conflict')


def _member(snapshot, principal):
    need(principal in snapshot['principals'], 'person_unavailable')
    return snapshot['principals'][principal]['principal']['subject']


def plan_change(config, choices, *, request_id=None, now_ms=None, client=None, snapshot=None):
    """Named operations shared by the CLI and future authenticated adapters."""
    client = client or native_client(config); snapshot = snapshot or catalog(config, client=client)
    action = choices['action']; mutations = []; consequences = []
    title, summary = 'Review access change', []
    if action == 'create_person':
        name = choices['display_name']
        need(isinstance(name, str) and 0 < len(name.strip()) <= 128 and clean(name) == name, 'invalid_display_name')
        mutations = [{'operation': 'create_principal', 'kind': 'human', 'display_name': name.strip()}]
        title = 'Create person'; summary = ['Create ' + name.strip() + ' with no login or access grants.']
    elif action in ('principal_status', 'membership_status'):
        principal, state = choices['principal'], choices['status']; _member(snapshot, principal)
        need(state in ('active', 'suspended', 'retired'), 'invalid_lifecycle')
        mutations = [{'operation': 'principal_lifecycle' if action == 'principal_status' else 'membership_lifecycle',
                      'principal': principal, 'status': state}]
        title = 'Change person status'; summary = [person_label(snapshot, principal) + ': ' + state + '.']
        consequences = ['Native last-owner protection still applies. Existing sessions are revoked.',
                        'Retirement is permanent for this record and revokes its linked logins. Existing history is retained.' if state == 'retired'
                        else 'Restoring eligibility does not revive revoked sessions, logins or explicitly revoked grants.']
    elif action == 'revoke_login':
        link = choices['link']; need(link in snapshot['links'], 'login_unavailable')
        row = snapshot['links'][link]
        mutations = [{'operation': 'revoke_login', 'link': link}]
        title = 'Revoke login'; summary = ['Revoke the selected login for ' + person_label(snapshot, row['subject']['principal_id']) + '.']
        consequences = ['Sessions using this login are revoked. Other logins remain unchanged. Native last-owner protection applies.']
    elif action == 'grant_actions':
        principal = choices['principal']; subject = _member(snapshot, principal)
        actions = sorted(set(choices['actions']))
        need(actions and all(a in ACTIONS and a != 'execution.submit' for a in actions), 'use_execution_profile')
        scope = deepcopy(choices['resource']); initiator = choices.get('initiator', 'self')
        need(initiator in ('self', 'any'), 'invalid_initiator')
        if set(actions) & {'files.read','files.write'}:
            need(scope.get('kind')=='workspace' and initiator=='any'
                 and set(actions) <= {'files.read','files.write'}, 'select_directory_only')
        assigned = sorted(set(choices.get('assignable_actions', [])))
        need(all(a in actions for a in assigned), 'invalid_delegation')
        binding = {'schema': 'climax.access-binding/1', 'id': 'grant-' + uuid.uuid4().hex, 'subject': subject,
                   'revision': str(snapshot['revision'] + 1), 'resource': scope, 'actions': actions,
                   'initiator': initiator, 'entitlement_ids': [], 'assignable_actions': assigned}
        mutations = [{'operation': 'assign_access', 'binding': binding}]
        title = 'Assign permissions'; summary = [person_label(snapshot, principal) + ': ' + ', '.join(ACTIONS[a] for a in actions) + '.',
            'Scope: ' + scope_label(snapshot, scope) + '; operation initiator: ' + initiator + '.',
            'Onward delegation: ' + (', '.join(ACTIONS[a] for a in assigned) or 'none') + '.']
        consequences = ['Native scope and delegation checks apply. This adds one independent grant.']
    elif action in ('revoke_access', 'revoke_entitlement'):
        identifier = choices['id']; table = snapshot['access'] if action == 'revoke_access' else snapshot['entitlements']
        need(identifier in table, 'grant_unavailable'); row = table[identifier]
        if action == 'revoke_access':
            binding = row['binding']; summary = [person_label(snapshot, binding['subject']['principal_id']) + ': revoke ' + ', '.join(ACTIONS.get(a, a) for a in binding['actions']) + '.',
                'Scope: ' + scope_label(snapshot, binding['resource']) + '.']
            mutations = [{'operation': 'revoke_access', 'binding': identifier}]
        else:
            bound = [r['binding'] for r in snapshot['access'].values() if not r['revoked'] and identifier in r['binding']['entitlement_ids']]
            summary = ['Revoke the selected execution entitlement for ' + person_label(snapshot, row['contract']['subject']['principal_id']) + '.']
            summary += ['Affected grant: ' + binding_label(snapshot, b) + '.' for b in bound]
            mutations = [{'operation': 'revoke_entitlement', 'entitlement': identifier}]
        title = 'Revoke selected grant'; consequences = ['All listed users of this exact native row are affected. Other grant rows are preserved.',
            'Running work follows its original native interruption policy. Revocation does not erase operation history.']
    elif action == 'authorize_profile':
        name = choices['profile']; need(name in profiles(snapshot), 'config_profile'); profile = profiles(snapshot)[name]
        need(profile['identity']['principal'] == snapshot['actor'], 'profile_is_for_another_person')
        # Read native capabilities, never infer effective authorization from row presence.
        observed = client.request({'command': 'capabilities', 'target': profile['target'], 'resource': resource(profile)})
        need(observed.get('revision') == snapshot['revision'], 'revision_conflict')
        summary = profile_lines(snapshot, name, profile)
        if observed.get('execute') is True and choices.get('reuse_existing', False) and exact_profile_consent(snapshot, profile, now_ms=now_ms):
            title = 'Existing execution permission'; summary += ['Native authority reports current execution permission. No new grant is needed.']
        else:
            mutations = [{'operation': 'authorize_profile', 'profile': name, 'profile_sha256': digest(profile)}]
            title = 'Authorize execution profile'
        consequences = ['Standing execution, identity/inventory reads and status/output/cancellation of your own operations are included.',
            'Execution still requires an enabled transport and current host admission. Tokens and sessions remain finite.']
    elif action == 'grant_profile':
        name = choices['profile']; need(name in profiles(snapshot), 'config_profile'); p = profiles(snapshot)[name]
        subject = _member(snapshot, choices['principal']); need(p['identity']['principal'] == subject, 'profile_is_for_another_person')
        validity(p['validity'], now_ms=now_ms)
        entitlement_id = guided_id(name, p, snapshot['revision'] + 1, 'execute')
        entitlement = {'schema': 'climax.execution-entitlement/2', 'id': entitlement_id, 'subject': subject,
            'revision': str(snapshot['revision'] + 1), 'target': deepcopy(p['target']), 'resource': resource(p),
            'bounds': deepcopy(p['bounds']), 'approval': 'standing', 'not_before_ms': 0, 'validity': deepcopy(p['validity'])}
        # Reuse exact native consent when available; never create an ambiguous overlap.
        matching = [eid for eid, e in snapshot['entitlements'].items() if not e['revoked'] and
            all(e['contract'].get(k) == entitlement[k] for k in ('schema', 'subject', 'target', 'resource', 'bounds', 'approval', 'validity'))]
        need(len(matching) <= 1, 'ambiguous_entitlement')
        now = int(time.time() * 1000) if now_ms is None else now_ms
        referenced = {eid for row in snapshot['access'].values() if not row['revoked'] for eid in row['binding']['entitlement_ids']}
        conflicting = [eid for eid, row in snapshot['entitlements'].items() if not row['revoked'] and eid in referenced and eid not in matching
            and all(row['contract'].get(k) == entitlement[k] for k in ('subject', 'target', 'resource'))
            and row['contract'].get('not_before_ms', now + 1) <= now
            and (row['contract'].get('validity', {}).get('kind') == 'until_revoked'
                 or row['contract'].get('validity', {}).get('expires_ms', row['contract'].get('expires_ms', 0)) > now)]
        need(not conflicting, 'existing_workspace_consent_requires_review')
        group_entitlements = {eid for group in snapshot['groups'].values() for member in group['grants'].values()
                              for eid in member['entitlements'].values()}
        need(not group_entitlements.intersection(matching), 'group_owned_entitlement')
        if matching:
            entitlement_id = matching[0]
        else:
            mutations.append({'operation': 'create_entitlement', 'entitlement': entitlement})
        host = {'kind': 'host', 'host_ref': p['target']['host_ref'], 'host_generation': p['target']['host_generation'], 'include_descendants': True}
        for suffix, scope, actions, initiator, ids in [
            ('identity', {'kind': 'installation', 'authority_id': subject['authority_id']}, ['identity.self'], 'any', []),
            ('submit', resource(p), ['execution.submit'], 'any', [entitlement_id]),
            ('read', host, ['identity.self', 'inventory.read'], 'any', []), ('control', host, list(CONTROL), 'self', [])]:
            mutations.append({'operation': 'assign_access', 'binding': {'schema': 'climax.access-binding/1',
                'id': guided_id(name, p, snapshot['revision'] + len(mutations) + 1, suffix), 'subject': subject, 'revision': str(snapshot['revision'] + len(mutations) + 1),
                'resource': scope, 'actions': actions, 'initiator': initiator, 'entitlement_ids': ids, 'assignable_actions': []}})
        title = 'Assign bounded execution'; summary = profile_lines(snapshot, name, p)
        consequences = ['This adds explicit per-person access, inventory reads and own-operation controls.',
            'Existing identical native execution consent is shared.' if matching else 'An independent native execution entitlement will be created.',
            'Native overlap, delegation and host admission checks remain authoritative.']
    elif action == 'save_profile':
        source = deepcopy(choices['source']); principal = choices['principal']; _member(snapshot, principal)
        source['validity'] = validity(choices['validity'], now_ms=now_ms)
        derived = client.derive_installed_profile(source, principal)
        need(derived.get('revision') == snapshot['revision'] and derived.get('source_sha256') == digest(source), 'revision_conflict')
        p = deepcopy(derived['profile']); name = choices['name']
        need(isinstance(name, str) and local.PROFILE.fullmatch(name) and name not in profiles(snapshot), 'profile_name_exists')
        p = narrow_profile(p, choices)
        desired = deepcopy((snapshot['configuration'] or {}).get('desired') or {
            'schema': 'climax.configuration/3', 'connections': {}, 'profiles': {},
            'diagnostics': {'enabled': True, 'max_events': 100, 'retention_ms': 60000}})
        desired['profiles'][name] = p; _validation(client, desired, snapshot['revision'])
        mutations = [{'operation': 'configure', 'configuration': desired}]
        title = 'Save execution profile'; summary = profile_lines(snapshot, name, p)
        consequences = ['Native DeriveInstalledProfile checks installed host consent and measured executable identity.',
            'Saving a profile does not assign execution permission. Wider rights require a separate host-consent change.']
    elif action == 'edit_profile':
        return profile_edit_plan(config, choices, snapshot, client, request_id=request_id, now_ms=now_ms)
    elif action in ('save_group', 'retire_group'):
        if action == 'retire_group':
            name = choices['group']; need(name in snapshot['groups'], 'group_unavailable')
            definition = snapshot['groups'][name]['definition']; mutations = [{'operation': 'retire_group', 'group': name}]
            title = 'Retire permission group'
        else:
            definition = deepcopy(choices['group'])
            need(isinstance(definition['members'], list) and all(isinstance(p, str) for p in definition['members'])
                 and len(definition['members']) == len(set(definition['members'])), 'invalid_group_members')
            definition['members'] = sorted(definition['members'])
            mutations = [{'operation': 'replace_group', 'group': definition}]; title = 'Save permission group'
        old_group = snapshot['groups'].get(definition['id'], {}).get('definition')
        summary = []
        if old_group:
            before, after = set(old_group['members']), set(definition['members']) if action != 'retire_group' else set()
            summary += ['Members losing group-owned rights: ' + (', '.join(person_label(snapshot, p) for p in sorted(before - after)) or 'none') + '.',
                        'Members gaining group rights: ' + (', '.join(person_label(snapshot, p) for p in sorted(after - before)) or 'none') + '.']
        summary += ['Group: ' + clean(definition['display_name']) + '.',
                   'Members: ' + (', '.join(person_label(snapshot, p) for p in definition['members']) or 'none') + '.']
        for grant in definition['access'].values():
            summary.append('Permissions: ' + ', '.join(ACTIONS.get(a, a) for a in grant['actions']) + '; ' + scope_label(snapshot, grant['resource']) + '.')
        for e in definition['entitlements'].values():
            summary.append('Execution validity: ' + validity_label(e.get('validity', {'kind': 'expires_at', 'expires_ms': e.get('expires_ms')})) + '.')
            summary.append('Execution scope: ' + scope_label(snapshot, e['resource']) + '; run-as profile: ' + clean(e['bounds']['run_as']) + '.')
            summary.append('Execution privilege: ' + clean(e['bounds']['native_privilege']) + '; trust: ' + clean(e['bounds']['trust']) + '.')
            for key in ('effects', 'filesystem', 'network', 'secrets', 'required_evidence'):
                summary.append(key.replace('_', ' ').capitalize() + ': ' + (', '.join(clean(v) for v in e['bounds'][key]) or 'none') + '.')
            summary.append('Execution bounds: ' + ', '.join(k + '=' + str(v) for k, v in sorted(e['bounds']['limits'].items())) + '.')
            summary.append('Interruption: ' + clean(e['bounds']['interruption']) + '; recovery: ' + clean(e['bounds']['recovery']['classification']) + '.')
        consequences = ['The native authority applies this bounded group delta atomically. Groups never authenticate.',
            'Removed or changed group-owned rights are revoked; unrelated direct or other-group grants survive.',
            'Overlapping execution entitlements are rejected by native conflict rules. Suspended members cannot receive new rights.']
    else:
        raise ValueError('unsupported_access_action')
    return _plan(config, snapshot, mutations, title, summary, consequences, request_id=request_id)


def narrow_profile(profile, choices):
    profile = deepcopy(profile)
    for key in ('effects', 'filesystem', 'network', 'secrets'):
        if key in choices:
            selected = choices[key]
            need(isinstance(selected, list) and len(set(selected)) == len(selected)
                 and all(v in profile['bounds'][key] for v in selected), 'host_consent_required')
            profile['bounds'][key] = sorted(selected)
    if 'limits' in choices:
        for key, value in choices['limits'].items():
            need(key in profile['bounds']['limits'] and type(value) is int
                 and 0 < value <= profile['bounds']['limits'][key], 'host_consent_required')
            profile['bounds']['limits'][key] = value
    if 'timeout_ms' in choices:
        value = choices['timeout_ms']; need(type(value) is int and 0 < value <= profile['bounds']['limits']['wall_ms'], 'host_consent_required')
        profile['timeout_ms'] = value
    need(profile['timeout_ms'] <= profile['bounds']['limits']['wall_ms'], 'invalid_timeout')
    return profile


def profile_edit_plan(config, choices, snapshot, client, *, request_id=None, now_ms=None):
    name = choices['profile']; need(name in profiles(snapshot), 'config_profile')
    old = profiles(snapshot)[name]; updated = narrow_profile(old, choices)
    if 'validity' in choices:
        updated['validity'] = validity(choices['validity'], now_ms=now_ms)
    need(updated != old, 'profile_unchanged')
    names = {name}
    # Equivalent named profiles may deliberately share the same native consent.
    aliases = {n for n, p in profiles(snapshot).items() if p == old}
    if choices.get('include_shared'):
        names |= aliases
    owned = {}; old_entitlements = set()
    for n in names:
        own = local_owned(snapshot, n); owned.update(own)
        for row in own.values():
            if not row['revoked']:
                old_entitlements.update(row['binding']['entitlement_ids'])
    changed_connections = {n: c for n, c in connections(snapshot).items() if c['profile'] in names}
    provider_owners = _provider_owners(snapshot)
    for n in changed_connections:
        auth = snapshot['configuration']['components'].get(n, {}).get('authorization')
        if auth:
            old_entitlements.add(auth['entitlement'])
    affected = [(bid, row) for bid, row in snapshot['access'].items()
                if not row['revoked'] and old_entitlements.intersection(row['binding']['entitlement_ids'])]
    blockers = [(bid, row) for bid, row in affected
                if bid not in owned and provider_owners.get(bid) not in changed_connections]
    # Frontends may not silently revoke a direct/group grant to clear overlap.
    need(not blockers, 'shared_grants_require_separate_review')
    desired = deepcopy(snapshot['configuration']['desired'])
    for n in names:
        desired['profiles'][n] = deepcopy(updated)
    for n, c in changed_connections.items():
        if choices.get('renew_connections') and 'validity' in choices:
            desired['connections'][n]['validity'] = deepcopy(updated['validity'])
    _validation(client, desired, snapshot['revision'])
    mutations = [{'operation': 'revoke_access', 'binding': bid} for bid, row in sorted(owned.items()) if not row['revoked']]
    mutations.append({'operation': 'configure', 'configuration': desired})
    configured_revision = snapshot['revision'] + len(mutations)
    if choices.get('authorize', False):
        if old['identity']['principal'] == snapshot['actor'] and (owned or choices.get('authorize_local', False)):
            mutations.append({'operation': 'authorize_profile', 'profile': name, 'profile_sha256': digest(updated)})
        elif owned:
            future = deepcopy(snapshot); future['revision'] += len(mutations); future['configuration']['desired'] = desired
            for bid in owned:
                future['access'][bid]['revoked'] = True
            grants = plan_change(config, {'action': 'grant_profile', 'profile': name,
                'principal': old['identity']['principal']['principal_id']}, snapshot=future, client=client, now_ms=now_ms)
            mutations.extend(body['mutation'] for body in grants['plan']['requests'])
        for n, c in sorted(changed_connections.items()):
            if c['enabled']:
                mutations.append({'operation': 'authorize_connection', 'connection': n})
    for n, c in sorted(changed_connections.items()):
        if c['enabled']:
            mutations.append({'operation': 'configuration_applied', 'component': n, 'desired_revision': configured_revision, 'error': None})
    summary = ['Change profiles: ' + ', '.join(clean(n) for n in sorted(names)) + '.',
               'Previous validity: ' + validity_label(old['validity']) + '.', *profile_lines(snapshot, name, updated)]
    summary += ['Affected grant: ' + binding_label(snapshot, row['binding']) + '; ' +
                ('local profile' if bid in owned else 'connection ' + clean(provider_owners[bid])) + '.' for bid, row in affected]
    summary += ['Affected connection: ' + connection_label(n, c) + '; validity ' + validity_label(desired['connections'][n]['validity']) + '.'
                for n, c in sorted(changed_connections.items())]
    consequences = ['Only listed local submit rows and native-owned connection projections are replaced. Shared entitlements are never directly revoked by this editor.',
        'Original operation status, output and cancellation grants remain. Running work retains its native interruption policy.',
        'Old finite grants keep their original expiry. The exact reviewed new expiry is fixed across interruption and resume.',
        'Existing affected carriers will be asked to adopt the changed profile. Adoption and provider connectivity remain separately observed states.',
        'These steps use consecutive native CAS requests. A concurrent edit stops remaining steps; completed changes are not rolled back.',
        'Execution reauthorization is included for the listed enabled connections/local grants.' if choices.get('authorize') else
        'Saving the changed profile alone does not renew old consent. Explicit reauthorization is still required.']
    return _plan(config, snapshot, mutations, 'Review profile and affected grants', summary, consequences, request_id=request_id)


def scope_label(snapshot, scope):
    kind = scope['kind']
    if kind == 'installation':
        return 'this installation'
    for name, p in profiles(snapshot).items():
        if scope == resource(p):
            return 'workspace ' + clean(p['workspace']) + ' (' + clean(name) + ')'
    return clean(kind) + ' ' + clean(scope.get('host_ref', scope.get('workspace_ref', 'selected resource')))


def binding_label(snapshot, binding):
    return person_label(snapshot, binding['subject']['principal_id']) + ': ' + ', '.join(ACTIONS.get(a, a) for a in binding['actions']) + '; ' + scope_label(snapshot, binding['resource'])


def connection_label(name, row):
    instance = row.get('instance') or {}
    return clean(instance.get('display_name') or name) + ' (' + clean(row['transport']) + ')'


def validate_plan(config, plan):
    local.operator(config)
    need(isinstance(plan, dict) and set(plan) == {'schema', 'request_id', 'authority', 'actor', 'expected_revision', 'desired_view', 'requests', 'presentation'}
         and plan['schema'] == SCHEMA and plan['authority'] == config['authority']
         and plan['desired_view'] == config.get('desired_view'), 'original_route_unavailable')
    local.identifier(plan['request_id'])
    need(isinstance(plan['actor'], dict) and plan['actor'].get('schema') == 'climax.native-subject/1'
         and type(plan['expected_revision']) is int and 0 <= plan['expected_revision'] < 9_007_199_254_740_991
         and isinstance(plan['requests'], list) and len(plan['requests']) <= MAX_STEPS, 'receipt_invalid')
    seen = set()
    allowed = {'create_principal', 'principal_lifecycle', 'membership_lifecycle', 'revoke_login', 'assign_access',
               'revoke_access', 'create_entitlement', 'revoke_entitlement', 'authorize_profile', 'configure',
               'authorize_connection', 'configuration_applied', 'replace_group', 'retire_group'}
    for index, body in enumerate(plan['requests']):
        need(isinstance(body, dict) and set(body) == {'command', 'request_id', 'expected_revision', 'mutation'}
             and body['command'] == 'manage' and type(body['expected_revision']) is int
             and body['expected_revision'] == plan['expected_revision'] + index
             and local.identifier(body['request_id']) not in seen and body['mutation'].get('operation') in allowed, 'receipt_invalid')
        seen.add(body['request_id'])
    need(len(local.canonical(plan)) <= local.MAX_ACCESS_RECEIPT, 'receipt_limit')
    return plan


def _receipt(client, plan, body):
    found = client.request({'command': 'management_receipt', 'request_id': body['request_id']})
    need(isinstance(found, dict) and set(found) == {'revision', 'result'} and type(found['revision']) is int, 'management_receipt_mismatch')
    if found['result'] is not None:
        local.management_result(found['result'], {'request': body, 'review': {'principal': plan['actor']}})
        need(found['revision'] >= found['result']['committed_revision'], 'management_receipt_mismatch')
    return found


def _read_private(path, *, allow_publisher=False):
    from arch_gpt.configuration import decode
    raw = local.published_receipt(path)[0] if allow_publisher else local.receipt_bytes(path)[0]
    value = decode(raw); need(local.canonical(value) == raw, 'receipt_invalid'); return value


def intent_directory(path, filename, plan, *, publish=False):
    """Accept an empty or same-intent interrupted private attempt only.

    The caller already holds the exact approved plan. Partial publishers are
    retained; no different plan can reuse a directory carrying another digest.
    """
    local.private_directory(path)
    if publish:
        # Reacknowledge this directory entry after an interrupted mkdir barrier.
        local.sync_directory(path.parent)
    destination = path / filename
    if destination.exists() or destination.is_symlink():
        raw, _, _ = local.published_receipt(destination)
        need(raw == local.canonical(plan), 'access_attempt_exists')
        if publish:
            local.save(destination, plan)
        return
    prefix = '.' + filename + '.' + digest(plan) + '.'
    for entry in path.iterdir():
        need(entry.name.startswith(prefix) and re.fullmatch(r'[0-9a-f]{32}\.pending', entry.name[len(prefix):]), 'receipt_conflict')
        meta = entry.lstat()
        need(stat.S_ISREG(meta.st_mode) and meta.st_uid == os.getuid() and meta.st_nlink == 1
             and stat.S_IMODE(meta.st_mode) == 0o600, 'receipt_custody')
    if publish:
        local.save(destination, plan)


def saved_plan(config, request_id, *, allow_publisher=False):
    local.identifier(request_id); local.operator(config)
    path = Path(config['attempts']) / request_id
    return validate_plan(config, _read_private(path / 'management-intent.json', allow_publisher=allow_publisher)), path


def change_status(config, request_id, *, client=None):
    plan, _ = saved_plan(config, request_id)
    return _change_status_plan(config, plan, client or native_client(config))


def _change_status_plan(config, plan, client):
    request_id = plan['request_id']; completed = []
    for body in plan['requests']:
        found = _receipt(client, plan, body)
        if found['result'] is None:
            return {'request_id': request_id, 'state': 'pending', 'authorized': False, 'completed_steps': len(completed),
                    'total_steps': len(plan['requests']), 'next_request': body['request_id'],
                    'revision_conflict': found['revision'] != body['expected_revision']}
        completed.append(found['result'])
    observations = change_observations(config, plan, client)
    return {'request_id': request_id, 'state': 'committed', 'authorized': True, **observations,
            'completed_steps': len(completed), 'total_steps': len(completed), 'results': completed,
            'guidance': 'Historical native receipts; current permission and host readiness must be observed separately.'}


def apply_change(config, plan, approval, *, client=None):
    validate_plan(config, plan); need(approval == digest(plan), 'access_approval_required')
    client = client or native_client(config)
    existing = Path(config['attempts']) / plan['request_id']
    if existing.exists() or existing.is_symlink():
        local.ensure_attempts(config)
        intent_directory(existing, 'management-intent.json', plan, publish=True)
        return resume_change(config, plan['request_id'], approval, client=client)
    current = client.inspect()
    need(current['revision'] == plan['expected_revision'] and current_principal(client, current['revision']) == plan['actor'], 'revision_conflict')
    if not plan['requests']:
        return {'request_id': plan['request_id'], 'state': 'already_authorized', 'authorized': True, 'readiness': 'requires_current_host_admission'}
    root = local.ensure_attempts(config); path = root / plan['request_id']
    need(not path.exists() and not path.is_symlink(), 'access_attempt_exists')
    path.mkdir(mode=0o700); local.sync_directory(root)
    intent_directory(path, 'management-intent.json', plan, publish=True)
    return _continue(config, plan, path, client)


def _continue(config, plan, path, client):
    for index, body in enumerate(plan['requests']):
        found = _receipt(client, plan, body)
        if found['result'] is not None:
            continue
        if found['revision'] != body['expected_revision']:
            return {'error': 'revision_conflict', 'request_id': plan['request_id'], 'state': 'pending', 'completed_steps': index,
                    'guidance': 'The original request was not rebased. Review current state before a new change.'}
        try:
            if body['mutation']['operation'] == 'configuration_applied':
                adoption_preflight(client, body)
            result = client.request(body)
            local.management_result(result, {'request': body, 'review': {'principal': plan['actor']}})
            local.save(path / ('management-result-' + str(index + 1) + '.json'), result)
        except Exception as exc:
            code = getattr(exc, 'code', 'outcome_unknown')
            return {'error': code, 'request_id': plan['request_id'], 'state': 'pending', 'completed_steps': index,
                    'guidance': 'Inspect this original request. A missing reply never authorizes a replacement request.'}
    publication = publish_profile_view(config, plan, client)
    result = change_status(config, plan['request_id'], client=client)
    if publication is not None:
        result.update(publication)
    return result


def resume_change(config, request_id, approval, *, client=None):
    plan, path = saved_plan(config, request_id, allow_publisher=True)
    need(approval == digest(plan), 'access_approval_required')
    local.sync_directory(local.ensure_attempts(config))
    need(local.recover_pending(path / 'management-intent.json') == local.canonical(plan), 'receipt_changed')
    client = client or native_client(config)
    found = change_status(config, request_id, client=client)
    if found['state'] == 'committed' and not found.get('publication_pending'):
        return found
    return _continue(config, plan, path, client)


def adoption_preflight(client, body):
    """Same protected projection/listener preflight as ControlClient.apply.

    This is only an adoption request. The native carrier's OS-authenticated
    acknowledgment remains the runtime proof; no root service is started here.
    """
    from arch_gpt.configuration import read_projection, operator_group, runtime_projection
    current = client.inspect(); mutation = body['mutation']; configured = current['configuration']
    need(current['revision'] == body['expected_revision'], 'revision_conflict')
    name = mutation['component']; component = configured['components'].get(name)
    need(component is not None and component['desired_revision'] == mutation['desired_revision'], 'revision_conflict')
    row = configured['desired']['connections'][name]
    need(row['enabled'], 'config_connection_denied')
    projected = read_projection(Path(row['configuration_ref']), row['peer_uid'], operator_group(row['settings']))
    need(projected == runtime_projection(row), 'runtime_projection_differs')
    listener = Path(row['settings']['native']['socket']).lstat()
    need(stat.S_ISSOCK(listener.st_mode) and listener.st_uid == os.getuid(), 'connection_unavailable')


def _configured_request(plan):
    return next((body for body in reversed(plan['requests']) if body['mutation']['operation'] == 'configure'), None)


def publish_profile_view(config, plan, client):
    body = _configured_request(plan)
    if body is None or plan.get('desired_view') is None:
        return None
    from arch_gpt.configuration import publish_desired_view
    try:
        current = client.inspect()['configuration']
        if current['desired_revision'] > body['expected_revision'] + 1:
            return {'publication_pending': False, 'publication_superseded': True}
        need(current['desired'] == body['mutation']['configuration']
             and current['desired_revision'] == body['expected_revision'] + 1, 'config_conflict')
        publish_desired_view(client, Path(plan['desired_view']), current['desired_revision'])
        return {'publication_pending': False}
    except (ValueError, OSError, KeyError, TypeError) as exc:
        return {'publication_pending': True, 'publication_error': getattr(exc, 'code', 'publication_unavailable')}


def change_observations(config, plan, client):
    """Current derivative publication/adoption status, never grant inference."""
    result = {}; body = _configured_request(plan)
    if body is not None and plan.get('desired_view') is not None:
        try:
            current = client.inspect()['configuration']
            if current['desired_revision'] > body['expected_revision'] + 1:
                result.update(publication_pending=False, publication_superseded=True)
            else:
                result['publication_pending'] = _read_private(Path(plan['desired_view'])) != body['mutation']['configuration']
        except (ValueError, OSError):
            result['publication_pending'] = True
    names = {r['mutation']['component'] for r in plan['requests'] if r['mutation']['operation'] == 'configuration_applied'}
    if names:
        from guided_connections import readiness
        observed = readiness(client.inspect())
        selected = [row for row in observed['connections'] if row['name'] in names]
        result['connections'] = selected
        result['adoption_pending'] = sorted(names - {row['name'] for row in selected if row['runtime_adopted']})
        result['provider_connectivity'] = 'not_observed'
    return result


def local_replan_proof(config, plan, *, client=None):
    """Only a superseded, never-committed single local grant may be re-reviewed.

    Native results are immutable across State.successor; a strictly later CAS
    with two absent receipt observations cannot later accept the original body.
    Same-revision absence and all composite/partial changes remain unresolved.
    """
    validate_plan(config, plan)
    need(len(plan['requests']) == 1 and plan['requests'][0]['mutation'].get('operation') == 'authorize_profile', 'access_replan_not_safe')
    path = Path(config['attempts']) / plan['request_id']
    if path.exists() or path.is_symlink():
        intent_directory(path, 'management-intent.json', plan)
    client = client or native_client(config); body = plan['requests'][0]
    first = _receipt(client, plan, body)
    need(first['result'] is None and first['revision'] > body['expected_revision'], 'access_replan_not_safe')
    need(current_principal(client, first['revision']) == plan['actor'], 'original_actor_changed')
    second = _receipt(client, plan, body)
    need(second['result'] is None and second['revision'] == first['revision'], 'access_replan_not_safe')
    return {'schema': 'climax.local-access-replan-proof/1', 'state': 'superseded_before_commit',
            'safe_to_replan': True, 'plan_sha256': digest(plan), 'request_id': plan['request_id'],
            'expected_revision': body['expected_revision'], 'observed_revision': first['revision'],
            'authority': deepcopy(plan['authority']), 'actor': deepcopy(plan['actor']),
            'committed_steps': 0, 'receipts_absent': True}


def owner_step(step, body, installation_plan):
    """Only the already fixed selected-operator child calls this adapter."""
    need(step in OWNER_STEPS and isinstance(body, dict), 'setup_native_step')
    from facade import installed
    locator, _, _, _ = installed()
    need(locator['accounts']['operator'] == installation_plan['accounts']['operator']
         and locator['layout'] == installation_plan['layout'], 'installation_binding')
    config = local.installed_authority_client()
    if step == 'access-catalog':
        need(not body, 'access_request'); return catalog(config)
    if step == 'access-local-plan':
        need(set(body) == {'profile', 'request_id'}, 'access_request')
        result = plan_change(config, {'action': 'authorize_profile', 'profile': body['profile'], 'reuse_existing': True}, request_id=body['request_id'])
        if not result['plan']['requests']:
            result.update(state='already_authorized', authorized=True, readiness='requires_current_host_admission')
        return result
    if step == 'access-local-replan-proof':
        need(set(body) == {'plan'}, 'access_request'); return local_replan_proof(config, body['plan'])
    if step == 'access-local-apply':
        need(set(body) == {'plan', 'approval'}, 'access_request'); return apply_change(config, body['plan'], body['approval'])
    if step == 'access-local-status':
        need(set(body) == {'request_id'}, 'access_request'); return change_status(config, body['request_id'])
    need(set(body) == {'request_id', 'approval'}, 'access_request')
    return resume_change(config, body['request_id'], body['approval'])


ERRORS = {
    'revision_conflict': 'Native state changed. The saved request was not rebased. Review current state before trying a new change.',
    'last_owner_path': 'This would remove the last usable owner login. Keep another verified owner path first.',
    'permission_denied': 'Your current native permissions or delegation ceiling do not allow this change.',
    'expired': 'This consent has expired. Change its lifetime and explicitly review renewal.',
    'profile_unchanged': 'No profile change was selected. Reauthorizing the same expired profile does not renew it.',
    'host_consent_required': 'Those rights exceed this enrolled profile. A separate reviewed host-consent change is required.',
    'shared_grants_require_separate_review': 'The old execution consent is also used by another profile, direct grant or group. Review those grants first, or include equivalent profiles in this change.',
    'config_authorization_conflict': 'Overlapping execution rights have different bounds or lifetimes. Align the affected profiles or explicitly revoke the conflicting grant first.',
    'group_authorization_conflict': 'This execution consent belongs to a permission group. Change that group, or choose a non-overlapping profile.',
    'group_execution_conflict': 'This group would overlap another execution entitlement. Choose a non-overlapping profile or explicitly review the existing grant first.',
    'group_owned_entitlement': 'This execution consent is owned by a group. Edit the group rather than borrowing its revocable grant.',
    'existing_workspace_consent_requires_review': 'This person already has different execution consent for this workspace. Review that grant before adding overlapping rights.',
    'interactive_login_proof_unavailable': 'This connection has no supported signed-login proof flow.',
    'secure_terminal_required': 'Use an interactive terminal with hidden input for login proof. A bearer cannot be entered in an ordinary prompt.',
    'local_execution_disabled': 'Local command submission is disabled. Existing operation controls remain available.',
    'authentication': 'Native verification rejected the login proof or authenticated route.',
    'access_attempt_exists': 'An original request already exists. Use Review unfinished changes to inspect or resume it.',
    'fresh_principal_proof_required': 'Linking this person requires verified login proof and an explicit local-owner recovery reason.',
}


def choose(title, rows, *, input_fn=input, output_fn=print, multiple=False, allow_empty=False):
    """Rows are (opaque value, human label); users select numbers, never IDs."""
    need(rows, 'no_available_choices')
    output_fn(title)
    counts = {}
    for _, label in rows:
        counts[label] = counts.get(label, 0) + 1
    for index, (value, label) in enumerate(rows, 1):
        suffix = ' [choice ' + str(index) + ']' if counts[label] > 1 else ''
        output_fn('  ' + str(index) + '. ' + clean(label) + suffix)
    answer = input_fn('Choose numbers separated by commas: ' if multiple else 'Choose a number (blank cancels): ').strip()
    if not answer:
        if multiple and allow_empty:
            return []
        raise InterruptedError('cancelled')
    pieces = answer.split(',') if multiple else [answer]
    need(all(p.strip().isdigit() for p in pieces), 'invalid_selection')
    indices = [int(p.strip()) for p in pieces]
    need(len(indices) == len(set(indices)) and all(1 <= n <= len(rows) for n in indices), 'invalid_selection')
    values = [rows[n - 1][0] for n in indices]
    return values if multiple else values[0]


def confirm(presentation, *, input_fn=input, output_fn=print):
    output_fn(presentation['title'])
    for line in presentation['summary'] + presentation['consequences']:
        output_fn('  ' + clean(line))
    return input_fn('Apply this exact change? [y/N] ').strip().lower() in ('y', 'yes')


def collect_validity(*, input_fn=input, output_fn=print):
    kind = choose('How long should this permission last?', [('until_revoked', 'Until I explicitly revoke it'),
        ('finite', 'A finite duration')], input_fn=input_fn, output_fn=output_fn)
    if kind == 'until_revoked':
        return kind
    amount = input_fn('Number of days (1–365): ').strip()
    need(amount.isdigit() and 1 <= int(amount) <= 365, 'invalid_duration')
    return {'duration_ms': int(amount) * 86_400_000}


def select_person(snapshot, *, input_fn=input, output_fn=print, multiple=False):
    rows = [(pid, person_label(snapshot, pid) + ' (' + clean(row['principal']['status']) +
             ', membership ' + clean(row['membership']['status']) + ')') for pid, row in snapshot['principals'].items()]
    return choose('Select people' if multiple else 'Select a person', rows,
                  input_fn=input_fn, output_fn=output_fn, multiple=multiple, allow_empty=multiple)


def select_profile(snapshot, *, input_fn=input, output_fn=print):
    return choose('Select an execution profile', [(name, clean(name) + ': ' +
        person_label(snapshot, p['identity']['principal']['principal_id']) + ', ' + clean(p['workspace']) + ', ' + validity_label(p['validity']))
        for name, p in profiles(snapshot).items()], input_fn=input_fn, output_fn=output_fn)


def select_scope(snapshot, *, input_fn=input, output_fn=print):
    rows = [({'kind': 'installation', 'authority_id': snapshot['actor']['authority_id']}, 'This installation')]
    seen = {digest(rows[0][0])}
    for name, p in profiles(snapshot).items():
        for scope in (resource(p), {'kind': 'host', 'host_ref': p['target']['host_ref'], 'host_generation': p['target']['host_generation'], 'include_descendants': True}):
            if digest(scope) not in seen:
                rows.append((scope, scope_label(snapshot, scope))); seen.add(digest(scope))
    return choose('Select the exact scope', rows, input_fn=input_fn, output_fn=output_fn)


def installed_source():
    """Fixed root-protected installer output. Native derivation verifies consent."""
    import install
    from arch_gpt import native_bootstrap as bootstrap
    return deepcopy(bootstrap.read(install.CONFIG / 'installed-profile.json', root=True))


def collect_profile_choices(snapshot, *, input_fn=input, output_fn=print):
    principal = select_person(snapshot, input_fn=input_fn, output_fn=output_fn)
    label = input_fn('Profile name (letters, numbers, hyphens): ').strip()
    need(re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9._-]{0,63}', label), 'invalid_profile_name')
    source = installed_source()
    selected = choose('Select enrolled host and workspace', [(index, clean(p['identity']['host_ref']) + ', workspace ' +
        clean(source['workspace']) + ', run as ' + clean(p['identity']['run_as']['ref']))
        for index, p in enumerate(source['profiles'])], input_fn=input_fn, output_fn=output_fn)
    source['profile_index'] = selected; source['profile'] = deepcopy(source['profiles'][selected])
    executable = choose('Select a measured executable', [(row, clean(row['path'])) for row in source['enrollment']['executables']],
                        input_fn=input_fn, output_fn=output_fn)
    source['shell'] = deepcopy(executable)
    return {'action': 'save_profile', 'principal': principal, 'name': label, 'source': source,
            'validity': collect_validity(input_fn=input_fn, output_fn=output_fn)}


def collect_group(snapshot, existing=None, *, input_fn=input, output_fn=print):
    old = deepcopy(existing) if existing else {'id': 'group-' + uuid.uuid4().hex, 'display_name': '', 'members': [], 'access': {}, 'entitlements': {}}
    name = input_fn('Group name' + (' [' + clean(old['display_name']) + ']' if existing else '') + ': ').strip()
    old['display_name'] = name or old['display_name']
    need(old['display_name'] and len(old['display_name']) <= 128 and clean(old['display_name']) == old['display_name'], 'invalid_display_name')
    old['members'] = sorted(select_person(snapshot, input_fn=input_fn, output_fn=output_fn, multiple=True))
    mode = choose('Group permissions', [('keep', 'Keep existing permissions'), ('actions', 'Choose ordinary permissions'),
                  ('execution', 'Use an enrolled execution profile')], input_fn=input_fn, output_fn=output_fn)
    if mode == 'keep':
        return old
    old['access'], old['entitlements'] = {}, {}
    if mode == 'actions':
        actions = choose('Choose permissions', [(a, label) for a, label in ACTIONS.items() if a != 'execution.submit'],
            input_fn=input_fn, output_fn=output_fn, multiple=True)
        scope = select_scope(snapshot, input_fn=input_fn, output_fn=output_fn)
        files = bool(set(actions) & {'files.read','files.write'})
        if files:
            need(scope.get('kind')=='workspace' and set(actions) <= {'files.read','files.write'}, 'select_directory_only')
        old['access']['permissions'] = {'resource': scope, 'actions': sorted(actions), 'initiator': 'any' if files else 'self', 'entitlement_ids': [], 'assignable_actions': []}
    else:
        name = select_profile(snapshot, input_fn=input_fn, output_fn=output_fn); p = profiles(snapshot)[name]
        lifetime = validity(collect_validity(input_fn=input_fn, output_fn=output_fn))
        # Native group materialization selects subject/revision independently for every member.
        old['entitlements']['execution'] = {'schema': 'climax.execution-entitlement/2', 'resource': resource(p),
            'target': deepcopy(p['target']), 'bounds': deepcopy(p['bounds']), 'approval': 'standing', 'not_before_ms': 0, 'validity': lifetime}
        host = {'kind': 'host', 'host_ref': p['target']['host_ref'], 'host_generation': p['target']['host_generation'], 'include_descendants': True}
        old['access']['execute'] = {'resource': resource(p), 'actions': ['execution.submit'], 'initiator': 'any', 'entitlement_ids': ['execution'], 'assignable_actions': []}
        old['access']['read'] = {'resource': host, 'actions': ['identity.self', 'inventory.read'], 'initiator': 'any', 'entitlement_ids': [], 'assignable_actions': []}
        old['access']['control'] = {'resource': host, 'actions': list(CONTROL), 'initiator': 'self', 'entitlement_ids': [], 'assignable_actions': []}
    return old


def _choices(snapshot, area, action, *, input_fn, output_fn):
    kwargs = {'input_fn': input_fn, 'output_fn': output_fn}
    if action == 'create':
        return {'action': 'create_person', 'display_name': input_fn('Person’s name: ')}
    if action in ('suspend', 'restore', 'retire'):
        return {'action': 'principal_status', 'principal': select_person(snapshot, **kwargs),
                'status': {'suspend': 'suspended', 'restore': 'active', 'retire': 'retired'}[action]}
    if action == 'revoke_login':
        principal = select_person(snapshot, **kwargs)
        selected = [(lid, 'Verified ' + ', '.join(clean((snapshot['providers'].get(p) or {}).get('contract', {}).get('issuer', 'provider'))
                    for p in row['profile_ids']) + ' login (' + clean(row['status']) + ')')
                    for lid, row in snapshot['links'].items() if row['subject']['principal_id'] == principal and row['status'] == 'active']
        return {'action': action, 'link': choose('Select a verified login', selected, **kwargs)}
    if action == 'grant_actions':
        person = select_person(snapshot, **kwargs)
        actions = choose('Choose permissions', [(a, label) for a, label in ACTIONS.items() if a != 'execution.submit'], multiple=True, **kwargs)
        files = bool(set(actions) & {'files.read','files.write'})
        return {'action': action, 'principal': person, 'actions': actions,
            'resource': select_scope(snapshot, **kwargs), 'initiator': 'any' if files else 'self'}
    if action == 'grant_profile':
        name = select_profile(snapshot, **kwargs)
        return {'action': action, 'profile': name, 'principal': profiles(snapshot)[name]['identity']['principal']['principal_id']}
    if action == 'revoke_access':
        principal = select_person(snapshot, **kwargs)
        rows = [(bid, binding_label(snapshot, row['binding'])) for bid, row in snapshot['access'].items()
                if not row['revoked'] and row['binding']['subject']['principal_id'] == principal]
        return {'action': action, 'id': choose('Select the exact grant to revoke', rows, **kwargs)}
    if action == 'save_profile':
        return collect_profile_choices(snapshot, **kwargs)
    if action == 'edit_profile':
        name = select_profile(snapshot, **kwargs); p = profiles(snapshot)[name]
        kind = choose('What should change?', [('validity', 'Renew or change lifetime'), ('limits', 'Narrow resource or effect bounds')], **kwargs)
        choices = {'action': action, 'profile': name, 'authorize': True, 'include_shared': True}
        if kind == 'validity':
            choices.update(validity=collect_validity(**kwargs), renew_connections=True)
        else:
            field = choose('Select a bound', [('effects', 'Allowed effects'), ('filesystem', 'Filesystem scopes'),
                ('network', 'Network scopes'), ('secrets', 'Secret scopes'), ('limits', 'Resource limits'), ('timeout_ms', 'Command timeout')], **kwargs)
            if field in ('effects', 'filesystem', 'network', 'secrets'):
                values = p['bounds'][field]
                choices[field] = choose('Select retained permissions (blank selects none)', [(x, x) for x in values],
                    multiple=True, allow_empty=True, **kwargs) if values else []
            else:
                key = choose('Select a resource limit', [(k, clean(k) + ' (current ' + str(v) + ')') for k, v in p['bounds']['limits'].items()], **kwargs) if field == 'limits' else field
                value = input_fn('New positive maximum: ').strip(); need(value.isdigit(), 'invalid_limit')
                choices[field] = {key: int(value)} if field == 'limits' else int(value)
        return choices
    if action in ('save_group', 'edit_group', 'retire_group'):
        group = None
        if action != 'save_group':
            gid = choose('Select a permission group', [(gid, clean(row['definition']['display_name']))
                for gid, row in snapshot['groups'].items() if not row['retired']], **kwargs)
            if action == 'retire_group':
                return {'action': action, 'group': gid}
            group = snapshot['groups'][gid]['definition']
        return {'action': 'save_group', 'group': collect_group(snapshot, group, **kwargs)}
    raise ValueError('unsupported_access_action')


def _attempts(config):
    path = Path(config['attempts'])
    if not path.exists():
        return []
    local.private_directory(path); rows = []
    for entry in sorted(path.iterdir()):
        if entry.is_symlink() or not entry.is_dir() or not local.ID.fullmatch(entry.name):
            continue
        try:
            plan, _ = _saved_login(config, entry.name, allow_publisher=True) if (entry / 'login-intent.json').exists() else saved_plan(config, entry.name, allow_publisher=True)
            rows.append((entry.name, clean(plan['presentation']['title']) + ' (' + entry.name[-8:] + ')'))
        except (ValueError, OSError):
            continue
    return rows


def main_menu(config, *, area='access', input_fn=input, output_fn=print):
    menus = {
        'users': [('list', 'People and verified logins'), ('create', 'Create a person without access'),
                  ('link_login', 'Prove and connect a login'), ('revoke_login', 'Revoke a login'),
                  ('suspend', 'Suspend a person'), ('restore', 'Restore a person'), ('retire', 'Retire a person')],
        'access': [('list', 'Current grants'), ('grant_actions', 'Assign exact permissions'), ('grant_profile', 'Assign bounded execution'),
                   ('revoke_access', 'Revoke an exact grant'), ('save_group', 'Create a permission group'),
                   ('edit_group', 'Edit group members or permissions'), ('retire_group', 'Retire a group')],
        'policy': [('list', 'Execution profiles and hosts'), ('save_profile', 'Create a profile from enrolled host consent'),
                   ('edit_profile', 'Edit bounds, renew or change lifetime')],
    }
    while True:
        try:
            action = choose('CLImax ' + area, menus[area] + [('resume', 'Review unfinished changes'), ('quit', 'Done')],
                            input_fn=input_fn, output_fn=output_fn)
            if action == 'quit':
                return 0
            if action == 'resume':
                rid = choose('Select an original change', _attempts(config), input_fn=input_fn, output_fn=output_fn)
                result = resume_any(config, rid, input_fn=input_fn, output_fn=output_fn)
                if result.get('adoption_pending'):
                    output_fn('Service adoption is still pending: ' + ', '.join(clean(v) for v in result['adoption_pending']))
                output_fn('No change made.' if result.get('cancelled') else result.get('error', result.get('state', 'pending')))
                continue
            snapshot = catalog(config)
            if action == 'list':
                if area == 'users':
                    for pid, row in snapshot['principals'].items():
                        links = sum(1 for r in snapshot['links'].values() if r['subject']['principal_id'] == pid and r['status'] == 'active')
                        output_fn(person_label(snapshot, pid) + ': ' + clean(row['principal']['status']) + ', ' + str(links) + ' active verified login(s).')
                elif area == 'access':
                    for row in snapshot['access'].values():
                        output_fn(binding_label(snapshot, row['binding']) + (' [revoked]' if row['revoked'] else ' [needs revalidation]' if row['requires_revalidation'] else ' [native grant]'))
                else:
                    for name, p in profiles(snapshot).items():
                        for line in profile_lines(snapshot, name, p):
                            output_fn(line)
                continue
            if action == 'link_login':
                login_menu(config, snapshot, input_fn=input_fn, output_fn=output_fn); continue
            choices = _choices(snapshot, area, action, input_fn=input_fn, output_fn=output_fn)
            planned = plan_change(config, choices, snapshot=snapshot)
            if confirm(planned['review'], input_fn=input_fn, output_fn=output_fn):
                result = apply_change(config, planned['plan'], planned['review']['approval_token'])
                output_fn(ERRORS.get(result.get('error'), result.get('error', 'Native change committed.')))
                if result.get('adoption_pending'):
                    output_fn('Service adoption is still pending: ' + ', '.join(clean(v) for v in result['adoption_pending']))
                if result.get('publication_pending'):
                    output_fn('The native change is committed; publishing its protected desired view is pending. Resume the original change.')
                if result.get('error'):
                    output_fn('Review unfinished changes to inspect the original request.')
            else:
                output_fn('No change made.')
        except (EOFError, InterruptedError):
            return 0
        except (ValueError, OSError, KeyError, TypeError) as exc:
            code = getattr(exc, 'code', str(exc))
            output_fn(ERRORS.get(code, 'Change unavailable: ' + clean(code)))


def login_plan(config, choices, token, *, snapshot=None, client=None, request_id=None):
    """The bearer is held only in memory. Stored intent carries its commitment."""
    client = client or native_client(config); snapshot = snapshot or catalog(config, client=client)
    principal = choices['principal']; _member(snapshot, principal)
    connection = choices['connection']; need(connection in connections(snapshot), 'config_component')
    auth = connections(snapshot)[connection]['settings']['authentication']
    need(auth.get('schema') == 'climax.authentication-config/2' and auth['profile']['token_type'] in
         ('cloudflare-access-human/1', 'cloudflare-access-service/1', 'descope-resource/1'), 'interactive_login_proof_unavailable')
    profile = auth['profile']; installed = snapshot['providers'].get(profile['id'])
    need(installed is not None and not installed['retired'] and installed['contract'] == profile
         and digest(auth['rules']) == profile['required_context_digest']
         and auth['context']['context_digest'] == profile['required_context_digest'], 'provider_changed')
    need(isinstance(token, str) and 0 < len(token) <= 16377, 'invalid_login_proof')
    reason = choices.get('reason'); replace = choices.get('replace')
    if principal != snapshot['actor']['principal_id']:
        need(isinstance(reason, str) and 0 < len(reason) <= 1024 and clean(reason) == reason, 'fresh_principal_proof_required')
    if replace is not None:
        need(replace in snapshot['links'] and snapshot['links'][replace]['subject']['principal_id'] == principal
             and snapshot['links'][replace]['status'] == 'active', 'login_unavailable')
    rid = local.identifier(request_id) if request_id else 'login-' + uuid.uuid4().hex
    mutation = {'operation': 'link_login', 'principal': principal, 'profile': profile['id'],
                'evidence': {'token_sha256': hashlib.sha256(token.encode()).hexdigest(), 'rules': deepcopy(auth['rules'])},
                'context': deepcopy(auth['context']), 'replace': replace, 'owner_recovery_reason': reason}
    plan = {'schema': 'climax.guided-login-plan/1', 'request_id': rid, 'authority': deepcopy(config['authority']),
            'actor': snapshot['actor'], 'request': {'command': 'manage', 'request_id': rid,
            'expected_revision': snapshot['revision'], 'mutation': mutation},
            'presentation': {'title': 'Prove and connect a login', 'summary': [
                'Person: ' + person_label(snapshot, principal) + '; provider: ' + clean(profile['issuer']) + '.',
                'Connection: ' + connection_label(connection, connections(snapshot)[connection]) + '.',
                'Replace the selected existing login.' if replace else 'Add one independently verified login.',
                'Local-owner recovery reason: ' + clean(reason) + '.' if reason else 'Link your own verified provider account.'],
                'consequences': ['The native provider verifier must validate the original signed proof. A name or email is never login proof.',
                    'The bearer is never written to a receipt, log or argument. A lost reply is reconciled using the original native request.',
                    'This links authentication only; no execution or management permission is added.']}}
    return {'plan': plan, 'review': review(plan)}


def _validate_login(config, plan):
    local.operator(config)
    need(isinstance(plan, dict) and set(plan) == {'schema', 'request_id', 'authority', 'actor', 'request', 'presentation'}
         and plan['schema'] == 'climax.guided-login-plan/1' and plan['authority'] == config['authority'], 'original_route_unavailable')
    local.identifier(plan['request_id']); body = plan['request']; mutation = body['mutation']; evidence = mutation['evidence']
    need(set(body) == {'command', 'request_id', 'expected_revision', 'mutation'} and body['command'] == 'manage'
         and body['request_id'] == plan['request_id'] and type(body['expected_revision']) is int
         and 0 <= body['expected_revision'] < 9_007_199_254_740_991
         and set(mutation) == {'operation', 'principal', 'profile', 'evidence', 'context', 'replace', 'owner_recovery_reason'}
         and mutation['operation'] == 'link_login' and set(evidence) == {'token_sha256', 'rules'}
         and isinstance(evidence['token_sha256'], str) and local.DIGEST.fullmatch(evidence['token_sha256']), 'receipt_invalid')
    return plan


def _login_receipt(client, plan):
    found = client.request({'command': 'management_receipt', 'request_id': plan['request_id']})
    need(isinstance(found, dict) and set(found) == {'revision', 'result'} and type(found['revision']) is int, 'management_receipt_mismatch')
    result = found['result']
    if result is not None:
        # LinkLogin's digest covers the native verified proof, not the bearer wire
        # envelope. Validate authenticated historical identity/CAS plus its exact
        # created login rows instead of inventing the hidden native proof digest.
        need(set(result) == {'schema', 'actor', 'request_id', 'change_digest', 'expected_revision', 'committed_revision', 'object_ids'}
             and result['schema'] == 'climax.management-result/1' and result['actor'] == plan['actor']['principal_id']
             and result['request_id'] == plan['request_id']
             and type(result['expected_revision']) is int and type(result['committed_revision']) is int
             and result['expected_revision'] == plan['request']['expected_revision']
             and result['committed_revision'] == result['expected_revision'] + 1 and found['revision'] >= result['committed_revision']
             and isinstance(result['change_digest'], str) and local.DIGEST.fullmatch(result['change_digest'])
             and isinstance(result['object_ids'], list) and len(result['object_ids']) == 1, 'management_receipt_mismatch')
        links = pages(client, 'links', found['revision']); link = links.get(result['object_ids'][0]); mutation = plan['request']['mutation']
        need(link is not None and link['subject']['principal_id'] == mutation['principal']
             and link['subject']['authority_id'] == plan['actor']['authority_id']
             and link['profile_ids'] == [mutation['profile']], 'management_receipt_mismatch')
    return {'request_id': plan['request_id'], 'state': 'committed' if result else 'pending',
            'linked': result is not None, 'receipt': found,
            'guidance': 'This is the original historical result, not proof that the login remains usable now.'}


def _saved_login(config, request_id, *, allow_publisher=False):
    local.identifier(request_id); path = Path(config['attempts']) / request_id
    return _validate_login(config, _read_private(path / 'login-intent.json', allow_publisher=allow_publisher)), path


def login_status(config, request_id, *, client=None):
    plan, _ = _saved_login(config, request_id)
    return _login_receipt(client or native_client(config), plan)


def apply_login(config, plan, approval, token, *, client=None):
    _validate_login(config, plan); need(approval == digest(plan), 'access_approval_required')
    client = client or native_client(config)
    root = local.ensure_attempts(config); path = root / plan['request_id']
    if path.exists() or path.is_symlink():
        intent_directory(path, 'login-intent.json', plan, publish=True)
    else:
        need(client.inspect()['revision'] == plan['request']['expected_revision'], 'revision_conflict')
        path.mkdir(mode=0o700); local.sync_directory(root); intent_directory(path, 'login-intent.json', plan, publish=True)
    return _send_login(config, plan, token, client)


def _send_login(config, plan, token, client):
    found = _login_receipt(client, plan)
    if found['linked']:
        return found
    body = deepcopy(plan['request'])
    need(found['receipt']['revision'] == body['expected_revision'], 'revision_conflict')
    need(isinstance(token, str) and hashlib.sha256(token.encode()).hexdigest() == body['mutation']['evidence'].pop('token_sha256'), 'original_login_proof_required')
    body['mutation']['evidence']['token'] = token
    try:
        client.request(body)
        return _login_receipt(client, plan)
    except Exception as exc:
        return {'error': getattr(exc, 'code', 'outcome_unknown'), 'request_id': plan['request_id'], 'state': 'pending',
                'guidance': 'Inspect the original request. Never replace its proof or request ID to resolve a missing reply.'}
    finally:
        body['mutation']['evidence'].pop('token', None)


def resume_login(config, request_id, approval, token=None, *, client=None):
    plan, path = _saved_login(config, request_id, allow_publisher=True)
    need(approval == digest(plan), 'access_approval_required')
    local.sync_directory(local.ensure_attempts(config))
    need(local.recover_pending(path / 'login-intent.json') == local.canonical(plan), 'receipt_changed')
    return _send_login(config, plan, token, client or native_client(config))


def login_menu(config, snapshot, *, input_fn=input, output_fn=print, secret_fn=None):
    kwargs = {'input_fn': input_fn, 'output_fn': output_fn}
    principal = select_person(snapshot, **kwargs)
    providers = [(name, connection_label(name, row)) for name, row in connections(snapshot).items()
                 if row['settings'].get('authentication', {}).get('profile', {}).get('token_type') in
                 ('cloudflare-access-human/1', 'cloudflare-access-service/1', 'descope-resource/1')]
    if not providers:
        output_fn('No installed signed-login provider is available. Configure a supported provider first. Tailscale node routing does not prove a person’s signed login.')
        return
    name = choose('Select the installed login provider', providers, **kwargs)
    reason = input_fn('Why are you linking this verified account to this person? ') if principal != snapshot['actor']['principal_id'] else None
    output_fn('Sign in to the selected provider application. Enter its signed application assertion securely; this does not create a vendor account.')
    token = secret_fn('Signed login proof (hidden): ') if secret_fn else secure_proof()
    planned = login_plan(config, {'principal': principal, 'connection': name, 'reason': reason}, token, snapshot=snapshot)
    if confirm(planned['review'], **kwargs):
        result = apply_login(config, planned['plan'], planned['review']['approval_token'], token)
        output_fn('Verified login linked.' if result.get('linked') else ERRORS.get(result.get('error'), 'Login outcome pending. Inspect the original change before retrying.'))
    token = None


def secure_proof():
    import warnings
    need(sys.stdin.isatty() and sys.stderr.isatty(), 'secure_terminal_required')
    with warnings.catch_warnings():
        warnings.simplefilter('error', getpass.GetPassWarning)
        return getpass.getpass('Original signed login proof (hidden): ')


def status_any(config, request_id):
    local.identifier(request_id)
    path = Path(config['attempts']) / request_id
    if (path / 'management-intent.json').exists():
        return change_status(config, request_id)
    if (path / 'login-intent.json').exists():
        return login_status(config, request_id)
    return local.access_status(config, request_id)


def resume_any(config, request_id, *, yes=False, input_fn=input, output_fn=None):
    local.identifier(request_id); path = Path(config['attempts']) / request_id
    if not (path / 'management-intent.json').exists() and not (path / 'login-intent.json').exists():
        return local.resume_access(config, request_id, yes=yes, input_fn=input_fn)
    is_login = (path / 'login-intent.json').exists()
    plan, _ = _saved_login(config, request_id, allow_publisher=True) if is_login else saved_plan(config, request_id, allow_publisher=True)
    client = native_client(config)
    found = _login_receipt(client, plan) if is_login else _change_status_plan(config, plan, client)
    intent = path / ('login-intent.json' if is_login else 'management-intent.json')
    needs_repair = local.published_receipt(intent)[1].st_nlink == 2
    if found['state'] == 'committed' and not found.get('publication_pending') and not needs_repair:
        return found
    output_fn = output_fn or (lambda text: print(text, file=sys.stderr))
    if yes:
        for line in [plan['presentation']['title'], *plan['presentation']['summary'], *plan['presentation']['consequences']]:
            output_fn(clean(line))
    elif not confirm(review(plan), input_fn=input_fn, output_fn=output_fn):
        return {'request_id': request_id, 'cancelled': True}
    return resume_login(config, request_id, digest(plan), None if found['linked'] else secure_proof()) if is_login else resume_change(config, request_id, digest(plan))


def main(arguments=None):
    arguments = list(sys.argv[1:] if arguments is None else arguments)
    if not arguments:
        arguments = ['access']
    return local.main(arguments)


if __name__ == '__main__':
    raise SystemExit(main())
