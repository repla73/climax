"""Guided connection application API over the existing lifecycle/native owners.

Input collection is pure. The application functions journal only inside the
existing install transaction, and call fixed lifecycle effects. Native Configure,
AuthorizeConnection, provider verifiers and runtime acknowledgements remain the
authority. Secret-bearing handles stay ephemeral in the bounded enrollment
adapter; credential bytes never enter saved plans, reviews, arguments or output.
"""
from __future__ import annotations

import argparse
from copy import deepcopy
from contextlib import contextmanager, ExitStack
import os
import stat
import time
from datetime import datetime, timezone
import hmac
import ipaddress
import json
from pathlib import Path, PurePosixPath
import re
import sys
import unicodedata
import uuid

from setup_questions import confirm_review, SetupCancelled


SCHEMA = 'climax.connection-choices/1'
NAMED_SCHEMA = 'climax.named-connection/1'
JOURNAL_SCHEMA = 'climax.guided-connections/1'
PROVIDERS = ('openai_tunnel', 'cloudflare_tunnel', 'tailscale')
LABELS = {'openai_tunnel': 'OpenAI tunnel', 'cloudflare_tunnel': 'Cloudflare tunnel', 'tailscale': 'Private Tailscale'}
ACTIONS = ('add', 'edit', 'disable', 'enable', 'remove', 'authorize', 'trust-tailscale', 'timeout')
PHASES = ('resources', 'credentials', 'verifier', 'provider', 'configuration', 'authorization', 'publication', 'complete')
OWNER_STEPS = frozenset(('connections-inspect', 'connections-plan', 'connections-commit',
    'connections-authorize-plan', 'connections-authorize-commit', 'connections-tailscale-plan', 'connections-readiness',
    'connections-provider-plan', 'connections-provider-commit'))
NAME = re.compile(r'[a-z][a-z0-9_-]{0,31}\Z')
ID = re.compile(r'[A-Za-z0-9][A-Za-z0-9._:/+-]{0,127}\Z')
REQUEST = re.compile(r'[0-9a-f]{32}\Z')
CODE = re.compile(r'[a-z][a-z0-9_]{0,79}\Z')
RETIRED = 'application_generation_retired'
OPERATIONS = {'openai_tunnel': {'metadata', 'tunnel'}, 'cloudflare_tunnel': {'tunnel'}, 'tailscale': {'tls_cert', 'tls_key'}}


class ConnectionError(ValueError):
    """A fixed safe error code, without untrusted exception/credential text."""
    def __init__(self, code):
        self.code = code if isinstance(code, str) and CODE.fullmatch(code) else 'configuration_incomplete'
        super().__init__(self.code)


def _need(condition, code):
    if not condition:
        raise ConnectionError(code)


def _fields(value, fields, code='connection_choices_fields'):
    _need(isinstance(value, dict) and set(value) == set(fields), code)


def _text(value, maximum=256):
    _need(isinstance(value, str) and 0 < len(value) <= maximum and value == value.strip()
          and not any(unicodedata.category(c) in ('Cc', 'Cf', 'Cs') for c in value), 'connection_input_text')
    return value


def _identity(value):
    _need(isinstance(value, str) and ID.fullmatch(value), 'connection_identity')
    return value


def _path(value):
    _text(value, 4096)
    path = PurePosixPath(value)
    _need(path.is_absolute() and str(path) == value and '..' not in path.parts and not value.startswith('//'), 'connection_reference_path')
    return value


def _integer(value, low, high):
    _need(type(value) is int and low <= value <= high, 'connection_input_integer')
    return value


def _items(value, *, empty=False):
    _need(isinstance(value, list) and (empty or bool(value)) and len(value) <= 128, 'connection_identity_list')
    for item in value:
        _identity(item)
    _need(len(value) == len(set(value)), 'connection_identity_list')
    return sorted(value)


def _credentials(value, provider):
    _need(isinstance(value, dict), 'connection_credentials')
    if value.get('mode') == 'authorize':
        _fields(value, ('mode',), 'connection_credentials')
    else:
        _fields(value, ('mode', 'references'), 'connection_credentials')
        _need(value['mode'] == 'existing', 'connection_credentials')
        _fields(value['references'], OPERATIONS[provider], 'connection_credentials')
        for path in value['references'].values():
            _path(path)
    return deepcopy(value)


def _openai_scope(options):
    """Closed, distinct trust contracts; missing associations never imply /2."""
    from arch_gpt.tunnel_associations import association_context, tunnel_identity_context, TunnelVerificationError
    _need(isinstance(options, dict), 'connection_provider_options')
    try:
        if 'trust_mode' in options:
            _fields(options, ('trust_mode', 'tunnel', 'session_ms'), 'connection_provider_options')
            _need(options['trust_mode'] == 'provider_tunnel_id', 'connection_provider_options')
            return 'provider_tunnel_id', tunnel_identity_context(options['tunnel'])
        _fields(options, ('associations', 'session_ms'), 'connection_provider_options')
        _fields(options['associations'], ('id', 'organization_ids', 'workspace_ids', 'tenant_ids'))
        return 'associations', association_context(options['associations'])
    except TunnelVerificationError as exc:
        raise ConnectionError(str(exc)) from None


def validate_choices(value):
    """Validate input syntax only; installed/native/provider validation follows."""
    if isinstance(value, dict) and value.get('schema') == NAMED_SCHEMA:
        _fields(value, ('schema', 'action', 'name', 'provider', 'profile', 'authorize', 'session_ms', 'listen_port'))
        _need(value['action'] in ('add', 'edit') and value['provider'] in PROVIDERS, 'connection_choices_schema')
        _need(isinstance(value['name'], str) and NAME.fullmatch(value['name']), 'connection_name')
        _identity(value['profile']); _need(type(value['authorize']) is bool, 'connection_input_boolean')
        _integer(value['session_ms'], 1000, 300000 if value['provider'] == 'tailscale' else 86400000)
        _integer(value['listen_port'], 1024, 65535)
        return deepcopy(value)
    _need(isinstance(value, dict) and value.get('schema') == SCHEMA and value.get('action') in ACTIONS,
          'connection_choices_schema')
    action = value['action']
    common = {'schema', 'action', 'name'}
    _need(isinstance(value.get('name'), str) and NAME.fullmatch(value['name']), 'connection_name')
    if action == 'timeout':
        _fields(value, common | {'request_timeout_ms'})
        _integer(value['request_timeout_ms'], 1000, 120000)
    elif action == 'trust-tailscale':
        _fields(value, common | {'profile', 'selection'})
        _identity(value['profile'])
        selection = value['selection']
        _fields(selection, ('socket_path', 'owner_uid', 'issuer', 'client', 'max_session_ms'))
        _path(selection['socket_path'])
        _integer(selection['owner_uid'], 0, 2**32 - 1)
        _integer(selection['max_session_ms'], 1000, 300000)
        _identity(selection['issuer']); _identity(selection['client'])
    elif action not in ('add', 'edit'):
        _fields(value, common)
    else:
        if 'adoption' in value:
            import portable
            portable.validate_connection(value['name'], value['adoption'])
            _need(action == 'add' and value['authorize'] is False
                  and value['adoption']['provider'] == value['provider'], 'connection_import_identity')
            common.add('adoption')
        _fields(value, common | {'provider', 'profile', 'auth_profile', 'options', 'credentials', 'authorize'})
        provider = value['provider']
        _need(provider in PROVIDERS, 'unsupported_transport')
        _identity(value['profile'])
        _need(type(value['authorize']) is bool, 'connection_input_boolean')
        _credentials(value['credentials'], provider)
        if value['credentials']['mode'] == 'existing':
            root = PurePosixPath('/var/lib/climax/connections') / value['name'] / 'credentials'
            _need(all(PurePosixPath(path) != root and PurePosixPath(path).is_relative_to(root)
                      for path in value['credentials']['references'].values()), 'installed_slot_secret_scope')
        options = value['options']
        if provider == 'openai_tunnel':
            _need(value['auth_profile'] is None, 'connection_provider_options')
            _openai_scope(options)
        else:
            _need(value['auth_profile'] is None or isinstance(value['auth_profile'], str), 'connection_provider_profile')
            if value['auth_profile'] is not None:
                _identity(value['auth_profile'])
            fields = {'endpoint', 'listen_host', 'listen_port', 'subjects', 'session_ms'}
            _fields(options, fields | ({'tunnel_id'} if provider == 'cloudflare_tunnel' else {'nodes', 'local_api', 'daemon_uid'}))
            _text(options['endpoint'], 2304)
            # This is only a credential-leak/terminal guard. Native endpoint
            # parsing remains authoritative, including DNS/path/port rules.
            _need(options['endpoint'].startswith('https://') and not any(c in options['endpoint'] for c in '?@#\\'), 'config_endpoint')
            _text(options['listen_host'], 64)
            _integer(options['listen_port'], 1024, 65535)
            _items(options['subjects'])
            if provider == 'cloudflare_tunnel':
                _identity(options['tunnel_id'])
                _need(options['listen_host'] == '127.0.0.1', 'config_endpoint')
            else:
                _items(options['nodes']); _path(options['local_api'])
                _integer(options['daemon_uid'], 0, 2**32 - 1)
                try:
                    address = ipaddress.ip_address(options['listen_host'])
                    tailnet = address in ipaddress.ip_network('100.64.0.0/10') if address.version == 4 else address in ipaddress.ip_network('fd7a:115c:a1e0::/48')
                except ValueError:
                    tailnet = False
                _need(tailnet, 'config_endpoint')
        _integer(options['session_ms'], 1000, 86400000)
    return deepcopy(value)


def _modules():
    import install
    import setup
    return install, setup


def _owner(system, state, step, body):
    _, lifecycle = _modules()
    result = lifecycle.owner_call(system, state, step, deepcopy(body))
    if 'error' in result:
        raise ConnectionError(result['error'])
    return result


def _save(system, change):
    # Effects can checkpoint their own cohort state. Never overwrite it with
    # our pre-effect copy of the install journal.
    _, lifecycle = _modules()
    state = lifecycle.load_state(system)
    state['guided_configuration'] = deepcopy(change)
    lifecycle.checkpoint(state, system)
    return state


def _load(system):
    _, lifecycle = _modules()
    state = lifecycle.load_state(system)
    return _configuration_state(state)


def _configuration_state(state):
    _need(state['setup']['phase'] == 'complete', 'guided_setup_incomplete')
    change = state.get('guided_configuration')
    if change is not None:
        _fields(change, ('schema', 'identity', 'choices', 'phase', 'plans', 'approvals', 'completed', 'last_error'), 'connection_journal')
        _need(change['schema'] == JOURNAL_SCHEMA and isinstance(change['identity'], str)
              and REQUEST.fullmatch(change['identity']) and change['phase'] in PHASES, 'connection_journal')
        validate_choices(change['choices'])
        _need(all(isinstance(change[key], dict) for key in ('plans', 'approvals', 'completed')), 'connection_journal')
        if change['choices']['action'] == 'timeout':
            try:
                _validate_timeout_record(change)
            except (KeyError, TypeError, AttributeError):
                raise ConnectionError('connection_journal') from None
    return state, deepcopy(change)


def advance_record(change, phase, result=None):
    if result is not None:
        change['completed'][change['phase']] = deepcopy(result)
    change['phase'] = phase
    change['last_error'] = None
    return change


def _advance(system, change, phase, result=None):
    return _save(system, advance_record(change, phase, result))


def _remember(system, change, key, make):
    if key not in change['plans']:
        change['plans'][key] = deepcopy(make())
        _save(system, change)
    return change['plans'][key]


def _request_id(system, change, key):
    return _remember(system, change, key + '-id', lambda: uuid.uuid4().hex)


def _review(title, summary, consequences, subject):
    _, lifecycle = _modules()
    # Native names and operator-provided metadata may reach a terminal. Reject
    # controls rather than silently presenting a different reviewed identity.
    for line in [title, *summary, *consequences]:
        _text(line, 4096)
    return lifecycle.review(title, summary, consequences, subject)


def _pending(change, kind, **details):
    return {'status': 'input_required', 'phase': change['phase'], 'connection': change['choices']['name'],
            'required_input': {'kind': kind, **details}}


def _waiting(change, presentation):
    return {'status': 'review_required', 'phase': change['phase'], 'connection': change['choices']['name'], 'review': deepcopy(presentation)}


def _approved(change, presentation):
    token = change['approvals'].get(change['phase'])
    if token is None:
        return False
    _need(token == presentation['approval_token'], 'connection_approval_changed')
    return True


def _profile(snapshot, name):
    configured = snapshot.get('configuration')
    _need(isinstance(configured, dict), 'config_profile')
    desired = configured['desired']
    _need(name in desired['profiles'], 'config_profile')
    return desired['profiles'][name]


def _auth(providers, name, provider):
    _need(name in providers, 'config_authentication_profile')
    profile = providers[name]
    expected = ('cloudflare-access-human/1', 'cloudflare-access-service/1') if provider == 'cloudflare_tunnel' else ('tailscale-whois/1',)
    _need(profile.get('token_type') in expected and len(profile.get('frontend_ids', [])) == 1, 'config_identity')
    return profile


def _check_slot_generation(system, state, slot):
    native = slot.get('native')
    _need(isinstance(native,dict), 'installed_slot_schema')
    application = _identity(native.get('application'))
    selected = _integer(native.get('application_generation'),1,9007199254740991)
    current = _owner(system, state, 'connections-inspect', {'application':application})
    _fields(current, ('revision','application','generation'), 'invalid_response')
    _need(current['application']==application and type(current['revision']) is int, 'invalid_response')
    generation = current['generation']
    if generation is not None:
        _integer(generation,1,9007199254740991)
        _need(generation <= selected, RETIRED)
        _need(generation == selected, 'connection_slot_generation')


def _slot_proposal(system, state, change):
    installer, _ = _modules()
    choices = change['choices']; name = choices['name']
    inventory = _owner(system, state, 'connections-inspect', {})
    snapshot = inventory['snapshot']
    profile = _profile(snapshot, choices['profile'])
    provider = 'tailscale' if choices['action'] == 'trust-tailscale' else choices['provider']
    configured = snapshot['configuration']['desired']['connections']
    if choices['action'] == 'add':
        _need(name not in configured, 'config_connection_conflict')
    elif choices['action'] == 'edit':
        _need(name in configured and configured[name]['transport'] == provider, 'config_component')
    auth = None
    if choices['schema'] != NAMED_SCHEMA and choices['action'] != 'trust-tailscale' and provider != 'openai_tunnel':
        if choices['auth_profile'] is None:
            return {'required_input': 'native_provider_profile'}
        auth = _auth(inventory['providers'], choices['auth_profile'], provider)
    locator, record, release, manifest = installer.installed_inputs(system)
    path = system.path(installer.CONFIG / 'connections' / (name + '.json'))
    if path.exists() or path.is_symlink():
        from arch_gpt.configuration import validate_installed_connection_slot
        slot = json.loads(installer.file_bytes(path, system, uid=0, mode=0o644))
        validate_installed_connection_slot(slot, name, provider, profile['target'], operator_uid=locator['accounts']['operator']['uid'])
        _check_slot_generation(system,state,slot)
        if auth is not None:
            _need(auth['frontend_ids'] == [slot['native']['application']], 'config_identity')
        return {'existing': True, 'slot': slot}
    _need(choices['action'] != 'edit', 'installed_slot_required')
    # Application IDs are generated only for new native/OpenAI instances. For
    # another provider, the registered verifier supplies its actual frontend.
    application = auth['frontend_ids'][0] if auth is not None else 'connection-' + change['identity']
    _need(not any(row['application'] == application for other, row in configured.items() if other != name),
          'connection_provider_profile_in_use')
    generation = inventory['applications'].get(application, 1)
    _integer(generation, 1, 9007199254740991)
    before = installer.file_bytes(system.path(installer.CONFIG / 'accounts.json'), system, uid=0, mode=0o644)
    status = system.current_status(release, manifest, locator)
    request = dict(connection=name, provider=provider, expected_accounts=installer.digest(before),
        expected_binding=installer.digest(installer.canonical(record)), expected_activation=status['activation_digest'],
        expected_native_revision=snapshot['revision'], application=application, application_generation=generation,
        admission='admission-' + change['identity'], project_id='project-' + change['identity'],
        host_ref=profile['target']['host_ref'])
    return {'existing': False, 'request': request, 'review': _review('Prepare ' + LABELS[provider] + ' connection ' + name,
        ['Use the installed execution profile ' + choices['profile'] + ' for this named instance.',
         'Create one dedicated non-login backend account and protected instance directories.'],
        ['Record this instance in the existing installer transaction and publish its fixed protected slot.',
         'This step creates no provider account, credential, native grant or live connection.'], request)}



def _connection_lease(system):
    _, lifecycle = _modules()
    return lifecycle.lifecycle_lease(system, owner='guided_configuration')


def _validate_timeout_record(change):
    """Reject a mismatched original even on the pending SQLite replay copy."""
    import local_cli
    i, _ = _modules()
    saved = change['plans']['configuration']
    plan = saved['plan']
    request, name = plan['request'], change['choices']['name']
    decision = i.validate_lifecycle(plan)
    approval = i.digest(i.canonical(plan))
    completed = change['completed']
    _need(change['phase'] in ('configuration', 'publication', 'complete')
          and plan['original'] == change['identity'] == request['request_id'] == decision['selection']['original']
          and decision['selection']['operation'] == 'timeout'
          and plan['connection'] == name and change['plans']['initial_choices'] == change['choices']
          and request['command'] == 'manage' and request['mutation']['operation'] == 'configure'
          and request['mutation']['configuration']['connections'][name]['settings']['native']['request_timeout_ms']
              == change['choices']['request_timeout_ms']
          and saved['review']['approval_token'] == approval
          and (not change['approvals'] and change['phase'] == 'configuration'
               or change['approvals'] == {'configuration':approval}), 'connection_approval_changed')
    if 'dispatch' in change['plans'] or change['phase'] != 'configuration':
        _need(change['plans']['dispatch'] == approval == change['approvals']['configuration'], 'connection_journal')
    if change['phase'] == 'configuration':
        _need(not completed and 'apply' not in change['plans'], 'connection_journal')
        return
    review = {'principal':plan['actor']}
    receipt = local_cli.management_result(completed['configuration'], dict(request=request,review=review))
    _need(receipt['object_ids'] == ['configuration'], 'management_receipt_mismatch')
    if 'apply' in change['plans']:
        apply = change['plans']['apply']
        _need('publication' in completed and apply['command'] == 'manage'
              and apply['request_id'] != request['request_id'] and REQUEST.fullmatch(apply['request_id'])
              and apply['mutation'] == dict(operation='configuration_applied', component=name,
                  desired_revision=receipt['committed_revision'], error=None), 'connection_native_request')
    if 'retirement' in completed:
        # Publication finished. The operator observed a permanent native
        # generation fence instead of an acknowledgement from the old peer.
        fence = completed['retirement']
        _fields(fence, ('revision','generation','receipt'), 'connection_journal')
        row = request['mutation']['configuration']['connections'][name]
        apply = change['plans']['apply']
        _need(change['phase']=='complete' and 'adoption' not in completed
              and type(fence['generation']) is int and fence['generation']==row['application_generation']
              and type(fence['revision']) is int and fence['revision'] >= apply['expected_revision']
              and fence['revision'] > receipt['committed_revision']
              and completed['publication']['projection']['sha256']==plan['after']['projection']
              and completed['publication']['view']['sha256']==plan['after']['view'], 'connection_journal')
        if fence['receipt'] is not None:
            actual = local_cli.management_result(fence['receipt'],dict(request=apply,review=review))
            _need(actual['object_ids']==[name] and actual['committed_revision'] < fence['revision'],
                  'management_receipt_mismatch')
        return
    if change['phase'] == 'complete':
        adoption = completed['adoption']
        local_cli.management_result(adoption['receipt'], dict(request=change['plans']['apply'],review=review))
        _need(adoption['receipt']['object_ids'] == [name] and adoption['applied_revision'] == receipt['committed_revision']
              and adoption['runtime_digest'] == completed['publication']['projection']['sha256'], 'connection_journal')


def _timeout_summary(name, old, new):
    return (f"Change the native request timeout for {name} from {old} to {new} ms.",
            ['Restart only this connection. Its in-flight requests may lose their replies.',
             'Keep its identity, session and execution limits, credential references and other connections.',
             'Retire the old context. Only still-valid consent can carry forward.',
             'After a lost reply use climax configure resume to finish the original request.'])


def _timeout_observation(system, choices):
    """Inspect before lease creation. This preview cannot authorize publication."""
    i, lifecycle = _modules()
    name = choices['name']
    with i.privileged_observation_scope(system) as (locator, _, release, manifest):
        with lifecycle.setup_state_observation(system) as state:
            _, prior = _configuration_state(state)
            if prior is not None and prior['phase'] != 'complete':
                return dict(status='blocked', error='connection_resume_required', original=prior['identity'],
                            phase=prior['phase'], guidance='Use climax configure resume for the saved change.')
            active = state.get('cohort_switch') or {}
            if active.get('phase') not in (None, 'complete', 'aborted'):
                return dict(status='blocked', error='cohort_resume_required', original=active['transaction'],
                            phase=active['phase'], guidance='Resume the original lifecycle operation.')
            i.require_guided_update_reader(manifest, i.PRESERVATION_FORMAT)
            current = system.authority_query(release, locator, 'configuration')
            configured = current['configuration']
            _need(configured['components'].get(name,{}).get('error') != RETIRED, RETIRED)
            before = configured['desired']
            timeout = choices['request_timeout_ms']
            after = _timeout_configuration(before, name, timeout)
            if after == before:
                return dict(status='complete', phase=None, connection=name, unchanged=True,
                            observed=readiness(current))
            summary, consequences = _timeout_summary(name,
                before['connections'][name]['settings']['native'].get('request_timeout_ms', 5000), timeout)
            return dict(status='planned', phase=None, connection=name, control_revision=current['revision'],
                        desired_revision=configured['desired_revision'], summary=summary, consequences=consequences)


def _timeout_configuration(configuration, name, timeout):
    """Change precisely one transport limit, in its original digest domain."""
    from arch_gpt.configuration import current_configuration, provider_context_digest
    from arch_gpt.personal_chatgpt import connection_digest
    desired = current_configuration(configuration)
    row = desired['connections'].get(name)
    _need(row is not None and row.get('enabled') is True and row['transport'] in PROVIDERS,
          'config_connection_denied')
    settings = row['settings']
    digest = connection_digest if row['transport'] == 'openai_tunnel' else provider_context_digest
    _need(digest(settings) == settings['boundary']['context_digest'], 'config_identity')
    native = settings['native']
    if timeout is None:
        # Reverse only the older OpenAI spelling when checking an approved
        # predecessor. The transport's documented fallback is 5000 ms.
        _need(row['transport'] == 'openai_tunnel', 'connection_timeout_scope')
        native.pop('request_timeout_ms', None)
    else:
        _integer(timeout, 1000, 120000)
        if row['transport'] == 'openai_tunnel' and native.get('request_timeout_ms', 5000) == timeout:
            return desired
        native['request_timeout_ms'] = timeout
    settings['boundary']['context_digest'] = digest(settings)
    return desired


def _timeout_request(client, current, choices, request_id):
    import guided_access as access
    from arch_gpt.configuration import native_digest
    name = choices['name']
    configured = current['configuration']
    before = configured['desired']
    _need(configured['components'].get(name,{}).get('error') != RETIRED, RETIRED)
    desired = _timeout_configuration(before, name, choices['request_timeout_ms'])
    if desired == before:
        return {'unchanged': True}
    actor = access.current_principal(client, current['revision'])
    checked = client.validate(desired)
    _need(checked.get('valid') is True and checked['revision'] == current['revision'], 'config_conflict')
    return {'request': {'command': 'manage', 'request_id': request_id, 'expected_revision': current['revision'],
                        'mutation': {'operation': 'configure', 'configuration': desired}},
            'actor': actor, 'desired_revision': configured['desired_revision'], 'previous_sha256': native_digest(before),
            'previous_ms': before['connections'][name]['settings']['native'].get('request_timeout_ms')}


def _timeout_owner(client, body, destination):
    """Operator-only native CAS, desired publication and peer adoption request.

    An observed receipt owns the mutation. An interrupted caller always asks
    for that actor's result before considering the unchanged original CAS.
    """
    from arch_gpt.configuration import native_digest, publish_desired_view, runtime_projection
    import guided_access as access
    import local_cli
    _fields(body, {'stage', 'request', 'actor', 'name', 'previous', 'desired_revision', 'apply'}, 'connection_native_request')
    request, actor, name = body['request'], body['actor'], body['name']
    _need(body['stage'] in ('configure', 'confirm', 'publish', 'request_apply', 'absence')
          and request['command'] == 'manage' and REQUEST.fullmatch(request['request_id'])
          and request['mutation']['operation'] == 'configure', 'connection_native_request')
    desired = request['mutation']['configuration']
    current = client.inspect()
    _need(access.current_principal(client, current['revision']) == actor, 'connection_actor_changed')
    receipt = access._receipt(client, {'actor': actor}, request)['result']
    if body['stage'] == 'absence':
        _need(receipt is None, 'connection_original_resume_required')
        return dict(revision=current['revision'])
    if receipt is None:
        _need(body['stage'] == 'configure' and current['revision'] == request['expected_revision']
              and current['configuration']['desired_revision'] == body['desired_revision']
              and native_digest(current['configuration']['desired']) == body['previous']['sha256'],
              'connection_original_resume_required')
        timeout = desired['connections'][name]['settings']['native']['request_timeout_ms']
        _need(_timeout_configuration(current['configuration']['desired'], name, timeout) == desired,
              'connection_timeout_scope')
        receipt = client.request(request)
        local_cli.management_result(receipt, {'request': request, 'review': {'principal': actor}})
    _need(receipt['object_ids'] == ['configuration'], 'management_receipt_mismatch')
    # A later revision cannot erase the original commit. Checkpoint its
    # receipt before asking whether publication is still authorized.
    if body['stage'] == 'configure':
        return receipt
    current = client.inspect()
    configured = current['configuration']
    revision = receipt['committed_revision']
    _need(configured['desired_revision'] == revision and configured['desired'] == desired
          and configured['components'][name]['desired_revision'] == revision, 'native_configuration_changed')
    if body['stage'] == 'confirm':
        return receipt
    if body['stage'] == 'publish':
        publish_desired_view(client, destination, revision, expected_previous=body['previous'],
                             expected_digest=native_digest(desired))
        return receipt
    apply = body['apply']
    _need(REQUEST.fullmatch(apply['request_id']) and apply['command'] == 'manage'
          and apply['mutation'] == dict(operation='configuration_applied', component=name,
                                        desired_revision=revision, error=None), 'connection_native_request')
    observed = access._receipt(client, {'actor': actor}, apply)
    result = observed['result']
    if configured['components'][name].get('error') == RETIRED:
        # Only the local Authority generates this code. Reconcile at one
        # revision, including a possibly lost original apply reply. The
        # retired peer cannot adopt and the native apply path is fenced.
        _need(current['revision']==observed['revision'] > revision
              and observed['revision'] >= apply['expected_revision'], 'revision_conflict')
        return dict(retirement=dict(revision=observed['revision'],receipt=result,
            generation=desired['connections'][name]['application_generation']))
    if result is None:
        # A missing reply alone cannot authorize changing a CAS. Only a
        # receipt lookup at a strictly later revision proves that the old
        # compare can no longer commit. Journal the new compare before use.
        if observed['revision'] != apply['expected_revision']:
            _need(observed['revision'] == current['revision'] > apply['expected_revision'] >= revision,
                  'revision_conflict')
            return dict(uncommitted_revision=observed['revision'])
        access.adoption_preflight(client, apply)
        result = client.request(apply)
        local_cli.management_result(result, {'request': apply, 'review': {'principal': actor}})
    _need(result['object_ids'] == [name], 'management_receipt_mismatch')
    expected = native_digest(runtime_projection(desired['connections'][name]))
    deadline = time.monotonic() + client.timeout
    while True:
        current = client.inspect()['configuration']
        component = current['components'].get(name)
        _need(current['desired_revision'] == revision and current['desired'] == desired
              and component and component['desired_revision'] == revision, 'native_configuration_changed')
        _need(component.get('error') is None, 'connection_runtime_degraded')
        if component.get('applied_revision') == revision and component.get('runtime_digest') == expected:
            return dict(receipt=result, applied_revision=revision, runtime_digest=expected)
        _need(time.monotonic() < deadline, 'runtime_adoption_pending')
        time.sleep(.1)


def _timeout_resource_digests(resources, sockets):
    i, _ = _modules()
    # The service may restart between attempts. Bind its endpoint, owner,
    # group and mode permanently. Pin the actual listener for each attempt.
    durable = {path: stamps[2:] for path, stamps in sockets.items()}
    return (i.digest(i.canonical(dict(resources, **durable))),
            i.digest(i.canonical(dict(resources, **sockets))))


def _timeout_dependencies(system, state, locator, record, publication, slot, row):
    """Immutable prerequisites. Secret content never enters installer memory."""
    import completion_storage
    i, _ = _modules()
    installed = state['service_publication']
    _need(installed['activation_digest'] == record['activation_digest'] and installed['release_sha256'] == record['release']
          and state.get('pending') is None and state.get('cohort_switch', {}).get('phase', 'complete') == 'complete'
          and state.get('cohort_switch', {}).get('continuity_phase', 'complete') == 'complete'
          and state.get('completion_lifecycle', {}).get('phase', 'complete') == 'complete'
          and state.get('guided_local_control', {}).get('phase', 'complete') == 'complete',
          'connection_original_resume_required')
    hold = system.path(i.UNIT_DIR / (i.CONFIGURATION_CARRIER + '.requires') / i.CONFIGURATION_CARRIER_FENCE)
    _need(not hold.exists() and not hold.is_symlink(), 'original_change_carrier_held')
    resources = {}
    def observe(path, kind, expected, mode):
        actual = system.path(path)
        raw = i.file_bytes(actual, system, mode=mode)
        owned = i.resource_get(state, kind, str(path))
        _need(raw == expected and owned and owned['sha256'] == i.digest(raw), 'connection_immutable_changed')
        resources[str(path)] = cfg.desired_view_identity(actual.lstat(), raw)
    from arch_gpt import configuration as cfg
    observe(locator['layout']['launch_policy'], 'launch_policy', i.canonical(publication['launch_policy']), 0o644)
    _need(i.CONFIGURATION_CARRIER in publication['units'], 'connection_immutable_changed')
    for unit, text in publication['units'].items():
        expected = i.material_dependency(text) if 'material_volume' in state else text.encode()
        observe(i.UNIT_DIR / unit, 'unit', expected, 0o644)
    for key in ('operator', 'host', 'workload'):
        role = locator['accounts'].get(key)
        if role:
            _need(i.account(role['name']) == role, 'installation_accounts_changed')
    _need(i.account(slot['backend']['name']) == slot['backend'], 'installation_accounts_changed')
    # Reuse protected selector and Book readers. Verify each funded database
    # inode without opening a native store, WAL or any credential contents.
    with ExitStack() as stack:
        runtime = completion_storage.RootRecord(system.path(completion_storage.RUNTIME), 'climax.completion-runtime/1', stack)
        selected = runtime.value
        _need(selected['release']['sha256'] == record['release']
              and selected['activation']['sha256'] == record['activation_digest']
              and selected.get('book'), 'completion_selected_runtime_changed')
        book = completion_storage.RootRecord(system.path(completion_storage.absolute(selected['book']['path'])),
                                              'climax.completion-capacity/1', stack)
        _need(completion_storage.short(book.reference) == selected['book'], 'completion_selected_book_changed')
        for store in book.value['stores']:
            data = system.path(completion_storage.absolute(store['data']))
            database = store['database']
            target = data / database['file']
            _need(target.parent == data and data.resolve(strict=True) == data
                  and completion_storage.native_identity(data.lstat()) == store['data_identity']
                  and completion_storage.native_identity(target.lstat()) == database['identity'],
                  'completion_native_owner_changed')
        book.check()
        runtime.check()
        resources['capacity'] = i.digest(i.canonical([runtime.reference, book.reference]))
    resources['slot'] = cfg.native_digest(slot)
    native = row['settings']['native']
    sockets = {}
    for ref in [native, *row['settings']['brokers'].values()]:
        path = system.path(ref['socket'])
        info = path.lstat()
        _need(path.resolve(strict=True) == path and stat.S_ISSOCK(info.st_mode)
              and info.st_uid == ref['uid'], 'connection_unavailable')
        sockets[ref['socket']] = [str(info.st_dev), str(info.st_ino), info.st_uid, info.st_gid, info.st_mode]
    for operation, ref in row['instance']['secret_refs'].items():
        path = system.path(ref['path'])
        info = path.lstat()
        _need(path.is_relative_to(system.path(slot['credential_root'])) and path.resolve(strict=True) == path
              and stat.S_ISREG(info.st_mode) and info.st_nlink == 1 and info.st_uid == slot['backend']['uid']
              and not info.st_mode & 0o077, 'connection_credentials')
        resources['credential:' + operation] = [str(info.st_dev), str(info.st_ino), str(info.st_ctime_ns)]
    return _timeout_resource_digests(resources, sockets)


@contextmanager
def _timeout_scope(system, state, plan):
    """Retain installer exclusion and the unchanged shared deployment lease."""
    import host
    from arch_gpt import configuration as cfg
    from arch_gpt.connection_launch_policy import LaunchPolicy
    i, _ = _modules()
    name, request = plan['connection'], plan['request']
    desired = request['mutation']['configuration']
    previous = _timeout_configuration(desired, name, plan['previous_ms'])
    _need(cfg.native_digest(previous) == plan['previous_sha256'] and previous != desired,
          'connection_timeout_scope')
    row = desired['connections'][name]
    with ExitStack() as stack:
        locator, record, release, manifest = stack.enter_context(i.installed_inputs_scope(system))
        i.require_guided_update_reader(manifest, i.PRESERVATION_FORMAT)
        root, role = system.path(locator['layout']['host_root']), locator['accounts']['operator']
        guard = stack.enter_context(host.activation_api().current_deployment(root, record['release'], role['uid'],
            release.parent, control_gid=locator['native_group']['gid']))
        status = system.current_status(release, manifest, locator)
        _need(status['current_bound'] and guard.installation == record and guard.manifest == manifest
              and status['activation_digest'] == record['activation_digest'] and status['epoch'] == record['activation_epoch']
              and isinstance(status.get('deployment'), dict) and status['deployment']['stage'] == 'execution',
              'connection_immutable_changed')
        slots = i.cohort_slots(system, state, desired, release, manifest, locator, readonly=True, observations=stack)
        verifier, tailscale, _ = i.prepare_verifiers(system, state, locator, release, manifest, desired, None)
        inputs = i.service_plan_input(release, manifest, locator, desired, slots, status,
            state['service_publication']['primary'], retain_connections=True, tailscale_enabled=tailscale,
            initial_ready_observation=i.initial_ready_for_services(system, state))
        publication, images = system.candidate_service_plan(release, manifest, inputs, with_projections=True)
        from runtime_contract import runtime_share
        policy = LaunchPolicy(system.path(locator['layout']['launch_policy']), release/runtime_share(manifest),
                              record['release'], deployment_guard=guard)
        stack.callback(policy.close)
        _need(policy.value == publication['launch_policy'], 'connection_immutable_changed')
        policy.verify_reconciliation(desired['connections'])
        slot = slots[name]
        observed = _timeout_dependencies(system, state, locator, record, publication, slot, row)
        durable, pinned = observed
        # A saved legacy plan committed the inode. Never substitute a
        # different binding into its already reviewed lifecycle decision.
        resources = pinned if plan.get('binding', {}).get('resources') == pinned else durable
        binding = dict(activation_digest=record['activation_digest'], release=record['release'], epoch=status['epoch'],
            locator=cfg.native_digest(locator), resources=resources, verifier=i.digest(verifier[2]) if verifier else None)
        decision = i.classify_lifecycle(dict(request=request, connection=name, binding=binding), operation='timeout',
            predecessor=record['release'], candidate=record['release'], requirements=guard.activation['requirements'],
            roles=('connections',), original=plan['original'])
        path = system.path(slot['configuration_ref'])
        file = dict(kind='connection_projection', path=slot['configuration_ref'], mode=0o640,
                    uid=slot['backend']['uid'], gid=slot['native']['gid'])
        for side, value in [('before', cfg.runtime_projection(previous['connections'][name])), ('after', images[name])]:
            raw = i.canonical(value)
            file[side + '_hex'] = raw.hex()
            file[side + '_sha256'] = i.digest(raw)
        _need(file['before_sha256'] != file['after_sha256'], 'connection_timeout_scope')
        def check():
            system.installer_lease_check()
            guard.reconciliation_continuity()
            _need(_timeout_dependencies(system, state, locator, record, publication, slot, row) == observed,
                  'connection_immutable_changed')
        def observe():
            raw = i.file_bytes(system.path(locator['layout']['desired_view']), system, uid=role['uid'], mode=0o600, limit=262144)
            with system.desired_configuration_pin(locator, raw) as held:
                view = cfg.desired_view_identity(system.path(locator['layout']['desired_view']).lstat(), raw)
                with i.connection_projection_parents(path, system, file['uid'], file['gid']) as (parent, _, parents):
                    with i.connection_projection_file(parent, path.name, system, file['uid'], file['gid']) as (fd, image, pinned):
                        projection = cfg.desired_view_identity(os.fstat(fd), image)
                        check(); parents(); pinned(); held()
            return view, projection
        check()
        yield dict(locator=locator, release=release, manifest=manifest, file=file, check=check, observe=observe,
                   binding=binding, lifecycle=decision, slot=slot, image=images[name])
        check()


def _prepare_timeout(system, state, change):
    i, _ = _modules()
    choices = change['choices']
    native = _owner(system, state, 'connections-plan', dict(choices=choices, request_id=change['identity']))
    if native.get('unchanged'):
        return native
    plan = dict(native, connection=choices['name'], original=change['identity'])
    with _timeout_scope(system, state, plan) as scope:
        view, projection = scope['observe']()
        file = scope['file']
        owned = i.resource_get(state, file['kind'], file['path'])
        _need(view['sha256'] == plan['previous_sha256'] and owned and
              projection['sha256'] == file['before_sha256'] == owned['sha256'], 'connection_projection_owned_changed')
        plan.update(binding=scope['binding'], lifecycle=scope['lifecycle'], previous=view, projection=projection,
                    after=dict(view=i.digest(i.canonical(plan['request']['mutation']['configuration'])),
                               projection=file['after_sha256']))
    summary, consequences = _timeout_summary(plan['connection'], plan['previous_ms'] or 5000, choices['request_timeout_ms'])
    return {'plan': plan, 'review': _review('Change the request timeout for ' + plan['connection'],
                                          [summary], consequences, plan)}


def _apply_timeout(system, state, change):
    from arch_gpt.configuration import native_digest
    from installer_state_adapter import record_connection_publication
    i, lifecycle = _modules()
    planned = change['plans']['configuration']
    plan = planned['plan']
    _validate_timeout_record(change)
    name = plan['connection']
    desired = plan['request']['mutation']['configuration']
    def owner(stage):
        scope['check']()
        body = {k: plan[k] for k in ('actor', 'request', 'previous', 'desired_revision')}
        return _owner(system, state, 'connections-commit', dict(body, name=name, stage=stage, apply=change['plans'].get('apply')))
    with _timeout_scope(system, state, plan) as scope:
        _need(plan['binding'] == scope['binding'] and plan['lifecycle'] == scope['lifecycle'], 'connection_immutable_changed')
        view, image = scope['observe']()
        file = scope['file']
        after = native_digest(desired)
        _need(plan['after'] == dict(view=after,projection=file['after_sha256']), 'connection_publication_changed')
        if change['phase'] == 'configuration':
            _need((view, image) == (plan['previous'], plan['projection']), 'connection_publication_changed')
            # Stage exactly one instance and prove the selected reader can
            # consume the future bytes before any native mutation.
            prepared = i.prepare_connection_projections(system, state, scope['locator'],
                dict(desired, connections={name: desired['connections'][name]}), {name: scope['slot']},
                {name: scope['image']}, scope['release'], scope['manifest'], token=plan['original'])
            _need(prepared == [file] and scope['observe']() == (view, image), 'connection_publication_changed')
            if 'dispatch' not in change['plans']:
                change['plans']['dispatch'] = change['approvals']['configuration']
                state = _save(system,change)
            change['completed']['configuration'] = owner('configure')
            change['phase'] = 'publication'
            state = _save(system, change)
        receipt = change['completed']['configuration']
        _need(receipt['request_id'] == plan['request']['request_id']
              and receipt['committed_revision'] == plan['request']['expected_revision'] + 1,
              'management_receipt_mismatch')
        if not change['completed'].get('publication'):
            _need(view == plan['previous'] or view['sha256'] == after and image['sha256'] == file['after_sha256'],
                  'connection_publication_changed')
            _need(image == plan['projection'] or image['sha256'] == file['after_sha256'], 'connection_projection_changed')
            _need(owner('confirm') == receipt, 'management_receipt_mismatch')
            if image == plan['projection']:
                path = system.path(file['path'])
                staged = i.stage_connection_projection(path, i.payload_bytes(file['after_hex']), system,
                    file['uid'], file['gid'], token=plan['original'])
                system.validate_connection_projection(scope['release'], scope['manifest'], desired['connections'][name], staged)
            i.publish_connection_projection(file, system, token=plan['original'], check=scope['check'])
            i.validate_final_connection_projections(system, scope['release'], scope['manifest'], desired, [file])
            if view == plan['previous']:
                _need(owner('publish') == receipt, 'management_receipt_mismatch')
            path = system.path(scope['locator']['layout']['desired_view'])
            i.sync_verified_file(path, i.canonical(desired), 0o600, system,
                uid=scope['locator']['accounts']['operator']['uid'], gid=scope['locator']['native_group']['gid'])
            view, image = scope['observe']()
            _need(view['sha256'] == after and image['sha256'] == file['after_sha256'], 'connection_publication_changed')
            current = system.authority_query(scope['release'], scope['locator'], 'configuration')
            _need(current['configuration']['desired'] == desired
                  and current['configuration']['desired_revision'] == receipt['committed_revision'],
                  'native_configuration_changed')
            change['completed']['publication'] = dict(view=view, projection=image)
            record_connection_publication(state, change, file)
            state['guided_configuration'] = deepcopy(change)
            lifecycle.checkpoint(state, system)
        _need(change['completed']['publication'] == dict(view=view, projection=image), 'connection_publication_changed')
        if 'apply' not in change['plans']:
            current = system.authority_query(scope['release'], scope['locator'], 'configuration')
            _need(current['configuration']['desired'] == desired
                  and current['configuration']['desired_revision'] == receipt['committed_revision'],
                  'native_configuration_changed')
            change['plans']['apply'] = dict(command='manage', request_id=uuid.uuid4().hex,
                expected_revision=current['revision'], mutation=dict(operation='configuration_applied',
                    component=name, desired_revision=receipt['committed_revision'], error=None))
            state = _save(system, change)
        result = owner('request_apply')
        if 'uncommitted_revision' in result:
            # Preserve the original request ID, actor, configuration receipt
            # and exact mutation. Recheck all of them after the checkpoint.
            apply = change['plans']['apply']
            revision = result['uncommitted_revision']
            _need(type(revision) is int and revision > apply['expected_revision'], 'revision_conflict')
            apply['expected_revision'] = revision
            state = _save(system, change)
            result = owner('request_apply')
            _need('uncommitted_revision' not in result, 'revision_conflict')
        if 'retirement' in result:
            change['completed']['retirement'] = result['retirement']
        else:
            _need(result['applied_revision'] == receipt['committed_revision']
                  and result['runtime_digest'] == file['after_sha256'], 'runtime_adoption_pending')
            change['completed']['adoption'] = result
        change['phase'] = 'complete'
        change['last_error'] = RETIRED if 'retirement' in result else None
        _validate_timeout_record(change)
        return _save(system, change)


def _retired_timeout(change):
    return dict(status='blocked',phase='complete',error=RETIRED,connection=change['choices']['name'],
        original=change['identity'],committed=True,published=True,readiness='retired',
        guidance='The timeout was published but this generation is retired. Remove the old connection and review a new connection with a fresh name.')


def _next(system):
    installer, lifecycle = _modules()
    state, change = _load(system)
    _need(change is not None, 'connection_change_missing')
    choices = change['choices']; action = choices['action']; name = choices['name']
    if action == 'timeout' and change['phase'] != 'complete':
        _need(change['phase'] in ('configuration', 'publication'), 'connection_original_resume_required')
        presentation = change['plans']['configuration']['review']
        if change['phase'] == 'configuration' and not _approved(change, presentation):
            return _waiting(change, presentation)
        state = _apply_timeout(system, state, change)
    while change['phase'] != 'complete':
        phase = change['phase']
        if phase == 'resources':
            if action in ('add', 'edit', 'trust-tailscale'):
                proposal = _remember(system, change, 'resources', lambda: _slot_proposal(system, state, change))
                if 'required_input' in proposal:
                    return _pending(change, proposal['required_input'], provider=choices.get('provider', 'tailscale'),
                        guidance='Select a real registered native verifier profile. Provider enrollment and its trust review remain explicit.')
                if not proposal['existing']:
                    if not _approved(change, proposal['review']):
                        return _waiting(change, proposal['review'])
                    installer.setup_connection(**deepcopy(proposal['request']), system=system)
            state = _advance(system, change, 'credentials')
        elif phase == 'credentials':
            if choices['schema'] == NAMED_SCHEMA:
                return _pending(change, 'provider_enrollment', provider=choices['provider'],
                    **({'operation': change['identity']} if 'adoption' in change['plans'] else {}),
                    guidance=('Continue the secure interactive flow with an existing OpenAI tunnel ID or optional admin discovery. '
                              'Use --tunnel-id and optionally --organization-id with configure resume; credentials are prompted privately.'
                              if choices['provider'] == 'openai_tunnel' else
                              'Continue provider sign-in/discovery in the secure interactive flow. Choose verified named records; no internal IDs, trust JSON or credential destinations are required. Vendor actions remain explicit.'))
            if action in ('add', 'edit') and choices['credentials']['mode'] == 'authorize':
                provider = choices['provider']
                return _pending(change, 'credential_authorization', provider=provider,
                    operations=sorted(OPERATIONS[provider]),
                    credential_root='/var/lib/climax/connections/' + name + '/credentials',
                    guidance='Authorize with this provider using its secure enrollment flow, then supply only the protected per-instance references. Never paste credentials into CLI flags or configuration JSON.')
            state = _advance(system, change, 'verifier')
        elif phase == 'verifier':
            if action == 'trust-tailscale' or (action in ('add', 'edit') and choices['provider'] == 'tailscale'):
                request_id = _request_id(system, change, 'verifier')
                result = _remember(system, change, 'verifier', lambda: _owner(system, state, 'connections-tailscale-plan',
                    dict(choices=choices, request_id=request_id, **({'provider_profile': change['plans']['enrollment']['provider_profile']} if 'enrollment' in change['plans'] else {}))))
                if result['needed']:
                    planned = _remember(system, change, 'verifier-publication', lambda: lifecycle.reconfiguration_plan(system,
                        verifier_review=Path(result['review']), verifier_review_sha256=result['review_sha256']))
                    presentation = _remember(system, change, 'verifier-review', lambda: _review('Review private Tailscale verifier trust',
                        result['summary'] + planned['review']['summary'],
                        ['Trust only the reviewed LocalAPI peer and issuer/client/application context.',
                         'Publish the exact nonsecret verifier configuration through the stopped same-release cohort; restart only its selected services.',
                         'This does not enroll a native provider profile, verify a remote identity, issue a certificate or grant execution.'] + planned['review']['consequences'],
                        {'verifier': result, 'publication': planned}))
                    if not _approved(change, presentation):
                        return _waiting(change, presentation)
                    lifecycle.apply_reconfiguration(planned['plan'], planned['review']['approval_token'], system)
                state = _advance(system, change, 'complete' if action == 'trust-tailscale' else 'provider', result)
            else:
                state = _advance(system, change, 'provider')
        elif phase == 'provider':
            enrolled = change['plans'].get('enrollment', {}).get('provider_profile')
            if enrolled is not None:
                request_id = _request_id(system, change, 'provider')
                planned = _remember(system, change, 'provider', lambda: _owner(system, state, 'connections-provider-plan',
                    {'name': name, 'profile': enrolled, 'execution_profile': choices['profile'], 'request_id': request_id}))
                if not _approved(change, planned['review']):
                    return _waiting(change, planned['review'])
                result = _owner(system, state, 'connections-provider-commit', {'request': planned['request']})
                state = _advance(system, change, 'configuration', result)
            else:
                state = _advance(system, change, 'configuration')
        elif phase == 'configuration':
            if action != 'authorize':
                request_id = _request_id(system, change, 'configuration')
                planned = _remember(system, change, 'configuration', lambda: _owner(system, state, 'connections-plan',
                    {'choices': choices, 'request_id': request_id}))
                if not _approved(change, planned['review']):
                    return _waiting(change, planned['review'])
                result = _owner(system, state, 'connections-commit', {'request': planned['request']})
                state = _advance(system, change, 'authorization', result)
            else:
                state = _advance(system, change, 'authorization')
        elif phase == 'authorization':
            if action == 'enable':
                # This is a configuration/consent read before publication.
                # Runtime readiness may be unavailable precisely because enable
                # must restart the failed host. Do not gate repair on that host.
                inventory = _owner(system, state, 'connections-inspect', {})
                configured = inventory['snapshot'].get('configuration')
                _need(isinstance(configured, dict)
                      and name in configured['desired']['connections'], 'config_component')
                component = configured['components'].get(name, {})
                change['completed']['retained_consent'] = {
                    'restored': component.get('authorization') is not None}
                # Configure owns restoration of unchanged, still-valid suspended
                # consent. Absence (including explicit revocation) is not approval
                # to issue replacement grants; publication remains possible.
                _save(system, change)
            if action == 'authorize' or (action in ('add', 'edit') and choices['authorize']):
                request_id = _request_id(system, change, 'authorization')
                planned = _remember(system, change, 'authorization', lambda: _owner(system, state, 'connections-authorize-plan',
                    {'name': name, 'request_id': request_id}))
                if not _approved(change, planned['review']):
                    return _waiting(change, planned['review'])
                result = _owner(system, state, 'connections-authorize-commit', {'request': planned['request']})
                state = _advance(system, change, 'publication', result)
            else:
                state = _advance(system, change, 'publication')
        elif phase == 'publication':
            planned = _remember(system, change, 'publication', lambda: lifecycle.reconfiguration_plan(system))
            if not _approved(change, planned['review']):
                return _waiting(change, planned['review'])
            result = lifecycle.apply_reconfiguration(planned['plan'], planned['review']['approval_token'], system)
            state = _advance(system, change, 'complete', result)
    if action=='timeout' and 'retirement' in change['completed']:
        return _retired_timeout(change)
    observed = _owner(system, state, 'connections-readiness', {})
    return {'status': 'complete', 'phase': 'complete', 'connection': name,
            'trust_only': action == 'trust-tailscale', 'observed': observed,
            **({'authorization_required': not change['completed'].get('retained_consent', {'restored': any(row['name'] == name and row['authorization_recorded'] for row in observed['connections'])})['restored']}
               if action == 'enable' else {})}


def _resume_locked(system):
    try:
        return _next(system)
    except (ValueError, OSError) as exc:
        code = getattr(exc, 'code', str(exc).split(':', 1)[0])
        error = ConnectionError(code)
        _, change = _load(system)
        if change is not None:
            change['last_error'] = error.code
            _save(system, change)
        guidance = 'Correct the reported prerequisite, then resume the original change. Its reviewed requests and approvals are retained; no replacement native mutation was submitted.'
        if change is not None and change['choices']['action'] == 'timeout':
            committed = 'configuration' in change['completed']
            return {'status': 'blocked', 'phase': change['phase'], 'error': error.code,
                    'original': change['identity'], 'committed': True if committed else None,
                    'published': 'publication' in change['completed'], 'readiness': 'degraded' if committed else 'unknown',
                    'guidance': ('Configuration committed. ' if committed else 'Confirm the original request. ')
                                + 'Use climax configure resume. No new authority or release switch is required.'}
        if change is not None and change['phase'] in ('verifier', 'publication'):
            guidance += ' For a stale publication review, use climax configure replan; the lifecycle owner must first prove publication never began.'
        return {'status': 'blocked', 'phase': change['phase'] if change else None, 'error': error.code,
                'guidance': guidance}


def prepare_change(choices, system=None, *, continuation_id=None, adoption=None):
    """Persist ordinary choices, then return the next exact review or prerequisite.

    No approval is implied. CLI and control UI call this same application API.
    A different operation cannot replace an unfinished original request.
    """
    installer, _ = _modules(); system = system or installer.System()
    choices = validate_choices(choices)
    _need(continuation_id is None or isinstance(continuation_id, str) and REQUEST.fullmatch(continuation_id), 'connection_request_identity')
    if choices['action'] == 'timeout' and continuation_id is None:
        preview = _timeout_observation(system, choices)
        if preview['status'] != 'planned':
            return preview
    with _connection_lease(system):
        state, previous = _load(system)
        if adoption is not None:
            import portable
            portable.validate_connection(choices['name'], adoption)
            _need(choices == portable.named_choice(choices['name'], adoption, choices['listen_port'])
                  and continuation_id is None, 'connection_import_identity')
        if previous is not None and previous['phase'] != 'complete':
            _need(previous['plans'].get('adoption') == adoption, 'connection_resume_required')
        if continuation_id is not None and previous is not None and previous['identity'] == continuation_id:
            _need(previous['plans'].get('initial_choices', previous['choices']) == choices, 'connection_resume_required')
            return _resume_locked(system)
        if previous is not None and previous['phase'] != 'complete':
            _need(continuation_id is None and previous['choices'] == choices, 'connection_resume_required')
        else:
            provider=choices.get('provider')
            # A removed connection leaves its protected slot behind. Check
            # that precise application even when no desired row remains,
            # before persisting choices, enrolling or requesting approval.
            if choices['action'] in ('add','edit','enable','authorize'):
                path=system.path(installer.CONFIG/'connections'/(choices['name']+'.json'))
                if path.exists() or path.is_symlink():
                    slot=json.loads(installer.file_bytes(path,system,uid=0,mode=0o644))
                    _need(isinstance(slot,dict) and slot.get('connection')==choices['name'],'installed_slot_schema')
                    _check_slot_generation(system,state,slot)
            if choices['action'] in ('add','edit') and provider in ('cloudflare_tunnel','openai_tunnel'):
                from runtime_contract import tunnel_clients
                manifest=installer.installed_inputs(system)[3]
                _need(provider.removesuffix('_tunnel') in tunnel_clients(manifest),
                      'provider_client_missing')
            change = {'schema': JOURNAL_SCHEMA, 'identity': continuation_id or uuid.uuid4().hex, 'choices': choices,
                      'phase': 'resources', 'plans': {'initial_choices': deepcopy(choices)}, 'approvals': {}, 'completed': {}, 'last_error': None}
            if adoption is not None:
                change['plans']['adoption'] = deepcopy(adoption)
            if choices['action'] == 'timeout':
                planned = _prepare_timeout(system, state, change)
                if planned.get('unchanged'):
                    return {'status':'complete', 'phase':None, 'connection':choices['name'], 'unchanged':True,
                            'observed':_owner(system, state, 'connections-readiness', {})}
                change['plans']['configuration'] = planned
                change['phase'] = 'configuration'
            _save(system, change)
        return _resume_locked(system)


def resume_change(system=None, *, expected_identity=None):
    """Reconcile only the saved, explicitly approved original effects."""
    installer, _ = _modules(); system = system or installer.System()
    with _connection_lease(system):
        if expected_identity is not None:
            _, change = _load(system)
            _need(change is not None and change['identity'] == expected_identity, 'connection_resume_required')
        return _resume_locked(system)


def apply_review(approval, system=None):
    """Accept the exact current review and run its existing typed effect."""
    installer, _ = _modules(); system = system or installer.System()
    with _connection_lease(system):
        pending = _resume_locked(system)
        if pending['status'] in ('blocked', 'input_required'):
            return pending
        _need(pending['status'] == 'review_required', 'connection_review_required')
        expected = pending['review']['approval_token']
        _need(isinstance(approval, str) and approval.isascii() and hmac.compare_digest(approval, expected), 'connection_approval_changed')
        _, change = _load(system)
        change['approvals'][change['phase']] = expected
        _save(system, change)  # Approval precedes the first possible effect.
        return _resume_locked(system)


def supply_credentials(references, system=None):
    """Continue a secure authorization handoff with references, never secret bytes."""
    installer, _ = _modules(); system = system or installer.System()
    with _connection_lease(system):
        _, change = _load(system)
        _need(change is not None and change['phase'] == 'credentials'
              and change['choices']['action'] in ('add', 'edit')
              and change['choices']['credentials']['mode'] == 'authorize', 'connection_credentials_not_pending')
        change['choices']['credentials'] = _credentials({'mode': 'existing', 'references': references}, change['choices']['provider'])
        validate_choices(change['choices'])
        _save(system, change)
        return _resume_locked(system)


def supply_provider_profile(profile_id, system=None):
    """Select a genuinely registered verifier after the explicit enrollment step."""
    installer, _ = _modules(); system = system or installer.System()
    _identity(profile_id)
    with _connection_lease(system):
        state, change = _load(system)
        _need(change is not None and change['phase'] == 'resources'
              and change['choices']['action'] in ('add', 'edit')
              and change['choices']['provider'] != 'openai_tunnel'
              and change['choices']['auth_profile'] is None and not change['approvals'], 'connection_profile_not_pending')
        inventory = _owner(system, state, 'connections-inspect', {})
        _auth(inventory['providers'], profile_id, change['choices']['provider'])
        change['choices']['auth_profile'] = profile_id
        change['plans'].pop('resources', None)
        _save(system, change)
        return _resume_locked(system)


def replan_change(system=None):
    """Review stale preconditions only where the effect owner proves it is safe.

    This explicit operator action preserves completed resource/configuration
    steps. Unknown replies or partial cohort publication cannot use this route.
    """
    installer, lifecycle = _modules(); system = system or installer.System()
    with _connection_lease(system):
        state, change = _load(system)
        _need(change is not None, 'connection_original_resume_required')
        _need(change['choices']['action'] != 'timeout', 'connection_original_resume_required')
        phase = change['phase']
        if phase in ('publication', 'verifier'):
            _need(change['last_error'] is not None, 'connection_original_resume_required')
            if phase == 'publication':
                original = change['plans'].get('publication')
                _need(original is not None, 'connection_original_resume_required')
                replacement = lifecycle.replan_reconfiguration(original['plan'], system)
                change['plans']['publication'] = replacement
            else:
                original = change['plans'].get('verifier-publication', change['plans'].get('verifier-replan-origin'))
                # A stale immutable verifier draft may precede even the root
                # publication plan. Only the lifecycle owner can prove that
                # neither this operation nor another publication has begun.
                lifecycle.reconfiguration_replan_proof(system,
                    original_plan=None if original is None else original['plan'])
                if original is not None:
                    # Reset and provenance are one existing-journal checkpoint.
                    # A later draft can go stale before obtaining a root plan;
                    # retain the exact unapplied intent for another fresh proof,
                    # never a cached boolean authorization to abandon it.
                    change['plans']['verifier-replan-origin'] = deepcopy(original)
                for key in ('verifier-id', 'verifier', 'verifier-publication', 'verifier-review'):
                    change['plans'].pop(key, None)
            change['approvals'].pop(phase, None); change['last_error'] = None
            _save(system, change)
            return _resume_locked(system)
        if phase == 'resources':
            _need(change['last_error'] in ('native_authority_changed', 'connection_setup_stale_binding',
                  'connection_accounts_changed', 'connection_setup_review_required'), 'connection_original_resume_required')
            original = change['plans'].get('resources', {})
            _need(original.get('existing') is False, 'connection_original_resume_required')
            request = deepcopy(original['request']); request.pop('review_setup_sha256', None)
            inventory = _owner(system, state, 'connections-inspect', {})
            locator, record, release, manifest = installer.installed_inputs(system)
            request.update(expected_accounts=installer.digest(installer.file_bytes(system.path(installer.CONFIG / 'accounts.json'), system, uid=0, mode=0o644)),
                expected_binding=installer.digest(installer.canonical(record)),
                expected_activation=system.current_status(release, manifest, locator)['activation_digest'],
                expected_native_revision=inventory['snapshot']['revision'])
            journal = system.path(installer.CONFIG / ('slot-transaction-' + request['connection'] + '.json'))
            if journal.exists() or journal.with_name(journal.name + '.pending').exists():
                pending = installer.recover_checkpoint(journal, system)
                _need(isinstance(pending.get('setup'), dict), 'connection_setup_changed')
                # The resource owner, not this adapter, validates identity,
                # target and owned preimages against this exact prior intent.
                request['review_setup_sha256'] = installer.digest(installer.canonical(pending['setup']['request']))
            change['plans']['resources'] = {'existing': False, 'request': request,
                'review': _review('Review resumed connection resource setup',
                    ['Resume the original ' + request['connection'] + ' instance with current installation/native preconditions.',
                     'Keep its original application, admission, project and host selection.'],
                    ['Let the existing resource journal reconcile only its owned account and slot.',
                     'This grants no native permission and creates no provider credential.'], request)}
            change['approvals'].pop('resources', None); change['last_error'] = None
            _save(system, change)
            return _resume_locked(system)
        _need(phase in ('provider', 'configuration', 'authorization') and change['last_error'] in ('config_conflict', 'revision_conflict'),
              'connection_original_resume_required')
        # Only native submission conflicts reach here. Post-receipt observation
        # and projection errors have distinct pending codes, so they cannot
        # discard the original request. Receipt replay precedes native CAS.
        change['plans'].pop(phase, None); change['plans'].pop(phase + '-id', None)
        change['approvals'].pop(phase, None); change['last_error'] = None
        _save(system, change)
        return _resume_locked(system)


def _abandon_timeout(system, state, change):
    """Remove only a positively uncommitted original's private staged image."""
    i, _ = _modules()
    plan = change['plans']['configuration']['plan']
    with _timeout_scope(system, state, plan) as scope:
        _need(scope['binding'] == plan['binding'] and scope['lifecycle'] == plan['lifecycle']
              and scope['observe']() == (plan['previous'],plan['projection']), 'connection_original_resume_required')
        body = {k:plan[k] for k in ('actor','request','previous','desired_revision')}
        absent = _owner(system,state,'connections-commit',dict(body,name=plan['connection'],stage='absence',apply=None))
        # An in-flight original can still win at the old revision. A missing
        # receipt alone is never proof after dispatch may have begun.
        _need('dispatch' not in change['plans'] or absent['revision'] > plan['request']['expected_revision'],
              'connection_original_resume_required')
        file = scope['file']
        path, raw = system.path(file['path']), i.payload_bytes(file['after_hex'])
        name = i.connection_projection_pending(path,raw,plan['original'])
        with i.connection_projection_parents(path,system,file['uid'],file['gid']) as (_,base,parents):
            try:
                os.stat('.climax-projections',dir_fd=base,follow_symlinks=False)
            except FileNotFoundError:
                return
            with i.connection_projection_stage(base,system) as (source,stage):
                with i.connection_projection_file(source,name,system,file['uid'],file['gid'],
                                                  missing=True,check_exit=False) as (fd,actual,pin):
                    if fd is not None:
                        _need(actual == raw, 'connection_projection_changed')
                        scope['check']()
                        parents()
                        stage()
                        pin()
                        os.unlink(name,dir_fd=source)
                    os.fsync(source)


def cancel_unapproved_change(system=None):
    """Discard unapproved choices, or an explicitly proved uncommitted timeout."""
    installer, lifecycle = _modules(); system = system or installer.System()
    with _connection_lease(system):
        state, change = _load(system)
        _need(change is not None, 'connection_original_resume_required')
        if change['phase'] == 'configuration' and change['choices']['action'] == 'timeout':
            if change['approvals']:
                _abandon_timeout(system,state,change)
        else:
            _need(not change['approvals'] and change['phase'] == 'resources', 'connection_original_resume_required')
        del state['guided_configuration']
        lifecycle.checkpoint(state, system)
        return {'status': 'canceled', 'phase': None}


def connection_status(system=None):
    """Read native observations; do not approve, submit, retry or infer connectivity."""
    installer, _ = _modules(); system = system or installer.System()
    with installer.privileged_observation_scope(system) as (locator,_,release,manifest):
        return _connection_status(system, lambda state:
            system.setup_observation(release,manifest,locator,'connections-readiness'))


def _connection_status(system, observe):
    """Private pure continuation; no recovery or installer lease creation."""
    _, lifecycle = _modules()
    with lifecycle.setup_state_observation(system) as state:
        state, change = _configuration_state(state)
        observed = observe(state)
        if 'error' in observed:
            raise ConnectionError(observed['error'])
        diagnostic = _saved_enrollment_diagnostic(change)
        if change and change['choices']['action']=='timeout' and 'retirement' in change['completed']:
            return dict(_retired_timeout(change),observed=observed)
        return {'status': 'idle' if change is None else ('complete' if change['phase'] == 'complete' else 'pending'),
                'phase': None if change is None else change['phase'], 'last_error': None if change is None else change['last_error'],
                'observed': observed, **({'diagnostic': diagnostic} if diagnostic else {})}


def observe_connections(locator):
    """Fresh native readonly observations inside the operator custody scope."""
    from arch_gpt.configuration import ControlClient
    _, lifecycle = _modules()
    client=ControlClient(Path(locator['layout']['authority_parent'])/'operator.sock')
    snapshot=client.inspect()
    return dict(readiness(snapshot),host=lifecycle.observe_readiness(locator))


def _saved_enrollment_diagnostic(change):
    """Revalidate saved public diagnostics before returning them to a caller."""
    from provider_enrollment import EnrollmentError, enrollment_diagnostic
    if change is None or change['phase'] != 'credentials' or change['last_error'] is None:
        return {}
    return enrollment_diagnostic(EnrollmentError(change['last_error'],
        diagnostic=change['plans'].get('enrollment-diagnostic')))


def _render_enrollment_diagnostic(value, output_fn):
    """Render the same small, revalidated public envelope as JSON/status."""
    from provider_enrollment import EnrollmentError, enrollment_diagnostic
    diagnostic = enrollment_diagnostic(EnrollmentError('provider_read_unavailable', diagnostic=value))
    for key, label in (('http_status', 'Provider HTTP status'), ('vendor_code', 'Provider code'),
                       ('cloudflare_read', 'Cloudflare read'), ('request_id', 'Provider request ID')):
        if key in diagnostic:
            output_fn(label + ': ' + str(diagnostic[key]))


def connection_catalog(system=None):
    """Read the native choices for either frontend; no effects or approvals."""
    installer, _ = _modules(); system = system or installer.System()
    _, lifecycle = _modules()
    with lifecycle.setup_state_observation(system) as state:
        _configuration_state(state)
        return deepcopy(_owner(system, state, 'connections-inspect', {}))


def _profiles(client, revision):
    result = {}; after = None; seen = set()
    while True:
        page = client.request({'command': 'inspect', 'view': 'providers', 'principal': None, 'after': after})
        _need(page['revision'] == revision, 'config_conflict')
        for row in page['items']:
            _need(row['id'] not in result, 'invalid_response')
            if not row['value']['retired']:
                result[row['id']] = deepcopy(row['value']['contract'])
        after = page['next']
        if after is None:
            return result
        _need(isinstance(after, str) and after not in seen and len(seen) < 1024, 'invalid_response')
        seen.add(after)


def build_configuration_request(client, choices, slot, principal, request_id):
    """Pure construction plus authenticated native validation; no mutation.

    Only the selected row changes. Profiles, diagnostics and every other instance
    are copied verbatim. The caller persists this exact body before sending it.
    """
    from arch_gpt.configuration import current_configuration, openai_connection, provider_connection, slot_connection_options, provider_context_digest
    choices = validate_choices(choices); action = choices['action']; name = choices['name']
    _need(action in ('add', 'edit', 'remove', 'enable', 'disable'), 'connection_action')
    _need(isinstance(request_id, str) and REQUEST.fullmatch(request_id), 'connection_request_identity')
    current = client.inspect(); configured = current.get('configuration')
    _need(isinstance(configured, dict), 'config_profile')
    desired = current_configuration(configured['desired']); rows = desired['connections']
    if action in ('add', 'edit'):
        _need((name not in rows) if action == 'add' else (name in rows and rows[name]['transport'] == choices['provider']), 'config_connection_conflict')
        _need(choices['credentials']['mode'] == 'existing', 'connection_credentials_required')
        profile = _profile(current, choices['profile']); options = choices['options']; provider = choices['provider']
        refs = choices['credentials']['references']
        _need(slot['connection'] == name and slot['provider'] == provider, 'installed_slot_schema')
        identity = slot_connection_options(slot, refs)
        common = dict(name=name, principal=principal, profile_id=choices['profile'], profile=profile, **identity, session_ms=options['session_ms'])
        if provider == 'openai_tunnel':
            mode, context = _openai_scope(options)
            scope = {'trust_mode': mode, 'tunnel': context} if mode == 'provider_tunnel_id' else {'associations': context}
            row = openai_connection(**common, **scope, metadata_ref=refs['metadata'], tunnel_ref=refs['tunnel'])
        else:
            _need(choices['auth_profile'] is not None, 'config_authentication_profile')
            auth = client.provider_profile(choices['auth_profile'], current['revision'])
            local = None
            if provider == 'tailscale':
                local = {'socket_path': options['local_api'], 'owner_uid': options['daemon_uid'], 'issuer': auth['issuer'],
                         'client': auth['clients'][0], 'application': identity['application'], 'max_session_ms': auth['max_lifetime_ms']}
            row = provider_connection(**common, provider=provider, auth_profile=auth, endpoint=options['endpoint'],
                listen_host=options['listen_host'], listen_port=options['listen_port'], subjects=options['subjects'],
                secret_refs=refs, local_api=local, nodes=options.get('nodes'), tunnel_id=options.get('tunnel_id'))
        if action == 'edit':
            row['enabled'] = rows[name]['enabled']
            # Ordinary provider choices do not replace retained advanced limits,
            # finite authorization validity or the current instance generation.
            row['validity'] = deepcopy(rows[name]['validity'])
            prior = rows[name]['settings']['native']
            if provider == 'openai_tunnel' and 'request_timeout_ms' not in prior:
                row['settings']['native'].pop('request_timeout_ms')
            else:
                row['settings']['native']['request_timeout_ms'] = prior['request_timeout_ms']
            for key in ('generation', 'lifecycle', 'health'):
                row['instance'][key] = deepcopy(rows[name]['instance'][key])
            if provider != 'openai_tunnel':
                row['settings']['connection']['generation'] = row['instance']['generation']
                row['settings']['boundary']['context_digest'] = provider_context_digest(row['settings'])
            else:
                from arch_gpt.personal_chatgpt import connection_digest
                row['settings']['boundary']['context_digest'] = connection_digest(row['settings'])
        if 'adoption' in choices:
            import portable
            original = choices['adoption']
            row['enabled'] = original['enabled']
            row['validity'] = deepcopy(original['validity'])
            row['settings']['native']['request_timeout_ms'] = original['request_timeout_ms']
            if provider == 'openai_tunnel':
                from arch_gpt.personal_chatgpt import connection_digest
                row['settings']['boundary']['context_digest'] = connection_digest(row['settings'])
            else:
                row['settings']['boundary']['context_digest'] = provider_context_digest(row['settings'])
            _need(portable.connection_intent(row) == original, 'provider_resource_changed')
        _need(not choices['authorize'] or row['enabled'], 'config_connection_denied')
        rows[name] = row
    else:
        _need(name in rows, 'config_component')
        if action == 'remove':
            del rows[name]
        else:
            rows[name]['enabled'] = action == 'enable'
    validation = client.validate(desired)
    _need(isinstance(validation, dict) and validation.get('valid') is True, 'invalid_response')
    _need(validation.get('revision') == current['revision'], 'config_conflict')
    return {'command': 'manage', 'request_id': request_id, 'expected_revision': current['revision'],
            'mutation': {'operation': 'configure', 'configuration': desired}}


def _profile_lines(profile):
    _, lifecycle = _modules()
    # Reuse the lifecycle's complete permission presentation, without deriving
    # or changing the actual profile. This temporary wrapper is never submitted.
    lines = lifecycle.configuration_review({'mutation': {'configuration': {'profiles': {'default': profile}}}})['summary']
    lines[0] = 'Workspace: ' + profile['workspace'] + '.'
    return lines


def _list_lines(label, values):
    """Show every selected identity, without truncation or oversized reviews."""
    if not values:
        return [label + ': none.']
    return [label + ': ' + ', '.join(values[index:index + 16]) + '.' for index in range(0, len(values), 16)]


def _row_lines(name, row, profile):
    lines = [LABELS[row['transport']] + ' instance ' + name + '; enabled: ' + ('yes' if row['enabled'] else 'no') + '.',
             'Execution profile: ' + row['profile'] + '; provider exposure: ' + row['instance']['exposure'] + '.',
             'Session lifetime: ' + str(row['session_ms']) + ' ms.']
    if row['transport'] == 'openai_tunnel':
        connection = row['settings']['connection']
        if connection['schema'] == 'climax.dedicated-tunnel/2':
            tunnel = connection['tunnel']
            lines.extend(['Tunnel: ' + tunnel['id'] + '.',
                'Organization selector: ' + (tunnel['organization_id'] or 'not set') + '.',
                'OpenAI decides who may use this tunnel, including callers added later. All permitted callers share the native permissions reviewed below.',
                'The tunnel ID and organization selector are pinned; individual callers and organization/workspace association lists are not verified.'])
        else:
            association = connection['associations']
            lines.append('Tunnel: ' + association['id'] + '.')
            for key in ('organization_ids', 'workspace_ids', 'tenant_ids'):
                lines.extend(_list_lines(key.replace('_', ' '), association[key]))
            lines.append('These are selected association labels; live provider verification is still required.')
    else:
        options = row['settings']['connection']; auth = row['settings']['authentication']
        lines.extend(['Endpoint: ' + options['endpoint'] + '; listen: ' + options['listen']['host'] + ':' + str(options['listen']['port']) + '.',
                      'Verifier: ' + auth['profile']['id'] + '; issuer: ' + auth['profile']['issuer'] + '.'])
        lines.extend(_list_lines('Allowed provider subject IDs (verification required)', auth['subjects']))
        if row['transport'] == 'tailscale':
            lines.extend(_list_lines('Allowed stable node IDs (verification required)', auth['nodes']))
        else:
            lines.append('Existing tunnel: ' + options['tunnel_id'] + '.')
    for operation, reference in sorted(row['instance']['secret_refs'].items()):
        lines.append('Protected ' + operation + ' credential reference: ' + reference['path'] + '.')
    validity = row['validity']
    expiry = 'until explicitly revoked'
    if validity['kind'] != 'until_revoked':
        try:
            expiry = datetime.fromtimestamp(validity['expires_ms'] / 1000, timezone.utc).isoformat()
        except (ValueError, OverflowError, OSError):
            expiry = str(validity['expires_ms']) + ' milliseconds since the UTC epoch'
        expiry = 'expires at ' + expiry
    lines.append('Connection validity: ' + expiry + '.')
    return lines + _profile_lines(profile)


def _commit(client, request, operation):
    _fields(request, ('command', 'request_id', 'expected_revision', 'mutation'), 'connection_native_request')
    _need(request['command'] == 'manage' and isinstance(request['request_id'], str)
          and REQUEST.fullmatch(request['request_id']), 'connection_native_request')
    _integer(request['expected_revision'], 0, 9007199254740991)
    _fields(request['mutation'], ('operation', 'configuration' if operation == 'configure' else 'connection'), 'connection_native_request')
    _need(request['mutation']['operation'] == operation, 'connection_native_request')
    result = client.request(deepcopy(request))  # Native receipt handles exact replay.
    try:
        current = client.inspect()
    except (ValueError, OSError):
        # The mutation has returned a receipt. A failed read is never proof of
        # rejection, even if its error code happens to be config_conflict.
        raise ConnectionError('connection_observation_pending') from None
    configured = current.get('configuration')
    _need(isinstance(configured, dict), 'config_missing')
    if operation == 'configure':
        _need(configured['desired'] == request['mutation']['configuration'], 'native_configuration_changed')
    else:
        name = request['mutation']['connection']
        _need(name in configured['desired']['connections'] and configured['components'].get(name, {}).get('authorization') is not None,
              'config_authorization_pending')
    from arch_gpt.configuration import native_digest
    return {'result': result, 'control_revision': current['revision'], 'desired_revision': configured['desired_revision'],
            'desired_sha256': native_digest(configured['desired'])}


def readiness(snapshot):
    """Report native adoption, not live connectivity or valid execution rights."""
    from arch_gpt.configuration import native_digest, runtime_projection
    configured = snapshot.get('configuration'); rows = []
    if configured is not None:
        for name, row in sorted(configured['desired']['connections'].items()):
            component = configured['components'].get(name, {})
            adopted = (row['enabled'] and component.get('error') is None
                and type(component.get('desired_revision')) is int
                and component.get('applied_revision') == component['desired_revision']
                and component.get('runtime_digest') == native_digest(runtime_projection(row)))
            rows.append({'name': name, 'provider': row['transport'], 'enabled': row['enabled'],
                'authorization_recorded': component.get('authorization') is not None,
                'runtime_adopted': bool(adopted), 'error': component.get('error'), 'provider_connectivity': 'not_observed',
                'stages': {'configured': True, 'service_adopted': bool(adopted), 'network_reachable': 'not_observed',
                           'authenticated': 'not_observed', 'execution_permitted': 'not_observed'}})
    return {'control_revision': snapshot['revision'], 'connections': rows,
            'provider_evidence': 'Live provider identity/connectivity is not established by saved configuration, a grant record or a service start.'}


def _recover_verifier_review(output, connection, selection, application):
    """Recover an immutable draft, never infer that its trust was installed.

    The fixed request-ID path was saved before planning. If its publication
    succeeded but the outer checkpoint did not, keep the original revision and
    repeat the native producer's exact file barriers instead of regenerating
    different bytes. The lifecycle owner still checks every effect precondition.
    """
    from arch_gpt import configuration as cfg, native_bootstrap as bootstrap
    pending = output.with_name(output.name + '.pending')
    if not any(path.exists() or path.is_symlink() for path in (output, pending)):
        return None
    with bootstrap.exclusive(output.parent):
        source = output if output.exists() or output.is_symlink() else pending
        review = bootstrap.read(source)
        _fields(review, ('schema', 'connection', 'expected_previous_sha256', 'configuration',
            'configuration_sha256', 'control_revision', 'desired_revision', 'desired_sha256'), 'tailscale_verifier_review_changed')
        configuration = review['configuration']
        _fields(configuration, ('schema', 'instances'), 'tailscale_verifier_review_changed')
        _need(review['schema'] == 'climax.tailscale-verifier-review/1' and review['connection'] == connection
              and configuration['schema'] == 'climax.tailscale-verifiers/1'
              and isinstance(configuration['instances'], dict)
              and configuration['instances'].get(connection) == dict(selection, application=application)
              and review['configuration_sha256'] == cfg.native_digest(configuration)
              and all(type(review[key]) is int and review[key] >= 0 for key in ('control_revision', 'desired_revision'))
              and isinstance(review['desired_sha256'], str) and re.fullmatch('[0-9a-f]{64}', review['desired_sha256'])
              and (review['expected_previous_sha256'] is None or isinstance(review['expected_previous_sha256'], str)
                   and re.fullmatch('[0-9a-f]{64}', review['expected_previous_sha256'])), 'tailscale_verifier_review_changed')
        bootstrap.publish(output, review)
    return {'review': str(output), 'review_sha256': cfg.native_digest(review),
        'configuration_sha256': review['configuration_sha256'], 'expected_previous_sha256': review['expected_previous_sha256'],
        'restart_required': True, 'published': False, 'granted': False}


def owner_step(step, body, plan):
    """Fixed operator-UID/API-GID calls dispatched by setup.owner_step."""
    from arch_gpt import configuration as cfg, native_bootstrap as bootstrap
    from facade import installed
    _need(step in OWNER_STEPS and isinstance(body, dict), 'setup_native_step')
    try:
        locator, _, _, _ = installed()
        _need(locator['accounts']['operator'] == plan['accounts']['operator']
              and locator['layout'] == plan['layout'], 'installation_binding')
        # Original installation provenance is intentionally retained after a
        # code update. The facade separately validates the current selected code.
        client = cfg.ControlClient(Path(locator['layout']['authority_parent']) / 'operator.sock')
        if step == 'connections-inspect' and body:
            _fields(body, ('application',), 'connection_native_request')
            return client.request(dict(command='inspect',view='application_generation',
                principal=_identity(body['application']),after=None))
        if step in ('connections-inspect', 'connections-readiness'):
            _fields(body, (), 'connection_native_request'); snapshot = client.inspect()
            if step == 'connections-readiness':
                _, lifecycle = _modules()
                return dict(readiness(snapshot), host=lifecycle.observe_readiness(plan))
            providers = _profiles(client, snapshot['revision'])
            # The native "application" inspection is host publication status,
            # not an application-generation inventory. Existing configured rows
            # carry real generations; a new native application starts at one.
            configured = snapshot.get('configuration')
            applications = {} if configured is None else {
                row['application']: row['application_generation']
                for row in configured['desired']['connections'].values()}
            _need(client.inspect()['revision'] == snapshot['revision'], 'config_conflict')
            return {'snapshot': snapshot, 'providers': providers, 'applications': applications}
        if step == 'connections-provider-plan':
            _fields(body, ('name', 'profile', 'execution_profile', 'request_id'), 'connection_native_request')
            _need(isinstance(body['name'], str) and NAME.fullmatch(body['name'])
                  and isinstance(body['request_id'], str) and REQUEST.fullmatch(body['request_id']), 'connection_native_request')
            from provider_enrollment import validate_profile
            profile = validate_profile(body['profile'])
            current = client.inspect()
            slot_path = cfg.INSTALLED_SLOT_ROOT / (body['name'] + '.json')
            raw_slot = cfg.installed_connection_slot(slot_path, connection=body['name'],
                provider='tailscale' if profile['token_type'] == 'tailscale-whois/1' else 'cloudflare_tunnel',
                target=_profile(current, body['execution_profile'])['target'])
            _need(profile['frontend_ids'] == [raw_slot['native']['application']], 'config_identity')
            request = {'command': 'manage', 'request_id': body['request_id'], 'expected_revision': current['revision'],
                'mutation': {'operation': 'add_provider', 'profile': profile}}
            return {'request': request, 'review': _review('Trust the selected provider for ' + body['name'],
                ['Issuer: ' + profile['issuer'] + '.', 'Credential type: ' + profile['token_type'] + '.',
                 'Audience: ' + ', '.join(profile['audiences']) + '.',
                 'Verification expires at ' + datetime.fromtimestamp(profile['verification_expires_ms'] / 1000, timezone.utc).isoformat() + '.',
                 'Only this connection’s reviewed application may use this verifier.'],
                ['Register the discovered public trust through native AddProvider and its original-request receipt.',
                 'This creates no login link, provider resource or execution permission. Actual requests must still pass native verification.'], request)}
        if step == 'connections-provider-commit':
            _fields(body, ('request',), 'connection_native_request'); request = body['request']
            _fields(request, ('command', 'request_id', 'expected_revision', 'mutation'), 'connection_native_request')
            _fields(request['mutation'], ('operation', 'profile'), 'connection_native_request')
            _need(request['command'] == 'manage' and request['mutation']['operation'] == 'add_provider'
                  and isinstance(request['request_id'], str) and REQUEST.fullmatch(request['request_id']), 'connection_native_request')
            from provider_enrollment import validate_profile
            profile = validate_profile(request['mutation']['profile'])
            result = client.request(deepcopy(request))
            try:
                current = client.inspect(); actual = client.provider_profile(profile['id'], current['revision'])
            except (ValueError, OSError):
                # Preserve the exact native request for receipt replay if a
                # concurrent revision invalidates this post-commit readback.
                raise ConnectionError('provider_observation_pending') from None
            _need(actual == profile, 'provider_resource_changed')
            return {'result': result, 'control_revision': current['revision']}
        if step == 'connections-commit' and 'stage' in body:
            return _timeout_owner(client, body, Path(plan['layout']['desired_view']))
        if step in ('connections-commit', 'connections-authorize-commit'):
            _fields(body, ('request',), 'connection_native_request')
            result = _commit(client, body['request'], 'configure' if step == 'connections-commit' else 'authorize_connection')
            try:
                cfg.publish_desired_view(client, Path(plan['layout']['desired_view']), result['desired_revision'])
            except (ValueError, OSError):
                # Projection publication follows the native receipt. Its CAS
                # failure requires original-request reconciliation, not a new
                # Configure or a replacement execution authorization.
                raise ConnectionError('connection_publication_pending') from None
            return result
        if step == 'connections-authorize-plan':
            _fields(body, ('name', 'request_id'), 'connection_native_request')
            _need(isinstance(body['name'], str) and NAME.fullmatch(body['name'])
                  and isinstance(body['request_id'], str) and REQUEST.fullmatch(body['request_id']), 'connection_native_request')
            current = client.inspect(); configured = current.get('configuration')
            _need(isinstance(configured, dict) and body['name'] in configured['desired']['connections'], 'config_component')
            row = configured['desired']['connections'][body['name']]
            _need(row['enabled'], 'config_connection_denied')
            request = {'command': 'manage', 'request_id': body['request_id'], 'expected_revision': current['revision'],
                       'mutation': {'operation': 'authorize_connection', 'connection': body['name']}}
            return {'request': request, 'review': _review('Authorize execution for ' + body['name'],
                _row_lines(body['name'], row, configured['desired']['profiles'][row['profile']]),
                ['Grant the configured native identity, execution and original-operation control rights within the exact profile limits.',
                 'Expired, revoked or wider rights are never restored by a configuration-only step. Provider proofs and host admission are still required.'], request)}
        _fields(body, ('choices', 'request_id', 'provider_profile') if step == 'connections-tailscale-plan' and 'provider_profile' in body else ('choices', 'request_id'), 'connection_native_request')
        choices = validate_choices(body['choices']); name = choices['name']
        _need(isinstance(body['request_id'], str) and REQUEST.fullmatch(body['request_id']), 'connection_request_identity')
        current = client.inspect(); slot = None
        if choices['action'] == 'timeout':
            _need(step == 'connections-plan', 'setup_native_step')
            return _timeout_request(client, current, choices, body['request_id'])
        if choices['action'] in ('add', 'edit', 'trust-tailscale'):
            profile = _profile(current, choices['profile'])
            provider = choices.get('provider', 'tailscale')
            slot = cfg.installed_connection_slot(cfg.INSTALLED_SLOT_ROOT / (name + '.json'), connection=name, provider=provider, target=profile['target'])
        if step == 'connections-tailscale-plan':
            _need(choices['action'] == 'trust-tailscale' or choices.get('provider') == 'tailscale', 'connection_provider_options')
            if choices['action'] == 'trust-tailscale':
                selection = choices['selection']
            else:
                if 'provider_profile' in body:
                    from provider_enrollment import validate_profile
                    auth = validate_profile(body['provider_profile'])
                    _need(auth['id'] == choices['auth_profile'] and auth['frontend_ids'] == [slot['native']['application']], 'config_identity')
                else:
                    auth = client.provider_profile(choices['auth_profile'], current['revision'])
                options = choices['options']
                selection = {'socket_path': options['local_api'], 'owner_uid': options['daemon_uid'],
                             'issuer': auth['issuer'], 'client': auth['clients'][0], 'max_session_ms': auth['max_lifetime_ms']}
            output = Path(plan['layout']['authority_parent']) / 'setup' / ('tailscale-review-' + body['request_id'] + '.json')
            result = _recover_verifier_review(output, name, selection, slot['native']['application'])
            if result is None:
                previous, _ = cfg._tailscale_verifier_source()
                if previous['instances'].get(name) == dict(selection, application=slot['native']['application']):
                    return {'needed': False}
                result = cfg.plan_tailscale_verifier(client, connection=name, installed_slot=cfg.INSTALLED_SLOT_ROOT / (name + '.json'),
                    profile_id=choices['profile'], expected_revision=current['revision'], output=output, selection=selection)
            return dict(result, needed=True, summary=['Private Tailscale instance ' + name + '.',
                'Protected LocalAPI socket: ' + selection['socket_path'] + '; daemon UID: ' + str(selection['owner_uid']) + '.',
                'Trusted issuer: ' + selection['issuer'] + '; client: ' + selection['client'] + '; application: ' + slot['native']['application'] + '.',
                'Maximum verified session: ' + str(selection['max_session_ms']) + ' ms.'])
        _need(step == 'connections-plan', 'setup_native_step')
        owner = bootstrap.read(Path(plan['layout']['authority_parent']) / 'bootstrap-owner.json')
        principal = owner['owner']['object_ids'][0]
        request = build_configuration_request(client, choices, slot, principal, body['request_id'])
        _need(request['expected_revision'] == current['revision'], 'config_conflict')
        desired = request['mutation']['configuration']; row = desired['connections'].get(name)
        if row is not None:
            summary = _row_lines(name, row, desired['profiles'][row['profile']])
        else:
            prior = current['configuration']['desired']; previous = prior['connections'][name]
            summary = ['Remove only this connection:'] + _row_lines(name, previous, prior['profiles'][previous['profile']])
        return {'request': request, 'review': _review('Review connection ' + choices['action'], summary,
            ['Commit this exact desired configuration with the native revision check.',
             'Keep unrelated instances, profiles and diagnostics unchanged; native reconciliation preserves only rights that remain valid.',
             ('Fence this instance. Retain its account, secrets and original-operation history; do not cancel submitted work.'
              if choices['action'] in ('disable', 'remove') else 'Keep execution authorization as a separate explicit native review when new consent is required.'),
             'Publish matching service/transport projections through a separate stopped-cohort review.'], request)}
    except (ValueError, OSError) as exc:
        return {'error': ConnectionError(getattr(exc, 'code', str(exc).split(':', 1)[0])).code}


def _answer(input_fn, prompt):
    try:
        value = input_fn(prompt)
    except (EOFError, KeyboardInterrupt) as exc:
        raise SetupCancelled('Configuration paused without approving new effects.') from exc
    _need(isinstance(value, str), 'connection_input_text')
    return value.strip()


def _ask(input_fn, output_fn, prompt, parse, default=None):
    if default is not None:
        _text(str(default), 4096)
    while True:
        raw = _answer(input_fn, prompt + (f' [{default}]' if default is not None else '') + ': ')
        if not raw and default is not None:
            raw = str(default)
        try:
            return parse(raw)
        except (ValueError, TypeError):
            output_fn('That selection is not valid. Please try again.')


def _boolean(value):
    _need(value.lower() in ('y', 'yes', 'n', 'no'), 'connection_input_boolean')
    return value.lower() in ('y', 'yes')


def _suggest_name(configured, prefix):
    used = set(configured['desired']['connections']) | set(configured.get('components', {}))
    number = 1
    while f'{prefix}-{number}' in used:
        number += 1
    return f'{prefix}-{number}'


def collect_choices(catalog, *, input_fn=input, output_fn=print):
    """Pure ordinary choices for CLI or replacement UI; never an approval.

    ``catalog`` is the native connections-inspect result. Existing credential
    references are entered as references only, never raw credential values.
    """
    snapshot = catalog['snapshot']; configured = snapshot.get('configuration')
    _need(isinstance(configured, dict) and configured['desired']['profiles'], 'config_profile')
    desired = configured['desired']; providers = catalog['providers']
    for name, row in sorted(desired['connections'].items()):
        _text(name); output_fn(name + ': ' + LABELS[row['transport']] + (' (enabled)' if row['enabled'] else ' (disabled)'))
    def one_of(values):
        def parse(value):
            _need(value in values, 'connection_choice'); return value
        return parse
    action = _ask(input_fn, output_fn, 'Action (' + '/'.join(ACTIONS) + ')', one_of(ACTIONS), 'add')
    existing = None
    if action not in ('add', 'trust-tailscale'):
        name = _ask(input_fn, output_fn, 'Connection name', one_of(desired['connections']))
        if action not in ('edit',):
            return validate_choices({'schema': SCHEMA, 'action': action, 'name': name})
        existing = desired['connections'][name]
    provider = 'tailscale' if action == 'trust-tailscale' else (desired['connections'][name]['transport'] if action == 'edit' else
        _ask(input_fn, output_fn, 'Provider (openai/cloudflare/tailscale)', one_of(('openai', 'cloudflare', 'tailscale')), 'openai'))
    provider = {'openai': 'openai_tunnel', 'cloudflare': 'cloudflare_tunnel'}.get(provider, provider)
    if action in ('add', 'trust-tailscale'):
        prefix = {'openai_tunnel': 'openai', 'cloudflare_tunnel': 'cloudflare', 'tailscale': 'tailscale'}[provider]
        def connection_name(value):
            _need(NAME.fullmatch(value) and value not in desired['connections'], 'connection_name'); return value
        name = _ask(input_fn, output_fn, 'Name for this independent connection', connection_name, _suggest_name(configured,prefix))
    output_fn('Installed execution profiles: ' + ', '.join(_text(key) for key in desired['profiles']))
    profile = _ask(input_fn, output_fn, 'Execution profile', one_of(desired['profiles']),
                   existing['profile'] if existing else ('default' if 'default' in desired['profiles'] else None))
    result = {'schema': SCHEMA, 'action': action, 'name': name, 'profile': profile}
    integer = lambda low, high: lambda value: _integer(int(value), low, high)
    if action == 'trust-tailscale':
        output_fn('This is an explicit local verifier trust step. It does not enroll the remote identity or verify live connectivity.')
        result['selection'] = {'socket_path': _ask(input_fn, output_fn, 'Existing protected Tailscale LocalAPI socket', _path),
            'owner_uid': _ask(input_fn, output_fn, 'Actual LocalAPI daemon UID', integer(0, 2**32 - 1)),
            'issuer': _ask(input_fn, output_fn, 'Exact trusted tailnet issuer', _identity),
            'client': _ask(input_fn, output_fn, 'Exact trusted client context', _identity),
            'max_session_ms': _ask(input_fn, output_fn, 'Maximum verified session (milliseconds)', integer(1000, 300000), '60000')}
        return validate_choices(result)
    result.update(provider=provider, auth_profile=None)
    if provider != 'openai_tunnel':
        candidates = {key: value for key, value in providers.items() if value.get('token_type') in
            (('cloudflare-access-human/1', 'cloudflare-access-service/1') if provider == 'cloudflare_tunnel' else ('tailscale-whois/1',))}
        for key, value in sorted(candidates.items()):
            output_fn(_text(key) + ': issuer ' + _text(value['issuer']) + '; application ' + ', '.join(_text(v) for v in value['frontend_ids']))
        if candidates:
            prior = existing['settings']['authentication']['profile']['id'] if existing else None
            result['auth_profile'] = _ask(input_fn, output_fn, 'Existing native verifier profile', one_of(candidates), prior if prior in candidates else None)
        else:
            output_fn('A real registered native verifier profile is required. The application will pause for provider trust/enrollment; no profile will be invented.')
    if provider == 'openai_tunnel':
        _need(existing is None or existing['settings']['connection']['schema'] != 'climax.dedicated-tunnel/2',
              'connection_named_setup_required')
        def associations(value):
            return _items(value.split(',') if value else [], empty=True)
        prior = existing['settings']['connection']['associations'] if existing else {}
        options = {'associations': {'id': _ask(input_fn, output_fn, 'Existing OpenAI tunnel ID', _identity, prior.get('id'))}}
        for key, label in (('organization_ids', 'Organization IDs'), ('workspace_ids', 'Workspace IDs'), ('tenant_ids', 'Tenant IDs')):
            options['associations'][key] = _ask(input_fn, output_fn, label + ' (comma-separated; blank for none)', associations,
                                                ','.join(prior.get(key, [])) or None)
    else:
        prior = existing['settings']['connection'] if existing else {}
        prior_auth = existing['settings']['authentication'] if existing else {}
        options = {'endpoint': _ask(input_fn, output_fn, 'Existing HTTPS endpoint including route', lambda value: _text(value, 2304), prior.get('endpoint')),
            'listen_host': '127.0.0.1' if provider == 'cloudflare_tunnel' else _ask(input_fn, output_fn, 'This host’s private tailnet IP', _text, prior.get('listen', {}).get('host')),
            'listen_port': _ask(input_fn, output_fn, 'Local listen port', integer(1024, 65535), prior.get('listen', {}).get('port', 8443)),
            'subjects': _ask(input_fn, output_fn, 'Allowed provider subject IDs (comma-separated; checked by native verification)', lambda value: _items(value.split(',')),
                             ','.join(prior_auth.get('subjects', [])) or None)}
        if provider == 'cloudflare_tunnel':
            options['tunnel_id'] = _ask(input_fn, output_fn, 'Existing Cloudflare tunnel ID', _identity, prior.get('tunnel_id'))
        else:
            options.update(nodes=_ask(input_fn, output_fn, 'Exact stable node IDs (comma-separated)', lambda value: _items(value.split(',')), ','.join(prior_auth.get('nodes', [])) or None),
                local_api=_ask(input_fn, output_fn, 'Existing protected Tailscale LocalAPI socket', _path, prior_auth.get('local_api', {}).get('socket_path')),
                daemon_uid=_ask(input_fn, output_fn, 'Actual LocalAPI daemon UID', integer(0, 2**32 - 1), prior_auth.get('local_api', {}).get('owner_uid')))
    options['session_ms'] = _ask(input_fn, output_fn, 'Session lifetime (milliseconds)', integer(1000, 86400000), existing['session_ms'] if existing else 60000)
    result['options'] = options
    mode = _ask(input_fn, output_fn, 'Credentials (existing/authorize)', one_of(('existing', 'authorize')), 'existing')
    result['credentials'] = {'mode': mode}
    if mode == 'existing':
        result['credentials']['references'] = {operation: _ask(input_fn, output_fn,
            'Protected ' + operation + ' credential reference (path only)', _path,
            existing['instance']['secret_refs'][operation]['path'] if existing else None) for operation in sorted(OPERATIONS[provider])}
    if action == 'edit' and not desired['connections'][name]['enabled']:
        result['authorize'] = False
        output_fn('This instance stays disabled. Enable it and request a separate authorization review when ready.')
    else:
        result['authorize'] = _ask(input_fn, output_fn, 'Include a separate execution-authorization review? yes/no', _boolean, 'yes')
    return validate_choices(result)


def setup_continue(system=None, *, choices=None, continuation_id=None):
    """Small setup/UI seam. Omitted choices only observe, never resume effects.

    An explicit new selection uses prepare_change. Continuing an approved saved
    operation uses resume_change separately; every approval uses apply_review or
    apply_enrollment. Observation never contacts a provider or handles a secret.
    """
    if choices is not None:
        return prepare_change(choices, system, continuation_id=continuation_id)
    status = connection_status(system)
    if status['status'] == 'idle':
        return {'status': 'input_required', 'phase': None, 'required_input': {'kind': 'named_connection_selection'},
                'observed': status['observed']}
    return status


def _enrollment_slot(system, state, change):
    proposal = _slot_proposal(system, state, change)
    _need(proposal.get('existing') is True, 'installed_slot_required')
    return proposal['slot']


def _configured_openai_options(connection, session_ms):
    if connection['schema'] == 'climax.dedicated-tunnel/2':
        options = {'trust_mode': connection['trust_mode'], 'tunnel': deepcopy(connection['tunnel']), 'session_ms': session_ms}
    else:
        _need(connection['schema'] == 'climax.dedicated-tunnel/1', 'provider_import_identity')
        options = {'associations': deepcopy(connection['associations']), 'session_ms': session_ms}
    _openai_scope(options)
    return options


def _existing_openai_options(system, state, change):
    """An ordinary edit/rotation retains the already configured trust mode."""
    choices = change['choices']
    if choices.get('provider') != 'openai_tunnel' or choices['action'] != 'edit':
        return None
    inventory = _owner(system, state, 'connections-inspect', {})
    row = inventory['snapshot']['configuration']['desired']['connections'].get(choices['name'])
    _need(row is not None and row['transport'] == 'openai_tunnel', 'config_component')
    return _configured_openai_options(row['settings']['connection'], choices['session_ms'])


def _enrollment_choices(change, public, references):
    choices = change['choices']
    return validate_choices({'schema': SCHEMA, 'action': choices['action'], 'name': choices['name'],
        'provider': choices['provider'], 'profile': choices['profile'], 'authorize': choices['authorize'],
        'auth_profile': None if public['provider_profile'] is None else public['provider_profile']['id'],
        'options': deepcopy(public['options']), 'credentials': {'mode': 'existing', 'references': references},
        **({'adoption': change['plans']['adoption']} if 'adoption' in change['plans'] else {})})


def _validate_enrollment(change, slot, prepared):
    from provider_enrollment import PreparedEnrollment, validate_profile
    _need(isinstance(prepared, PreparedEnrollment) and not prepared._closed
          and prepared._operation_id == change['identity'], 'provider_import_identity')
    public = prepared.public
    _fields(public, ('provider', 'name', 'provider_profile', 'options', 'selection', 'observed_at_ms', 'verification_basis', 'authenticated'), 'provider_import_identity')
    _need(public['provider'] == change['choices']['provider'] and public['name'] == change['choices']['name']
          and public['authenticated'] is False, 'provider_import_identity')
    _integer(public['observed_at_ms'], 1, 9007199254740991)
    _need(public['verification_basis'] in ('authenticated_tunnel_metadata', 'authenticated_tunnel_identity', 'authenticated_account_route_and_access_directory',
          'protected_localapi_status_and_whois'), 'provider_import_identity')
    if public['provider_profile'] is not None:
        profile = validate_profile(public['provider_profile'])
        _need(profile['frontend_ids'] == [slot['native']['application']]
              and profile['id'] == 'provider-' + change['identity'], 'provider_import_identity')
    else:
        _need(public['provider'] == 'openai_tunnel', 'provider_import_identity')
    _need(set(prepared._materials) == OPERATIONS[public['provider']], 'provider_import_identity')
    references = {op: slot['credential_root'] + '/' + op + '-' + change['identity'] for op in OPERATIONS[public['provider']]}
    _enrollment_choices(change, public, references)
    if 'adoption' in change['plans']:
        from portable import binding
        expected = change['plans']['adoption']
        _need(binding(public['provider'], public['options'], public['provider_profile']) == expected['binding'],
              'provider_resource_changed')
    _need(public['options']['session_ms'] == change['choices']['session_ms']
          and (public['provider'] == 'openai_tunnel' or public['options']['listen_port'] == change['choices']['listen_port']), 'provider_import_identity')
    _need(isinstance(public['selection'], dict), 'provider_import_identity')
    if public['provider'] == 'openai_tunnel':
        mode, context = _openai_scope(public['options'])
        if mode == 'provider_tunnel_id':
            _fields(public['selection'], ('label', 'trust_mode', 'tunnel'), 'provider_import_identity')
            _need(public['verification_basis'] == 'authenticated_tunnel_identity'
                  and public['selection']['trust_mode'] == mode and public['selection']['tunnel'] == context,
                  'provider_import_identity')
            _text(public['selection']['label'], 256)
            return deepcopy(public)
        _need(public['verification_basis'] == 'authenticated_tunnel_metadata'
              and public['selection'].get('associations') == context, 'provider_import_identity')
    # All normal labels are renderer-safe. Selection is public vendor identity,
    # and only a small typed envelope is allowed into the installation journal.
    allowed = {'openai_tunnel': {'label', 'associations'},
               'cloudflare_tunnel': {'account', 'tunnel', 'application', 'people'},
               'tailscale': {'tailnet', 'host', 'people'}}[public['provider']]
    _fields(public['selection'], allowed, 'provider_import_identity')
    def labels(value):
        if isinstance(value, str):
            _text(value, 2304)
        elif isinstance(value, list):
            _need(len(value) <= 128, 'provider_import_identity')
            for item in value:labels(item)
        elif isinstance(value, dict):
            _need(len(value) <= 8, 'provider_import_identity')
            for key, item in value.items():
                _need(key in {'label', 'id', 'associations', 'organization_ids', 'workspace_ids', 'tenant_ids',
                             'account', 'tunnel', 'application', 'people', 'endpoint', 'tailnet', 'host'}, 'provider_import_identity')
                labels(item)
        else:
            raise ConnectionError('provider_import_identity')
    labels(public['selection'])
    return deepcopy(public)


def _import_subject(change, prepared):
    """For adoption, bind approval to this operation and its exact private input."""
    if 'adoption' not in change['plans']:
        return prepared.public
    from hashlib import sha256
    return {'operation': change['identity'], 'selection': prepared.public,
            'material': {op: sha256(data).hexdigest() for op, data in prepared._materials.items()}}


def prepare_enrollment(prepared, system=None):
    """Save only verified public facts; return exact private-import review.

    The PreparedEnrollment handle remains with the caller and is never saved.
    If the process exits, repeat read-only discovery against the same selection.
    """
    installer, _ = _modules(); system = system or installer.System()
    with _connection_lease(system):
        state, change = _load(system)
        _need(change is not None and change['phase'] == 'credentials' and change['choices']['schema'] == NAMED_SCHEMA,
              'provider_enrollment_not_pending')
        slot = _enrollment_slot(system, state, change)
        public = _validate_enrollment(change, slot, prepared)
        inventory = _owner(system, state, 'connections-inspect', {})
        if public['provider'] == 'openai_tunnel' and change['choices']['action'] == 'edit':
            configured = inventory['snapshot']['configuration']['desired']['connections'][public['name']]
            previous_options = _configured_openai_options(configured['settings']['connection'], public['options']['session_ms'])
            _need(_openai_scope(public['options']) == _openai_scope(previous_options), 'provider_resource_changed')
        for other, row in inventory['snapshot']['configuration']['desired']['connections'].items():
            if other == public['name'] or row['transport'] != public['provider']:
                continue
            options = public['options']; existing = row['settings']['connection']
            if public['provider'] == 'openai_tunnel':
                _, context = _openai_scope(options)
                existing_context = existing['tunnel'] if existing['schema'] == 'climax.dedicated-tunnel/2' else existing['associations']
                conflict = context['id'] == existing_context['id']
            elif public['provider'] == 'cloudflare_tunnel':
                conflict = options['tunnel_id'] == existing['tunnel_id'] or options['endpoint'] == existing['endpoint']
            else:
                conflict = options['endpoint'] == existing['endpoint'] or (options['listen_host'], options['listen_port']) == (existing['listen']['host'], existing['listen']['port'])
            _need(not conflict, 'provider_resource_in_use')
        previous = change['plans'].get('enrollment')
        if previous is not None and public['provider'] == 'openai_tunnel':
            _need(previous.get('provider') == 'openai_tunnel'
                  and _openai_scope(public['options']) == _openai_scope(previous['options']), 'provider_resource_changed')
        if previous is not None and 'credentials' in change['approvals']:
            # Re-read the same external resources after a lost response. A new
            # read time cannot renew the original verifier trust or substitute
            # another account, subject, route, key set or resource.
            actual = deepcopy(public); actual['observed_at_ms'] = previous['observed_at_ms']
            if actual['provider_profile'] is not None:
                actual['provider_profile']['verification_expires_ms'] = previous['provider_profile']['verification_expires_ms']
                _need(previous['provider_profile']['verification_expires_ms'] > public['observed_at_ms'], 'provider_verification_expired')
            _need(actual == previous, 'provider_resource_changed')
            prepared.public = deepcopy(previous); public = previous
        else:
            change['plans']['enrollment'] = public
        selection = public['selection']
        label = selection.get('label') or selection.get('tailnet') or selection.get('account', {}).get('label')
        lines = ['Connection: ' + change['choices']['name'] + '; provider: ' + LABELS[public['provider']] + '.',
                 'Selected account or network: ' + label + '.',
                 'Import only this named instance’s credentials into its generated private files.']
        if public['provider'] == 'openai_tunnel':
            mode, context = _openai_scope(public['options'])
            lines += ['Tunnel: ' + context['id'] + '.']
            if mode == 'provider_tunnel_id':
                lines += ['Organization selector: ' + (context['organization_id'] or 'not set') + '.',
                    'OpenAI decides who may use this tunnel, including callers added later. All permitted callers share this connection’s configured native permissions.',
                    'This review pins the tunnel ID and organization selector, not organization/workspace association lists or individual OpenAI users.',
                    'The credential successfully read this tunnel. Tunnel Use, connectivity and authenticated execution are not proved.']
            else:
                for key in ('organization_ids', 'workspace_ids', 'tenant_ids'):
                    lines += _list_lines(key.replace('_', ' '), context[key])
                lines += ['Whole-tunnel access includes every caller permitted by these reviewed provider associations; individual OpenAI users are not proved here.']
        else:
            lines += ['Endpoint: ' + public['options']['endpoint'] + '.']
            lines += _list_lines('Selected people/devices', selection['people'])
            if public['provider'] == 'tailscale':
                lines += ['Use this host’s current tailnet; another named route does not enroll another tailnet.']
        review = _review('Review provider discovery and private import', lines,
            ['Use the existing provider resource without modifying or deleting it.',
             'Save the selected runtime credentials only for this connection. Discovery/admin credentials are not stored.',
             'Native trust, configuration and execution approval follow separately. Selected provider callers use this connection’s configured native scope; no native person account is created.',
             'Connectivity and authenticated execution remain unobserved.'], _import_subject(change, prepared))
        if 'adoption' in change['plans'] and 'credentials' in change['approvals']:
            _need(change['approvals']['credentials'] == review['approval_token'], 'provider_resource_changed')
        change['plans']['credential-import-review'] = review
        change['plans'].pop('enrollment-diagnostic', None)
        change['last_error'] = None
        _save(system, change)
        return _waiting(change, review)


def apply_enrollment(prepared, approval, system=None):
    """Approve the exact import and continue existing native/cohort owners."""
    installer, _ = _modules(); system = system or installer.System()
    with _connection_lease(system):
        state, change = _load(system)
        _need(change is not None and change['phase'] == 'credentials' and change['choices']['schema'] == NAMED_SCHEMA,
              'provider_enrollment_not_pending')
        slot = _enrollment_slot(system, state, change)
        public = _validate_enrollment(change, slot, prepared)
        _need(public == change['plans'].get('enrollment'), 'provider_resource_changed')
        review = change['plans'].get('credential-import-review')
        _need(review is not None and isinstance(approval, str) and approval.isascii()
              and hmac.compare_digest(approval, review['approval_token']), 'connection_approval_changed')
        if 'adoption' in change['plans']:
            _need(hmac.compare_digest(approval, installer.digest(installer.canonical(_import_subject(change, prepared)))),
                  'provider_resource_changed')
        change['approvals']['credentials'] = approval
        _save(system, change)  # Before the first possible private write.
        references = prepared.import_into(system, slot, change['identity'])
        change['choices'] = _enrollment_choices(change, public, references)
        _advance(system, change, 'verifier', {'credentials_imported': True})
        return _resume_locked(system)


def _record_enrollment_failure(system, original, exc):
    """Record only bounded adapter facts, and only for this pending operation."""
    from provider_enrollment import EnrollmentError, enrollment_diagnostic
    code = exc.code if isinstance(exc, (ConnectionError, EnrollmentError)) else 'provider_enrollment_failed'
    error = ConnectionError(code)
    diagnostic = enrollment_diagnostic(exc)
    with _connection_lease(system):
        _, current = _load(system)
        if (current is not None and current['identity'] == original['identity']
                and current['phase'] == 'credentials' and current['choices'] == original['choices']):
            current['last_error'] = error.code
            if diagnostic:
                current['plans']['enrollment-diagnostic'] = diagnostic
            else:
                current['plans'].pop('enrollment-diagnostic', None)
            _save(system, current)
    return {'error': error.code, **({'diagnostic': diagnostic} if diagnostic else {})}


def _openai_enrollment_inputs(change, known_tunnel_id=None, organization_id=None, *, existing_options=None):
    """Validate transient hints and inherit a previously verified immutable pin."""
    from provider_enrollment import organization_selector
    from arch_gpt.tunnel_associations import tunnel_identity_context, TunnelVerificationError
    if known_tunnel_id is not None or organization_id is not None:
        _need(change['choices'].get('provider') == 'openai_tunnel', 'provider_enrollment_options')
    if change['choices'].get('provider') != 'openai_tunnel':
        return {}
    organization_selector(organization_id)
    if known_tunnel_id is not None:
        try:
            tunnel_identity_context({'id': known_tunnel_id, 'organization_id': organization_id})
        except TunnelVerificationError as exc:
            raise ConnectionError(str(exc)) from None
    result = {'known_tunnel_id': known_tunnel_id, 'organization_id': organization_id}
    previous = change['plans'].get('enrollment')
    options = None
    label = None
    if previous is not None:
        _need(previous.get('provider') == 'openai_tunnel', 'provider_import_identity')
        options = previous['options']
        label = _text(previous['selection']['label'], 256)
    elif existing_options is not None:
        options = existing_options
    if options is not None:
        mode, context = _openai_scope(options)
        _need(known_tunnel_id in (None, context['id']), 'provider_resource_changed')
        selector = context['organization_id'] if mode == 'provider_tunnel_id' else None
        _need(organization_id is None or organization_id == selector, 'provider_resource_changed')
        result.update(known_tunnel_id=context['id'], organization_id=selector,
                      selection_label=label or context['id'])
        if mode == 'associations':
            result['legacy_associations'] = context
    return result


def interact_enrollment(system=None, *, input_fn=input, output_fn=print, secret_fn=None, io=None,
                        known_tunnel_id=None, organization_id=None, material=None, expected=None,
                        expected_identity=None):
    """CLI-only secure interaction. The reusable planning/apply APIs are above."""
    import getpass
    import pwd
    from provider_enrollment import discover, VendorIO, PendingAction
    installer, _ = _modules(); system = system or installer.System()
    with _connection_lease(system):
        state, change = _load(system)
        _need(change is not None and change['phase'] == 'credentials' and change['choices']['schema'] == NAMED_SCHEMA,
              'provider_enrollment_not_pending')
        adopted = change['plans'].get('adoption')
        if expected is not None or material is not None:
            _need(adopted is not None and expected == (change['choices']['name'], adopted)
                  and expected_identity == change['identity'], 'connection_import_identity')
        if adopted and adopted['provider'] == 'openai_tunnel':
            tunnel = adopted['binding']
            _need(known_tunnel_id in (None, tunnel['id']) and organization_id in (None, tunnel['organization_id']),
                  'provider_resource_changed')
            known_tunnel_id, organization_id = tunnel['id'], tunnel['organization_id']
        discovery_inputs = _openai_enrollment_inputs(change, known_tunnel_id, organization_id,
            existing_options=_existing_openai_options(system, state, change))
        slot = _enrollment_slot(system, state, change)
        if io is None:
            locator, _, _, _ = installer.installed_inputs(system)
            uid = locator['accounts']['operator']['uid']; account = pwd.getpwuid(uid)
            io = VendorIO(account.pw_dir, uid)
    prepared = None
    try:
        if material:
            discovery_inputs['archived'] = material
        prepared = discover(change['choices'], slot, change['identity'], io, input_fn=input_fn,
            output_fn=output_fn, secret_fn=secret_fn or getpass.getpass, **discovery_inputs)
        pending = prepare_enrollment(prepared, system)
        token = confirm_review(pending['review'], interactive=True, input_fn=input_fn, output_fn=output_fn)
        return apply_enrollment(prepared, token, system)
    except PendingAction as exc:
        failure = _record_enrollment_failure(system, change, exc)
        return {'status': 'input_required', 'phase': 'credentials', 'connection': change['choices']['name'],
                'required_input': deepcopy(exc.action),
                **({'diagnostic': failure['diagnostic']} if 'diagnostic' in failure else {})}
    except (ValueError, OSError) as exc:
        failure = _record_enrollment_failure(system, change, exc)
        return {'status': 'blocked', 'phase': 'credentials', 'connection': change['choices']['name'],
                **failure, 'guidance': 'Correct the reported provider prerequisite, then use climax configure resume. '
                    'The saved change and its existing approvals are retained.'}
    finally:
        if prepared is not None:
            prepared.close()


def collect_named_choices(catalog, *, input_fn=input, output_fn=print):
    """Normal no-authored-JSON frontend; choose records by labels and numbers."""
    from provider_enrollment import select
    snapshot = catalog['snapshot']; configured = snapshot.get('configuration')
    _need(isinstance(configured, dict) and configured['desired']['profiles'], 'config_profile')
    desired = configured['desired']; rows = desired['connections']
    actions = ['add'] + (['edit', 'rotate', 'disable', 'enable', 'remove', 'authorize'] if rows else [])
    selected = 'add' if not rows else select([{'label': {'add': 'Add a connection', 'edit': 'Edit a connection', 'rotate': 'Import rotated credentials',
        'disable': 'Disable a connection', 'enable': 'Enable a connection', 'remove': 'Remove a local connection',
        'authorize': 'Review execution permission'}[action], 'action': action} for action in actions], 'Action', input_fn, output_fn)['action']
    existing = None
    if selected != 'add':
        entry = select([{'label': name + ': ' + LABELS[row['transport']] + (' (enabled)' if row['enabled'] else ' (disabled)'), 'name': name}
                        for name, row in sorted(rows.items())], 'Connection', input_fn, output_fn)
        name = entry['name']; existing = rows[name]
        if selected not in ('edit', 'rotate'):
            return validate_choices({'schema': SCHEMA, 'action': selected, 'name': name})
        provider = existing['transport']
        if selected == 'rotate':
            output_fn('Import the replacement credential you already rotated with the provider. Vendor rotation and deletion are separate actions; this flow changes only this local connection.')
    else:
        provider = select([{'label': LABELS[key], 'provider': key} for key in PROVIDERS], 'Provider', input_fn, output_fn)['provider']
        prefix = {'openai_tunnel': 'openai', 'cloudflare_tunnel': 'cloudflare', 'tailscale': 'tailscale'}[provider]
        def name_input(value):
            _need(NAME.fullmatch(value) and value not in rows, 'connection_name'); return value
        name = _ask(input_fn, output_fn, 'Name for this connection', name_input, _suggest_name(configured,prefix))
    profiles = [{'label': key + ': ' + _text(value['workspace']) + ' (' + ', '.join(value['bounds']['effects']) + ')', 'id': key}
                for key, value in sorted(desired['profiles'].items())]
    profile_id = profiles[0]['id'] if len(profiles) == 1 else select(profiles, 'Execution profile', input_fn, output_fn)['id']
    used = {row['settings']['connection']['listen']['port'] for row in rows.values() if row['transport'] != 'openai_tunnel'}
    port = existing['settings']['connection']['listen']['port'] if existing and provider != 'openai_tunnel' else next(p for p in range(8443, 65536) if p not in used)
    authorize = False if existing and not existing['enabled'] else _ask(input_fn, output_fn,
        'Include a separate execution-permission review? yes/no', _boolean, 'yes')
    return validate_choices({'schema': NAMED_SCHEMA, 'action': 'add' if selected == 'add' else 'edit', 'name': name,
        'provider': provider, 'profile': profile_id, 'authorize': authorize,
        'session_ms': existing['session_ms'] if existing else 60000, 'listen_port': port})


def continue_reviews(result, system, *, interactive, output=print, **enrollment):
    """Use one native approval loop for guided changes and adopted connections."""
    while interactive:
        if result['status'] == 'review_required':
            token = confirm_review(result['review'], interactive=True, output_fn=output)
            result = apply_review(token, system)
        elif result['status'] == 'input_required' and result.get('required_input', {}).get('kind') == 'provider_enrollment':
            if 'expected' in enrollment:
                enrollment['expected_identity'] = result['required_input'].get('operation')
            result = interact_enrollment(system, output_fn=output, **enrollment)
        else:
            break
    return result


class _ConnectionArgumentParser(argparse.ArgumentParser):
    def error(self, message):
        # Unknown/missing arguments may contain a mistakenly pasted secret.
        raise ConnectionError('connection_arguments')


def _blocked(code, json_output):
    if json_output:
        print(json.dumps({'status': 'blocked', 'error': code}, sort_keys=True))
    else:
        print({
            'privileged_install_required': 'Administrator access is required. Run sudo climax configure.',
            'connection_arguments': 'Check the options with climax configure connections --help.',
            'interactive_choices_required': 'Open a terminal to review this connection change.',
        }.get(code, code))
    return 2


def main(arguments=None):
    """Thin CLI over the same prepare/review/apply/resume API used by a UI."""
    parser = _ConnectionArgumentParser(prog='climax configure connections', allow_abbrev=False,
                                       description='Review or change one provider connection.')
    parser.add_argument('action', nargs='?', choices=('resume', 'status', 'supply-credentials', 'supply-profile', 'replan', 'cancel', 'timeout'))
    parser.add_argument('--plan', action='store_true', help='Preview a timeout change without saving or applying it')
    parser.add_argument('--connection', help='Enabled instance for a timeout-only edit')
    parser.add_argument('--request-timeout-ms', type=int, help='Transport request timeout in milliseconds')
    parser.add_argument('--json', action='store_true')
    parser.add_argument('--advanced', action='store_true', help='Legacy explicit references and native verifier selection')
    parser.add_argument('--tunnel-id', help='Existing OpenAI tunnel ID; credentials are prompted privately')
    parser.add_argument('--organization-id', help='Optional OpenAI organization request selector')
    try:
        args = parser.parse_args(arguments)
    except ConnectionError as exc:
        raw_arguments = sys.argv[1:] if arguments is None else arguments
        return _blocked(exc.code, '--json' in raw_arguments)
    installer, _ = _modules(); system = installer.System(); saved = False; result = None
    output = (lambda line: print(line, file=sys.stderr)) if args.json else print
    try:
        enrollment_flags = args.tunnel_id is not None or args.organization_id is not None
        _need((not args.plan and args.connection is None and args.request_timeout_ms is None) if args.action != 'timeout'
              else (not enrollment_flags and not args.advanced and args.connection is not None
                    and args.request_timeout_ms is not None), 'connection_timeout_scope')
        if enrollment_flags:
            _need(args.action in (None, 'resume') and not args.advanced, 'provider_enrollment_options')
            # Validate before any resume effect. Untrusted argument values are
            # never reflected in argparse messages or public exceptions.
            candidate = {'choices': {'provider': 'openai_tunnel'}, 'plans': {}}
            _openai_enrollment_inputs(candidate, args.tunnel_id, args.organization_id)
            with _connection_lease(system):
                state, current = _load(system)
                if args.action == 'resume' or current is not None and current['phase'] != 'complete':
                    _need(current is not None and current['phase'] in ('resources', 'credentials')
                          and current['choices']['schema'] == NAMED_SCHEMA
                          and current['choices']['provider'] == 'openai_tunnel', 'provider_enrollment_not_pending')
                    _openai_enrollment_inputs(current, args.tunnel_id, args.organization_id,
                        existing_options=_existing_openai_options(system, state, current))
        if args.action == 'timeout':
            choices = validate_choices(dict(schema=SCHEMA, action='timeout', name=args.connection,
                                             request_timeout_ms=args.request_timeout_ms))
            if args.plan:
                return _render_result(_timeout_observation(system, choices), json_output=args.json, output=output)
            _need(sys.stdin.isatty(), 'interactive_choices_required')
            result = prepare_change(choices, system)
        elif args.action == 'status':
            result = connection_status(system)
        elif args.action == 'resume':
            result = resume_change(system)
        elif args.action == 'replan':
            result = replan_change(system)
        elif args.action == 'cancel':
            result = cancel_unapproved_change(system)
        elif args.action == 'supply-profile':
            _need(sys.stdin.isatty(), 'interactive_choices_required')
            with _connection_lease(system):
                state, change = _load(system)
                _need(change is not None and change['phase'] == 'resources', 'connection_profile_not_pending')
                inventory = _owner(system, state, 'connections-inspect', {})
            for key, profile in sorted(inventory['providers'].items()):
                output(_text(key) + ': ' + _text(profile['issuer']))
            result = supply_provider_profile(_ask(input, output, 'Existing native verifier profile', _identity), system)
        elif args.action == 'supply-credentials':
            _need(sys.stdin.isatty(), 'interactive_choices_required')
            with _connection_lease(system):
                _, change = _load(system)
                _need(change is not None and change['phase'] == 'credentials', 'connection_credentials_not_pending')
                operations = OPERATIONS[change['choices']['provider']]
            refs = {operation: _ask(input, output, 'Protected ' + operation + ' credential reference (path only)', _path) for operation in sorted(operations)}
            result = supply_credentials(refs, system)
        else:
            _need(sys.stdin.isatty(), 'interactive_choices_required')
            current = connection_status(system)
            if current['status'] == 'pending':
                saved = True
                result = resume_change(system)
            else:
                choices = (collect_choices if args.advanced else collect_named_choices)(connection_catalog(system), output_fn=output)
                if enrollment_flags:
                    _need(choices['schema'] == NAMED_SCHEMA and choices['provider'] == 'openai_tunnel', 'provider_enrollment_options')
                result = prepare_change(choices, system)
        saved = saved or args.action not in (None, 'status') or result.get('phase') is not None
        if args.action != 'status':
            result = continue_reviews(result, system, interactive=sys.stdin.isatty(), output=output, **(
                {'known_tunnel_id': args.tunnel_id, 'organization_id': args.organization_id} if enrollment_flags else {}))
        return _render_result(result, json_output=args.json, status=args.action == 'status', output=output)
    except SetupCancelled:
        if args.json:
            print(json.dumps(result if saved and result is not None else {'status': 'canceled', 'phase': None}, sort_keys=True))
        else:
            output('Configuration paused. Use climax configure resume to continue the saved change.' if saved
                   else 'Configuration canceled before saving new choices.')
        return 2
    except (ValueError, OSError) as exc:
        code = ConnectionError(getattr(exc, 'code', str(exc).split(':', 1)[0])).code
        return _blocked(code, args.json)


def _render_result(result, *, json_output=False, status=False, output=print):
    if json_output:
        print(json.dumps(result, sort_keys=True))
    elif result['status'] == 'review_required':
        output('Approval required. Run sudo climax configure resume.')
    elif result['status'] in ('blocked', 'input_required'):
        output(result.get('error', result.get('required_input', {}).get('kind', 'configuration_incomplete')))
        output(result.get('guidance', result.get('required_input', {}).get('guidance', '')))
        if result.get('required_input', {}).get('url'):
            output(result['required_input']['url'])
    elif result['status'] == 'planned':
        output(result['summary'])
        for line in result['consequences']:
            output(line)
        output('Preview only. Publication prerequisites and approval are still required.')
    elif result.get('unchanged'):
        output('The configured request timeout is unchanged.')
    elif result['status'] == 'canceled':
        output('Configuration canceled before any provider or native change.')
    else:
        output('Connection status.' if status else 'Connection changes recorded. Provider connectivity still requires live verification.')
        if result.get('authorization_required'):
            output('The connection is enabled, but new execution permission requires a separate authorize review. Revoked or expired consent was not restored.')
        output('Host execution readiness: ' + ('observed' if result['observed']['host']['execution_ready'] else 'not observed') + '.')
        for row in result['observed']['connections']:
            output(row['name'] + ': ' + ('runtime adoption observed' if row['runtime_adopted'] else 'runtime adoption not observed') +
                   '; ' + ('authorization recorded' if row['authorization_recorded'] else 'authorization not recorded') +
                   ('; error ' + row['error'] if row['error'] else ''))
    if not json_output and result['status'] in ('blocked', 'input_required', 'pending'):
        _render_enrollment_diagnostic(result.get('diagnostic'), output)
    return 0 if result['status'] in ('complete', 'idle', 'canceled', 'planned') else 2


if __name__ == '__main__':
    raise SystemExit(main())
