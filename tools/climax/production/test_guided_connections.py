"""Source tests for the shared guided frontend.

Constructors and input/review code are real. Native, account, trust and cohort
effects below are explicit models, not provider/UID/VM qualification evidence.
No host account, credential, service, socket or provider is accessed.
"""
from contextlib import contextmanager, nullcontext
from copy import deepcopy
import itertools
import json
import os
from pathlib import Path
import sys
import tempfile
import unittest
from io import StringIO
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).parent))
import guided_connections as g
import install as i
import setup as s
from arch_gpt import configuration as cfg
from setup_questions import SetupCancelled
from test_install import secure_temporary_directory


PROFILE = {'target': {'host_ref': 'host-a', 'host_generation': '1', 'broker_ref': 'broker-a', 'broker_generation': '1'},
    'identity': {'principal': {'id': 'owner'}}, 'workspace': '/work', 'shell': '/sealed/sh', 'timeout_ms': 10000,
    'validity': {'kind': 'until_revoked'}, 'bounds': {'native_privilege': 'host_user', 'trust': 'trusted_host',
    'effects': ['observe'], 'filesystem': ['workspace'], 'network': [], 'secrets': [],
    'limits': {'cpu_ms': 1000, 'memory_bytes': 1048576, 'pids': 4, 'open_files': 32, 'disk_bytes': 65536, 'output_bytes': 8192},
    'required_evidence': ['process_exit']}}


def choices(provider='openai_tunnel', name='one', *, authorize=False):
    options = {'session_ms': 60000}
    if provider == 'openai_tunnel':
        options['associations'] = {'id': 'tunnel_' + 'a' * 32, 'organization_ids': ['org-a'], 'workspace_ids': [], 'tenant_ids': []}
    else:
        options.update(endpoint='https://' + name + '.example.invalid/mcp', listen_host='127.0.0.1', listen_port=8443,
                       subjects=['user:17'], tunnel_id='existing-tunnel')
        if provider == 'tailscale':
            options.pop('tunnel_id'); options.update(listen_host='100.64.0.1', nodes=['node-a'], local_api='/run/tailscale/tailscaled.sock', daemon_uid=0)
    return {'schema': g.SCHEMA, 'action': 'add', 'name': name, 'provider': provider, 'profile': 'default',
            'auth_profile': None if provider == 'openai_tunnel' else 'auth-' + name,
            'options': options, 'credentials': {'mode': 'existing', 'references': {
                operation: '/var/lib/climax/connections/' + name + '/credentials/' + operation for operation in g.OPERATIONS[provider]}},
            'authorize': authorize}


def action(kind, name='one'):
    return {'schema': g.SCHEMA, 'action': kind, 'name': name}


def trust(name='one'):
    return {'schema': g.SCHEMA, 'action': 'trust-tailscale', 'name': name, 'profile': 'default',
            'selection': {'socket_path': '/run/tailscale/tailscaled.sock', 'owner_uid': 0, 'issuer': 'tailnet-real',
                          'client': 'client-real', 'max_session_ms': 60000}}


def auth(provider, name):
    token = 'tailscale-whois/1' if provider == 'tailscale' else 'cloudflare-access-human/1'
    rules = {'schema': 'climax.provider-context/1', 'adapter': token, 'client_claim': None, 'required_claims': {}, 'action_scopes': {}}
    return {'schema': 'climax.provider-profile/1', 'id': 'auth-' + name, 'generation': '1', 'mechanism': 'access',
            'token_type': token, 'issuer': 'tailnet-real' if provider == 'tailscale' else 'https://access.example.invalid',
            'audiences': ['tailnet-real'], 'resources': ['tailnet-real'], 'clients': ['client-real'], 'frontend_ids': ['app-' + name],
            'required_context_digest': cfg.native_digest(rules), 'public_keys': [], 'credential_ceiling': ['identity.self', 'execution.submit'],
            'max_lifetime_ms': 60000, 'verification_expires_ms': 9999999999999, 'provenance': 'policy_mutation'}


def slot(provider='openai_tunnel', name='one', uid=1100, application=None, admission=None, project_id=None):
    base = '/var/lib/climax/connections/' + name
    return {'schema': 'climax.installed-connection-slot/1', 'release_sha256': 'a' * 64, 'connection': name,
        'provider': provider, 'operator_uid': 1000, 'backend': {'name': 'climax-' + name, 'uid': uid, 'gid': uid},
        'native': {'socket': '/var/lib/climax/ipc/authority/' + name + '.sock', 'uid': 1000, 'gid': 1700,
                   'application': application or 'app-' + name, 'application_generation': 1},
        'admission': admission or 'admission-' + name, 'configuration_ref': base + '/projection.json',
        'audit_path': base + '/audit/events.jsonl', 'credential_root': base + '/credentials',
        'broker': {'socket': '/var/lib/climax/ipc/host/native.sock', 'uid': 1000, 'project_id': project_id or 'project-' + name,
                   'target': deepcopy(PROFILE['target'])},
        'launch_policy': {'path': '/etc/climax/connection-launch-policy.json', 'instance': name}}


class NativeModel:
    def __init__(self):
        self.revision = 7
        self.configuration = {'schema': 'climax.configuration/3', 'connections': {}, 'profiles': {'default': deepcopy(PROFILE)},
                              'diagnostics': {'enabled': True, 'max_events': 100, 'retention_ms': 60000}}
        self.components = {}; self.providers = {}; self.requests = []; self.receipts = {}; self.validated = []
        self.validation_error = None; self.lose_after_commit = False
        self.generations = {}
        self.unrelated_grants = {'local': 'unchanged'}

    def inspect(self):
        return {'revision': self.revision, 'configuration': {'desired': deepcopy(self.configuration),
                'desired_revision': self.revision, 'components': deepcopy(self.components)}}

    def validate(self, desired):
        self.validated.append(deepcopy(desired))
        if self.validation_error:
            raise cfg.ConfigurationError(self.validation_error)
        return {'revision': self.revision, 'valid': True}

    def provider_profile(self, profile_id, expected_revision):
        if expected_revision != self.revision:
            raise cfg.ConfigurationError('config_conflict')
        if profile_id not in self.providers:
            raise cfg.ConfigurationError('config_authentication_profile')
        return deepcopy(self.providers[profile_id])

    def request(self, request):
        if request['command'] == 'inspect':
            if request['view'] == 'application_generation':
                name = request['principal']
                return dict(application=name,revision=self.revision,generation=self.generations.get(name))
            if request['view'] != 'providers':
                raise AssertionError('Unexpected native view: ' + request['view'])
            return {'revision': self.revision, 'items': [{'id': name, 'value': {'retired': False, 'contract': deepcopy(value)}}
                    for name, value in self.providers.items()], 'next': None}
        self.requests.append(deepcopy(request))
        request_id = request['request_id']
        if request_id in self.receipts:
            old, result = self.receipts[request_id]
            if old != request:
                raise cfg.ConfigurationError('request_conflict')
            return deepcopy(result)
        if request['expected_revision'] != self.revision:
            raise cfg.ConfigurationError('revision_conflict')
        self.revision += 1
        operation = request['mutation']['operation']
        if operation == 'configure':
            desired = deepcopy(request['mutation']['configuration'])
            for name in set(self.configuration['connections']) | set(desired['connections']):
                old = self.configuration['connections'].get(name)
                new = desired['connections'].get(name)
                if old != new:
                    self.components[name] = {'desired_revision': self.revision, 'applied_revision': None, 'runtime_digest': None,
                                             'error': None, 'authorization': None}
            self.configuration = desired
        elif operation == 'authorize_connection':
            name = request['mutation']['connection']
            self.components[name]['authorization'] = {'admission': 'native-successor-' + str(self.revision)}
        else:
            raise AssertionError('Unexpected mutation')
        result = {'committed_revision': self.revision, 'request_id': request_id}
        self.receipts[request_id] = deepcopy(request), deepcopy(result)
        if self.lose_after_commit:
            self.lose_after_commit = False
            raise cfg.ConfigurationError('outcome_unknown', request_id)
        return result


class ChoiceTests(unittest.TestCase):
    def test_all_three_typed_choices_detach_without_io(self):
        for provider in g.PROVIDERS:
            value = choices(provider)
            result = g.validate_choices(value)
            self.assertEqual(result, value); result['options']['session_ms'] = 2000
            self.assertEqual(value['options']['session_ms'], 60000)

    def test_raw_secret_and_identity_override_fields_are_rejected(self):
        for field in ('api_key', 'token', 'password', 'principal', 'request_id', 'native_uid', 'application', 'native_json'):
            value = choices(); value[field] = 'must-not-be-saved'
            with self.subTest(field=field), self.assertRaises(g.ConnectionError):
                g.validate_choices(value)

    def test_secret_scope_traversal_control_and_wrong_provider_refs_fail(self):
        for path in ('/etc/shadow', '/var/lib/climax/connections/two/credentials/key',
                     '/var/lib/climax/connections/one/credentials/../key', '/var/lib/climax/connections/one/credentials',
                     '//var/lib/climax/connections/one/credentials/key', '/var/lib/climax/connections/one/credentials/a\nkey'):
            value = choices(); value['credentials']['references']['metadata'] = path
            with self.subTest(path=path), self.assertRaises(g.ConnectionError):
                g.validate_choices(value)
        value = choices('tailscale'); value['credentials']['references']['api_key'] = '/protected/key'
        with self.assertRaises(g.ConnectionError):g.validate_choices(value)

    def test_typed_boolean_integer_and_options_are_not_coerced(self):
        for field, value in [('authorize', 1), ('name', '../one'), ('name', 'one\x1b[31m')]:
            proposed = choices(); proposed[field] = value
            with self.subTest(field=field), self.assertRaises(g.ConnectionError):g.validate_choices(proposed)
        for value in (True, '60000', 999, 86400001):
            proposed = choices(); proposed['options']['session_ms'] = value
            with self.subTest(value=value), self.assertRaises(g.ConnectionError):g.validate_choices(proposed)

    def test_endpoint_exposure_and_exact_openai_associations(self):
        for endpoint in ('http://host/mcp', 'https://user:secret@host/mcp', 'https://host/mcp?token=secret', 'https://host/#token'):
            value = choices('cloudflare_tunnel'); value['options']['endpoint'] = endpoint
            with self.subTest(endpoint=endpoint), self.assertRaises(g.ConnectionError):g.validate_choices(value)
        value = choices('tailscale'); value['options']['listen_host'] = '0.0.0.0'
        with self.assertRaises(g.ConnectionError):g.validate_choices(value)
        value = choices(); value['options']['associations']['organization_ids'] = []
        with self.assertRaisesRegex(g.ConnectionError, 'tunnel_associations_unavailable'):g.validate_choices(value)

    def test_deferred_credentials_and_missing_existing_verifier_are_explicit(self):
        value = choices('cloudflare_tunnel'); value['auth_profile'] = None; value['credentials'] = {'mode': 'authorize'}
        self.assertEqual(g.validate_choices(value), value)

    def test_eof_cancels_without_any_approval_or_effect(self):
        client = NativeModel()
        with self.assertRaises(SetupCancelled):
            g.collect_choices({'snapshot': client.inspect(), 'providers': {}}, input_fn=lambda _: (_ for _ in ()).throw(EOFError()), output_fn=lambda _: None)

    def test_pure_guided_input_asks_ordinary_choices_without_native_json_or_ids(self):
        client = NativeModel(); prompts = []; output = []
        answers = iter(['', '', '', '', 'tunnel_' + 'a' * 32, 'org-a', '', '', '', '',
                        '/var/lib/climax/connections/openai-1/credentials/metadata',
                        '/var/lib/climax/connections/openai-1/credentials/tunnel', 'no'])
        def ask(prompt):prompts.append(prompt); return next(answers)
        result = g.collect_choices({'snapshot': client.inspect(), 'providers': {}}, input_fn=ask, output_fn=output.append)
        self.assertEqual(result['name'], 'openai-1'); self.assertFalse(result['authorize']); self.assertFalse(client.requests)
        for word in ('request_id', 'digest', 'revision', 'principal', 'admission'):
            self.assertNotIn(word, ' '.join(prompts))

    def test_name_bound_matches_installer_and_defaults_cannot_inject_controls(self):
        for length in (32, 33):
            value = choices(name='a' * length)
            if length == 32:g.validate_choices(value)
            else:
                with self.assertRaisesRegex(g.ConnectionError, 'connection_name'):g.validate_choices(value)
        with self.assertRaises(g.ConnectionError):
            g._ask(lambda _: self.fail('prompted'), self.fail, 'Name', str, '\x1b[31m')


class ConstructionTests(unittest.TestCase):
    def setUp(self):
        self.client = NativeModel()

    def add(self, provider, name, index=0):
        choice = choices(provider, name)
        if provider != 'openai_tunnel':
            self.client.providers['auth-' + name] = auth(provider, name)
            choice['options']['listen_port'] += index
        request = g.build_configuration_request(self.client, choice, slot(provider, name, 1100 + index), 'owner', f'{index + 1:032x}')
        self.client.request(request)
        return request

    def test_timeout_diff_only_changes_transport_limit_and_context_for_enabled_instances(self):
        for provider in g.PROVIDERS:
            with self.subTest(provider=provider):
                self.client = NativeModel()
                self.add(provider, 'one')
                original = deepcopy(self.client.configuration)
                changed = g._timeout_configuration(original,'one',10000)
                self.assertEqual(original,self.client.configuration)
                settings = changed['connections']['one']['settings']
                self.assertEqual(settings['native']['request_timeout_ms'],10000)
                previous = original['connections']['one']['settings']
                self.assertNotEqual(settings['boundary']['context_digest'],previous['boundary']['context_digest'])
                settings['boundary']['context_digest'] = previous['boundary']['context_digest']
                settings['native']['request_timeout_ms'] = previous['native']['request_timeout_ms']
                self.assertEqual(changed,original)
                original['connections']['one']['enabled'] = False
                with self.assertRaisesRegex(g.ConnectionError,'config_connection_denied'):
                    g._timeout_configuration(original,'one',10000)

    def test_legacy_openai_default_timeout_preserves_the_exact_predecessor(self):
        from arch_gpt.personal_chatgpt import connection_digest
        self.add('openai_tunnel','one')
        original = self.client.configuration
        settings = original['connections']['one']['settings']
        del settings['native']['request_timeout_ms']
        settings['boundary']['context_digest'] = connection_digest(settings)
        self.assertEqual(g._timeout_configuration(original,'one',5000),original)
        changed = g._timeout_configuration(original,'one',10000)
        self.assertEqual(g._timeout_configuration(changed,'one',None),original)

    def test_all_eight_provider_subsets_and_all_six_orders_preserve_unrelated_data(self):
        for mask in range(8):
            for order in itertools.permutations(g.PROVIDERS):
                self.client = NativeModel()
                for index, provider in enumerate(order):
                    if not mask & (1 << g.PROVIDERS.index(provider)):continue
                    before = deepcopy(self.client.configuration)
                    self.add(provider, ('openai', 'cloudflare', 'tailscale')[g.PROVIDERS.index(provider)], index)
                    self.assertEqual(self.client.configuration['profiles'], before['profiles'])
                    self.assertEqual(self.client.configuration['diagnostics'], before['diagnostics'])
                    for name, row in before['connections'].items():self.assertEqual(self.client.configuration['connections'][name], row)
                self.assertEqual(len(self.client.configuration['connections']), mask.bit_count())

    def test_two_each_provider_have_independent_slots_refs_and_applications(self):
        for index, provider in enumerate(g.PROVIDERS):
            first = self.add(provider, 'first-' + str(index), index * 2)
            second = self.add(provider, 'second-' + str(index), index * 2 + 1)
            a = first['mutation']['configuration']['connections']['first-' + str(index)]
            b = second['mutation']['configuration']['connections']['second-' + str(index)]
            self.assertNotEqual(a['application'], b['application']); self.assertNotEqual(a['peer_uid'], b['peer_uid'])
            self.assertTrue({r['path'] for r in a['instance']['secret_refs'].values()}.isdisjoint(r['path'] for r in b['instance']['secret_refs'].values()))

    def test_disable_enable_remove_readd_preserve_other_rows_profiles_and_grants(self):
        self.add('openai_tunnel', 'one', 1); self.add('tailscale', 'other', 2)
        before = deepcopy(self.client.configuration); grants = deepcopy(self.client.unrelated_grants)
        for number, kind in enumerate(('disable', 'enable', 'remove'), 10):
            request = g.build_configuration_request(self.client, action(kind), None, 'owner', f'{number:032x}')
            self.client.request(request)
            self.assertEqual(self.client.configuration['connections']['other'], before['connections']['other'])
        request = g.build_configuration_request(self.client, choices(), slot(uid=1101), 'owner', 'f' * 32)
        self.client.request(request)
        self.assertEqual(self.client.configuration, before)
        self.assertEqual(self.client.unrelated_grants, grants)
        self.assertIsNone(self.client.components['one']['authorization'])

    def test_edit_retains_enablement_and_advanced_lifecycle_health(self):
        self.add('openai_tunnel', 'one')
        row = self.client.configuration['connections']['one']; row['enabled'] = False
        row['instance']['generation'] = 4; row['instance']['lifecycle']['drain_timeout_ms'] = 40000; row['instance']['health']['interval_ms'] = 20000
        value = choices(); value['action'] = 'edit'; value['options']['session_ms'] = 30000
        request = g.build_configuration_request(self.client, value, slot(), 'owner', 'b' * 32)
        changed = request['mutation']['configuration']['connections']['one']
        self.assertFalse(changed['enabled'])
        for key in ('generation', 'lifecycle', 'health'):self.assertEqual(changed['instance'][key], row['instance'][key])
        self.assertEqual(changed['session_ms'], 30000)

    def test_edit_retains_finite_validity_timeout_and_recomputes_frozen_context(self):
        for provider in g.PROVIDERS:
            self.client = NativeModel(); self.add(provider, 'one')
            before = self.client.configuration['connections']['one']
            before['validity'] = {'kind': 'expires_at', 'expires_ms': 9999999999999}
            before['settings']['native']['request_timeout_ms'] = 4000; before['instance']['generation'] = 3
            value = choices(provider); value['action'] = 'edit'
            request = g.build_configuration_request(self.client, value, slot(provider), 'owner', 'b' * 32)
            row = request['mutation']['configuration']['connections']['one']
            self.assertEqual(row['validity'], before['validity']); self.assertEqual(row['settings']['native']['request_timeout_ms'], 4000)
            if provider == 'openai_tunnel':
                from arch_gpt.personal_chatgpt import connection_digest
                expected = connection_digest(row['settings'])
            else:
                self.assertEqual(row['settings']['connection']['generation'], 3)
                expected = cfg.provider_context_digest(row['settings'])
            self.assertEqual(row['settings']['boundary']['context_digest'], expected)

    def test_disabled_edit_cannot_commit_before_impossible_authorization(self):
        self.add('openai_tunnel', 'one'); self.client.configuration['connections']['one']['enabled'] = False
        value = choices(authorize=True); value['action'] = 'edit'; before = len(self.client.requests)
        with self.assertRaisesRegex(g.ConnectionError, 'config_connection_denied'):
            g.build_configuration_request(self.client, value, slot(), 'owner', 'b' * 32)
        self.assertEqual(len(self.client.requests), before)

    def test_native_false_validation_result_is_not_a_reviewable_plan(self):
        with patch.object(self.client, 'validate', return_value={'revision': 7, 'valid': False}):
            with self.assertRaisesRegex(g.ConnectionError, 'invalid_response'):
                g.build_configuration_request(self.client, choices(), slot(), 'owner', 'a' * 32)

    def test_review_preserves_every_long_association_and_shows_refs_only(self):
        value = choices(); value['options']['associations'] = {'id': 'tunnel_' + 'a' * 32,
            **{key: [key + '-' + str(n) + '-' + 'x' * 100 for n in range(128)]
               for key in ('organization_ids', 'workspace_ids', 'tenant_ids')}}
        request = g.build_configuration_request(self.client, value, slot(), 'owner', 'a' * 32)
        lines = g._row_lines('one', request['mutation']['configuration']['connections']['one'], PROFILE)
        review = g._review('Review', lines, ['Explicit native review.'], request)
        rendered = []; g.confirm_review(review, input_fn=lambda _: 'yes', output_fn=rendered.append)
        self.assertLessEqual(len(lines), 64)
        self.assertNotIn(review['approval_token'], '\n'.join(rendered))
        for values in value['options']['associations'].values():
            if isinstance(values, list):
                for association in values:self.assertIn(association, '\n'.join(rendered))

    def test_native_validation_code_passes_through_without_mutation(self):
        self.client.validation_error = 'config_profile_ceiling'
        with self.assertRaisesRegex(cfg.ConfigurationError, 'config_profile_ceiling'):
            g.build_configuration_request(self.client, choices(), slot(), 'owner', 'a' * 32)
        self.assertFalse(self.client.requests); self.assertFalse(self.client.configuration['connections'])

    def test_frozen_constructors_do_not_read_credentials_or_attest_provider(self):
        import arch_gpt.tunnel_associations as associations
        with (patch.object(Path, 'read_bytes', side_effect=AssertionError('credential read')),
              patch.object(associations.TunnelAssociations, '_read', side_effect=AssertionError('provider contacted'))):
            self.add('openai_tunnel', 'one')
        row = self.client.configuration['connections']['one']
        self.assertEqual(row['instance']['exposure'], 'provider_permitted_callers')

    def test_readiness_never_promotes_grant_service_start_or_saved_projection_to_connectivity(self):
        self.add('openai_tunnel', 'one')
        snapshot = self.client.inspect(); row = snapshot['configuration']['desired']['connections']['one']; status = snapshot['configuration']['components']['one']
        status['authorization'] = {'admission': 'recorded'}; status['applied_revision'] = status['desired_revision']
        self.assertFalse(g.readiness(snapshot)['connections'][0]['runtime_adopted'])
        status['runtime_digest'] = cfg.native_digest(cfg.runtime_projection(row))
        observed = g.readiness(snapshot)['connections'][0]
        self.assertTrue(observed['runtime_adopted']); self.assertEqual(observed['provider_connectivity'], 'not_observed')
        status['error'] = 'runtime_boundary_failed'
        self.assertFalse(g.readiness(snapshot)['connections'][0]['runtime_adopted'])


class TimeoutTests(unittest.TestCase):
    """Real approval, staging, publication and replay with modelled external owners."""
    def setUp(self):
        from types import SimpleNamespace
        from test_install import FixtureSystem
        from test_guided_update_reader_contract import ReaderContractTests
        self.tmp = secure_temporary_directory()
        self.addCleanup(self.tmp.cleanup)
        self.system = FixtureSystem(Path(self.tmp.name))
        self.system.lease = nullcontext
        self.client = NativeModel()
        self.client.timeout = 0
        ConstructionTests.add(self, 'cloudflare_tunnel', 'one')
        ConstructionTests.add(self, 'openai_tunnel', 'other', 1)
        self.client.requests.clear()
        self.initial = deepcopy(self.client.configuration)
        self.original_other = deepcopy(self.client.components['other'])
        self.desired_revision = self.client.revision
        self.client.inspect = self.inspect
        self.client.request = self.native
        self.receipts = {}
        self.lose = None
        self.adopt = True
        self.slot = slot('cloudflare_tunnel')
        self.system.authority_query = lambda *args: self.inspect()
        self.state = dict(setup={'phase':'complete'}, service_publication=dict(release_sha256='a'*64,
            activation_digest='b'*64, primary='one'), resources=[])
        self.locator = dict(accounts={'operator':{'uid':1000}}, native_group={'gid':1700},
            layout={'authority_parent':'/var/lib/climax/authority-owner', 'desired_view':'/var/lib/climax/authority-owner/desired.json',
                    'host_root':'/var/lib/climax/host', 'launch_policy':'/etc/climax/connection-launch-policy.json'})
        self.path = self.system.path(self.slot['configuration_ref'])
        self.path.parent.mkdir(parents=True,mode=0o750)
        self.path.parent.chmod(0o750)
        self.before = i.canonical(cfg.runtime_projection(self.initial['connections']['one']))
        self.path.write_bytes(self.before)
        self.path.chmod(0o640)
        self.state['resources'].append(dict(kind='connection_projection',path=self.slot['configuration_ref'],sha256=i.digest(self.before)))
        self.view = self.system.path(self.locator['layout']['desired_view'])
        self.view.parent.mkdir(parents=True, mode=0o700)
        self.view.write_bytes(cfg.native_canonical(self.initial))
        self.view.chmod(0o600)
        record = dict(release='a'*64, activation_digest='b'*64, activation_epoch=16)
        manifest = ReaderContractTests().manifest()
        manifest['guided_update_contract'] = i.guided_update_reader_contract(manifest)
        requirements = dict(schema='climax.recovery-requirements/1',domains={'broker':dict(
            store_format='climax.broker-store/2',history=[],enabled_writes=[],recovery=[])})
        guard = SimpleNamespace(installation=record, manifest=manifest, activation={'requirements':requirements},
                                reconciliation_continuity=lambda:None)
        self.system.current_status = lambda *a:dict(current_bound=True,activation_digest='b'*64,epoch=16,deployment=dict(stage='execution'))
        self.system.candidate_service_plan = lambda release,manifest,desired,**kw: (
            {'launch_policy':{}}, {'one':cfg.runtime_projection(desired['connections']['one'])})
        policy = SimpleNamespace(value={},close=lambda:None,verify_reconciliation=lambda rows:None)
        for p in (
            patch.object(s, 'load_state', side_effect=lambda system:deepcopy(self.state)),
            patch.object(s, 'setup_state_observation', side_effect=lambda system:nullcontext(deepcopy(self.state))),
            patch.object(s, 'checkpoint', side_effect=lambda state,system:setattr(self, 'state', deepcopy(state))),
            patch.object(s, 'owner_call', side_effect=self.owner),
            patch.object(i, 'privileged_observation_scope', side_effect=lambda system:nullcontext((self.locator,record,Path('/release'),manifest))),
            patch.object(i, 'installed_inputs_scope', side_effect=lambda system:nullcontext((self.locator,record,Path('/release'),manifest))),
            patch('host.activation_api', return_value=SimpleNamespace(current_deployment=lambda *a,**kw:nullcontext(guard))),
            patch.object(i, 'cohort_slots', return_value={'one':self.slot}),
            patch.object(i, 'prepare_verifiers', return_value=(None,False,None)),
            patch.object(i, 'service_plan_input', side_effect=lambda *a,**kw:a[3]),
            patch('arch_gpt.connection_launch_policy.LaunchPolicy', return_value=policy),
            patch.object(g, '_timeout_dependencies', return_value=('d'*64,'e'*64)),
            patch('guided_access.adoption_preflight'),
            patch.object(i, 'validate_final_connection_projections', side_effect=lambda system,release,manifest,desired,files:
                i.verify_connection_projection(files[0],system,final=True)),
            patch.object(i, 'switch_release', side_effect=AssertionError('unexpected activation')),
            patch.object(s, 'apply_reconfiguration', side_effect=AssertionError('unexpected publication fallback'))):
            p.start()
            self.addCleanup(p.stop)

    def inspect(self):
        current = NativeModel.inspect(self.client)
        current['configuration']['desired_revision'] = self.desired_revision
        return current

    def native(self, body):
        if body['command'] == 'inspect' and body['view'] == 'current_principal':
            principal = dict(subject={'principal_id':'owner'})
            return dict(revision=self.client.revision, principal=principal, membership=principal)
        request_id = body['request_id']
        if body['command'] == 'management_receipt':
            return dict(revision=self.client.revision, result=deepcopy(self.receipts.get(request_id)))
        self.assertNotIn(request_id, self.receipts)
        self.assertEqual(body['expected_revision'], self.client.revision)
        op = body['mutation']['operation']
        if op == 'configure':
            NativeModel.request(self.client, body)
            self.desired_revision = self.client.revision
        else:
            self.assertEqual(op, 'configuration_applied')
            self.assertEqual(body['mutation']['desired_revision'], self.desired_revision)
            self.assertEqual(self.view.read_bytes(), cfg.native_canonical(self.client.configuration))
            self.assertEqual(self.path.read_bytes(), cfg.native_canonical(cfg.runtime_projection(self.client.configuration['connections']['one'])))
            self.client.requests.append(deepcopy(body))
            self.client.revision += 1
            self.client.components['one'].update(applied_revision=self.desired_revision,
                runtime_digest=i.digest(self.path.read_bytes()) if self.adopt else '0'*64)
        digest = cfg.native_digest(dict(schema='climax.management-request/1', kind='mutation', body=body['mutation']))
        receipt = dict(schema='climax.management-result/1', actor='owner', request_id=request_id,
                       expected_revision=body['expected_revision'], committed_revision=self.client.revision,
                       change_digest=digest, object_ids=['configuration' if op == 'configure' else 'one'])
        self.receipts[request_id] = deepcopy(receipt)
        if op == self.lose:
            self.lose = None
            raise OSError('receipt_lost')
        return receipt

    def owner(self, system, state, step, body):
        if step == 'connections-plan':
            return g._timeout_request(self.client, self.inspect(), body['choices'], body['request_id'])
        if step == 'connections-commit':
            return g._timeout_owner(self.client, body, self.view)
        self.assertEqual(step, 'connections-readiness')
        return g.readiness(self.inspect())

    def plan(self):
        result = g.prepare_change(dict(action('timeout'),request_timeout_ms=10000), self.system)
        self.assertEqual(result['status'], 'review_required', result)
        self.assertFalse(self.client.requests)
        self.assertEqual(self.path.read_bytes(), self.before)
        self.assertEqual(self.view.read_bytes(), cfg.native_canonical(self.initial))
        return result['review']['approval_token']

    def completed(self, result):
        self.assertEqual(result['status'], 'complete', result)
        self.assertEqual([r['mutation']['operation'] for r in self.client.requests], ['configure', 'configuration_applied'])
        self.assertEqual(self.original_other, self.client.components['other'])
        self.assertEqual(self.initial, g._timeout_configuration(self.client.configuration,'one',5000))
        self.assertFalse(self.system.calls)

    def test_preview_and_no_change_never_open_writer_or_recover(self):
        before = deepcopy(self.state)
        with (patch.object(s, 'load_state', side_effect=AssertionError('recovering open')),
              patch.object(s, 'owner_call', side_effect=AssertionError('operator effect')),
              patch.object(self.system, 'lease', side_effect=AssertionError('writer')),
              patch.object(i, 'System', return_value=self.system),
              patch('sys.stdout', new_callable=StringIO) as output):
            self.assertEqual(g.main(['timeout','--connection','one','--request-timeout-ms','10000','--plan','--json']),0)
            self.assertEqual(json.loads(output.getvalue())['status'], 'planned')
            self.assertTrue(g.prepare_change(dict(action('timeout'),request_timeout_ms=5000),self.system)['unchanged'])
        self.assertEqual(self.state, before)
        self.assertFalse(self.client.requests)

    def test_pending_original_wins_over_apparent_no_op_or_changed_approval(self):
        self.plan()
        operation = self.state['guided_configuration']
        with patch.object(self.system, 'lease', side_effect=AssertionError('writer')):
            result = g.prepare_change(dict(action('timeout'),request_timeout_ms=5000),self.system)
        self.assertEqual(result['original'], operation['identity'])
        self.assertEqual(result['error'], 'connection_resume_required')
        operation['plans']['configuration']['plan']['original'] = 'e'*32
        with self.assertRaisesRegex(g.ConnectionError,'connection_approval_changed'):
            g._configuration_state(self.state)
        self.assertFalse(self.client.requests)

    def test_timeout_publication_preserves_base_and_other_instance(self):
        from installer_state_adapter import latest_connection_files
        self.completed(g.apply_review(self.plan(), self.system))
        saved = dict(phase='complete',activation_digest='b'*64,request={'current':'a'*64},
                     files=[dict(kind='connection_projection',path=self.slot['configuration_ref'],
                                 after_hex=self.before.hex(),after_sha256=i.digest(self.before))])
        old = deepcopy(saved)
        rows = latest_connection_files(self.state,saved,self.client.configuration,self.view.read_bytes())
        self.assertEqual(rows[0]['after_hex'], self.path.read_bytes().hex())
        self.assertEqual(saved, old)
        with self.assertRaisesRegex(ValueError, 'connection_publication_changed'):
            latest_connection_files(self.state,saved,self.initial,cfg.native_canonical(self.initial))

    def test_lost_timeout_receipt_allows_fresh_listener_only_between_attempts(self):
        def resources(inode, uid=101):
            return g._timeout_resource_digests({'slot':'a'*64},
                {'/authority.sock':['1',str(inode),uid,102,0o140600]})
        before, after = resources(1), resources(2)
        self.assertEqual(before[0], after[0])
        self.assertNotEqual(before[1], after[1])
        self.assertNotEqual(before[0], resources(2, 103)[0])
        with patch.object(g,'_timeout_dependencies',return_value=before):
            self.lose = 'configuration_applied'
            self.assertNotEqual(g.apply_review(self.plan(),self.system)['status'], 'complete')
        with patch.object(g,'_timeout_dependencies',return_value=resources(2, 103)):
            self.assertEqual(g.resume_change(self.system)['error'], 'connection_immutable_changed')
        with patch.object(g,'_timeout_dependencies',side_effect=[after,before]):
            self.assertEqual(g.resume_change(self.system)['error'], 'connection_immutable_changed')
        with patch.object(g,'_timeout_dependencies',return_value=after):
            self.completed(g.resume_change(self.system))

    def test_sqlite_checkpoint_versions_only_the_changed_resource_and_root(self):
        import installer_state_adapter as adapter
        import installer_storage as engine
        from installer_storage_migration import selector_bytes
        state = dict(self.state,schema='climax.install-transaction/1',journal_revision=101,
                     cohort_switch=dict(transaction='update-original',phase='complete',files=[]))
        raw = i.canonical(state)
        identity = dict(migration_id='1'*32,legacy_sha256=i.digest(raw))
        with engine.Store.create(self.system.root/'state.sqlite3',lambda:None,owner_uid=os.getuid()) as store:
            with store.write(0) as writer:
                writer.bind_database_identity(**identity)
                adapter.import_legacy(writer,state,identity,raw)
            self.state = adapter.selected_state(store,selector_bytes(identity,1),writable=True)
            def save(state,system):
                adapter.checkpoint_selected(state)
                self.state = adapter.selected_state(store,selector_bytes(identity,1),writable=True)
            with patch.object(s,'checkpoint',side_effect=save):
                self.completed(g.apply_review(self.plan(),self.system))
            self.assertEqual(store.root_at(1)['refs'],store.root()['refs'])
            self.assertEqual(store.resource_at('connection_projection',self.slot['configuration_ref'],1)['sha256'],i.digest(self.before))
            latest = adapter.current_state(store)
            self.assertEqual(adapter.resource_get(latest,'connection_projection',self.slot['configuration_ref'])['sha256'],
                             i.digest(self.path.read_bytes()))
            self.assertEqual(latest['connection_publication']['receipt'],self.receipts[self.client.requests[0]['request_id']])
            self.assertEqual(latest['guided_configuration']['phase'],'complete')
            self.assertNotIn('connection_publication',store.root_at(1)['metadata']['value'])

    def test_final_pending_checkpoint_admits_only_the_matching_original(self):
        self.completed(g.apply_review(self.plan(),self.system))
        self.state['setup'].update(intent_sha256='7'*64,approvals={'installation':'7'*64})
        self.state['cohort_switch'] = dict(phase='complete',operation='configuration')
        with patch.object(s,'_validate_setup_state'):  # Setup itself is outside the model.
            s._admit_replay(self.system,self.state,'guided_configuration',None)
            for field in ('original','approval','receipt','activation_digest','release'):
                other = deepcopy(self.state)
                other['connection_publication'][field] = None
                with self.subTest(field=field), self.assertRaisesRegex(ValueError,'completion_original_lifecycle_required'):
                    s._admit_replay(self.system,other,'guided_configuration',None)

    def test_reader_rejects_before_cas_and_never_switches(self):
        token = self.plan()
        with patch.object(self.system,'validate_connection_projection',side_effect=ValueError('connection_projection_consumer_rejected')):
            blocked = g.apply_review(token,self.system)
        self.assertEqual(blocked['error'], 'connection_projection_consumer_rejected')
        self.assertFalse(self.client.requests)
        self.completed(g.resume_change(self.system))

    def test_abandonment_requires_proven_absence_and_preserves_previous_bytes(self):
        token = self.plan()
        with patch.object(self.system,'validate_connection_projection',side_effect=ValueError('connection_projection_consumer_rejected')):
            self.assertEqual(g.apply_review(token,self.system)['status'], 'blocked')
        self.assertEqual(g.cancel_unapproved_change(self.system)['status'], 'canceled')
        self.assertEqual(self.path.read_bytes(),self.before)
        self.assertFalse(list(self.system.root.rglob('*.pending')))
        self.assertFalse(self.client.requests)
        self.lose = 'configure'
        self.assertEqual(g.apply_review(self.plan(),self.system)['error'], 'receipt_lost')
        with self.assertRaisesRegex(g.ConnectionError,'connection_original_resume_required'):
            g.cancel_unapproved_change(self.system)
        self.completed(g.resume_change(self.system))

    def test_identity_change_before_approval_rejects_same_bytes(self):
        token = self.plan()
        raw = self.view.read_bytes()
        self.view.unlink()
        self.view.write_bytes(raw)
        self.view.chmod(0o600)
        self.assertEqual(g.apply_review(token,self.system)['error'], 'connection_publication_changed')
        self.assertFalse(self.client.requests)

    def test_lost_desired_view_reply_reconciles_the_visible_pair(self):
        publish = cfg.publish_desired_view
        def cut(*args,**kwargs):
            publish(*args,**kwargs)
            raise OSError('desired_cut')
        with patch.object(cfg,'publish_desired_view',side_effect=cut):
            blocked = g.apply_review(self.plan(),self.system)
        self.assertEqual(blocked['error'], 'desired_cut')
        self.assertTrue(blocked['committed'])
        inode = self.view.stat().st_ino
        self.completed(g.resume_change(self.system))
        self.assertEqual(inode, self.view.stat().st_ino)

    def test_stale_uncommitted_apply_preserves_original_and_checkpoints_before_cas(self):
        with patch('guided_access.adoption_preflight', side_effect=OSError('cut_before_apply')):
            blocked = g.apply_review(self.plan(), self.system)
        self.assertEqual(blocked['error'], 'cut_before_apply')
        saved = deepcopy(self.state['guided_configuration']['plans']['apply'])
        self.client.revision += 1
        revised = dict(saved, expected_revision=self.client.revision)
        def before_dispatch(client, body):
            self.assertEqual(self.state['guided_configuration']['plans']['apply'], revised)
            self.assertEqual(body, revised)
        with patch('guided_access.adoption_preflight', side_effect=before_dispatch) as preflight:
            self.completed(g.resume_change(self.system))
        preflight.assert_called_once()
        self.assertEqual(self.client.requests[-1], revised)

    def test_changed_desired_revision_refuses_stale_uncommitted_apply(self):
        with patch('guided_access.adoption_preflight', side_effect=OSError('cut_before_apply')):
            g.apply_review(self.plan(), self.system)
        saved = deepcopy(self.state['guided_configuration']['plans']['apply'])
        self.client.revision += 1
        self.desired_revision = self.client.revision
        blocked = g.resume_change(self.system)
        self.assertNotEqual(blocked['status'], 'complete')
        self.assertEqual(self.state['guided_configuration']['plans']['apply'], saved)
        self.assertEqual(len(self.client.requests), 1)

    def test_lost_apply_response_requires_native_ack_and_never_repeats(self):
        self.lose = 'configuration_applied'
        blocked = g.apply_review(self.plan(),self.system)
        self.assertTrue(blocked['published'] and blocked['committed'])
        self.assertEqual(blocked['error'], 'receipt_lost')
        self.client.revision += 1
        self.completed(g.resume_change(self.system))

    def test_lost_cas_reply_uses_same_actor_digest_and_original_request(self):
        self.lose = 'configure'
        blocked = g.apply_review(self.plan(),self.system)
        self.assertEqual(blocked['error'], 'receipt_lost')
        self.assertEqual(blocked['original'],self.client.requests[0]['request_id'])
        self.assertIsNone(blocked['committed'])
        receipt = self.receipts[blocked['original']]
        receipt['actor'] = 'other'
        self.assertEqual(g.resume_change(self.system)['error'], 'management_receipt_mismatch')
        receipt['actor'] = 'owner'
        self.completed(g.resume_change(self.system))

    def test_interrupted_projection_finishes_exact_suffix(self):
        publish = i.publish_connection_projection
        def cut(*args,**kwargs):
            publish(*args,**kwargs)
            raise OSError('projection_cut')
        with patch.object(i,'publish_connection_projection',side_effect=cut):
            blocked = g.apply_review(self.plan(),self.system)
        self.assertTrue(blocked['committed'], blocked)
        self.assertNotEqual(self.path.read_bytes(), self.before)
        self.assertEqual(self.view.read_bytes(), cfg.native_canonical(self.initial))
        self.completed(g.resume_change(self.system))

    def test_superseded_desired_never_reverts_new_authority(self):
        self.lose = 'configure'
        blocked = g.apply_review(self.plan(),self.system)
        self.client.revision += 1
        self.desired_revision = self.client.revision
        result = g.resume_change(self.system)
        self.assertEqual(result['error'], 'native_configuration_changed')
        self.assertTrue(result['committed'])
        self.assertEqual(self.state['guided_configuration']['completed']['configuration'], self.receipts[blocked['original']])
        self.assertEqual(len(self.client.requests), 1)
        self.assertIn(blocked['original'], self.receipts)
        self.assertEqual(self.path.read_bytes(), self.before)

    def retire(self):
        self.client.revision += 1
        self.client.components['one'].update(error=g.RETIRED,applied_revision=None,
            runtime_digest=None,authorization=None)

    def test_retirement_before_apply_closes_publication_without_inventing_adoption(self):
        self.lose = 'configure'
        blocked = g.apply_review(self.plan(), self.system)
        self.retire()
        result = g.resume_change(self.system)
        self.assertEqual(result['error'],g.RETIRED,result)
        self.assertEqual(result['original'],blocked['original'])
        self.assertTrue(result['committed'] and result['published'])
        self.assertEqual(result,g.resume_change(self.system))
        change = self.state['guided_configuration']
        self.assertEqual(change['phase'],'complete')
        self.assertIsNone(change['completed']['retirement']['receipt'])
        self.assertNotIn('adoption',change['completed'])
        self.assertEqual(len(self.client.requests),1)
        self.assertEqual(self.original_other,self.client.components['other'])
        with self.assertRaisesRegex(g.ConnectionError,g.RETIRED):
            g.prepare_change(dict(action('timeout'),request_timeout_ms=5000),self.system)
        change['completed']['retirement']['generation'] += 1
        with self.assertRaisesRegex(g.ConnectionError,'connection_journal'):
            g._configuration_state(self.state)

    def test_retirement_after_lost_apply_preserves_both_original_receipts(self):
        self.lose = 'configuration_applied'
        blocked = g.apply_review(self.plan(), self.system)
        self.retire()
        self.assertEqual(g.resume_change(self.system)['error'],g.RETIRED)
        change = self.state['guided_configuration']
        config,apply = self.client.requests
        self.assertEqual(config['request_id'],blocked['original'])
        self.assertEqual(change['completed']['configuration'],self.receipts[config['request_id']])
        self.assertEqual(change['completed']['retirement']['receipt'],self.receipts[apply['request_id']])
        self.assertEqual(g.resume_change(self.system)['status'],'blocked')
        self.assertEqual(len(self.client.requests),2)
        self.assertNotIn('adoption',change['completed'])
        self.assertEqual(g._render_result(g._retired_timeout(change),output=lambda text:None),2)

    def test_wrong_ack_digest_degrades_and_observes_without_resending(self):
        self.adopt = False
        blocked = g.apply_review(self.plan(),self.system)
        self.assertEqual(blocked['readiness'], 'degraded', blocked)
        self.assertTrue(blocked['committed'] and blocked['published'])
        self.assertEqual(blocked['error'], 'runtime_adoption_pending')
        self.client.components['one']['runtime_digest'] = i.digest(self.path.read_bytes())
        self.completed(g.resume_change(self.system))


class ModelSystem:
    def __init__(self, root):self.root = Path(root); self.locked = False
    def path(self, path):return self.root / str(path).lstrip('/')
    def current_status(self, *args):return {'activation_digest': 'b' * 64}
    @contextmanager
    def lease(self):
        if self.locked:raise AssertionError('Nested installer lease')
        self.locked = True
        try:yield
        finally:self.locked = False


class ControllerTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(); self.addCleanup(self.tmp.cleanup)
        self.system = ModelSystem(self.tmp.name); self.client = NativeModel()
        self.plan = {'layout': {'authority_parent': '/var/lib/climax/authority-owner', 'desired_view': '/var/lib/climax/authority-owner/desired.json'},
                     'accounts': {'operator': {'uid': 1000}}, 'native_group': {'gid': 1700}}
        self.state = {'setup': {'phase': 'complete'}, 'cohort_switch': {'phase': 'complete'}, 'untouched': {'native_authority': 'external'}}
        self.events = []; self.slot_requests = []; self.publish_fail = False; self.verifiers = {}
        self.system.setup_observation=lambda release,manifest,locator,step:g.observe_connections(locator)
        accounts = self.system.path(i.CONFIG / 'accounts.json'); accounts.parent.mkdir(parents=True); accounts.write_bytes(b'{"fixture":"accounts"}')
        self.patches = [
            patch.object(s, 'load_state', side_effect=lambda system: deepcopy(self.state)),
            # Explicit in-memory status model; real pure journal/custody and
            # fork/UID boundaries are covered by test_readonly_scope.
            patch.object(s, 'setup_state_observation', side_effect=self.observation),
            patch.object(i, 'privileged_observation_scope', side_effect=lambda system:
                nullcontext((self.plan, {'release':'a'*64}, Path('/package'), {}))),
            patch.object(s, 'checkpoint', side_effect=self.checkpoint),
            patch.object(s, 'owner_call', side_effect=self.owner),
            patch.object(s, 'observe_readiness', return_value={'management_available': True, 'execution_ready': False}),
            patch.object(i, 'installed_inputs', return_value=(self.plan, {'release': 'a' * 64}, Path('/package'), {})),
            patch('facade.installed', return_value=(self.plan, {'release': 'a' * 64}, Path('/package'), {})),
            patch.object(i, 'file_bytes', side_effect=lambda path, system, **kw: path.read_bytes()),
            patch.object(i, 'setup_connection', side_effect=self.setup_slot),
            patch.object(s, 'reconfiguration_plan', side_effect=self.publication_plan, create=True),
            patch.object(s, 'apply_reconfiguration', side_effect=self.publish, create=True),
            patch.object(cfg, 'ControlClient', return_value=self.client),
            patch.object(cfg, 'installed_connection_slot', side_effect=self.read_slot),
            patch.object(cfg, 'publish_desired_view', side_effect=lambda *a: {'published': True}),
            patch.object(cfg, '_tailscale_verifier_source', side_effect=lambda: ({'schema': 'climax.tailscale-verifiers/1', 'instances': deepcopy(self.verifiers)}, None)),
            patch.object(cfg, 'plan_tailscale_verifier', side_effect=self.verifier_plan),
            patch('arch_gpt.native_bootstrap.read', return_value={'owner': {'object_ids': ['owner']}}),
        ]
        for p in self.patches:p.start(); self.addCleanup(p.stop)

    def checkpoint(self, state, system):
        self.assertTrue(system.locked); self.state = deepcopy(state)

    @contextmanager
    def observation(self, system):
        self.assertFalse(system.locked)
        with patch.object(system, 'observing', True, create=True):
            yield deepcopy(self.state)

    def owner(self, system, state, step, body):
        if getattr(system, 'observing', False):
            self.assertEqual(step, 'connections-inspect')
            self.assertFalse(system.locked)
        else:
            self.assertTrue(system.locked)
        if step.endswith('-commit'):
            phase = 'authorization' if 'authorize' in step else 'configuration'
            change = self.state['guided_configuration']
            self.assertIn(phase, change['approvals'])
            self.assertEqual(change['plans'][phase]['request'], body['request'])
            self.events.append(step)
        return g.owner_step(step, body, self.plan)

    def setup_slot(self, **request):
        self.assertTrue(request.pop('system').locked)
        change = self.state['guided_configuration']
        self.assertIn('resources', change['approvals']); self.assertEqual(change['plans']['resources']['request'], request)
        self.events.append('slot'); self.slot_requests.append(deepcopy(request))
        value = slot(request['provider'], request['connection'], 1100 + len(self.slot_requests), request['application'], request['admission'], request['project_id'])
        path = self.system.path(i.CONFIG / 'connections' / (request['connection'] + '.json')); path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(value))
        return {'slot': str(path)}

    def read_slot(self, path, **kw):
        value = json.loads(self.system.path(path).read_text())
        return cfg.validate_installed_connection_slot(value, kw['connection'], kw['provider'], kw['target'], operator_uid=1000)

    def verifier_plan(self, client, **kw):
        self.events.append('verifier-plan')
        return {'review': str(kw['output']), 'review_sha256': 'c' * 64, 'selection': deepcopy(kw['selection'])}

    def publication_plan(self, system, **kw):
        self.assertTrue(system.locked)
        value = {'revision': self.client.revision, 'desired_sha256': cfg.native_digest(self.client.configuration),
                 'verifier': None if not kw else {key: str(value) for key, value in kw.items()}}
        return {'plan': value, 'review': g._review('Review same-release publication', ['Publish exact current native configuration.'],
            ['Drain safely; stop only selected owned services and commit the existing cohort.'], value)}

    def publish(self, plan, approval, system):
        self.assertTrue(system.locked); self.assertEqual(plan['revision'], self.client.revision)
        self.assertEqual(approval, i.digest(i.canonical(plan)))
        self.events.append('publish-trust' if plan['verifier'] else 'publish')
        self.state['cohort_switch'] = {'phase': 'complete', 'preserved_effect_checkpoint': len(self.events)}
        if self.publish_fail:self.publish_fail = False; raise OSError('publication_interrupted')
        return {'configuration_published': True}

    def finish(self, result):
        reviews = []
        while result['status'] == 'review_required':
            reviews.append(deepcopy(result))
            result = g.apply_review(result['review']['approval_token'], self.system)
        self.assertEqual(result['status'], 'complete', result)
        return result, reviews

    def test_first_provider_from_management_only_uses_reviewed_resource_and_publication(self):
        result = g.prepare_change(choices(authorize=True), self.system)
        self.assertFalse(self.events); self.assertEqual(result['phase'], 'resources')
        finished, reviews = self.finish(result)
        self.assertEqual([r['phase'] for r in reviews], ['resources', 'configuration', 'authorization', 'publication'])
        self.assertEqual(self.events, ['slot', 'connections-commit', 'connections-authorize-commit', 'publish'])
        self.assertIn('cohort_switch', self.state); self.assertEqual(self.state['untouched'], {'native_authority': 'external'})
        self.assertEqual(finished['observed']['connections'][0]['provider_connectivity'], 'not_observed')
        self.assertFalse(finished['observed']['connections'][0]['runtime_adopted'])

    def test_decline_wrong_or_empty_review_does_not_create_resources(self):
        pending = g.prepare_change(choices(), self.system)
        for token in ('', 'yes', 'wrong', pending['review']['approval_token'][:-1] + 'x'):
            with self.subTest(token=token), self.assertRaises(g.ConnectionError):g.apply_review(token, self.system)
        self.assertFalse(self.events); self.assertFalse(self.state['guided_configuration']['approvals'])
        with self.assertRaises(SetupCancelled):
            g.confirm_review(pending['review'], input_fn=lambda _: '', output_fn=lambda _: None)

    def test_secure_credential_authorization_pauses_then_accepts_only_scoped_refs(self):
        value = choices(); references = value['credentials']['references']; value['credentials'] = {'mode': 'authorize'}
        pending = g.prepare_change(value, self.system)
        pending = g.apply_review(pending['review']['approval_token'], self.system)
        self.assertEqual(pending['required_input']['kind'], 'credential_authorization')
        self.assertEqual(self.events, ['slot']); self.assertFalse(self.client.requests)
        with self.assertRaises(g.ConnectionError):g.supply_credentials({'metadata': '/etc/shadow', 'tunnel': '/secret'}, self.system)
        self.finish(g.supply_credentials(references, self.system))
        self.assertEqual(len(self.slot_requests), 1)

    def test_unbundled_provider_refuses_before_saving_choices(self):
        manifest={'tunnel_clients': []}
        with patch.object(i,'installed_inputs',return_value=(self.plan,{},Path('/package'),manifest)):
            with self.assertRaisesRegex(g.ConnectionError,'provider_client_missing'):
                g.prepare_change(choices(),self.system)
        self.assertIsNone(self.state.get('guided_configuration'))

    def test_missing_provider_profile_stays_pending_and_never_invents_identity(self):
        value = choices('cloudflare_tunnel'); value['auth_profile'] = None
        pending = g.prepare_change(value, self.system)
        self.assertEqual(pending['required_input']['kind'], 'native_provider_profile'); self.assertFalse(self.events)
        self.client.providers['auth-one'] = auth('cloudflare_tunnel', 'one')
        pending = g.supply_provider_profile('auth-one', self.system)
        self.assertEqual(pending['status'], 'review_required')
        self.finish(pending)
        self.assertEqual(self.slot_requests[0]['application'], 'app-one')

    def test_native_denial_is_fixed_safe_code_and_no_configure_attempt(self):
        self.client.validation_error = 'config_profile_ceiling'
        result = g.prepare_change(choices(), self.system)
        result = g.apply_review(result['review']['approval_token'], self.system)
        self.assertEqual(result['error'], 'config_profile_ceiling'); self.assertFalse(self.client.requests)
        self.assertEqual(self.state['guided_configuration']['last_error'], 'config_profile_ceiling')

    def test_unknown_configure_reply_replays_exact_durable_id_body_and_no_new_slot(self):
        result = g.prepare_change(choices(), self.system)
        result = g.apply_review(result['review']['approval_token'], self.system)
        self.client.lose_after_commit = True
        result = g.apply_review(result['review']['approval_token'], self.system)
        self.assertEqual(result['error'], 'outcome_unknown')
        original = deepcopy(self.client.requests[-1])
        with self.assertRaises(g.ConnectionError):g.replan_change(self.system)
        self.finish(g.resume_change(self.system))
        self.assertEqual(self.client.requests, [original, original]); self.assertEqual(len(self.slot_requests), 1)

    def test_native_conflict_requires_explicit_new_review_and_preserves_external_change(self):
        pending = g.prepare_change(choices(), self.system)
        pending = g.apply_review(pending['review']['approval_token'], self.system)
        original = deepcopy(self.state['guided_configuration']['plans']['configuration']['request'])
        self.client.revision += 1; self.client.configuration['diagnostics']['max_events'] = 222
        result = g.apply_review(pending['review']['approval_token'], self.system)
        self.assertEqual(result['error'], 'revision_conflict')
        pending = g.replan_change(self.system)
        self.assertEqual(pending['phase'], 'configuration')
        revised = self.state['guided_configuration']['plans']['configuration']['request']
        self.assertNotEqual(revised['request_id'], original['request_id'])
        self.assertEqual(revised['mutation']['configuration']['diagnostics']['max_events'], 222)
        self.finish(pending)

    def test_completed_status_and_resume_do_not_resubmit_any_effect(self):
        self.finish(g.prepare_change(choices(), self.system)); before = deepcopy(self.events)
        for _ in range(3):g.connection_status(self.system); g.resume_change(self.system)
        self.assertEqual(self.events, before)

    def test_retired_slot_refuses_before_recording_choices_and_fresh_slot_works(self):
        self.finish(g.prepare_change(choices(name='openai-1'), self.system))
        self.finish(g.prepare_change(action('remove','openai-1'),self.system))
        self.client.generations[self.slot_requests[0]['application']]=2
        before = deepcopy((self.state,self.slot_requests,self.client.requests))
        with self.assertRaisesRegex(g.ConnectionError,g.RETIRED):
            g.prepare_change(choices(name='openai-1'),self.system)
        self.assertEqual(before,(self.state,self.slot_requests,self.client.requests))
        new = g._suggest_name(self.client.inspect()['configuration'],'openai')
        self.assertEqual(new,'openai-2')
        self.finish(g.prepare_change(choices(name=new,authorize=True),self.system))
        self.assertNotEqual(self.slot_requests[0]['application'],self.slot_requests[1]['application'])
        self.assertNotIn('openai-1',self.client.configuration['connections'])

    def test_repeated_instance_remove_readd_reuses_protected_slot_and_retains_files(self):
        self.finish(g.prepare_change(choices(), self.system)); first = deepcopy(self.slot_requests)
        self.finish(g.prepare_change(choices(name='other'), self.system))
        other = deepcopy(self.client.configuration['connections']['other'])
        marker = self.system.path('/var/lib/climax/connections/one/credentials/retained'); marker.parent.mkdir(parents=True); marker.write_text('fixture-credential-not-read')
        for kind in ('disable', 'enable', 'remove'):
            self.finish(g.prepare_change(action(kind), self.system)); self.assertEqual(self.client.configuration['connections']['other'], other)
        self.client.generations[first[0]['application']] = first[0]['application_generation']
        self.finish(g.prepare_change(choices(authorize=True), self.system))
        self.assertEqual(len(self.slot_requests), 2); self.assertEqual(self.slot_requests[0], first[0])
        self.assertTrue(marker.exists()); self.assertIsNotNone(self.client.components['one']['authorization'])

    def test_tailscale_has_separate_trust_review_before_configure(self):
        self.client.providers['auth-one'] = auth('tailscale', 'one')
        result, reviews = self.finish(g.prepare_change(choices('tailscale', authorize=True), self.system))
        self.assertEqual([r['phase'] for r in reviews], ['resources', 'verifier', 'configuration', 'authorization', 'publication'])
        self.assertLess(self.events.index('publish-trust'), self.events.index('connections-commit'))
        self.assertIn('does not enroll', ' '.join(reviews[1]['review']['consequences']))
        self.assertEqual(result['observed']['connections'][0]['provider_connectivity'], 'not_observed')

    def test_trust_only_never_registers_native_profile_or_connection_or_authorizes(self):
        result, reviews = self.finish(g.prepare_change(trust(), self.system))
        self.assertTrue(result['trust_only']); self.assertFalse(self.client.requests)
        self.assertFalse(self.client.configuration['connections']); self.assertFalse(self.client.providers)
        self.assertEqual([r['phase'] for r in reviews], ['resources', 'verifier'])

    def test_publication_interruption_retains_cohort_checkpoint_and_exact_review(self):
        pending = g.prepare_change(choices(), self.system)
        while pending.get('phase') != 'publication':pending = g.apply_review(pending['review']['approval_token'], self.system)
        saved = deepcopy(self.state['guided_configuration']['plans']['publication'])
        self.publish_fail = True
        result = g.apply_review(pending['review']['approval_token'], self.system)
        self.assertEqual(result['error'], 'publication_interrupted'); self.assertIn('cohort_switch', self.state)
        self.finish(g.resume_change(self.system))
        self.assertEqual(self.state['guided_configuration']['plans']['publication'], saved)
        self.assertEqual(len(self.slot_requests), 1); self.assertEqual(len(self.client.receipts), 1)

    def test_new_change_cannot_replace_pending_unknown_or_unapproved_original(self):
        g.prepare_change(choices(), self.system)
        with self.assertRaisesRegex(g.ConnectionError, 'connection_resume_required'):
            g.prepare_change(choices(name='different'), self.system)

    def test_cancel_before_any_approval_allows_real_trust_route_but_after_slot_is_refused(self):
        proposed = choices('tailscale'); proposed['auth_profile'] = None
        result = g.prepare_change(proposed, self.system); self.assertEqual(result['status'], 'input_required')
        self.assertEqual(g.cancel_unapproved_change(self.system)['status'], 'canceled'); self.assertFalse(self.events)
        pending = g.prepare_change(trust(), self.system)
        pending = g.apply_review(pending['review']['approval_token'], self.system)
        with self.assertRaisesRegex(g.ConnectionError, 'connection_original_resume_required'):
            g.cancel_unapproved_change(self.system)

    def test_repeated_provider_cannot_reuse_an_active_frontend_identity(self):
        self.client.providers['auth-one'] = auth('cloudflare_tunnel', 'one')
        self.finish(g.prepare_change(choices('cloudflare_tunnel'), self.system))
        second = choices('cloudflare_tunnel', 'second'); second['auth_profile'] = 'auth-one'
        result = g.prepare_change(second, self.system)
        self.assertEqual(result['error'], 'connection_provider_profile_in_use'); self.assertEqual(len(self.slot_requests), 1)

    def test_stale_resource_preconditions_require_review_and_preserve_original_ids(self):
        pending = g.prepare_change(choices(), self.system)
        original = deepcopy(self.state['guided_configuration']['plans']['resources']['request'])
        with patch.object(i, 'setup_connection', side_effect=ValueError('native_authority_changed')):
            result = g.apply_review(pending['review']['approval_token'], self.system)
        self.assertEqual(result['error'], 'native_authority_changed'); self.client.revision += 1
        pending = g.replan_change(self.system)
        revised = self.state['guided_configuration']['plans']['resources']['request']
        self.assertEqual(revised['expected_native_revision'], self.client.revision)
        for key in ('application', 'application_generation', 'admission', 'project_id', 'host_ref'):
            self.assertEqual(revised[key], original[key])
        self.assertNotIn('resources', self.state['guided_configuration']['approvals'])
        self.finish(pending); self.assertEqual(len(self.slot_requests), 1)

    def test_resource_replan_uses_exact_protected_journal_review_digest(self):
        pending = g.prepare_change(choices(), self.system)
        original = deepcopy(self.state['guided_configuration']['plans']['resources']['request'])
        with patch.object(i, 'setup_connection', side_effect=ValueError('connection_setup_review_required: exact existing review')):
            g.apply_review(pending['review']['approval_token'], self.system)
        journal = self.system.path(i.CONFIG / 'slot-transaction-one.json'); journal.write_text('{}')
        with patch.object(i, 'recover_checkpoint', return_value={'setup': {'request': original}}) as read:
            pending = g.replan_change(self.system)
        revised = self.state['guided_configuration']['plans']['resources']['request']
        self.assertEqual(revised['review_setup_sha256'], i.digest(i.canonical(original)))
        read.assert_called_once_with(journal, self.system)
        self.assertEqual(pending['status'], 'review_required'); self.assertFalse(self.slot_requests)

    def test_native_changed_after_lost_commit_is_not_overwritten_or_replanned(self):
        pending = g.prepare_change(choices(), self.system)
        pending = g.apply_review(pending['review']['approval_token'], self.system)
        self.client.lose_after_commit = True
        g.apply_review(pending['review']['approval_token'], self.system)
        self.client.configuration['diagnostics']['max_events'] = 444; self.client.revision += 1
        result = g.resume_change(self.system)
        self.assertEqual(result['error'], 'native_configuration_changed')
        with self.assertRaises(g.ConnectionError):g.replan_change(self.system)
        self.assertEqual(self.client.configuration['diagnostics']['max_events'], 444)

    def test_owner_checks_current_selected_release_binding_and_host_readiness(self):
        changed = deepcopy(self.plan); changed['accounts']['operator']['uid'] = 999
        with patch('facade.installed', return_value=(changed, {}, Path('/current'), {})):
            result = g.owner_step('connections-readiness', {}, self.plan)
        self.assertEqual(result, {'error': 'installation_binding'})
        self.assertFalse(g.connection_status(self.system)['observed']['host']['execution_ready'])

    def test_cli_unattended_resume_returns_pending_review_without_approval(self):
        pending = g.prepare_change(choices(), self.system)
        output = StringIO()
        with patch.object(i, 'System', return_value=self.system), patch.object(sys.stdin, 'isatty', return_value=False), patch('sys.stdout', output):
            self.assertEqual(g.main(['resume', '--json']), 2)
        self.assertEqual(json.loads(output.getvalue()), pending); self.assertFalse(self.events)


class InterfaceIntegrationTests(unittest.TestCase):
    def test_current_owner_dispatch_is_fixed_and_precedes_bootstrap_native(self):
        from arch_gpt import native_bootstrap as bootstrap
        self.assertTrue(g.OWNER_STEPS <= s.OWNER_STEPS)
        with (patch.object(bootstrap, 'installed', return_value=({'plan': {'fixture': 'original-plan'}}, {})),
              patch.object(bootstrap, 'Native', side_effect=AssertionError('bootstrap native opened')),
              patch.object(g, 'owner_step', return_value={'snapshot': 'operator-read'}) as owner):
            self.assertEqual(s.owner_step('connections-inspect', {}), {'snapshot': 'operator-read'})
        owner.assert_called_once_with('connections-inspect', {}, {'fixture': 'original-plan'})

    def test_current_facade_uses_shared_guided_main_without_old_operator_cli(self):
        import facade
        observed = []
        def unavailable(stage):
            def record(arguments):
                observed.append((stage, list(arguments)))
                return None
            return record
        with (patch.object(g, 'main', return_value=0) as entry,
              patch.object(facade, '_readonly_current', side_effect=unavailable('readonly')),
              patch.object(facade, '_policy_json_current', side_effect=unavailable('policy')),
              patch.object(facade, 'dispatch_current', side_effect=unavailable('dispatch')),
              patch.object(facade, 'installed', side_effect=AssertionError('installed access forbidden')),
              patch.object(i, 'System', side_effect=AssertionError('installed system forbidden')),
              patch.object(facade.os, 'execv', side_effect=AssertionError('exec forbidden')),
              patch('subprocess.Popen', side_effect=AssertionError('process forbidden')),
              patch.object(facade, 'configuration_session', side_effect=AssertionError('legacy session'))):
            self.assertEqual(facade.main(['configure', 'status', '--json']), 0)
        self.assertEqual(observed, [(stage, ['configure', 'status', '--json'])
                                    for stage in ('readonly', 'policy', 'dispatch')])
        entry.assert_called_once_with(['status', '--json'])

    def test_real_reconfiguration_planner_resolves_primary_and_manifest_writes(self):
        with tempfile.TemporaryDirectory() as directory:
            release = Path(directory)
            policy = json.loads(Path(i.__file__).with_name('compatibility.json').read_bytes())
            enabled = {key: [value['writes'][0]] for key, value in policy['domains'].items()}
            required = {'schema':'climax.recovery-requirements/1', 'domains': {
                key: dict(store_format=row['store_format'], enabled_writes=enabled[key], history=enabled[key], recovery=row['recovery'])
                for key, row in policy['domains'].items()}}
            (release / 'compatibility.json').write_bytes(i.canonical(policy))
            system = ModelSystem(directory)
            system.authority_query = lambda *args: {'revision': 7, 'configuration': {
                'desired_revision': 3, 'desired': {'connections': dict.fromkeys(names, {})}}}
            def update_plan(*args,preflight_fallback,operation):
                self.assertFalse(preflight_fallback)
                self.assertEqual(operation, 'configuration')
                plan = {'request': {'current':'a'*64, 'candidate':'a'*64, 'mode':'active', 'fallback': None,
                        'enabled_writes': enabled, 'required_recovery': {k:r['recovery'] for k,r in policy['domains'].items()}}}
                plan['lifecycle'] = i.classify_lifecycle(plan, operation=operation, predecessor='a'*64,
                    candidate='a'*64, requirements=required, roles=i.OWNED_UNITS)
                return {'plan': plan}
            for names, previous, expected in (([], None, None), (['one'], None, 'one'),
                    (['one', 'two'], 'two', 'two'), (['one'], 'removed', 'one')):
                with (patch.object(i, 'installed_inputs_scope', side_effect=lambda _: nullcontext(({'layout': {'release_store': '/release'}}, {'release': 'a' * 64}, release, {}))),
                      patch.object(s, '_update_plan', side_effect=update_plan),
                      patch.object(s, 'setup_state_observation', return_value=nullcontext({'service_publication': {'primary': previous}}))):
                    result = s.reconfiguration_plan(system)
                self.assertEqual(result['plan']['change']['primary'], expected)
                self.assertEqual(result['plan']['request']['enabled_writes'], enabled)
                self.assertNotEqual(enabled, {key: row['writes'] for key,row in policy['domains'].items()})
                self.assertEqual(i.validate_lifecycle(result['plan'])['loss'], [])
                self.assertEqual(result['review']['approval_token'], i.digest(i.canonical(result['plan'])))


class VerifierDraftCustodyTests(unittest.TestCase):
    def setUp(self):
        from arch_gpt import native_bootstrap as bootstrap
        self.bootstrap = bootstrap
        self.temp = secure_temporary_directory(); self.addCleanup(self.temp.cleanup)
        self.output = Path(self.temp.name) / 'review.json'
        self.selection = trust()['selection']
        configuration = {'schema': 'climax.tailscale-verifiers/1', 'instances': {'one': dict(self.selection, application='app-one')}}
        self.review = dict(schema='climax.tailscale-verifier-review/1', connection='one', expected_previous_sha256=None,
            configuration=configuration, configuration_sha256=cfg.native_digest(configuration), control_revision=7,
            desired_revision=3, desired_sha256='a' * 64)
        self.encoder = patch.object(bootstrap, 'canonical', side_effect=i.canonical)
        self.encoder.start(); self.addCleanup(self.encoder.stop)

    def test_exact_pending_draft_repeats_native_publication_barriers_without_granting(self):
        pending = self.output.with_name(self.output.name + '.pending')
        pending.write_bytes(i.canonical(self.review)); pending.chmod(0o600)
        with patch.object(self.bootstrap, 'durable_file', wraps=self.bootstrap.durable_file) as sync:
            result = g._recover_verifier_review(self.output, 'one', self.selection, 'app-one')
        self.assertFalse(pending.exists()); self.assertEqual(self.output.read_bytes(), i.canonical(self.review))
        self.assertGreater(sync.call_count, 0)
        self.assertFalse(result['published']); self.assertFalse(result['granted'])
        self.assertEqual(json.loads(self.output.read_bytes())['control_revision'], 7)

    def test_changed_selection_digest_and_symlink_drafts_are_not_adopted(self):
        for mutate in (lambda value: value.update(connection='another'),
                lambda value: value['configuration']['instances']['one'].update(application='foreign'),
                lambda value: value.update(configuration_sha256='0' * 64)):
            with self.subTest(mutate=mutate):
                changed = deepcopy(self.review); mutate(changed)
                self.output.write_bytes(i.canonical(changed)); self.output.chmod(0o600)
                before = self.output.read_bytes()
                with self.assertRaisesRegex(ValueError, 'tailscale_verifier_review_changed'):
                    g._recover_verifier_review(self.output, 'one', self.selection, 'app-one')
                self.assertEqual(self.output.read_bytes(), before)
        self.output.unlink(); foreign = self.output.with_name('foreign.json')
        foreign.write_bytes(i.canonical(self.review)); foreign.chmod(0o600); self.output.symlink_to(foreign)
        with self.assertRaises(ValueError):g._recover_verifier_review(self.output, 'one', self.selection, 'app-one')
        self.assertTrue(self.output.is_symlink()); self.assertEqual(foreign.read_bytes(), i.canonical(self.review))


import test_guided_lifecycle as lifecycle_fixtures
import test_cohort_corrections as correction_fixtures


class SlotCheckpointRecoveryTests(correction_fixtures.ExplicitSetupTests):
    """Real slot and outer checkpoints; OS/native/service effects stay modeled."""
    def guided_subject(self):
        self.subject()
        import test_setup
        selected = test_setup.selected(); selected['purpose'] = 'production'
        intent = dict(schema=s.SCHEMA, artifact='/input/old', release_sha256=self.plan['release_sha256'],
            platform='linux-x86_64-glibc', choices=selected, operator=self.roles['operator'], hostname=self.plan['hostname'],
            identity_seed='1' * 32, created_ms=1, certificate_expires_ms=9999999999999, qualification=None, qualification_sha256=None)
        state = i.recover_checkpoint(self.system.path(i.CONFIG / 'install-transaction.json'), self.system)
        state['setup'] = dict(schema='climax.guided-setup/1', intent=intent, intent_sha256=i.digest(i.canonical(intent)),
            phase='complete', approvals={}, requests={}, completed={'management': {}}, waiting=None, last_error=None)
        i.checkpoint(self.system.path(i.CONFIG / 'install-transaction.json'), state, self.system)
        self.model = NativeModel()
        def owner(system, state, step, body):
            self.assertEqual(step, 'connections-inspect')
            self.model.revision = self.native_revision
            return {'snapshot': self.model.inspect(), 'providers': {}, 'applications': {}}
        @contextmanager
        def lease():yield  # Explicit already-serialized source adapter.
        patch.object(self.system, 'lease', side_effect=lease).start()
        patch.object(s, 'owner_call', side_effect=owner).start()
        requested = choices(name='first'); requested['credentials'] = {'mode': 'authorize'}
        pending = g.prepare_change(requested, self.system)
        self.assertEqual(pending['phase'], 'resources')
        self.original = deepcopy(s.load_state(self.system)['guided_configuration']['plans']['resources']['request'])
        create = i.new_file; once = True
        def cut(path, raw, *args, **kwargs):
            nonlocal once
            if (once and path == self.system.path(i.CONFIG / 'install-transaction.json.pending')
                    and json.loads(raw).get('guided_configuration', {}).get('phase') == 'credentials'):
                self.assertEqual(i.recover_checkpoint(self.system.path(i.CONFIG / 'slot-transaction-first.json'), self.system)['phase'], 'slot_ready')
                once = False
                raise OSError('guided_checkpoint_cut')
            return create(path, raw, *args, **kwargs)
        with patch.object(i, 'new_file', side_effect=cut):
            failed = g.apply_review(pending['review']['approval_token'], self.system)
        self.assertEqual(failed, dict(status='blocked', phase='resources', error='guided_checkpoint_cut',
            guidance='Correct the reported prerequisite, then resume the original change. Its reviewed requests and approvals are retained; no replacement native mutation was submitted.'))
        self.assertEqual(s.load_state(self.system)['guided_configuration']['plans']['resources']['request'], self.original)
        self.native_revision += 1

    def test_completed_slot_resumes_after_real_outer_checkpoint_cut_and_revision_advance(self):
        self.guided_subject()
        accounts = self.system.path(i.CONFIG / 'accounts.json').read_bytes()
        identities = deepcopy(self.system.users)
        slot_path = self.system.path(i.CONFIG / 'connections/first.json'); slot_bytes = slot_path.read_bytes()
        completed = self.system.path(i.CONFIG / 'slot-transaction-first.json').read_bytes()
        with (patch.object(self.system, 'create_account', side_effect=AssertionError('second account effect')),
              patch.object(i, 'publish_slot', side_effect=AssertionError('second slot publication')),
              patch.object(i, 'setup_connection', wraps=i.setup_connection) as setup_slot):
            result = g.resume_change(self.system)
        self.assertEqual(result['status'], 'input_required'); self.assertEqual(result['phase'], 'credentials')
        setup_slot.assert_called_once_with(**self.original, system=self.system)
        self.assertEqual(self.system.users, identities)
        self.assertEqual(self.system.path(i.CONFIG / 'accounts.json').read_bytes(), accounts)
        self.assertEqual(slot_path.read_bytes(), slot_bytes)
        self.assertEqual(self.system.path(i.CONFIG / 'slot-transaction-first.json').read_bytes(), completed)
        self.assertEqual(s.load_state(self.system)['guided_configuration']['plans']['resources']['request'], self.original)

    def test_completed_slot_cannot_adopt_changed_slot_account_or_target(self):
        self.guided_subject()
        path = self.system.path(i.CONFIG / 'connections/first.json'); before = path.read_bytes()
        slot_value = json.loads(before); slot_value['native']['application'] = 'foreign-application'
        self.write(path, slot_value, 0o644)
        result = g.resume_change(self.system)
        self.assertEqual(result['status'], 'blocked'); self.assertEqual(result['phase'], 'resources')
        self.write(path, before, 0o644)
        name = next(iter(self.system.users)); saved_account = deepcopy(self.system.users[name])
        self.system.users[name]['marker'] = 'foreign-marker'
        result = g.resume_change(self.system)
        self.assertEqual(result['status'], 'blocked'); self.assertEqual(result['phase'], 'resources')
        self.system.users[name] = saved_account
        self.target['broker_generation'] = '2'
        result = g.resume_change(self.system)
        self.assertEqual(result['status'], 'blocked'); self.assertEqual(result['phase'], 'resources')
        self.assertEqual(len(self.system.users), 1)

    def test_completed_looking_unowned_slot_journal_is_not_reconciled(self):
        self.guided_subject()
        path = self.system.path(i.CONFIG / 'slot-transaction-first.json')
        value = i.recover_checkpoint(path, self.system)
        value['resources'] = []; self.write(path, value)
        result = g.resume_change(self.system)
        self.assertEqual(result['status'], 'blocked'); self.assertEqual(result['phase'], 'resources')
        self.assertEqual(s.load_state(self.system)['guided_configuration']['plans']['resources']['request'], self.original)


for _name in tuple(correction_fixtures.ExplicitSetupTests.__dict__):
    if _name.startswith('test_') and _name not in SlotCheckpointRecoveryTests.__dict__:
        setattr(SlotCheckpointRecoveryTests, _name, None)


class ReconfigurationAdapterTests(lifecycle_fixtures.GuidedUpdateTests):
    def test_real_apply_adapter_persists_exact_plan_before_typed_effect(self):
        state = self.subject()
        state['cohort_switch'] = {'phase': 'complete'}
        i.checkpoint(self.system.path(i.CONFIG / 'install-transaction.json'), state, self.system)
        self.system.authority_query = lambda *args: {'revision': 7, 'configuration': {
            'desired_revision': 3, 'desired': deepcopy(self.config)}}
        expected = s.reconfiguration_plan(self.system, primary='connection-0')['plan']
        approved = i.digest(i.canonical(expected))
        def publish(package, path, system, *, start, reconfigure, reviewed_request):
            self.assertEqual(reviewed_request,expected['request'])
            self.assertEqual(s.load_state(system)['guided_reconfiguration'], {'plan': expected, 'approval': approved})
            self.assertEqual(path.read_bytes(), i.canonical(expected['request']))
            self.assertEqual(reconfigure, expected['change']); self.assertFalse(start)
            return {'typed_effect_called': True}
        with patch.object(i, 'switch_release', side_effect=publish) as effect:
            result = s.apply_reconfiguration(expected, approved, self.system, start=False)
        self.assertEqual(result, {'typed_effect_called': True}); effect.assert_called_once()
        self.assertEqual(expected['request']['current'], self.old_sha)


class PublicationRecoveryTests(lifecycle_fixtures.GuidedUpdateTests):
    """Real root planner, checkpoints, proof and switch; native host is a model."""
    def native(self, release, manifest, locator, request, exchange):
        # The historical switch fixture models a minimal activation. Preserve
        # qualification/requirements in its native response so the actual next
        # lifecycle planner can consume the completed predecessor publication.
        atomic = self.api.atomic
        def capture(path, value, *args, **kwargs):
            if value.get('schema') == 'climax.activation-transition/1':
                value['activation'].update(candidate=request['candidate'], fallback=request['fallback'],
                    requirements=deepcopy(self.active['requirements']), qualification=deepcopy(self.active['qualification']))
                value['new']['activation_digest'] = self.api.sha(value['activation'])
            return atomic(path, value, *args, **kwargs)
        with patch.object(self.api, 'atomic', side_effect=capture):
            return super().native(release, manifest, locator, request, exchange)

    def recovery_subject(self, phase='publication', *, run=True):
        self.subject()
        self.native_revision = 7; self.desired_revision = 3
        self.config['profiles'] = {'default': deepcopy(PROFILE)}
        self.write(self.system.path(self.locator['layout']['desired_view']), self.config)
        self.system.authority_query = lambda *args: {'revision': self.native_revision, 'configuration': {
            'desired_revision': self.desired_revision, 'desired': deepcopy(self.config)}}
        self.authority_report = lambda: dict(control_revision=self.native_revision,
            configuration=dict(desired_revision=self.desired_revision, desired_sha256=i.digest(i.canonical(self.config))))
        # This must be a real completed publisher, never a fabricated complete
        # phase: the recovery proof validates its exact tuple and file receipts.
        initial = s.update_plan(i.RELEASES / self.old_sha, self.system)
        s.apply_update(initial['plan'], initial['review']['approval_token'], self.system, start=False)
        self.assertEqual(s.load_state(self.system)['cohort_switch']['phase'], 'complete')
        @contextmanager
        def lease():yield
        patch.object(self.system, 'lease', side_effect=lease).start()
        patch.object(s, 'owner_call', side_effect=self.owner).start()
        selected = action('disable', 'connection-0') if phase == 'publication' else trust('connection-2')
        change = dict(schema=g.JOURNAL_SCHEMA, identity='2' * 32, choices=selected, phase=phase,
            plans={}, approvals={}, completed={'configuration': {'original_request': 'retained'}}, last_error=None)
        g._save(self.system, change)
        self.events.clear(); self.system.calls.clear()
        return g.resume_change(self.system) if run else None

    def owner(self, system, state, step, body):
        if step == 'connections-readiness':return {'source_fixture': True, 'provider_connectivity': 'not_observed'}
        self.assertEqual(step, 'connections-tailscale-plan')
        name = body['choices']['name']; selected = body['choices']['selection']
        source = self.system.path(Path(self.locator['layout']['authority_parent']) / 'tailscale-verifiers.json')
        raw = source.read_bytes(); configuration = json.loads(raw)
        configuration['instances'][name] = dict(selected, application=self.slots[name]['native']['application'])
        review = dict(schema='climax.tailscale-verifier-review/1', connection=name, expected_previous_sha256=i.digest(raw),
            configuration=configuration, configuration_sha256=i.digest(i.canonical(configuration)), control_revision=self.native_revision,
            desired_revision=self.desired_revision, desired_sha256=i.digest(i.canonical(self.config)))
        output = s.PRIVATE / ('tailscale-review-' + body['request_id'] + '.json')
        i.atomic_new_file(self.system.path(output), i.canonical(review), 0o600, self.system, token=body['request_id'])
        return {'needed': True, 'review': str(output), 'review_sha256': i.digest(i.canonical(review)), 'summary': ['Reviewed fixture trust.']}

    def drift(self, *, desired=False):
        self.native_revision += 1
        if desired:
            self.desired_revision += 1; self.config['diagnostics'] = {'external_change': 'retained'}
            self.write(self.system.path(self.locator['layout']['desired_view']), self.config)

    def stale_publication(self, *, desired):
        pending = self.recovery_subject()
        self.assertEqual(pending['phase'], 'publication')
        original = deepcopy(s.load_state(self.system)['guided_configuration']['plans']['publication'])
        prior = deepcopy(s.load_state(self.system)['cohort_switch'])
        self.drift(desired=desired)
        blocked = g.apply_review(pending['review']['approval_token'], self.system)
        self.assertEqual(blocked['error'], 'native_configuration_changed')
        self.assertEqual(s.load_state(self.system)['cohort_switch'], prior)
        self.assertFalse(self.events); self.assertFalse(self.system.calls)
        with patch.object(s, 'reconfiguration_replan_proof', wraps=s.reconfiguration_replan_proof) as prove:
            fresh = g.replan_change(self.system)
        prove.assert_called_once_with(self.system, original['plan'])
        self.assertEqual(fresh['status'], 'review_required')
        self.assertNotEqual(fresh['review']['approval_token'], original['review']['approval_token'])
        saved = s.load_state(self.system)['guided_configuration']
        self.assertEqual(saved['completed'], {'configuration': {'original_request': 'retained'}})
        self.assertNotIn('publication', saved['approvals']); self.assertFalse(self.events)
        self.assertEqual(saved['plans']['publication']['plan']['change']['control_revision'], self.native_revision)
        self.assertTrue(self.system.path(original['plan']['request_path']).exists())
        finished = g.apply_review(fresh['review']['approval_token'], self.system)
        self.assertEqual(finished['status'], 'complete', finished)
        if desired:self.assertEqual(self.config['diagnostics'], {'external_change': 'retained'})

    def test_stale_publication_with_changed_desired_requires_real_no_effect_proof(self):
        self.stale_publication(desired=True)

    def test_stale_publication_with_unchanged_desired_still_requires_fresh_review(self):
        self.stale_publication(desired=False)

    def stale_verifier(self, *, desired):
        pending = self.recovery_subject('verifier')
        original = deepcopy(s.load_state(self.system)['guided_configuration']['plans'])
        path = self.system.path(original['verifier']['review']); old_bytes = path.read_bytes()
        self.drift(desired=desired)
        blocked = g.apply_review(pending['review']['approval_token'], self.system)
        self.assertEqual(blocked['error'], 'native_configuration_changed')
        self.assertFalse(self.events); self.assertFalse(self.system.calls)
        fresh = g.replan_change(self.system)
        self.assertEqual(fresh['status'], 'review_required', fresh)
        saved = s.load_state(self.system)['guided_configuration']
        self.assertNotEqual(saved['plans']['verifier-id'], original['verifier-id'])
        self.assertNotEqual(saved['plans']['verifier']['review'], original['verifier']['review'])
        self.assertEqual(path.read_bytes(), old_bytes); self.assertNotIn('verifier', saved['approvals'])
        self.assertFalse(self.events)
        finished = g.apply_review(fresh['review']['approval_token'], self.system)
        self.assertEqual(finished['status'], 'complete', finished)

    def test_stale_verifier_unchanged_desired_gets_fresh_draft_preserving_original(self):
        self.stale_verifier(desired=False)

    def test_stale_verifier_changed_desired_gets_fresh_draft_preserving_original(self):
        self.stale_verifier(desired=True)

    def test_repeated_stale_verifier_drafts_reprove_exact_unapplied_root_origin(self):
        pending = self.recovery_subject('verifier')
        original = deepcopy(s.load_state(self.system)['guided_configuration']['plans']['verifier-publication'])
        self.drift(); blocked = g.apply_review(pending['review']['approval_token'], self.system)
        self.assertEqual(blocked['error'], 'native_configuration_changed')
        root_intent = deepcopy(s.load_state(self.system)['guided_reconfiguration'])
        planner = s.reconfiguration_plan; drafts = {}
        def race(system, **kwargs):
            path = self.system.path(kwargs['verifier_review']); drafts[path] = path.read_bytes()
            self.drift()
            return planner(system, **kwargs)
        with patch.object(s, 'reconfiguration_replan_proof', wraps=s.reconfiguration_replan_proof) as proof:
            for _ in range(2):
                with patch.object(s, 'reconfiguration_plan', side_effect=race):
                    blocked = g.replan_change(self.system)
                self.assertEqual(blocked['error'], 'native_configuration_changed', blocked)
                saved = s.load_state(self.system)['guided_configuration']
                self.assertNotIn('verifier-publication', saved['plans'])
                self.assertEqual(saved['plans']['verifier-replan-origin'], original)
                self.assertEqual(s.load_state(self.system)['guided_reconfiguration'], root_intent)
                self.assertNotIn('verifier', saved['approvals']); self.assertFalse(self.events)
            fresh = g.replan_change(self.system)
        self.assertEqual(proof.call_count, 3)
        self.assertTrue(all(call.kwargs['original_plan'] == original['plan'] for call in proof.call_args_list))
        self.assertEqual(fresh['status'], 'review_required', fresh)
        self.assertEqual({path: path.read_bytes() for path in drafts}, drafts)
        self.assertEqual(g.apply_review(fresh['review']['approval_token'], self.system)['status'], 'complete')

    def test_verifier_reset_checkpoint_ack_loss_preserves_exact_origin_for_later_drift(self):
        pending = self.recovery_subject('verifier')
        self.drift(); g.apply_review(pending['review']['approval_token'], self.system)
        original = deepcopy(s.load_state(self.system)['guided_configuration']['plans']['verifier-publication'])
        checkpoint = s.checkpoint; once = True
        def cut(state, system):
            nonlocal once
            result = checkpoint(state, system)
            plans = state['guided_configuration']['plans']
            if once and 'verifier-replan-origin' in plans and 'verifier-id' not in plans:
                once = False
                raise OSError('verifier_reset_ack_lost')
            return result
        with patch.object(s, 'checkpoint', side_effect=cut):
            with self.assertRaisesRegex(OSError, 'verifier_reset_ack_lost'):g.replan_change(self.system)
        saved = s.load_state(self.system)['guided_configuration']
        self.assertEqual(saved['plans']['verifier-replan-origin'], original)
        self.assertNotIn('verifier-id', saved['plans']); self.assertNotIn('verifier-publication', saved['plans'])
        planner = s.reconfiguration_plan
        def race(system, **kwargs):
            self.drift()
            return planner(system, **kwargs)
        with patch.object(s, 'reconfiguration_plan', side_effect=race):
            blocked = g.resume_change(self.system)
        self.assertEqual(blocked['error'], 'native_configuration_changed', blocked)
        with patch.object(s, 'reconfiguration_replan_proof', wraps=s.reconfiguration_replan_proof) as proof:
            fresh = g.replan_change(self.system)
        proof.assert_called_once_with(self.system, original_plan=original['plan'])
        self.assertEqual(fresh['status'], 'review_required', fresh); self.assertFalse(self.events)
        self.assertEqual(g.apply_review(fresh['review']['approval_token'], self.system)['status'], 'complete')

    def test_stop_dispatch_ack_loss_refuses_replan_and_resumes_original(self):
        pending = self.recovery_subject()
        original = deepcopy(s.load_state(self.system)['guided_configuration']['plans']['publication'])
        service = self.system.service; once = True
        def cut(operation, name):
            nonlocal once
            result = service(operation, name)
            if operation == 'stop' and once:
                once = False
                raise OSError('stop_ack_lost')
            return result
        with patch.object(self.system, 'service', side_effect=cut):
            blocked = g.apply_review(pending['review']['approval_token'], self.system)
        self.assertEqual(blocked['error'], 'stop_ack_lost')
        before = deepcopy(s.load_state(self.system)['guided_configuration'])
        with self.assertRaisesRegex(ValueError, 'connection_original_resume_required'):
            g.replan_change(self.system)
        self.assertEqual(s.load_state(self.system)['guided_configuration'], before)
        self.assertEqual(before['plans']['publication'], original)
        self.assertEqual(g.resume_change(self.system)['status'], 'complete')

    def test_partial_publication_replan_refused_and_exact_original_resume_retained(self):
        pending = self.recovery_subject()
        original = deepcopy(s.load_state(self.system)['guided_configuration']['plans']['publication'])
        self.cut = 'native.publish.ack'
        blocked = g.apply_review(pending['review']['approval_token'], self.system)
        self.assertEqual(blocked['status'], 'blocked')
        self.assertTrue((self.root_native / 'lifecycle/transition.json').exists())
        before = self.system.path(i.CONFIG / 'install-transaction.json').read_bytes()
        with self.assertRaisesRegex(ValueError, 'connection_original_resume_required'):
            g.replan_change(self.system)
        self.assertEqual(self.system.path(i.CONFIG / 'install-transaction.json').read_bytes(), before)
        self.assertEqual(s.load_state(self.system)['guided_configuration']['plans']['publication'], original)
        with patch.object(s, 'reconfiguration_plan', side_effect=AssertionError('replacement plan')):
            finished = g.resume_change(self.system)
        self.assertEqual(finished['status'], 'complete', finished)

    def test_unknown_receipt_or_pending_intent_prevents_rereview_without_state_change(self):
        pending = self.recovery_subject()
        self.drift(); g.apply_review(pending['review']['approval_token'], self.system)
        saved = s.load_state(self.system)['guided_configuration']; original = saved['plans']['publication']['plan']
        transaction = original['request']['transaction_id']
        for path in (self.root_native / 'lifecycle/transactions' / (transaction + '.json'),
                self.root_native / 'lifecycle/pending-intents' / (transaction + '.transition.pending')):
            with self.subTest(path=path.name):
                self.write(path, {'outcome': 'unknown'})
                with self.assertRaisesRegex(ValueError, 'connection_original_resume_required'):
                    g.replan_change(self.system)
                self.assertEqual(s.load_state(self.system)['guided_configuration'], saved)
                path.unlink()

    def real_verifier_subject(self):
        from arch_gpt import native_bootstrap as bootstrap
        from types import SimpleNamespace
        self.recovery_subject('verifier', run=False)
        # Only protected path/UID and authenticated native reads are mapped to
        # the disposable fixture. The frozen draft constructor and immutable
        # publish/read/fsync implementation below run without replacement.
        original_path = self.system.path
        self.system.path = lambda value: Path(value) if Path(value).is_relative_to(self.root) else original_path(value)
        owner_plan = deepcopy(self.plan)
        owner_plan['layout']['authority_parent'] = str(self.system.path(self.locator['layout']['authority_parent']))
        client = SimpleNamespace(inspect=lambda: self.system.authority_query(None, None, 'configuration'))
        def read_slot(path, **kw):
            value = json.loads(self.system.path(path).read_bytes())
            return cfg.validate_installed_connection_slot(value, kw['connection'], kw['provider'], kw['target'], operator_uid=self.roles['operator']['uid'])
        def owner(system, state, step, body):
            if step == 'connections-readiness':return self.owner(system, state, step, body)
            return g.owner_step(step, body, owner_plan)
        patch.object(s, 'owner_call', side_effect=owner).start()
        patch('facade.installed', return_value=(owner_plan, self.old, Path('/fixture'), {})).start()
        patch.object(cfg, 'ControlClient', return_value=client).start()
        patch.object(cfg, 'installed_connection_slot', side_effect=read_slot).start()
        patch.object(cfg, 'INSTALLED_TAILSCALE_VERIFIERS', self.system.path(Path(self.locator['layout']['authority_parent']) / 'tailscale-verifiers.json')).start()
        # The source overlay is not the packaged _climax_verity namespace.
        # These fixture values use the installer's identical canonical JSON.
        patch.object(bootstrap, 'canonical', side_effect=i.canonical).start()
        return bootstrap, owner_plan

    def truncated_verifier_draft(self, *, retained_origin):
        bootstrap, owner_plan = self.real_verifier_subject()
        original = None
        if retained_origin:
            pending = g.resume_change(self.system)
            self.drift(); blocked = g.apply_review(pending['review']['approval_token'], self.system)
            self.assertEqual(blocked['error'], 'native_configuration_changed')
            original = deepcopy(s.load_state(self.system)['guided_configuration']['plans']['verifier-publication'])
        write = bootstrap.os.write; cut_paths = []
        def cut(fd, raw):
            path = Path(bootstrap.os.readlink('/proc/self/fd/' + str(fd)))
            if not cut_paths and path.name.startswith('tailscale-review-') and path.name.endswith('.json.pending'):
                write(fd, bytes(raw[:17])); cut_paths.append(path)
                raise OSError('verifier_draft_cut')
            return write(fd, raw)
        with patch.object(bootstrap.os, 'write', side_effect=cut):
            blocked = g.replan_change(self.system) if retained_origin else g.resume_change(self.system)
        self.assertEqual(blocked['error'], 'verifier_draft_cut', blocked)
        self.assertEqual(len(cut_paths), 1); partial = cut_paths[0]; partial_bytes = partial.read_bytes()
        saved = s.load_state(self.system)['guided_configuration']; old_id = saved['plans']['verifier-id']
        self.assertNotIn('verifier', saved['plans']); self.assertNotIn('verifier-publication', saved['plans'])
        self.assertNotIn('verifier', saved['approvals'])
        if retained_origin:self.assertEqual(saved['plans']['verifier-replan-origin'], original)
        self.assertEqual(g.resume_change(self.system)['status'], 'blocked')
        self.assertEqual(partial.read_bytes(), partial_bytes)
        # Neither a truncated draft nor a retained origin can authorize a new
        # review while an actual original receipt/pending native intent exists.
        unknown = (self.root_native / 'lifecycle/transactions' / (original['plan']['request']['transaction_id'] + '.json')
            if retained_origin else self.root_native / 'lifecycle/transition.json.pending')
        self.write(unknown, {'outcome': 'unknown'})
        before = deepcopy(s.load_state(self.system)['guided_configuration'])
        with self.assertRaisesRegex(ValueError, 'connection_original_resume_required'):
            g.replan_change(self.system)
        self.assertEqual(s.load_state(self.system)['guided_configuration'], before)
        unknown.unlink()  # Remove only this test-created negative fixture.
        with patch.object(s, 'reconfiguration_replan_proof', wraps=s.reconfiguration_replan_proof) as proof:
            fresh = g.replan_change(self.system)
        proof.assert_called_once_with(self.system, original_plan=None if original is None else original['plan'])
        self.assertEqual(fresh['status'], 'review_required', fresh)
        self.assertNotEqual(s.load_state(self.system)['guided_configuration']['plans']['verifier-id'], old_id)
        self.assertEqual(partial.read_bytes(), partial_bytes); self.assertFalse(self.events); self.assertFalse(self.system.calls)
        self.assertEqual(g.apply_review(fresh['review']['approval_token'], self.system)['status'], 'complete')
        self.assertEqual(partial.read_bytes(), partial_bytes)

    def test_truncated_first_verifier_draft_requires_proven_no_publication_and_new_review(self):
        self.truncated_verifier_draft(retained_origin=False)

    def test_truncated_draft_after_reset_retains_original_proof_lineage_and_bytes(self):
        self.truncated_verifier_draft(retained_origin=True)

    def test_real_verifier_draft_survives_outer_checkpoint_cut_and_stale_native_revision(self):
        bootstrap, owner_plan = self.real_verifier_subject()
        create = i.new_file; once = True
        def cut(path, raw, *args, **kwargs):
            nonlocal once
            if path == self.system.path(i.CONFIG / 'install-transaction.json.pending'):
                change = json.loads(raw).get('guided_configuration', {})
                if once and 'verifier' in change.get('plans', {}):
                    self.assertTrue(Path(change['plans']['verifier']['review']).exists())
                    once = False
                    raise OSError('verifier_checkpoint_cut')
            return create(path, raw, *args, **kwargs)
        with (patch.object(cfg, 'plan_tailscale_verifier', wraps=cfg.plan_tailscale_verifier) as construct,
              patch.object(bootstrap, 'publish', wraps=bootstrap.publish) as publish):
            with patch.object(i, 'new_file', side_effect=cut):
                blocked = g.resume_change(self.system)
            self.assertEqual(blocked['error'], 'verifier_checkpoint_cut', blocked)
            saved = s.load_state(self.system)['guided_configuration']
            self.assertNotIn('verifier', saved['plans'])
            old_id = saved['plans']['verifier-id']
            old_path = Path(owner_plan['layout']['authority_parent']) / 'setup' / ('tailscale-review-' + old_id + '.json')
            old_bytes = old_path.read_bytes(); old_review = json.loads(old_bytes)
            self.drift()
            blocked = g.resume_change(self.system)
            self.assertEqual(blocked['error'], 'native_configuration_changed', blocked)
            self.assertEqual(construct.call_count, 1); self.assertEqual(publish.call_count, 2)
            self.assertEqual(old_path.read_bytes(), old_bytes)
            saved = s.load_state(self.system)['guided_configuration']
            self.assertEqual(saved['plans']['verifier']['review_sha256'], i.digest(old_bytes))
            self.assertNotIn('verifier-publication', saved['plans']); self.assertFalse(self.events)
            self.assertLess(old_review['control_revision'], self.native_revision)
            fresh = g.replan_change(self.system)
            self.assertEqual(fresh['status'], 'review_required', fresh)
            self.assertEqual(construct.call_count, 2); self.assertEqual(publish.call_count, 3)
        saved = s.load_state(self.system)['guided_configuration']
        self.assertNotEqual(saved['plans']['verifier-id'], old_id)
        self.assertEqual(old_path.read_bytes(), old_bytes); self.assertNotIn('verifier', saved['approvals'])
        self.assertFalse(self.events); self.assertFalse(self.system.calls)


for _name in tuple(lifecycle_fixtures.GuidedUpdateTests.__dict__):
    if _name.startswith('test_') and _name not in ReconfigurationAdapterTests.__dict__:
        setattr(ReconfigurationAdapterTests, _name, None)
    if _name.startswith('test_') and _name not in PublicationRecoveryTests.__dict__:
        setattr(PublicationRecoveryTests, _name, None)


if __name__ == '__main__':unittest.main()
