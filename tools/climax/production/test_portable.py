"""Public journeys on bounded fixtures. No service, external account or host changes."""
import contextlib
import copy
import gzip
import io
import json
import os
from pathlib import Path
import subprocess
import sys
import tarfile
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).parent))
import guided_connections as guided
import portable
import portable_backup as backup
import portable_cli
import setup
import setup_questions as questions
import test_guided_connections as connections
from arch_gpt.configuration import ConfigurationError, protected_export


def records():
    choices = setup.simple_choices(dict(setup.defaults(), operator='before', display_name='Alice'),
                                   interactive=False)
    intent = dict(choices=choices, profile_validity={'kind': 'until_revoked'},
                  identity_seed='PRIVATE-SEED')
    account = dict(schema='climax.account-transaction/1', setup_intent=intent,
                   setup_approval=portable.digest(intent))
    status = dict(schema='climax.setup-status/1', local_enabled=True, phase='complete',
                  release_sha256='a'*64)
    locator = dict(schema='climax.installation-locator/1', release_sha256='b'*64)
    limits = {key: choices[key] for key in ('cpu_ms','disk_bytes','pids','memory_bytes','open_files')}
    limits.update(wall_ms=10000, stdout_bytes=65536, stderr_bytes=65536)
    profile = dict(identity={'principal': 'source-principal', 'workspace':{'ref':'source-workspace'}}, target=dict(host_ref='old', host_generation=3),
                   validity={'kind':'until_revoked'}, timeout_ms=10000,
                   bounds=dict(filesystem=['source-workspace'], network=[], secrets=[], effects=['observe','workspace_mutate'], limits=limits))
    desired = dict(schema='climax.configuration/3', profiles={'default': profile}, connections={})
    boot = dict(schema='climax.bootstrap-input/2', host={'ref':'old','generation':3})
    return dict(zip(backup.LEGACY, [account, status, locator, desired, boot]))


def archive(root='', change=None, duplicate=False):
    entries = records()
    if change:
        change(entries)
    stream = io.BytesIO()
    with tarfile.open(fileobj=stream, mode='w') as tar:
        def add(name, value):
            data = json.dumps(value).encode()
            member = tarfile.TarInfo(name)
            member.size = len(data)
            tar.addfile(member, io.BytesIO(data))
        for name, value in entries.items():
            add(root + name, value)
        add(root+'var/lib/climax/private.sqlite', 'DO-NOT-IMPORT')
        if duplicate:
            add(root+backup.LEGACY[0], entries[backup.LEGACY[0]])
    return gzip.compress(stream.getvalue())


def document():
    def same_release(entries):
        entries[backup.LEGACY[2]]['release_sha256'] = entries[backup.LEGACY[1]]['release_sha256']
    return backup.legacy(archive(change=same_release))[0]


def connection():
    return dict(provider='openai_tunnel', profile='default', enabled=True, session_ms=60000,
                request_timeout_ms=20000, validity={'kind':'until_revoked'},
                binding={'id':'tunnel_'+'a'*32, 'organization_id':None})


class PortabilityTests(unittest.TestCase):
    def test_guest_and_direct_preserve_settings_without_history_or_grants(self):
        for root in ('guest/', ''):
            doc, credentials = backup.legacy(archive(root))
            self.assertFalse(credentials)
            self.assertFalse(doc['source']['locator_matches'])
            for marker in ('PRIVATE-SEED', 'DO-NOT-IMPORT', 'source-principal', 'before'):
                self.assertNotIn(marker, json.dumps(doc))
            choices = portable.setup_choices(doc, 'after', 100)
            self.assertEqual(choices['operator'], 'after')
            self.assertEqual(choices['display_name'], 'Alice')
            self.assertIn('differ', ' '.join(setup.adoption_summary({'adoption':portable.origin(doc)})))

    def test_duplicate_changed_or_incomplete_state_stops_before_use(self):
        with self.assertRaises(portable.Invalid):
            backup.legacy(archive(duplicate=True))
        for mutate in (lambda d: d[backup.LEGACY[0]].update(setup_approval='0'*64),
                       lambda d: d.pop(backup.LEGACY[4]),
                       lambda d: d[backup.LEGACY[4]]['host'].update(ref='other'),
                       lambda d: d[backup.LEGACY[1]].update(phase='pending')):
            with self.assertRaises(portable.Invalid):
                backup.legacy(archive(change=mutate))

    def test_restricted_workspace_cannot_gain_access_on_another_machine(self):
        from guided_access import narrow_profile

        def restrict(entries):
            profiles = entries[backup.LEGACY[3]]['profiles']
            profiles['default'] = narrow_profile(profiles['default'], {'filesystem': []})

        for root in ('guest/', ''):
            with self.subTest(root=root), self.assertRaisesRegex(portable.Invalid, 'unsupported_filesystem_scope'):
                backup.legacy(archive(root, change=restrict))
        entries = records()
        profile = entries[backup.LEGACY[3]]['profiles']['default']
        for access in ([], ['other'], ['source-workspace', 'other']):
            profile['bounds']['filesystem'] = access
            with self.subTest(access=access), self.assertRaisesRegex(portable.Invalid, 'unsupported_filesystem_scope'):
                portable.project(entries[backup.LEGACY[0]]['setup_intent'], entries[backup.LEGACY[3]],
                                 entries[backup.LEGACY[1]], entries[backup.LEGACY[2]]['release_sha256'])

    def test_absolute_expiry_never_renews_on_fresh_machine(self):
        doc = document()
        doc['validity'] = {'kind':'expires_at','expires_ms':5050}
        for now in (1, 5049):
            chosen = portable.setup_choices(doc,'alice',now)
            self.assertEqual(questions.profile_validity(chosen, now), doc['validity'])
        with self.assertRaisesRegex(portable.Invalid,'expired'):
            portable.setup_choices(doc,'alice',5050)

    def test_invalid_or_secret_fields_fail_closed(self):
        for key in ('request_id','authorization','uid','secret','operator','identity_seed'):
            doc = document()
            doc['settings'][key] = 'not-allowed'
            with self.assertRaises(portable.Invalid):
                portable.validate(doc)

    def test_runtime_limits_checked_before_reading_package(self):
        for field, outside in (('timeout_ms',10001), ('cpu_ms',10001), ('memory_bytes',536870913),
                               ('pids',4097), ('open_files',15), ('disk_bytes',16777217), ('output_bytes',65537)):
            choices = portable.setup_choices(document(),'alice',100)
            choices[field] = outside
            with self.assertRaises(questions.SetupInputError):
                setup.make_plan('/absent', choices, startup_wait_seconds=180)

    def test_export_checks_current_slot_once_and_only_backup_reads_credentials(self):
        from types import SimpleNamespace
        import install
        data = records()
        intent = data[backup.LEGACY[0]]['setup_intent']
        locator = data[backup.LEGACY[2]]
        locator['accounts'] = {'operator':{'uid':1000}}
        intent['release_sha256'] = locator['release_sha256']
        selected = {'release': locator['release_sha256']}
        state = dict(phase='complete',module_selection=dict(local_execution=True),
                     setup=dict(phase='complete',intent=intent,completed={}))
        requested = connection()
        choice = connections.choices()
        choice.update(adoption=requested,options=dict(session_ms=60000,trust_mode='provider_tunnel_id',
                                                      tunnel=requested['binding']))
        for op in choice['credentials']['references']:
            choice['credentials']['references'][op] += '-' + 'b'*32
        slot = connections.slot()
        native = guided.build_configuration_request(connections.NativeModel(),choice,slot,'owner','b'*32)
        desired = data[backup.LEGACY[3]]
        desired['profiles']['default']['target'] = slot['broker']['target']
        desired['connections'] = native['mutation']['configuration']['connections']
        protected = os.urandom(24).hex()
        def owner(system, state, step, body):
            self.assertEqual(step,'connections-inspect')
            if body:
                return dict(revision=1, application=slot['native']['application'], generation=1)
            return {'snapshot':{'configuration':{'desired':desired}}}
        def read(path,system,**kw):
            if path.name == 'one.json':
                return json.dumps(slot).encode()
            self.assertEqual(kw['uid'],slot['backend']['uid'])
            self.assertEqual(kw['mode'],0o600)
            return json.dumps({'api_key':protected}).encode()
        system = SimpleNamespace(allowed_owners={0},path=lambda path:path)
        with patch.object(setup,'setup_state_observation',side_effect=lambda _:contextlib.nullcontext(state)), \
                patch.object(install,'installed_inputs',return_value=(locator,selected,None,None)), \
                patch.object(guided,'_owner',side_effect=owner),patch.object(install,'file_bytes',side_effect=read) as files:
            doc, empty = portable_cli.current(system,False)
            self.assertEqual(empty,{})
            files.assert_not_called()
            self.assertEqual(doc['connections']['one'], requested)
            exported, protected_data = portable_cli.current(system,True)
            self.assertEqual(exported,doc)
            self.assertEqual(files.call_count,3)
            self.assertNotIn(protected,json.dumps(doc))
            self.assertEqual(set(backup.check_material(doc,protected_data)['one']),{'metadata','tunnel'})
            files.reset_mock()
            # A completed update keeps the original locator but selects a new release.
            selected['release'] = 'f'*64
            state['service_publication'] = {'release_sha256': selected['release']}
            for credentials in (False, True):
                with self.subTest(updated=True, credentials=credentials):
                    updated, material = portable_cli.current(system, credentials)
                    self.assertTrue(updated['source']['locator_matches'])
                    self.assertEqual(updated['source']['release_sha256'], selected['release'])
                    self.assertEqual(updated['connections'], doc['connections'])
                    self.assertEqual(material, protected_data if credentials else {})
                    self.assertEqual(files.call_count, 3 if credentials else 0)
                    files.reset_mock()
            for field, key in ((selected, 'release'), (locator, 'release_sha256'),
                               (state['service_publication'], 'release_sha256')):
                original = field[key]
                field[key] = 'c'*64 if field is locator else locator['release_sha256']
                for credentials in (False, True):
                    with self.subTest(key=key, credentials=credentials), \
                            self.assertRaisesRegex(portable.Invalid, 'installation_release_mismatch'):
                        portable_cli.current(system, credentials)
                    files.assert_not_called()
                field[key] = original
            slot['native']['application_generation'] += 1
            with self.assertRaisesRegex(portable.Invalid,'credential_identity_mismatch'):
                portable_cli.current(system,True)
            self.assertEqual(files.call_count,1)

    def test_release_mismatch_cannot_reach_provider_review_or_resume(self):
        doc, _ = backup.legacy(archive())
        self.assertFalse(doc['source']['locator_matches'])
        doc['connections']['one'] = connection()
        with self.assertRaisesRegex(portable.Invalid, 'provider_release_mismatch'):
            portable.validate(doc)
        with patch.object(portable_cli.os, 'geteuid', return_value=0), \
                patch.object(setup, 'setup_state_observation', side_effect=AssertionError('accessed installation')), \
                self.assertRaisesRegex(portable.Invalid, 'provider_release_mismatch'):
            portable_cli.finish(object(), doc, {'one':{}}, False, True)

    def test_import_uses_destination_purpose_before_package_validation(self):
        class PackageCheck(Exception):
            pass

        with tempfile.TemporaryDirectory() as tmp:
            package = Path(tmp)
            (package/'manifest.json').write_bytes(setup.i.canonical({}))
            path = package/'settings.json'
            protected_export(path, document())
            for purpose in ('production', 'qualification'):
                with self.subTest(purpose=purpose), patch.dict(os.environ, SUDO_USER='alice'), \
                        patch.object(setup.i, 'validate_package', side_effect=PackageCheck) as verify, \
                        self.assertRaises(PackageCheck):
                    setup._main(['plan','--artifact',str(package),'--purpose',purpose,
                                 '--import',str(path),'--non-interactive','--startup-wait-seconds','180'])
                self.assertEqual(verify.call_args.kwargs['purpose'], purpose)

    def test_deferred_import_cannot_checkpoint_a_different_purpose(self):
        original = dict(operator={'name':'alice'}, hostname='new', identity_seed='a'*32,
                        choices=portable.setup_choices(document(), 'alice', 100, purpose='qualification'))
        state = dict(phase='awaiting_native_enrollment', setup=dict(phase='installed', intent=original))
        locator = dict(release='/release', release_sha256='a'*64, accounts={'operator':original['operator']})
        bad = dict(original, release_sha256='a'*64, choices=dict(original['choices'],purpose='production'))
        with patch.object(setup, 'load_state', return_value=state), \
                patch.object(setup.i, 'installed_inputs', return_value=(locator, {'release':'a'*64}, None, None)), \
                patch.object(setup, 'require_staged_install'), patch.object(setup, 'setup_release', return_value='a'*64), \
                patch.object(setup, 'make_plan', return_value={'plan':bad}), \
                patch.object(setup, 'checkpoint', side_effect=AssertionError('mutated installation')), \
                self.assertRaisesRegex(ValueError, 'setup_intent_changed'):
            setup.enable_execution(object(), interactive=False, output_fn=print, approvals={}, portable_document=document())
        self.assertEqual(state['setup']['phase'], 'installed')

    def test_matching_connection_is_not_submitted_again_after_interruption(self):
        choice = connections.choices()
        original = connection()
        choice.update(adoption=original,options=dict(session_ms=60000,trust_mode='provider_tunnel_id',
                                                     tunnel=original['binding']))
        request = guided.build_configuration_request(connections.NativeModel(),choice,connections.slot(),'owner','c'*32)
        desired = request['mutation']['configuration']
        doc = document()
        doc['connections']['one'] = original
        state = {'setup':{'phase':'complete','intent':{'adoption':portable.origin(doc)}}}
        catalog = {'snapshot':{'configuration':{'desired':desired}}}
        with patch.object(portable_cli.os,'geteuid',return_value=0), \
                patch.object(setup,'setup_state_observation',side_effect=lambda _:contextlib.nullcontext(state)), \
                patch.object(guided,'connection_catalog',return_value=catalog), \
                patch.object(guided,'prepare_change',side_effect=AssertionError('second add')), \
                patch.object(guided,'resume_change',side_effect=AssertionError('replay')), \
                contextlib.redirect_stdout(io.StringIO()) as output:
            self.assertEqual(portable_cli.finish(object(),doc,{},False,True),0)
            self.assertEqual(json.loads(output.getvalue())['provider_access'],'not_granted_by_import')
            desired['connections']['one']['enabled'] = False
            with self.assertRaisesRegex(portable.Invalid,'existing_connection_differs'):
                portable_cli.finish(object(),doc,{},False,True)

    def test_provider_pause_after_setup_and_explicit_deferral(self):
        doc = document()
        doc['connections']['one'] = connection()
        state = {'setup':{'phase':'complete','intent':{'adoption':portable.origin(doc)}}}
        catalog = {'snapshot':{'configuration':{'desired':{'connections':{}}}}}
        with patch.object(portable_cli.os,'geteuid',return_value=0), \
                patch.object(setup,'setup_state_observation',side_effect=lambda _:contextlib.nullcontext(state)), \
                patch.object(guided,'connection_catalog',return_value=catalog) as lookup, \
                patch.object(guided,'prepare_change',return_value={'status':'review_required'}) as prepare, \
                patch.object(guided,'continue_reviews',side_effect=portable_cli.SetupCancelled('paused')), \
                contextlib.redirect_stdout(io.StringIO()) as output:
            self.assertEqual(portable_cli.finish(object(),doc,{},True,True),2)
            result = json.loads(output.getvalue())
            self.assertEqual(result['status'],'connection_review_paused')
            self.assertEqual(result['next_command'],'sudo climax configure status')
            prepare.assert_called_once()
            output.seek(0)
            output.truncate()
            lookup.reset_mock()
            prepare.reset_mock()
            self.assertEqual(portable_cli.finish(object(),doc,{},False,True,defer_connections=True),0)
            self.assertEqual(json.loads(output.getvalue())['status'],'connections_deferred')
            lookup.assert_not_called()
            prepare.assert_not_called()
            with patch.object(guided,'_configuration_state',return_value=(state,{'phase':'resources'})), \
                    self.assertRaisesRegex(portable.Invalid,'resume_configuration_first'):
                portable_cli.finish(object(),doc,{},False,True,defer_connections=True)

    def test_installer_handoff_uses_installed_import_without_replanning(self):
        doc = document()
        doc['connections']['one'] = connection()
        state = {'setup':{'phase':'complete','intent':{'adoption':portable.origin(doc)}}}
        catalog = {'snapshot':{'configuration':{'desired':{'connections':{}}}}}
        with tempfile.TemporaryDirectory() as root, patch.object(portable_cli.os,'geteuid',return_value=0), \
                patch.object(setup,'setup_state_observation',side_effect=lambda _:contextlib.nullcontext(state)), \
                patch.object(setup,'make_plan',side_effect=AssertionError('second installation')), \
                patch.object(guided,'connection_catalog',return_value=catalog), \
                patch.object(guided,'prepare_change',return_value={'status':'review_required'}) as prepare:
            path = Path(root)/'private-settings.json'
            protected_export(path,doc)
            with contextlib.redirect_stdout(io.StringIO()) as deferred:
                self.assertEqual(portable_cli.finish(object(),doc,{},True,False,defer_connections=True),0)
            prepare.assert_not_called()
            with contextlib.redirect_stdout(io.StringIO()) as pending:
                self.assertEqual(portable_cli.main(['import',str(path),'--non-interactive']),2)
            prepare.assert_called_once()
            for message in (deferred.getvalue(), pending.getvalue()):
                self.assertIn('sudo climax configure import FILE',message)
                self.assertIn('--key-file',message)
                self.assertNotIn(str(path),message)

    def test_defer_connections_routes_only_through_the_import_flow(self):
        doc = document()
        doc['connections']['one'] = connection()
        state = {'setup':{'phase':'installed'}}
        with tempfile.TemporaryDirectory() as root:
            path = Path(root)/'settings.json'
            protected_export(path,doc)
            with patch.object(portable_cli.os,'geteuid',return_value=0), \
                    patch.object(setup,'setup_state_observation',side_effect=lambda _:contextlib.nullcontext(state)), \
                    patch.object(setup,'main',return_value=2) as apply, contextlib.redirect_stdout(io.StringIO()):
                args = [str(path),'--defer-connections','--non-interactive','--json']
                self.assertEqual(portable_cli.main(['validate',*args]),2)
                apply.assert_not_called()
                self.assertEqual(portable_cli.main(['import',*args]),2)
                self.assertIn('--defer-connections',apply.call_args.args[0])
                self.assertEqual(apply.call_args.kwargs['portable_document'],doc)
            with self.assertRaisesRegex(ValueError,'setup_import_required'):
                setup._main(['--defer-connections'])

    def test_backup_cannot_omit_a_configured_provider(self):
        doc = document()
        doc['connections']['one'] = connection()
        with self.assertRaisesRegex(portable.Invalid, 'missing_archived_credential'):
            backup.check_material(doc, {})

    def test_hidden_input_refuses_a_terminal_with_echo(self):
        import getpass
        import warnings
        def insecure(prompt):
            warnings.warn('insecure terminal', getpass.GetPassWarning)
            self.fail('secret input with echo')
        with patch.object(sys.stdin, 'isatty', return_value=True), patch.object(getpass, 'getpass', insecure):
            with self.assertRaisesRegex(portable.Invalid, 'secure_terminal_required'):
                portable_cli.password(None, True)

    def test_resume_cannot_use_blanket_consent_for_import(self):
        from types import SimpleNamespace
        system = SimpleNamespace(_setup_yes=True)
        state = {'setup':{'intent':{'adoption':portable.origin(document())},'approvals':{}}}
        review = setup.review('Import', ['Bind locally'], ['Approve access'], state['setup']['intent'])
        with patch.object(setup,'checkpoint'), self.assertRaisesRegex(ValueError,'explicit_review'):
            setup.approve(state,'local',review,system,input_fn=None,output_fn=None,interactive=False)
        self.assertFalse(state['setup']['approvals'])

    def test_direct_import_resumes_only_the_saved_document(self):
        doc = document()
        state = {'setup':{'phase':'host_review','intent':{'adoption':portable.origin(doc)}}}
        args = dict(interactive=False,output_fn=lambda text:None,approvals={})
        with patch.object(setup,'load_state',return_value=state), \
                patch.object(setup,'execution_plan',side_effect=AssertionError('second installation')), \
                patch.object(setup,'run_setup') as run:
            with self.assertRaisesRegex(ValueError,'setup_enable_original_required'):
                setup.enable_execution(object(),**args)
            changed = copy.deepcopy(doc)
            changed['settings']['display_name'] = 'another'
            with self.assertRaisesRegex(ValueError,'setup_import_changed'):
                setup.enable_execution(object(),portable_document=changed,**args)
            run.assert_not_called()
            setup.enable_execution(object(),portable_document=doc,**args)
            run.assert_called_once()

    def test_import_only_applies_the_reviewed_destination_plan(self):
        from types import SimpleNamespace
        system = SimpleNamespace(_setup_yes=False)
        doc = document()
        intent = {'created_ms':100, 'choices':portable.setup_choices(doc,'alice',100),
                  'release_sha256':'a'*64, 'adoption':portable.origin(doc)}
        review = setup.review('Import', ['New identity'], ['Review access'], intent)
        planned = dict(plan=intent, review=review, plan_sha256=review['approval_token'])
        saved = dict(phase='installed',intent_sha256='0'*64, approvals={'installation':'1'*64})
        state = {'setup':saved}
        with patch.object(setup,'load_state',return_value=state), \
                patch.object(setup,'execution_plan',return_value=planned) as plan, \
                patch.object(setup,'checkpoint') as checkpoint, patch.object(setup,'run_setup') as run:
            options = dict(interactive=False,output_fn=lambda text:None,portable_document=doc,
                           approvals={'installation':review['approval_token']})
            changed = copy.deepcopy(planned)
            changed['plan']['choices']['operator'] = 'another'
            with self.assertRaisesRegex(ValueError, 'setup_plan_changed'):
                setup.enable_execution(system,reviewed_plan=changed,**options)
            checkpoint.assert_not_called()
            run.assert_not_called()
            self.assertEqual(saved['phase'],'installed')
            setup.enable_execution(system,reviewed_plan=planned,**options)
            self.assertEqual(plan.call_args.kwargs['now_ms'],100)
            self.assertEqual(saved['intent'],intent)
            checkpoint.assert_called_once_with(state,system)
            run.assert_called_once()

    def test_provider_rebind_retains_timeout_without_grant(self):
        original = connection()
        choice = connections.choices()
        choice['options'] = dict(session_ms=60000, trust_mode='provider_tunnel_id', tunnel=original['binding'])
        choice['adoption'] = original
        client = connections.NativeModel()
        request = guided.build_configuration_request(client, choice, connections.slot(), 'owner', 'a'*32)
        row = request['mutation']['configuration']['connections']['one']
        self.assertEqual(portable.connection_intent(row), original)
        self.assertFalse(choice['authorize'])
        self.assertEqual(client.requests, [])
        choice['adoption'] = copy.deepcopy(original)
        choice['adoption']['binding']['id'] = 'tunnel_'+'b'*32
        with self.assertRaisesRegex(guided.ConnectionError,'provider_resource_changed'):
            guided.build_configuration_request(client, choice, connections.slot(), 'owner', 'a'*32)

    def test_protected_export_roundtrip_and_public_entry(self):
        doc = document()
        with tempfile.TemporaryDirectory() as root:
            target = Path(root)/'saved.json'
            protected_export(target, doc)
            self.assertEqual(target.stat().st_mode & 0o777, 0o600)
            self.assertEqual(backup.read(target), (doc, {}))
            with self.assertRaises(FileExistsError):
                protected_export(target, doc)
            with self.assertRaises(ConfigurationError):
                protected_export(Path(root)/'large', {'value':'x'*262144})
            self.assertFalse((Path(root)/'large').exists())
            result = subprocess.run([sys.executable,'-B',str(Path(__file__).with_name('facade.py')),
                'configure','import',str(target),'--plan','--json'],capture_output=True,timeout=10)
            self.assertEqual(result.returncode,0,result.stderr)
            outcome = json.loads(result.stdout)
            self.assertEqual(outcome['binding'],'new_identity_required')
            self.assertFalse(outcome['grants_imported'])
            self.assertNotIn('Alice',result.stdout.decode())

    @unittest.skipUnless(Path('/usr/bin/gpg').is_file(), 'OpenPGP unavailable')
    def test_backup_creation_without_a_session_agent(self):
        # A logged-in developer may have an agent. Use only a fresh home here.
        invoke = subprocess.run
        homes = []
        with tempfile.TemporaryDirectory() as home:
            def isolated(argv, **kwargs):
                self.assertEqual(argv[0], '/usr/bin/gpg')
                path = Path(kwargs['env'].setdefault('GNUPGHOME', home))
                self.assertEqual(path.stat().st_mode & 0o777, 0o700)
                homes.append(path)
                return invoke(argv, **kwargs)

            password = os.urandom(24).hex().encode()
            with patch.object(backup.subprocess, 'run', isolated):
                data = backup.gpg(b'clean account', password, encrypt=True)
                self.assertEqual(backup.gpg(data, password, encrypt=False), b'clean account')
            self.assertFalse(list(Path(home).iterdir()))
            self.assertEqual(len(homes), 2)
            self.assertFalse(any(path.exists() for path in homes))

    @unittest.skipUnless(Path('/usr/bin/gpg').is_file(), 'OpenPGP unavailable')
    def test_partial_encryption_output_is_rejected(self):
        failed = subprocess.CompletedProcess([], 2, b'partial output', b'')
        with patch.object(backup.subprocess, 'run', return_value=failed):
            with self.assertRaisesRegex(ValueError, 'backup_encryption_failed'):
                backup.gpg(b'data', os.urandom(24).hex().encode(), encrypt=True)

    @unittest.skipUnless(Path('/usr/bin/gpg').is_file(), 'OpenPGP unavailable')
    def test_encrypted_secret_roundtrip_and_wrong_key(self):
        doc = document()
        doc['connections']['one'] = connection()
        password = os.urandom(24).hex().encode()
        key = os.urandom(20).hex()
        material = {'one': {op: {'api_key':key} for op in ('metadata','tunnel')}}
        with tempfile.TemporaryDirectory() as root:
            target = Path(root)/'backup.gpg'
            target.write_bytes(backup.pack(doc, material, password))
            self.assertEqual(backup.read(target,password), (doc,material))
            self.assertNotIn(key, json.dumps(portable_cli.summary(doc, material)))
            with self.assertRaises(portable.Invalid):
                backup.read(target, os.urandom(24).hex().encode())
            raw = bytearray(target.read_bytes())
            raw[-1] ^= 1
            target.write_bytes(raw)
            with self.assertRaises(portable.Invalid):
                backup.read(target, password)

    def test_non_interactive_never_prompts_or_imports_an_approval(self):
        with patch('builtins.input', side_effect=AssertionError), patch.object(guided,'apply_review') as apply:
            result = {'status':'review_required'}
            self.assertIs(guided.continue_reviews(result, object(), interactive=False), result)
            apply.assert_not_called()
        with tempfile.TemporaryDirectory() as root:
            path = Path(root)/'doc'
            protected_export(path,document())
            with patch.object(setup,'resources') as resources:
                with self.assertRaisesRegex(ValueError,'explicit_review'):
                    setup._main(['--import', str(path), '--yes'])
                resources.assert_not_called()
