"""Disposable semantic and executable-reader closure tests; no production state."""
from copy import deepcopy
import importlib.util
import json
from pathlib import Path
import shutil
import stat
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).parent))
import release_compatibility as compat
import release_closure as closure

SOURCE = Path(__file__).parent


class CompatibilityTests(unittest.TestCase):
    def test_logical_admin_reservation_rejects_old_fallback_and_restore_reader(self):
        capability = 'broker.admin-reservation/1'
        self.assertIn(capability, self.policy['domains']['broker']['writes'])
        old = deepcopy(self.policy)
        for field in ['reads', 'writes']:
            old['domains']['broker'][field].remove(capability)
        # Retained new history is checked before advertised writes.
        with self.assertRaisesRegex(ValueError, 'unreadable_history:broker'):
            compat.require_pair(self.policy, old, self.requirements)
        with self.assertRaisesRegex(ValueError, 'unreadable_history:broker'):
            compat.require_current(old, self.requirements)
        proof = deepcopy(self.policy['domains']['broker'])
        proof.pop('migration_id')
        proof.update(schema='climax.reader-capabilities/1', domain='broker')
        proof['writes'].remove(capability)
        with self.assertRaisesRegex(ValueError, 'native_capability_mismatch:broker:writes'):
            compat.require_native_capabilities(self.policy, 'broker', proof)

    def test_logical_admin_reservation_new_write_rejected_before_history_exists(self):
        capability = 'broker.admin-reservation/1'
        old = deepcopy(self.policy)
        for field in ['reads', 'writes']:
            old['domains']['broker'][field].remove(capability)
        before_history = deepcopy(self.requirements)
        before_history['domains']['broker']['history'].remove(capability)
        # New writes remain enabled/advertised even before their first record.
        self.assertIn(capability, before_history['domains']['broker']['enabled_writes'])
        self.assertIn(capability, self.requirements['domains']['broker']['history'])
        with self.assertRaisesRegex(ValueError, 'unreadable_new_write:broker'):
            compat.require_pair(self.policy, old, before_history)

    def setUp(self):
        self.policy = json.loads((SOURCE / 'compatibility.json').read_text())
        # Exercise these fixed native domains regardless of later modules.
        self.policy['domains'] = {name: value for name, value in self.policy['domains'].items() if name in ['broker', 'supervisor']}
        self.requirements = {'schema': 'climax.recovery-requirements/1', 'domains': {
            domain: {'store_format': spec['store_format'], 'history': spec['reads'], 'enabled_writes': spec['writes'], 'recovery': spec['recovery']}
            for domain, spec in self.policy['domains'].items()}}

    def test_preserving_update_negotiates_all_authority_storage_writes(self):
        for filename in ('compatibility.json', 'compatibility-checkpoint.json'):
            with self.subTest(policy=filename):
                policy = json.loads((SOURCE / filename).read_bytes())
                old = deepcopy(policy)
                for field in ('reads', 'writes'):
                    old['domains']['authority'][field] = sorted(
                        set(old['domains']['authority'][field]) - compat.AUTHORITY_STORAGE_WRITES)
                original = {'schema': 'climax.recovery-requirements/1', 'domains': {
                    name: {'store_format': row['store_format'], 'history': row['reads'],
                           'enabled_writes': row['writes'], 'recovery': row['recovery']}
                    for name, row in old['domains'].items()}}
                selected = compat.lifecycle_required_writes(policy, original)
                self.assertLessEqual(compat.AUTHORITY_STORAGE_WRITES, set(selected['authority']))
                with self.assertRaisesRegex(ValueError, 'lifecycle_capability_unavailable:authority'):
                    compat.lifecycle_required_writes(old, original)
                original['domains']['authority']['enabled_writes'] = selected['authority']
                with self.assertRaisesRegex(ValueError, 'unreadable_new_write:authority'):
                    compat.require_pair(policy, old, original)
                self.assertTrue(compat.require_pair(policy, policy, original)['compatible'])

    def test_shipped_profiles_preserve_all_domains_and_refuse_implicit_conversion(self):
        legacy = json.loads((SOURCE / 'compatibility.json').read_bytes())
        checkpoint = json.loads((SOURCE / 'compatibility-checkpoint.json').read_bytes())
        for number, policy, other in ((1, legacy, checkpoint), (2, checkpoint, legacy)):
            with self.subTest(broker=number):
                domains = policy['domains']
                self.assertTrue({'authority', 'broker', 'supervisor'} <= set(domains))
                self.assertEqual(domains['broker']['store_format'], f'climax.broker-store/{number}')
                requirements = {'schema': 'climax.recovery-requirements/1', 'domains': {
                    name: {'store_format': row['store_format'], 'history': row['reads'],
                           'enabled_writes': row['writes'], 'recovery': row['recovery']}
                    for name, row in domains.items()}}
                current = compat.require_current(policy, requirements)
                self.assertFalse(current['activation_authorized'])
                self.assertFalse(current['rollback_available'])
                self.assertTrue(compat.require_pair(policy, deepcopy(policy), requirements)['compatible'])
                with self.assertRaisesRegex(ValueError, 'incompatible_store_format:broker'):
                    compat.require_current(other, requirements)
                with self.assertRaisesRegex(ValueError, 'incompatible_store_format:broker'):
                    compat.require_pair(policy, other, requirements)

    def test_pair_accepts_current_semantics_and_recovery(self):
        self.assertTrue(compat.require_pair(self.policy, self.policy, self.requirements)['compatible'])

    def test_current_semantics_do_not_claim_fallback_or_activation(self):
        result = compat.require_current(self.policy, self.requirements)
        self.assertEqual(result['schema'], 'climax.semantic-current-check/1')
        self.assertTrue(result['compatible'])
        self.assertIsNone(result['fallback'])
        self.assertFalse(result['rollback_available'])
        self.assertFalse(result['activation_authorized'])

    def test_current_selection_cannot_omit_existing_history_or_recovery(self):
        for field, capability, error in [('history', 'broker.unknown/1', 'unreadable_history'),
                                         ('recovery', 'original-owner-unknown/1', 'unsupported_recovery')]:
            with self.subTest(field=field):
                requirements = deepcopy(self.requirements)
                requirements['domains']['broker'][field].append(capability)
                with self.assertRaisesRegex(ValueError, error):
                    compat.require_current(self.policy, requirements)
        requirements = deepcopy(self.requirements)
        requirements['domains'].pop('supervisor')
        with self.assertRaisesRegex(ValueError, 'semantic_domain_coverage'):
            compat.require_current(self.policy, requirements)

    def test_current_selection_requires_store_and_enabled_writer_capabilities(self):
        requirements = deepcopy(self.requirements)
        requirements['domains']['broker']['store_format'] = 'foreign.store/1'
        with self.assertRaisesRegex(ValueError, 'incompatible_store_format'):
            compat.require_current(self.policy, requirements)
        policy, requirements = deepcopy(self.policy), deepcopy(self.requirements)
        policy['domains']['broker']['reads'].append('broker.read-only/1')
        requirements['domains']['broker']['enabled_writes'].append('broker.read-only/1')
        with self.assertRaisesRegex(ValueError, 'unwritable_enabled_capability'):
            compat.require_current(policy, requirements)
        requirements['domains']['broker']['enabled_writes'][-1] = 'broker.unknown/1'
        with self.assertRaisesRegex(ValueError, 'unreadable_new_write'):
            compat.require_current(policy, requirements)

    def test_current_selection_cannot_use_legacy_coarse_policy(self):
        policy = deepcopy(self.policy)
        policy['schema'] = compat.V1
        policy.pop('domains')
        policy.update(pi_update='same_worker_only', legacy_releases=[])
        with self.assertRaisesRegex(ValueError, 'semantic_compatibility_required'):
            compat.require_current(policy, self.requirements)

    def test_v3_does_not_reinterpret_v2_image_restrictions_or_invent_legacy_releases(self):
        self.assertEqual(self.policy['schema'], compat.V3)
        self.assertNotIn('pi_update', self.policy)
        self.assertNotIn('legacy_releases', self.policy)
        old = dict(deepcopy(self.policy), schema=compat.V2, pi_update='same_worker_only', legacy_releases=[])
        self.assertIs(compat.validate_policy(old), old)
        self.assertTrue(compat.require_pair(old, old, self.requirements)['compatible'])
        with self.assertRaisesRegex(ValueError, 'current_compatibility_required'):
            compat.require_current(old, self.requirements)
        with self.assertRaisesRegex(ValueError, 'compatibility_schema_mismatch'):
            compat.require_pair(self.policy, old, self.requirements)
        old['pi_update'] = 'activation_selected'
        with self.assertRaisesRegex(ValueError, 'unsupported_durable_contract'):
            compat.validate_policy(old)
        for field, value in [('pi_update', 'same_worker_only'), ('legacy_releases', [])]:
            with self.subTest(field=field), self.assertRaisesRegex(ValueError, 'compatibility_fields'):
                compat.validate_policy(dict(self.policy, **{field: value}))

    def test_v3_json_schema_matches_current_metadata_and_rejects_obsolete_fields(self):
        import jsonschema
        schema = json.loads((SOURCE.parents[2] / 'schemas/climax/v1/runtime-compatibility.schema.json').read_bytes())
        jsonschema.Draft202012Validator.check_schema(schema)
        validator = jsonschema.Draft202012Validator(schema)
        validator.validate(self.policy)
        for field, value in [('pi_update', 'same_worker_only'), ('legacy_releases', [])]:
            with self.subTest(field=field), self.assertRaises(jsonschema.ValidationError):
                validator.validate(dict(self.policy, **{field: value}))

    def test_legacy_v1_remains_readable_but_not_post_expansion_fallback(self):
        old = deepcopy(self.policy)
        old['schema'] = compat.V1
        old.pop('domains')
        old.update(pi_update='same_worker_only', legacy_releases=[])
        self.assertIs(compat.validate_policy(old), old)
        with self.assertRaisesRegex(ValueError, 'semantic_compatibility_required'):
            compat.require_pair(self.policy, old, self.requirements)

    def test_same_semver_does_not_hide_unreadable_issued_cancel(self):
        old = deepcopy(self.policy)
        old['domains']['broker']['reads'].remove('broker.issued-cancel/1')
        old['domains']['broker']['writes'].remove('broker.issued-cancel/1')
        with self.assertRaisesRegex(ValueError, 'unreadable_history'):
            compat.require_pair(self.policy, old, self.requirements)

    def test_disabled_feature_does_not_hide_new_writer_semantics(self):
        candidate = deepcopy(self.policy)
        candidate['domains']['broker']['reads'].append('broker.future-event/1')
        candidate['domains']['broker']['writes'].append('broker.future-event/1')
        with self.assertRaisesRegex(ValueError, 'unreadable_new_write'):
            compat.require_pair(candidate, self.policy, self.requirements)

    def test_required_recovery_cannot_be_omitted(self):
        fallback = deepcopy(self.policy)
        fallback['domains']['supervisor']['recovery'] = []
        with self.assertRaisesRegex(ValueError, 'unsupported_recovery'):
            compat.require_pair(self.policy, fallback, self.requirements)

    def test_missing_domain_or_unknown_history_fails_closed(self):
        value = deepcopy(self.requirements)
        value['domains'].pop('supervisor')
        with self.assertRaisesRegex(ValueError, 'semantic_domain_coverage'):
            compat.require_pair(self.policy, self.policy, value)
        value = deepcopy(self.requirements)
        value['domains']['broker']['history'].append('broker.unknown/1')
        with self.assertRaisesRegex(ValueError, 'unreadable_history'):
            compat.require_pair(self.policy, self.policy, value)

    def test_invalid_and_duplicated_capabilities_rejected(self):
        for values in [['broker.history/1', 'broker.history/1'], ['unversioned'], ['../escape'], [None]]:
            with self.subTest(values=values):
                value = deepcopy(self.policy)
                value['domains']['broker']['reads'] = values
                with self.assertRaises(ValueError):
                    compat.validate_policy(value)

    def test_no_writer_without_reader(self):
        value = deepcopy(self.policy)
        value['domains']['broker']['writes'].append('broker.unknown/1')
        with self.assertRaisesRegex(ValueError, 'writer_without_reader'):
            compat.validate_policy(value)


class ClosureTests(CompatibilityTests):
    def setUp(self):
        super().setUp()
        # Unlike pure single-domain set algebra, a product closure always has
        # all three core native domains, independent of its claimed requirements.
        self.policy = json.loads((SOURCE / 'compatibility.json').read_text())
        self.requirements = {'schema': 'climax.recovery-requirements/1', 'domains': {
            domain: {'store_format': spec['store_format'], 'history': list(spec['reads']),
                     'enabled_writes': list(spec['writes']), 'recovery': list(spec['recovery'])}
            for domain, spec in self.policy['domains'].items()}}
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.candidate = self.package('candidate')
        self.fallback = self.package('fallback')

    def package(self, flavor, *, policy=None, native_policy=None, unresolved=None):
        policy = self.policy if policy is None else policy
        native_policy = policy if native_policy is None else native_policy
        out = self.root / ('stage-' + flavor)
        out.mkdir(mode=0o700)
        data = {'compatibility.json': closure.canonical(policy), 'flavor': flavor.encode(),
                'application/provider-bridge.mjs': b'// fixture provider bundle', 'runtime/cloudflared': b'fixture cloudflared'}
        executable = set()
        for domain, spec in native_policy.get('domains', {}).items():
            proof = dict(spec, schema='climax.reader-capabilities/1', domain=domain)
            proof.pop('migration_id')
            name = closure.NATIVE[domain]
            argv = ['--reader-capabilities','--store-format',spec['store_format']] if domain=='broker' and spec['store_format']!='climax.broker-store/1' else ['--reader-capabilities']
            data[name] = (f'#!{sys.executable} -B\nimport json,struct,sys\nassert sys.argv[1:] == {argv!r}\nb={closure.canonical(proof)!r}\nsys.stdout.buffer.write(struct.pack("!I", len(b))+b)\n').encode()
            executable.add(name)
        runtime = {'schema': 'climax.runtime-closure/2', 'layout':'climax.private-runtime/1', 'platform': 'linux-x86_64-glibc', 'required_files': sorted(data),
                   'host_dependencies': [], 'unresolved': [] if unresolved is None else unresolved, 'providers': {
                       name: {'artifacts': ['application/provider-bridge.mjs'] + (['runtime/cloudflared'] if name == 'cloudflare' else []),
                              'host_shared': ['tailscaled-localapi'] if name == 'tailscale' else [], 'credential_policy': 'external-scoped-reference'}
                       for name in ['openai', 'cloudflare', 'tailscale']}}
        data['runtime-closure.json'] = closure.canonical(runtime)
        files = []
        for name, raw in data.items():
            path = out / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(raw)
            mode = 0o500 if name in executable else 0o400
            path.chmod(mode)
            files.append({'path': name, 'bytes': len(raw), 'mode': mode, 'sha256': closure.digest(raw)})
        manifest = {'schema': 'climax.linux-release/1', 'platform': 'linux-x86_64-glibc', 'profile': 'fixture-only', 'qualification': 'development_only',
                    'host_dependencies': [], 'files': files}
        raw = closure.canonical(manifest)
        identity = closure.digest(raw)
        (out / 'manifest.json').write_bytes(raw)
        (out / 'manifest.json').chmod(0o400)
        out.rename(self.root / identity)
        return identity

    def verify(self, fallback=None, retained=None):
        fallback = self.fallback if fallback is None else fallback
        # This fixture isolates executable native metadata/semantic negotiation.
        # Runtime completeness is independently tested and is never inferred from
        # these deliberately minimal synthetic package files.
        with patch('runtime_contract.runtime_contract',return_value={'fixture':True}):
            return closure.verify_pair(self.root, self.candidate, fallback, self.requirements, [self.candidate, fallback] if retained is None else retained)

    def verify_current(self, current=None, retained=None, **kwargs):
        current = self.candidate if current is None else current
        with patch('runtime_contract.runtime_contract', return_value={'fixture': True}):
            return closure.verify_current(self.root, current, self.requirements,
                                          [current] if retained is None else retained, **kwargs)

    def test_explicit_checkpoint_current_and_fallback_execute_the_selected_query(self):
        policy=json.loads((SOURCE/'compatibility-checkpoint.json').read_bytes())
        self.requirements={'schema':'climax.recovery-requirements/1','domains':{
            domain:{'store_format':spec['store_format'],'history':list(spec['reads']),
                    'enabled_writes':list(spec['writes']),'recovery':list(spec['recovery'])}
            for domain,spec in policy['domains'].items()}}
        self.candidate=self.package('checkpoint-current',policy=policy)
        result=self.verify_current()
        self.assertTrue(result['offline_closure_verified']);self.assertIsNone(result['fallback'])
        # A retained legacy image is not a compatible /2 fallback.
        before={str(path.relative_to(self.root)):path.read_bytes() for path in self.root.rglob('*') if path.is_file()}
        with self.assertRaisesRegex(ValueError,'incompatible_store_format'):self.verify()
        self.assertEqual({str(path.relative_to(self.root)):path.read_bytes() for path in self.root.rglob('*') if path.is_file()},before)
        self.fallback=self.package('checkpoint-fallback',policy=policy)
        self.assertTrue(self.verify()['offline_closure_verified'])
        self.assertFalse((self.root/'state').exists())

    def test_checkpoint_policy_cannot_substitute_a_default_only_executable(self):
        policy=json.loads((SOURCE/'compatibility-checkpoint.json').read_bytes())
        bad=self.package('checkpoint-false-image',policy=policy,native_policy=self.policy)
        with self.assertRaises(ValueError):self.verify_current(bad)
        self.assertFalse((self.root/'state').exists())

    def test_current_only_closure_executes_only_current_metadata_and_claims_no_rollback(self):
        queried = []
        def metadata(binary):
            queried.append(binary)
            return closure.compiled_capabilities(binary)
        # A second image is not part of this explicit selection or a requirement.
        shutil.rmtree(self.root / self.fallback)
        result = self.verify_current(read_capabilities=metadata)
        self.assertTrue(result['offline_closure_verified'])
        self.assertEqual(result['current'], self.candidate)
        self.assertEqual(result['retained'], [self.candidate])
        self.assertIsNone(result['fallback'])
        self.assertFalse(result['rollback_available'])
        self.assertFalse(result['activation_authorized'])
        self.assertEqual(sorted(queried), sorted(self.root / self.candidate / closure.NATIVE[domain]
                                               for domain in self.policy['domains']))

    def test_current_only_rejects_mismatched_compiled_metadata(self):
        false = deepcopy(self.policy)
        false['domains']['broker']['recovery'] = []
        bad = self.package('current-mismatch', native_policy=false)
        with self.assertRaisesRegex(ValueError, 'native_capability_mismatch'):
            self.verify_current(bad)

    def test_policy_and_requirements_cannot_together_hide_a_core_domain(self):
        for domain in closure.NATIVE:
            with self.subTest(domain=domain):
                policy = deepcopy(self.policy)
                policy['domains'].pop(domain)
                requirements = deepcopy(self.requirements)
                requirements['domains'].pop(domain)
                bad = self.package('omitted-' + domain, policy=policy)
                with patch.object(closure, 'require_runtime_closure') as runtime, \
                        patch.object(closure, 'compiled_capabilities') as reader:
                    with self.assertRaisesRegex(ValueError, 'native_capability_domains'):
                        closure.verify_current(self.root, bad, requirements, [bad], read_capabilities=reader)
                    runtime.assert_not_called(); reader.assert_not_called()
                    with self.assertRaisesRegex(ValueError, 'native_capability_domains'):
                        closure.verify_pair(self.root, bad, self.fallback, requirements,
                                            [bad, self.fallback], read_capabilities=reader)
                    runtime.assert_not_called(); reader.assert_not_called()

    def test_current_only_still_requires_full_runtime_and_inventory(self):
        with self.assertRaisesRegex(ValueError, 'runtime_contract_asset_missing'):
            closure.verify_current(self.root, self.candidate, self.requirements, [self.candidate])
        bad = self.package('current-unresolved', unresolved=['missing-runtime'])
        with self.assertRaisesRegex(ValueError, 'runtime_closure_incomplete'):
            self.verify_current(bad)
        (self.root / self.candidate / 'application/provider-bridge.mjs').unlink()
        with self.assertRaises(FileNotFoundError):
            self.verify_current()

    def test_current_only_verifies_every_explicit_retained_inventory(self):
        (self.root / self.fallback / 'flavor').chmod(0o600)
        with self.assertRaisesRegex(ValueError, 'package_file_identity'):
            self.verify_current(retained=[self.candidate, self.fallback])
        for retained in [[], [self.fallback], [self.candidate, self.candidate], [self.candidate, {}]]:
            with self.subTest(retained=retained), self.assertRaisesRegex(ValueError, 'retained_'):
                self.verify_current(retained=retained)

    def test_current_only_checks_history_and_recovery_after_real_metadata(self):
        self.requirements['domains']['broker']['history'].append('broker.unknown/1')
        with self.assertRaisesRegex(ValueError, 'unreadable_history'):
            self.verify_current()

    def test_closure_cli_requires_explicit_current_or_complete_distinct_pair(self):
        from contextlib import redirect_stdout
        import io
        requirements = self.root / 'requirements.json'
        raw = closure.canonical(self.requirements)
        requirements.write_bytes(raw)
        base = ['release_closure.py', '--releases', str(self.root), '--requirements', str(requirements),
                '--requirements-sha256', closure.digest(raw)]
        for selection in [['--candidate', self.candidate], ['--current', self.candidate, '--fallback', self.fallback]]:
            with patch.object(sys, 'argv', base + selection), self.assertRaisesRegex(ValueError, 'explicit_pair_or_current_required'):
                closure.main()
        output = io.StringIO()
        with patch.object(sys, 'argv', base + ['--current', self.candidate]), \
                patch('runtime_contract.runtime_contract', return_value={'fixture': True}), redirect_stdout(output):
            closure.main()
        result = json.loads(output.getvalue())
        self.assertEqual(result['current'], self.candidate)
        self.assertIsNone(result['fallback'])

    def test_real_subprocess_capability_output_is_verified(self):
        result = self.verify()
        self.assertTrue(result['offline_closure_verified'])
        self.assertFalse(result['activation_authorized'])

    def test_binary_cannot_claim_different_semantics_than_manifest(self):
        false = deepcopy(self.policy)
        false['domains']['broker']['reads'].remove('broker.issued-cancel/1')
        bad = self.package('mismatched', native_policy=false)
        with self.assertRaisesRegex(ValueError, 'native_capability_mismatch'):
            self.verify(bad)

    def test_missing_archive_and_extra_payload_are_rejected(self):
        (self.root / self.fallback / 'application/provider-bridge.mjs').unlink()
        with self.assertRaises(FileNotFoundError):
            self.verify()
        extra = self.package('extra')
        (self.root / extra / 'unexpected').write_bytes(b'extra')
        with self.assertRaisesRegex(ValueError, 'package_inventory'):
            self.verify(extra)

    def test_hardlink_or_symlink_is_not_a_shared_payload_shortcut(self):
        path = self.root / self.fallback / 'flavor'
        path.link_to(self.root / self.fallback / 'hardlink') if hasattr(path, 'link_to') else (self.root / self.fallback / 'hardlink').hardlink_to(path)
        with self.assertRaisesRegex(ValueError, 'package_nonregular'):
            self.verify()
        path.unlink()
        path.symlink_to(self.root / self.candidate / 'flavor')
        with self.assertRaisesRegex(ValueError, 'package_symlink'):
            self.verify()

    def test_missing_retained_genesis_fails_offline(self):
        with self.assertRaises(FileNotFoundError):
            self.verify(retained=[self.candidate, self.fallback, 'a' * 64])

    def test_missing_python_dependencies_cannot_be_called_closed(self):
        bad = self.package('missing-python', unresolved=['unbundled-python-dependencies'])
        with self.assertRaisesRegex(ValueError, 'runtime_closure_incomplete'):
            self.verify(bad)

    def test_declared_empty_unresolved_cannot_hide_missing_real_runtimes(self):
        package=self.root/self.candidate
        manifest=closure.verify_release(package,self.candidate)
        with self.assertRaisesRegex(ValueError,'runtime_contract_asset_missing'):
            closure.require_runtime_closure(package,manifest)

    def test_writable_intermediate_directory_rejected_before_metadata_execution(self):
        (self.root/self.candidate/'application').chmod(0o777)
        with self.assertRaisesRegex(ValueError,'package_directory_unprotected'):
            self.verify()

    def test_root_readable_layout_is_explicit_and_not_an_ownership_claim(self):
        path=self.root/self.candidate
        manifest=json.loads((path/'manifest.json').read_text())
        manifest['code_layout']=closure.ROOT_READABLE
        for row in manifest['files']:
            row['mode'] = 0o555 if row['mode']==0o500 else 0o444
            (path/row['path']).chmod(row['mode'])
        raw=closure.canonical(manifest);(path/'manifest.json').chmod(0o600);(path/'manifest.json').write_bytes(raw)
        identity=closure.digest(raw)
        closure.verify_release(path,identity)
        with self.assertRaisesRegex(ValueError,'root_code_custody'):
            closure.verify_installed_code(path,identity)
        manifest.pop('code_layout');raw=closure.canonical(manifest);(path/'manifest.json').write_bytes(raw)
        with self.assertRaisesRegex(ValueError,'inventory_value'):
            closure.verify_release(path,closure.digest(raw))

    def test_same_release_is_not_a_tested_fallback(self):
        with self.assertRaisesRegex(ValueError, 'distinct_fallback_required'):
            self.verify(self.candidate)


if __name__ == '__main__':
    unittest.main()
