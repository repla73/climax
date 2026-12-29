"""Retained native-result validation using explicit synthetic test fixtures.

These fixtures do not execute a compiler, create an owner or qualify a package.
"""
from copy import deepcopy
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

import completion_profile_build as builder
import completion_profile_qualify as q
import completion_profile_source as source
import completion_storage as storage
from release_closure import canonical, digest


class OrdinaryEvidenceTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(); self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name); self.output = self.root / 'ordinary'; self.output.mkdir()
        self.target = 'linux-x86_64-glibc'
        self.source = {'schema': 'climax.development-source/1', 'base_revision': 'f' * 40,
            'files': [{'path': name, 'sha256': sha} for name, sha in source.SOURCE_PINS.items()]}
        self.raw_source = (json.dumps(self.source, indent=2) + '\n').encode()
        self.source_sha = digest(self.raw_source)
        self.binary_bytes = {name: ('test-only-inert-' + name).encode() for name in q.IMAGES}
        self.images = {name: digest(raw) for name, raw in self.binary_bytes.items()}
        self.runtime = {'schema': 'test-only-runtime-inputs', 'target': self.target}
        self.lock = {'schema': 'climax.native-target-build-inputs/2', 'target': self.target,
            'runtime_lock_sha256': digest(canonical(self.runtime)), 'cargo_jobs': 2,
            'tools': {'compiler': '/usr/bin/test-only-compiler', 'archiver': '/usr/bin/test-only-archiver'}}
        self.roots = {'rust': '/fixture/rust', 'node': '/fixture/node', 'sqlite': '/fixture/sqlite'}
        self.proof = {'schema': 'climax.native-target-build-proof/1', 'build_lock': self.lock,
            'source_manifest_sha256': self.source_sha, 'cargo': [{'test_only': True}]}
        self.contents = {**self.binary_bytes, 'provenance/source.json': self.raw_source,
            'provenance/native-target-build-lock.json': canonical(self.lock),
            'provenance/runtime-inputs.json': canonical(self.runtime),
            'provenance/build-inputs.json': canonical(self.proof),
            'compatibility.json': Path(__file__).with_name('compatibility-checkpoint.json').read_bytes()}
        self.manifest = {'schema': 'climax.linux-release/1', 'profile': source.EXECUTION_PROFILE,
            'platform': self.target, 'files': [{'path': name, 'sha256': digest(raw),
                'bytes': len(raw), 'mode': 0o555 if name.startswith('bin/') else 0o444}
                for name, raw in self.contents.items()]}
        self.environment = q.expected_environment(self.lock, self.roots, self.target)
        identity = {'source_sha256': self.source_sha, 'build_lock_sha256': digest(canonical(self.lock)),
            'runtime_lock_sha256': digest(canonical(self.runtime)), 'cargo_sha256': digest(canonical(self.proof['cargo']))}
        build = self.invocation(q.build_command('<rust>'))
        build.update(schema=q.BUILD, rebuilt_images=self.images, cargo=self.proof['cargo'], before=identity, after=identity)
        self.values = {'manifest': self.manifest, 'source': self.source, 'build_lock': self.lock,
            'runtime_lock': self.runtime, 'build_proof': self.proof, 'toolchain_roots': self.roots, 'native_build': build}
        for i, (package, selector) in enumerate(q.CHECKS):
            check = self.invocation(q.test_command('<rust>', package, selector))
            check.update(schema=q.CHECK, package=package, selector=selector,
                stdout='running 1 test\ntest ' + selector + ' ... ok\n'
                'test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 12 filtered out; finished in 0.01s\n')
            self.values['check-' + str(i)] = check

    def invocation(self, command):
        value = {'command': command, 'cwd': '<scratch>/source', 'environment': deepcopy(self.environment),
                 'returncode': 0, 'stdout': '', 'stderr': ''}
        value['invocation_sha256'] = digest(canonical({key: value[key] for key in ('command', 'cwd', 'environment')}))
        return value

    def write(self, name, raw):
        path = self.output / (name + '.json')
        if path.exists(): path.chmod(0o600)
        path.write_bytes(raw); path.chmod(0o444)
        return {'path': path.name, 'sha256': digest(raw)}

    def receipt(self):
        refs = {name: self.write(name, self.raw_source if name == 'source' else canonical(value))
                for name, value in self.values.items()}
        value = {'schema': q.RECEIPT, 'scope': 'source-calculation-and-native-edge-checks/1',
            'source_sha256': self.source_sha, 'platform': self.target, 'native_images': self.images, 'artifacts': refs}
        self.write('receipt', canonical(value)); return self.output / 'receipt.json', value

    def verify(self):
        path, _ = self.receipt()
        return q.verify_ordinary_receipt(path, self.source_sha, self.images, self.target)

    def test_exact_results_verified_without_executing_native_or_losing_raw_source(self):
        with patch.object(q.subprocess, 'run', side_effect=AssertionError('verification must be read-only')):
            checks = self.verify()
        self.assertEqual([row['route'] for row in checks], ['ordinary'])
        self.assertEqual((self.output / 'source.json').read_bytes(), self.raw_source)
        self.assertNotIn('qualification', json.dumps(checks))

    def test_zero_selected_ignored_or_failed_test_never_becomes_pass(self):
        original = deepcopy(self.values['check-0'])
        for stdout, code in [('running 0 tests\ntest result: ok. 0 passed; 0 failed; 0 ignored;', 0),
                             (original['stdout'].replace('0 ignored', '1 ignored'), 0),
                             (original['stdout'], 1), (original['stdout'], False)]:
            self.values['check-0'] = dict(original, stdout=stdout, returncode=code)
            with self.subTest(stdout=stdout, code=code), self.assertRaises(ValueError): self.verify()

    def test_new_selector_or_nonoffline_command_refuses_despite_rehashed_invocation(self):
        for mutation in ('selector', 'command'):
            changed = deepcopy(self.values['check-0'])
            if mutation == 'selector': changed['selector'] = 'unrelated_smoke'
            else: changed['command'].remove('--offline')
            changed['invocation_sha256'] = digest(canonical({key: changed[key] for key in ('command', 'cwd', 'environment')}))
            with patch.dict(self.values, {'check-0': changed}), self.assertRaisesRegex(ValueError, 'invocation'):
                self.verify()

    def test_rebuilt_native_bytes_and_before_after_cargo_are_required(self):
        for field in ('rebuilt_images', 'after'):
            changed = deepcopy(self.values['native_build'])
            if field == 'rebuilt_images': changed[field]['bin/climax-supervisor-service'] = 'e' * 64
            else: changed[field]['cargo_sha256'] = 'e' * 64
            with patch.dict(self.values, {'native_build': changed}), self.subTest(field=field), self.assertRaises(ValueError):
                self.verify()

    def test_arbitrary_environment_cannot_hide_skipped_assertions(self):
        changed = deepcopy(self.values)
        for key in ('native_build', *('check-' + str(i) for i in range(len(q.CHECKS)))):
            changed[key]['environment']['RUSTFLAGS'] += ' --cfg skip_checks'
            changed[key]['invocation_sha256'] = digest(canonical({name: changed[key][name]
                for name in ('command', 'cwd', 'environment')}))
        with patch.object(self, 'values', changed), self.assertRaisesRegex(ValueError, 'input_drift'): self.verify()

    def test_source_premise_change_refuses_even_if_receipt_subject_rebound(self):
        self.source['files'][0]['sha256'] = 'e' * 64
        self.raw_source = canonical(self.source); self.source_sha = digest(self.raw_source)
        with self.assertRaisesRegex(ValueError, 'source_changed'): self.verify()

    def test_copied_artifacts_resolve_original_paths_without_accessing_original_directory(self):
        path, _ = self.receipt()
        raws = {str(item): item.read_bytes() for item in self.output.iterdir()}
        index = {'native_artifacts': [{'original_path': name, 'path': 'provenance/completion-native/' + str(i) + '.json',
                  'sha256': digest(raw)} for i, (name, raw) in enumerate(raws.items())],
                 'native_receipts': {'ordinary': str(path), 'storage': str(self.output / 'manifest.json')}}
        contents = {row['path']: raws[row['original_path']] for row in index['native_artifacts']}
        reader = storage.evidence_artifact_reader(index, lambda name, limit: contents[name])
        with patch.object(q, '_read', side_effect=AssertionError('original paths unavailable')):
            q.verify_ordinary_receipt(path, self.source_sha, self.images, self.target, reader=reader)
        contents[index['native_artifacts'][0]['path']] += b' '
        with self.assertRaisesRegex(ValueError, 'artifact_changed'):
            q.verify_ordinary_receipt(path, self.source_sha, self.images, self.target, reader=reader)

    def storage_fixture(self):
        # Reuse the separate verifier's explicit owner/WAL model; custody alone
        # is modeled there. Every digest, binding and replay invariant runs.
        from test_completion_profile_native import NativeEvidenceTests
        native = NativeEvidenceTests(); native.setUp(); self.addCleanup(native.doCleanups)
        native.source_raw = self.raw_source; native.source_sha = self.source_sha; native.images = self.images
        native.manifest = self.manifest; package_sha = digest(canonical(self.manifest))
        native.package = {'path': '/opt/climax/releases/' + package_sha, 'sha256': package_sha}
        native.request.update(package=native.package, source_sha256=self.source_sha, native_images=self.images)
        native.binding.update(request_sha256=digest(canonical(native.request)), package=native.package)
        native.checkpoint_request['tool']['manifest'] = {'path': native.package['path'] + '/manifest.json', 'sha256': package_sha}
        native.checkpoint_request['tool']['image_sha256'] = self.images['bin/climax-supervisor-service']
        for value in (native.checkpoint, native.repeated):
            value['checkpoint']['request_sha256'] = digest(canonical(native.checkpoint_request))
        for value in (native.before, native.after): value['subject'] = native.binding
        native.values.update(source=self.source, manifest=self.manifest)
        return native.receipt()[0]

    def test_aggregate_and_build_preserve_actual_raw_artifacts_and_recompute_complete_recipe(self):
        ordinary, _ = self.receipt(); native = self.storage_fixture()
        package = self.root / 'package'; package.mkdir(mode=0o755)
        for name, raw in self.contents.items():
            target = package / name; target.parent.mkdir(mode=0o755, parents=True, exist_ok=True)
            target.write_bytes(raw); target.chmod(0o444)
        out = self.root / 'evidence'
        with patch.object(q, 'package_subject', return_value=(self.manifest, self.source, self.raw_source, self.images)):
            result = q.produce_evidence(package, digest(canonical(self.manifest)), ordinary, native, out)
        self.assertEqual(result['production_qualification'], 'not_established')
        built = builder.assemble(package, Path(result['path']), result['sha256'], platform=self.target)
        self.assertEqual(built['qualification'], 'separate_target_evidence_required')
        evidence = json.loads(Path(result['path']).read_bytes())
        self.assertEqual({row['route'] for row in evidence['native_checks']}, {'ordinary', 'maintenance', 'recovery'})
        for row in evidence['native_artifacts']:
            self.assertEqual((package / row['path']).read_bytes(), (out / row['path']).read_bytes())
        self.assertEqual(json.loads((package / storage.PROFILE_ASSET).read_bytes())['profiles'][0]['name'],
                         'source-separated-ordinary-v1')
        changed = next(row for row in evidence['native_artifacts'] if row['original_path'] == str(ordinary))
        target = out / changed['path']; target.chmod(0o600); target.write_bytes(b'{}'); target.chmod(0o444)
        with self.assertRaisesRegex(ValueError, 'artifact_changed'):
            builder.assemble(package, Path(result['path']), result['sha256'], platform=self.target)

    def test_aggregate_bound_refuses_before_creating_output_and_includes_raw_closure(self):
        ordinary, _ = self.receipt(); native = self.storage_fixture()
        package = self.root / 'package'; package.mkdir(mode=0o755)
        (package / 'compatibility.json').write_bytes(self.contents['compatibility.json'])
        out = self.root / 'bounded-evidence'
        with patch.object(q, 'package_subject', return_value=(self.manifest, self.source, self.raw_source, self.images)):
            for maximum in (True, 0, 1):
                with self.subTest(maximum=maximum), self.assertRaisesRegex(ValueError, 'output_bound'):
                    q.produce_evidence(package, digest(canonical(self.manifest)), ordinary, native, out,
                                       maximum_output_bytes=maximum)
                self.assertFalse(out.exists())
            result = q.produce_evidence(package, digest(canonical(self.manifest)), ordinary, native, out,
                                        maximum_output_bytes=256 * 1024**2)
            envelope_only = len(Path(result['path']).read_bytes())
            second = self.root / 'envelope-only-bound'
            with self.assertRaisesRegex(ValueError, 'output_bound'):
                q.produce_evidence(package, digest(canonical(self.manifest)), ordinary, native, second,
                                   maximum_output_bytes=envelope_only)
            self.assertFalse(second.exists())


class CargoRebuiltImageTests(unittest.TestCase):
    """Cargo-private hard links never weaken packaged-file custody rules."""

    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.release = Path(self.temp.name) / 'cargo' / 'release'
        self.deps = self.release / 'deps'
        self.deps.mkdir(mode=0o700, parents=True)
        self.name = 'climax-broker-service'
        self.path = self.release / self.name
        self.payload = b'\x7fELF' + b'private-cargo-test' * 16
        self.path.write_bytes(self.payload)
        self.path.chmod(0o755)

    def paired(self):
        other = self.deps / 'climax_broker_service-0123456789abcdef'
        other.hardlink_to(self.path)
        return other

    def test_private_single_link_and_cargo_pair_are_both_verified(self):
        expected = digest(self.payload)
        self.assertEqual(q.rebuilt_image_digest(self.release, self.name, len(self.payload)), expected)
        twin = self.paired()
        self.assertEqual(q.rebuilt_image_digest(self.release, self.name, len(self.payload)), expected)
        self.assertEqual(twin.stat().st_ino, self.path.stat().st_ino)
        from release_closure import regular
        with self.assertRaisesRegex(ValueError, 'package_nonregular'):
            regular(self.release, self.name)

    def test_external_hardlink_and_extra_link_refuse(self):
        outside = Path(self.temp.name) / 'outside'
        outside.hardlink_to(self.path)
        with self.assertRaisesRegex(ValueError, 'rebuilt_hardlink'):
            q.rebuilt_image_digest(self.release, self.name, len(self.payload))
        outside.unlink()
        self.paired()
        outside.hardlink_to(self.path)
        with self.assertRaisesRegex(ValueError, 'rebuilt_image'):
            q.rebuilt_image_digest(self.release, self.name, len(self.payload))

    def test_bad_pair_name_symlink_changed_size_and_mode_refuse(self):
        wrong = self.deps / 'unrelated-0123456789abcdef'
        wrong.hardlink_to(self.path)
        with self.assertRaisesRegex(ValueError, 'rebuilt_hardlink'):
            q.rebuilt_image_digest(self.release, self.name, len(self.payload))
        wrong.unlink()
        with self.assertRaisesRegex(ValueError, 'rebuilt_image'):
            q.rebuilt_image_digest(self.release, self.name, len(self.payload) + 1)
        self.path.chmod(0o777)
        with self.assertRaisesRegex(ValueError, 'rebuilt_image'):
            q.rebuilt_image_digest(self.release, self.name, len(self.payload))
        self.path.chmod(0o755)
        self.path.unlink()
        self.path.symlink_to(self.deps / 'another-file')
        with self.assertRaisesRegex(ValueError, 'rebuilt_image'):
            q.rebuilt_image_digest(self.release, self.name, len(self.payload))

    def test_diagnostics_are_read_only_and_survive_later_failure(self):
        logs = Path(self.temp.name) / 'command-logs'
        logs.mkdir(mode=0o700)
        q.retain_command_output(logs, 'native-build', b'compiled\n', b'warning\n')
        self.assertEqual((logs / 'native-build.stdout').read_bytes(), b'compiled\n')
        self.assertEqual((logs / 'native-build.stderr').read_bytes(), b'warning\n')
        with self.assertRaisesRegex(ValueError, 'output_exists'):
            q.retain_command_output(logs, 'native-build', b'changed', b'changed')
        with self.assertRaisesRegex(ValueError, 'diagnostic_label'):
            q.retain_command_output(logs, '../other', b'', b'')


if __name__ == '__main__': unittest.main()
