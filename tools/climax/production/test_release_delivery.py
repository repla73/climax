"""Portable transport/package checks. Fixture receipts do not qualify a release."""
import copy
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
import package_distribution as distribution
import completion_profile_build
import completion_storage as completion
import platform_contract as platform
import release_delivery as delivery
from release_closure import canonical, digest


class DeliveryFixture(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.package = self.root / 'candidate'
        self.package.mkdir(mode=0o755)
        self.target = 'linux-x86_64-glibc'
        selected = platform.target(self.target)
        checkout = Path(__file__).resolve().parents[3]
        runtime = (Path(__file__).parent / selected['runtime_inputs']['file']).read_bytes()
        profile = (checkout / 'schemas/climax/v1' / selected['separated_profile']['file']).read_bytes()
        # Reuse modeled process/native reports from the focused verifier tests.
        # Their fixture custody/native execution is explicit; all source math,
        # hashes, package provenance and retained-receipt validators stay real.
        from test_completion_profile_qualify import OrdinaryEvidenceTests
        import completion_profile_qualify as qualify
        fixture = OrdinaryEvidenceTests(); fixture.setUp(); self.addCleanup(fixture.doCleanups)
        source_raw = fixture.raw_source
        sqlite = {'schema': 'climax.sqlite-target-contract/1', 'source_contract_sha256': '1' * 64}
        lock = {'schema': 'climax.native-target-build-inputs/2', 'qualification': 'candidate_inputs_only',
                'target': self.target, 'registry_sha256': platform.REGISTRY_SHA256,
                'runtime_lock_sha256': digest(runtime), 'sqlite': sqlite,
                'sqlite_source_sha256': sqlite['source_contract_sha256'],
                'tools': fixture.lock['tools'], 'cargo_jobs': fixture.lock['cargo_jobs']}
        proof = {'schema': 'climax.native-target-build-proof/1', 'build_lock': lock,
                 'source_manifest_sha256': digest(source_raw), 'cargo': fixture.proof['cargo']}
        contents = {'bin/climax': b'#!/bin/sh\nexit 0\n', 'linux-targets.json': platform.REGISTRY_RAW,
                    **fixture.binary_bytes,
                    'compatibility.json': Path(__file__).with_name('compatibility.json' if
                        getattr(self, 'broker_format', 'climax.broker-store/2') == 'climax.broker-store/1'
                        else 'compatibility-checkpoint.json').read_bytes(),
                    'share/' + selected['separated_profile']['file']: profile,
                    'provenance/native-target-build-lock.json': canonical(lock),
                    'provenance/sqlite-target-contract.json': canonical(sqlite),
                    'provenance/runtime-inputs.json': runtime,
                    'provenance/build-inputs.json': canonical(proof),
                    'provenance/source.json': source_raw}
        for name in ('install.py', 'setup.py', 'host.py', 'completion_storage.py', 'release_compatibility.py', 'installer_checkpoint.py',
                     'services/climax-host-initial-ready.service.in'):
            contents[name] = ('test-only-reader-fixture:' + name).encode()
        rows = []
        for name, raw in contents.items():
            path = self.package / name; path.parent.mkdir(parents=True, exist_ok=True, mode=0o755)
            path.write_bytes(raw); mode = 0o555 if name.startswith('bin/') else 0o444; path.chmod(mode)
            rows.append({'path': name, 'mode': mode, 'bytes': len(raw), 'sha256': digest(raw)})
        self.manifest = {'schema': 'climax.linux-release/1', 'platform': self.target,
                         'qualification': platform.CANDIDATE, 'profile': selected['separated_profile']['ref'],
                         'code_layout': 'root-owned-readable/1',
                         'guided_update_contract': {'schema': 'climax.guided-update-reader/1',
                                                   'read': ['climax.guided-update/' + str(n) for n in range(1, 8)]},
                         'target_build': {'schema': 'climax.native-target-build/1',
                                          'registry_sha256': platform.REGISTRY_SHA256,
                                          'build_lock_sha256': digest(canonical(lock)),
                                          'runtime_lock_sha256': digest(runtime),
                                          'sqlite_contract_sha256': digest(canonical(sqlite))}, 'files': rows}
        fixture.manifest = copy.deepcopy(self.manifest)
        fixture.values.update(manifest=fixture.manifest, build_lock=lock, runtime_lock=json.loads(runtime), build_proof=proof)
        identity = {'source_sha256': digest(source_raw), 'build_lock_sha256': digest(canonical(lock)),
                    'runtime_lock_sha256': digest(runtime), 'cargo_sha256': digest(canonical(proof['cargo']))}
        fixture.values['native_build'].update(before=identity, after=identity)
        ordinary, _ = fixture.receipt()
        # Retain the exact noncanonical runtime input too, under its raw digest.
        ref = fixture.write('runtime_lock', runtime)
        receipt_path = ordinary
        receipt_value = json.loads(receipt_path.read_bytes()); receipt_value['artifacts']['runtime_lock'] = ref
        fixture.write('receipt', canonical(receipt_value))
        native = fixture.storage_fixture()
        self.evidence_dir = self.root / 'reviewed-evidence'
        with patch.object(qualify, 'package_subject', return_value=(fixture.manifest, fixture.source, source_raw, fixture.images)):
            result = qualify.produce_evidence(self.package, digest(canonical(fixture.manifest)), ordinary, native, self.evidence_dir)
        evidence_path = Path(result['path'])
        self.evidence = json.loads(evidence_path.read_bytes())
        completion_profile_build.assemble(self.package, evidence_path, result['sha256'], platform=self.target)
        self.profile = json.loads((self.package / completion.PROFILE_ASSET).read_bytes())
        from release_assembly import inventory
        self.manifest['files'] = inventory(self.package, 'root-owned-readable/1')
        self.raw = canonical(self.manifest); self.identity = digest(self.raw)
        (self.package / 'manifest.json').write_bytes(self.raw); (self.package / 'manifest.json').chmod(0o444)
        self.runtime = patch.object(delivery, 'require_runtime_closure', return_value=None)
        self.runtime.start(); self.addCleanup(self.runtime.stop)

    def receipt(self):
        selected = platform.target(self.target)
        value = {'schema': platform.SIDECAR_SCHEMA, 'current': self.identity,
                 'candidate': self.identity, 'fallback': None,
                 'artifacts': {self.identity: {'platform': self.target,
                                               'build_lock_sha256': self.manifest['target_build']['build_lock_sha256'],
                                               'profile_sha256': selected['separated_profile']['sha256']}},
                 'checks': {name: 'passed' for name in platform.QUALIFICATION_CHECKS},
                 'interrupted_transition': 'passed', 'post_expansion': 'not_applicable',
                 'evidence_sha256': digest(b'explicit-test-fixture-not-qualification-evidence')}
        path = self.root / (self.identity + '.qualification.json')
        path.write_bytes(canonical(value))
        path.chmod(0o444)
        return value

    def build(self, name='distribution', purpose='qualification'):
        return distribution.build(self.package, self.root / name, purpose=purpose)

    def altered(self, archive, *, add=None, replace=None):
        target = self.root / ('changed-' + str(len(list(self.root.glob('changed-*')))) + '.tar.gz')
        with tarfile.open(archive, 'r:gz') as source, tarfile.open(target, 'w:gz') as output:
            for member in source:
                content = source.extractfile(member).read() if member.isfile() else None
                if replace is not None and member.name == replace[0]:
                    content = replace[1]
                    member.size = len(content)
                output.addfile(member, io.BytesIO(content) if content is not None else None)
            if add:
                for member, content in add:
                    output.addfile(member, io.BytesIO(content) if content is not None else None)
        return target


class DistributionTests(DeliveryFixture):
    def test_ordinary_install_envelope_needs_no_sidecar(self):
        result = self.build(purpose='production')
        self.assertFalse(result['qualified'])
        self.assertIsNone(result['qualification_sha256'])
        self.assertEqual(result['source_commit'], 'f'*40)
        self.assertEqual(result['source_manifest_sha256'], digest((self.package/'provenance/source.json').read_bytes()))
        self.assertEqual(result['variant'], 'combined')
        for asset in ('installer', 'archive'):
            self.assertEqual(result[asset+'_sha256'], digest(Path(result[asset]).read_bytes()))
        self.assertEqual(result['publication'], 'not_published')
        self.assertEqual((self.package / 'manifest.json').read_bytes(), self.raw)
        help_result = subprocess.run([result['installer'], '--help'], capture_output=True, text=True, check=False)
        self.assertEqual(help_result.returncode, 0)
        for word in ('CLImax', '--skip-setup', '--import FILE', '--key-file FILE', '--encrypted',
                     '--defer-connections', 'resume', '--repair', 'SHA-256'):
            self.assertIn(word, help_result.stdout)

    def test_deterministic_envelope_preserves_original_manifest_and_genuine_fixture_sidecar(self):
        receipt = self.receipt()
        first = self.build('one', purpose='production')
        second = self.build('two', purpose='production')
        for name in ('archive', 'installer'):
            self.assertEqual(Path(first[name]).read_bytes(), Path(second[name]).read_bytes())
        self.assertTrue(first['qualified'])
        self.assertEqual(first['qualification_sha256'], digest(canonical(receipt)))
        with tarfile.open(first['archive']) as stream:
            self.assertEqual(stream.extractfile(self.identity + '/manifest.json').read(), self.raw)
            self.assertEqual(stream.extractfile(self.identity + '.qualification.json').read(), canonical(receipt))
            self.assertTrue(all(row.uid == row.gid == 0 for row in stream.getmembers()))
        header = distribution.installer_header(self.target, self.identity, 'a' * 64, 1000, 2000)
        self.assertNotIn(b'@OFFSET@', header)
        syntax = subprocess.run(['/bin/sh', '-n'], input=header, capture_output=True)
        self.assertEqual(syntax.returncode, 0, syntax.stderr)

    def test_cached_installer_compares_both_presence_and_bytes_to_verified_extraction(self):
        header = distribution.installer_header(self.target, self.identity, 'a'*64, 1000, 2000).decode()
        check = header[header.index('verifier="$final/$manifest"'):header.index('"$verifier/runtime/python')]
        stage, final = self.root/'stage', self.root/'final'
        stage.mkdir()
        final.mkdir()
        for expected, actual, allowed in [(None, None, True), (None, b'new', False), (b'old', None, False),
                                          (b'old', b'new', False), (b'old', b'old', True)]:
            with self.subTest(expected=expected, actual=actual):
                for parent, content in ((stage, expected), (final, actual)):
                    path = parent/(self.identity+'.qualification.json')
                    if content is None:
                        path.unlink(missing_ok=True)
                    else:
                        path.write_bytes(content)
                result = subprocess.run(['/bin/sh', '-ec', check], capture_output=True,
                    env=dict(os.environ, stage=str(stage), final=str(final), manifest=self.identity))
                self.assertEqual(result.returncode, 0 if allowed else 2, result.stderr)

    def test_unpacked_evidence_requires_independent_pin_through_review(self):
        import setup
        from types import SimpleNamespace
        receipt = self.receipt()
        options = SimpleNamespace(artifact=self.package, manifest_sha256=self.identity,
            qualification_sha256=None, plan=False, save_plan=None, plan_file=None, resume=False)
        system = SimpleNamespace(path=lambda path:path)
        # The fixture is unprivileged. Only replace the root descriptor read.
        with patch.object(setup.i, 'file_bytes', return_value=self.raw):
            with self.assertRaisesRegex(ValueError, 'release_evidence_digest_required'):
                setup._approved_artifact(options, system)
            options.qualification_sha256 = 'a'*64
            with self.assertRaisesRegex(ValueError, 'qualification_changed'):
                setup._approved_artifact(options, system)
            options.qualification_sha256 = digest(canonical(receipt))
            setup._approved_artifact(options, system)
        for fields in ({'qualification_sha256': None}, {'qualification_sha256': 'b'*64},
                       {'evidence': dict(receipt, evidence_sha256='a'*64)}):
            planned = {'plan': dict(request={'current':self.identity}, **fields)}
            with self.assertRaisesRegex(ValueError, 'release_approval_mismatch'):
                setup.reviewed_release(options, planned, system, None, None, None)

    def test_embedded_payload_offset_and_checksum_bind_exact_archive(self):
        result = self.build()
        packed = Path(result['installer']).read_bytes()
        archive = Path(result['archive']).read_bytes()
        header = packed[:-len(archive)].decode()
        import re
        offset = int(re.search(r'tail -c \+(\d+) ', header).group(1))
        self.assertEqual(packed[offset - 1:], archive)
        self.assertIn("archive_sha='" + digest(archive) + "'", header)
        self.assertIn('setup.py" --artifact', header)
        self.assertNotIn('curl ', header)
        self.assertNotIn('sudo ', header.split('purpose=production', 1)[1])

    def test_wrapper_dispatch_uses_saved_resume_intent_and_explicit_repair_artifact(self):
        header = distribution.installer_header(self.target, self.identity, 'a' * 64, 1000, 2000).decode()
        parse = header[header.index('purpose=production'):header.index('[ "$(id -u)"')]
        dispatch = header[header.index('if [ "$action" = repair ]; then'):header.index('exit 126')]
        # Exercise the exact parser/dispatch fragments with an inert argv
        # recorder. Cache/root/extraction/native execution remain out of scope.
        target = self.root / self.identity / 'bin/climax'
        target.parent.mkdir(parents=True)
        target.write_text('#!/bin/sh\nprintf \'%s\\n\' "$@"\n')
        target.chmod(0o755)
        python=target.parent.parent/'runtime/python/bin/python3.13'
        python.parent.mkdir(parents=True)
        python.write_bytes(target.read_bytes());python.chmod(0o755)
        import shlex
        script = 'set -eu\nfinal=' + shlex.quote(str(self.root)) + '\nmanifest=' + self.identity + '\n' + parse + dispatch
        for arguments, expected in [
            (['--qualification', 'resume', '--yes'], ['setup', 'resume', '--yes']),
            (['--qualification', '--repair', '--yes'], ['repair', '--artifact', str(target.parent.parent), '--yes']),
            (['--skip-setup'], ['-I', '-B', str(target.parent.parent / 'setup.py'), '--artifact', str(target.parent.parent),
                                '--manifest-sha256',self.identity,'--purpose', 'production', '--skip-setup'])]:
            with self.subTest(arguments=arguments):
                result = subprocess.run(['/bin/sh', '-c', script, 'fixture', *arguments], capture_output=True, text=True)
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertEqual(result.stdout.splitlines(), expected)
        for option in ['--artifact','--purpose','--plan-file','--manifest-sha256','--qualification-sha256']:
            for args in [['--yes',option,'other'],['--repair',option+'=other'],['resume',option+'=other']]:
                with self.subTest(args=args):
                    result = subprocess.run(['/bin/sh','-c',script,'fixture',*args],capture_output=True)
                    self.assertEqual(result.returncode,2)
                    self.assertFalse(result.stdout)
        header = distribution.installer_header(self.target,self.identity,'a'*64,1000,2000,evidence_sha='b'*64).decode()
        historical = script.removesuffix(dispatch) + header[header.index('if [ "$action" = repair ]; then'):header.index('exit 126')]
        result = subprocess.run(['/bin/sh','-c',historical,'fixture'],capture_output=True,text=True,check=True)
        self.assertEqual(result.stdout.splitlines()[-2:],['--qualification-sha256','b'*64])

    def test_altered_sidecar_cannot_qualify_changed_manifest(self):
        value = self.receipt()
        value['current'] = value['candidate'] = 'a' * 64
        path = self.root / (self.identity + '.qualification.json')
        path.chmod(0o600)
        path.write_bytes(canonical(value))
        path.chmod(0o444)
        with self.assertRaises(ValueError):
            self.build(purpose='production')
        self.assertFalse((self.root / 'distribution').exists())

    def test_wrong_architecture_is_rejected_before_extraction(self):
        result = self.build()
        with self.assertRaisesRegex(ValueError, 'release_host_target_mismatch'):
            delivery.inspect_archive(result['archive'], platform='linux-aarch64-glibc', purpose='qualification')

    def test_unpack_enforces_selected_format_and_clients_before_extraction(self):
        result = self.build()
        destination = self.root / 'unpack-refused'
        destination.mkdir()
        for selection, error in [({'broker_format': 'climax.broker-store/1'}, 'release_storage_format'),
                                 ({'clients': ['unselected-client']}, 'release_tunnel_client_mismatch')]:
            with self.subTest(selection=selection), self.assertRaisesRegex(ValueError, error):
                delivery.unpack(result['archive'], destination, platform=self.target,
                                purpose='qualification', **selection)
            self.assertEqual(list(destination.iterdir()), [])

    def test_fresh_asset_cannot_be_used_as_implicit_legacy_migration(self):
        result = self.build()
        self.assertEqual(Path(result['archive']).name, delivery.archive_name(self.target, 'climax.broker-store/2'))
        self.assertEqual(result['broker_format'], 'climax.broker-store/2')
        with self.assertRaisesRegex(ValueError, 'release_storage_format'):
            delivery.inspect_archive(result['archive'], platform=self.target, purpose='qualification',
                                     broker_format='climax.broker-store/1')

    def test_existing_output_is_never_overwritten(self):
        result = self.build()
        before = Path(result['archive']).read_bytes()
        with self.assertRaisesRegex(ValueError, 'distribution_output_exists'):
            self.build()
        self.assertEqual(Path(result['archive']).read_bytes(), before)


class ArchiveTests(DeliveryFixture):
    def test_roundtrip_verifies_content_inventory_provenance_and_sidecar(self):
        self.receipt()
        result = self.build(purpose='production')
        out = self.root / 'unpacked'
        out.mkdir()
        extracted = delivery.unpack(result['archive'], out, platform=self.target)
        self.assertTrue(extracted['qualified'])
        self.assertEqual(extracted['manifest_sha256'], self.identity)
        self.assertEqual((out / self.identity / 'manifest.json').read_bytes(), self.raw)
        self.assertEqual((out / self.identity / 'bin/climax').stat().st_mode & 0o777, 0o555)

    def test_metadata_order_is_irrelevant_but_mixed_roots_and_oversize_records_refuse(self):
        self.receipt()
        archive = self.build()['archive']
        reordered = self.root / 'reordered.tar.gz'
        with tarfile.open(archive, 'r:gz') as source, tarfile.open(reordered, 'w:gz') as target:
            for member in reversed(source.getmembers()):
                with source.extractfile(member) as content:
                    target.addfile(member, content)
        info = delivery.inspect_archive(reordered, platform=self.target)
        self.assertEqual(info['manifest'], self.manifest)
        self.assertTrue(info['qualified'])
        foreign = tarfile.TarInfo('0' * 64 + '/compatibility.json')
        foreign.mode = 0o444
        mixed = self.altered(archive, add=[(foreign, b'')])
        with self.assertRaisesRegex(ValueError, 'release_archive_inventory'):
            delivery.inspect_archive(mixed, platform=self.target)
        for suffix, error in (('/compatibility.json', 'release_storage_format'),
                              ('.qualification.json', 'qualification_file')):
            oversized = self.altered(archive, replace=(self.identity + suffix, bytes(1024 * 1024 + 1)))
            with self.assertRaisesRegex(ValueError, error):
                delivery.inspect_archive(oversized, platform=self.target)

    def test_traversal_links_and_duplicate_members_refuse_before_writes(self):
        result = self.build()
        for kind in ('traversal', 'symlink', 'hardlink', 'duplicate', 'extra', 'foreign-owner'):
            with self.subTest(kind=kind):
                member = tarfile.TarInfo('../escaped' if kind == 'traversal' else self.identity + '/extra')
                member.mode = 0o444
                content = b''
                if kind in ('symlink', 'hardlink'):
                    member.type = tarfile.SYMTYPE if kind == 'symlink' else tarfile.LNKTYPE
                    member.linkname = '/etc/passwd'
                    content = None
                elif kind == 'duplicate':
                    member.name = self.identity + '/manifest.json'
                elif kind == 'foreign-owner':
                    member.uid = 1000
                changed = self.altered(result['archive'], add=[(member, content)])
                out = self.root / ('refused-' + kind)
                out.mkdir()
                with self.assertRaises(ValueError):
                    delivery.unpack(changed, out, platform=self.target, purpose='qualification')
                self.assertEqual(list(out.iterdir()), [])
        self.assertFalse((self.root / 'escaped').exists())

    def test_changed_payload_is_rejected_without_publication_or_execution(self):
        result = self.build()
        raw = (self.package / 'bin/climax').read_bytes()
        changed = self.altered(result['archive'], replace=(self.identity + '/bin/climax', b'x' * len(raw)))
        out = self.root / 'partial'
        out.mkdir()
        with self.assertRaisesRegex(ValueError, 'package_file_identity'):
            delivery.unpack(changed, out, platform=self.target, purpose='qualification')
        self.assertEqual(list(out.iterdir()), [])

    def test_arbitrary_sidecar_is_not_qualified_even_in_qualification_mode(self):
        result = self.build()
        raw = canonical({'schema': 'climax.disposable-target-test/1'})
        member = tarfile.TarInfo(self.identity + '.qualification.json')
        member.mode, member.size = 0o444, len(raw)
        changed = self.altered(result['archive'], add=[(member, raw)])
        with self.assertRaisesRegex(ValueError, 'qualification_record'):
            delivery.inspect_archive(changed, platform=self.target, purpose='qualification')

    def test_space_and_expansion_bounds_refuse_before_writes(self):
        result = self.build()
        out = self.root / 'no-space'
        out.mkdir()
        with patch.object(delivery.shutil, 'disk_usage', return_value=type('Disk', (), {'free': 0})()), \
                self.assertRaisesRegex(ValueError, 'release_acquisition_space'):
            delivery.unpack(result['archive'], out, platform=self.target, purpose='qualification')
        self.assertEqual(list(out.iterdir()), [])
        with patch.object(delivery, 'MAX_EXPANDED', 1), self.assertRaisesRegex(ValueError, 'release_archive_size'):
            delivery.inspect_archive(result['archive'], platform=self.target, purpose='qualification')


class LegacyDistributionTests(DeliveryFixture):
    broker_format = 'climax.broker-store/1'

    def test_actual_legacy_policy_keeps_separate_artifact_and_original_manifest(self):
        result = self.build()
        self.assertEqual(Path(result['archive']).name, 'climax-linux-x86_64-glibc-legacy.tar.gz')
        self.assertEqual(Path(result['installer']).name, 'climax-linux-x86_64-glibc-legacy.run')
        self.assertEqual(result['broker_format'], self.broker_format)
        delivery.inspect_archive(result['archive'], platform=self.target, purpose='qualification',
                                 broker_format=self.broker_format)
        with self.assertRaisesRegex(ValueError, 'release_storage_format'):
            delivery.inspect_archive(result['archive'], platform=self.target, purpose='qualification',
                                     broker_format='climax.broker-store/2')
        self.assertEqual((self.package / 'manifest.json').read_bytes(), self.raw)


class CompletionProfileBuildTests(DeliveryFixture):
    def without_profile(self):
        for name in (completion.PROFILE_ASSET, 'provenance/completion-evidence.json'):
            (self.package / name).unlink()
        for row in self.evidence['native_artifacts']:
            (self.package / row['path']).unlink()
        raw = canonical(self.evidence)
        path = self.evidence_dir / 'reviewed-evidence.json'
        path.write_bytes(raw)
        return path, digest(raw)

    def test_builder_derives_internal_profile_from_bound_evidence_without_qualifying_release(self):
        path, sha = self.without_profile()
        result = completion_profile_build.assemble(self.package, path, sha, platform=self.target)
        self.assertEqual((self.package / completion.PROFILE_ASSET).read_bytes(), canonical(self.profile))
        self.assertEqual((self.package / 'provenance/completion-evidence.json').read_bytes(), path.read_bytes())
        self.assertEqual(result['qualification'], 'separate_target_evidence_required')
        self.assertEqual((self.package / 'manifest.json').read_bytes(), self.raw)

    def test_bundled_optional_admin_helper_does_not_require_unconfigured_store_evidence(self):
        path, sha = self.without_profile()
        helper = self.package / 'bin/climax-admin-launcher'
        helper.write_bytes(b'explicit inert optional admin fixture')
        helper.chmod(0o555)
        result = completion_profile_build.assemble(self.package, path, sha, platform=self.target)
        profile = json.loads((self.package / completion.PROFILE_ASSET).read_bytes())
        self.assertEqual(set(profile['stores']), {'broker', 'supervisor'})
        self.assertNotIn('bin/climax-admin-launcher', profile['native_images'])
        self.assertEqual(profile, self.profile)
        self.assertEqual(result['qualification'], 'separate_target_evidence_required')

    def test_ordinary_distribution_derives_limits_without_external_evidence(self):
        self.without_profile()
        result = completion_profile_build.assemble(self.package, platform=self.target)
        self.assertEqual(result['completion_profile'], 'unavailable')
        self.assertFalse((self.package / completion.PROFILE_ASSET).exists())
        self.manifest['files'] = [row for row in self.manifest['files'] if row['path'] not in
                                 (completion.PROFILE_ASSET, 'provenance/completion-evidence.json')
                                 and not row['path'].startswith('provenance/completion-native/')]
        self.raw = canonical(self.manifest)
        self.identity = digest(self.raw)
        path = self.package / 'manifest.json'
        path.chmod(0o600)
        path.write_bytes(self.raw)
        path.chmod(0o444)
        profile = completion.load_release_profile(self.package, self.manifest)
        self.assertEqual(profile['stores'], self.profile['stores'])
        self.assertEqual(profile['profiles'], self.profile['profiles'])
        self.assertEqual(profile['max_owners'], self.profile['max_owners'])
        # The installed reader may have different source pins than this build.
        # The immutable candidate manifest carries the candidate's own bounds.
        incoming = dict(self.manifest, storage_defaults=copy.deepcopy(profile))
        with patch('completion_profile_source.calculate', side_effect=AssertionError('used installed source pins')):
            self.assertEqual(completion.load_release_profile(self.package, incoming), profile)
            incoming['storage_defaults']['source_sha256'] = 'f' * 64
            with self.assertRaisesRegex(ValueError, 'completion_profile_source_changed'):
                completion.load_release_profile(self.package, incoming)
        artifact = self.build(purpose='production')
        self.assertFalse(artifact['qualified'])
        self.assertTrue(Path(artifact['installer']).is_file())

    def test_historical_recipe_uses_the_incoming_authenticated_source(self):
        import completion_profile_source as calculation
        import completion_storage as completion
        reference=completion.load_release_profile(self.package,self.manifest)
        local_pins=dict(calculation.SOURCE_PINS)
        local_pins['crates/ipc/src/activation.rs']='0'*64
        local_pins.pop('crates/broker/src/admin.rs')
        local_pins['crates/example/tests/local.rs']='1'*64
        with patch.object(calculation,'SOURCE_PINS',local_pins):
            self.assertEqual(completion.load_release_profile(self.package,self.manifest),reference)

    def test_foreign_platform_source_image_and_missing_native_coverage_refuse_before_output(self):
        path, _ = self.without_profile()
        for field in ('platform', 'source_sha256', 'native_images', 'coverage', 'native_checks'):
            changed = copy.deepcopy(self.evidence)
            if field == 'platform':
                changed[field] = 'linux-aarch64-glibc'
            elif field == 'source_sha256':
                changed[field] = 'a' * 64
            elif field == 'native_images':
                changed[field]['bin/climax-workload-launcher'] = 'a' * 64
            elif field == 'coverage':
                changed[field]['completion_minimum'] = False
            else:
                changed[field] = []
            raw = canonical(changed)
            path.write_bytes(raw)
            with self.subTest(field=field), self.assertRaises(ValueError):
                completion_profile_build.assemble(self.package, path, digest(raw), platform=self.target)
            self.assertFalse((self.package / completion.PROFILE_ASSET).exists())
            self.assertFalse((self.package / 'provenance/completion-evidence.json').exists())


class TransportTests(unittest.TestCase):
    def test_fresh_native_builder_default_retains_explicit_legacy_choice(self):
        import argparse
        import ast
        tree = ast.parse(Path(__file__).with_name('release_builder.py').read_bytes())
        definitions = [node for node in ast.walk(tree) if isinstance(node, ast.Call)
            and isinstance(node.func, ast.Attribute) and node.func.attr == 'add_argument'
            and node.args and isinstance(node.args[0], ast.Constant)
            and node.args[0].value == '--broker-store-format']
        self.assertEqual(len(definitions), 1)
        parser = argparse.ArgumentParser()
        eval(compile(ast.Expression(definitions[0]), 'actual-native-format-option', 'eval'), {'p': parser})
        self.assertEqual(parser.parse_args([]).broker_store_format, 'climax.broker-store/2')
        self.assertEqual(parser.parse_args(['--broker-store-format', 'climax.broker-store/1']).broker_store_format,
                         'climax.broker-store/1')

    def test_client_selection_keeps_the_legacy_full_asset_name(self):
        target='linux-aarch64-glibc'
        self.assertEqual(delivery.archive_name(target,clients=['cloudflare','openai']),delivery.archive_name(target))
        self.assertEqual(delivery.archive_name(target,clients=[]),'climax-linux-aarch64-glibc-local.tar.gz')
        self.assertEqual(delivery.archive_name(target,clients=['openai']),'climax-linux-aarch64-glibc-openai.tar.gz')
        with self.assertRaisesRegex(ValueError,'runtime_tunnel_clients'):
            delivery.archive_name(target,clients=['unrecognized'])

    def release(self):
        return {'draft': False, 'prerelease': False, 'published_at': '2026-11-16T00:00:00Z',
                'tag_name': 'test-only-fixture', 'assets': [{'name': 'climax-linux-x86_64-glibc.tar.gz',
                'state': 'uploaded', 'id': 123, 'size': 100, 'digest': 'sha256:' + 'a' * 64}]}

    def test_published_default_exact_platform_and_native_digest_selection(self):
        selected = delivery.select_asset(self.release(), 'linux-x86_64-glibc')
        self.assertEqual(selected['url'], 'https://api.github.com/repos/repla73/climax/releases/assets/123')
        self.assertEqual(selected['sha256'], 'a' * 64)
        with self.assertRaisesRegex(ValueError, 'published_release_platform_unavailable'):
            delivery.select_asset(self.release(), 'linux-aarch64-glibc')

    def test_existing_format_selects_separate_digest_bound_legacy_asset(self):
        release = self.release()
        release['assets'].append(dict(release['assets'][0], name='climax-linux-x86_64-glibc-legacy.tar.gz',
                                     id=456, digest='sha256:' + 'b' * 64))
        fresh = delivery.select_asset(release, 'linux-x86_64-glibc')
        legacy = delivery.select_asset(release, 'linux-x86_64-glibc', broker_format='climax.broker-store/1')
        self.assertEqual(fresh['sha256'], 'a' * 64)
        self.assertEqual(legacy['sha256'], 'b' * 64)
        self.assertEqual(legacy['url'], delivery.API + '/releases/assets/456')
        with self.assertRaisesRegex(ValueError, 'published_release_platform_unavailable'):
            delivery.select_asset(self.release(), 'linux-x86_64-glibc', broker_format='climax.broker-store/1')
        with self.assertRaisesRegex(ValueError, 'release_storage_format'):
            delivery.archive_name('linux-x86_64-glibc', 'climax.broker-store/9')

    def test_draft_prerelease_missing_digest_and_ambiguous_architecture_refuse(self):
        for mutation in ('draft', 'prerelease', 'digest', 'duplicate'):
            value = self.release()
            if mutation in ('draft', 'prerelease'):
                value[mutation] = True
            elif mutation == 'digest':
                value['assets'][0].pop('digest')
            else:
                value['assets'].append(copy.deepcopy(value['assets'][0]))
            with self.subTest(mutation=mutation), self.assertRaises(ValueError):
                delivery.select_asset(value, 'linux-x86_64-glibc')

    def test_explicit_qualification_allows_prerelease_but_not_draft(self):
        value = self.release()
        value['prerelease'] = True
        delivery.select_asset(value, 'linux-x86_64-glibc', purpose='qualification')
        value['draft'] = True
        with self.assertRaisesRegex(ValueError, 'release_not_published'):
            delivery.select_asset(value, 'linux-x86_64-glibc', purpose='qualification')

    def test_foreign_or_unencrypted_redirects_refuse_and_credentials_are_removed(self):
        for url in ('http://github.com/repla73/climax/releases/download/x/y',
                    'https://github.com/example/foreign/releases/download/x/y',
                    'https://api.github.com/repos/example/foreign/releases/latest',
                    'https://example.org/package', 'https://api.github.com@evil.test/x',
                    'https://api.github.com/repos/foreign/repo/releases/latest'):
            with self.subTest(url=url), self.assertRaises(ValueError):
                delivery._url(url, initial=True)
        from urllib.request import Request
        request = Request(delivery.API + '/releases/assets/1', headers={'Authorization': 'Bearer test'})
        redirected = delivery._Redirect().redirect_request(request, None, 302, 'Found', {},
            'https://release-assets.githubusercontent.com/test')
        self.assertIsNone(redirected.get_header('Authorization'))

    def response(self, raw):
        class Response(io.BytesIO):
            headers = {'Content-Length': str(len(raw))}
            def geturl(self):
                return 'https://release-assets.githubusercontent.com/fixture'
        opener = type('Opener', (), {'open': lambda *_args, **_kwargs: Response(raw)})()
        return patch.object(delivery.urllib.request, 'build_opener', return_value=opener)

    def test_download_size_digest_and_duplicate_json_are_checked(self):
        url = delivery.API + '/releases/assets/123'
        with self.response(b'abc'):
            self.assertEqual(delivery.download(url, maximum=3, expected_size=3,
                                             expected_sha256=digest(b'abc')), b'abc')
        for maximum, size, sha in ((2, 3, digest(b'abc')), (4, 4, digest(b'abc')), (3, 3, 'a' * 64)):
            with self.response(b'abc'), self.assertRaises(ValueError):
                delivery.download(url, maximum=maximum, expected_size=size, expected_sha256=sha)
        with self.assertRaisesRegex(ValueError, 'release_duplicate_json_key'):
            delivery._json(b'{"a":1,"a":2}')

    def test_invalid_token_error_contains_no_token(self):
        with patch.dict(os.environ, {'CLIMAX_RELEASE_TOKEN': 'secret\nvalue'}), \
                self.assertRaisesRegex(ValueError, '^release_token_format$'):
            delivery.download(delivery.API + '/releases/latest', maximum=100)


class AcquisitionTests(DeliveryFixture):
    def setUp(self):
        super().setUp()
        self.receipt()
        result = self.build(purpose='production')
        self.archive = Path(result['archive']).read_bytes()
        self.metadata = TransportTests().release()
        self.metadata['assets'][0].update(size=len(self.archive), digest='sha256:' + digest(self.archive))
        self.requests = []
        case = self
        class Response(io.BytesIO):
            def __init__(self, raw):
                super().__init__(raw)
                self.headers = {'Content-Length': str(len(raw))}
            def geturl(self):
                return delivery.API + '/releases/latest'
        def open_response(request, **_kwargs):
            case.requests.append(request.full_url)
            return Response(canonical(case.metadata) if request.full_url.endswith('/latest') else case.archive)
        opener = type('Opener', (), {'open': staticmethod(open_response)})()
        def directory(path):
            path = Path(path)
            path.mkdir(parents=True, exist_ok=True, mode=0o755)
            return path
        # Root custody is modeled only at the cache boundary. Real network
        # bounds, manifest/provenance/sidecar checks, extraction, fsync and the
        # native no-replace rename execute on disposable files as this test UID.
        for context in (patch.object(delivery, '_require_root'),
                        patch.object(delivery, '_cache_directory', side_effect=directory),
                        patch.object(delivery, '_cache_tree'),
                        patch.object(delivery.platform_contract, 'require_host', return_value=self.target),
                        patch.object(delivery.urllib.request, 'build_opener', return_value=opener)):
            context.start()
            self.addCleanup(context.stop)
        self.cache = self.root / 'cache'

    def test_metadata_and_cache_cannot_approve_their_own_bytes(self):
        for pin in (None, '', 'g'*64, digest(self.archive) + '\n'):
            with self.assertRaisesRegex(ValueError, 'release_independent_digest_required'):
                delivery.acquire(self.cache, expected_sha256=pin)
        self.assertEqual(self.requests, [])
        with self.assertRaisesRegex(ValueError, 'release_approval_mismatch'):
            delivery.acquire(self.cache, expected_sha256='b'*64)
        self.assertFalse(self.cache.exists())
        pin = digest(self.archive)
        selected = delivery.acquire(self.cache, expected_sha256=pin)
        self.metadata['assets'][0]['digest'] = 'sha256:' + 'b'*64
        with self.assertRaisesRegex(ValueError, 'release_approval_mismatch'):
            delivery.acquire(self.cache, expected_sha256=pin)
        self.assertTrue(Path(selected['artifact']).is_dir())
        self.assertEqual(len([url for url in self.requests if '/assets/' in url]), 1)

    def test_explicit_tag_is_bound_even_when_bytes_match(self):
        with patch.object(delivery, 'download', return_value=canonical(self.metadata)):
            with self.assertRaisesRegex(ValueError, 'release_tag_mismatch'):
                delivery.acquire(self.cache, release='other', expected_sha256=digest(self.archive))
        self.assertFalse(self.cache.exists())

    def test_cached_evidence_is_bound_to_approved_archive(self):
        pin = digest(self.archive)
        selected = delivery.acquire(self.cache, expected_sha256=pin)
        sidecar = Path(selected['artifact']).with_suffix('.qualification.json')
        sidecar.chmod(0o600)
        altered = json.loads(sidecar.read_bytes())
        altered['evidence_sha256'] = 'a'*64
        sidecar.write_bytes(canonical(altered))
        sidecar.chmod(0o444)
        with self.assertRaisesRegex(ValueError, 'release_archive_evidence_changed'):
            delivery.acquire(self.cache, expected_sha256=pin)

    def test_acquire_reuses_verified_cache_without_redownload_or_installation(self):
        first = delivery.acquire(self.cache,expected_sha256=digest(self.archive))
        second = delivery.acquire(self.cache,expected_sha256=digest(self.archive))
        self.assertEqual(first, second)
        self.assertEqual(first['manifest_sha256'], self.identity)
        self.assertEqual(first['release_tag'], 'test-only-fixture')
        self.assertTrue(first['qualified'])
        api = 'https://api.github.com/repos/repla73/climax/releases'
        self.assertEqual(self.requests, [api + '/latest', api + '/assets/123', api + '/latest'])
        self.assertEqual((Path(first['artifact']) / 'manifest.json').read_bytes(), self.raw)
        self.assertEqual(len(list(self.cache.iterdir())), 1)

    def test_fresh_acquisition_inspects_once_with_selected_contract(self):
        with patch.object(delivery, 'inspect_archive', wraps=delivery.inspect_archive) as inspect:
            result = delivery.acquire(self.cache,expected_sha256=digest(self.archive))
        inspect.assert_called_once()
        self.assertEqual(inspect.call_args.kwargs, {'platform': self.target, 'purpose': 'production',
            'broker_format': 'climax.broker-store/2', 'clients': sorted(delivery.TUNNEL_IMAGES)})
        self.assertEqual(result['manifest_sha256'], self.identity)

    def test_corrupted_cache_refuses_without_overwriting_or_redownloading(self):
        selected = delivery.acquire(self.cache,expected_sha256=digest(self.archive))
        file = Path(selected['artifact']) / 'bin/climax'
        file.chmod(0o700)
        file.write_bytes(b'foreign')
        file.chmod(0o555)
        with self.assertRaisesRegex(ValueError, 'package_file_identity'):
            delivery.acquire(self.cache,expected_sha256=digest(self.archive))
        self.assertEqual(file.read_bytes(), b'foreign')
        self.assertEqual(len([url for url in self.requests if '/assets/' in url]), 1)

    def test_lost_rename_reply_retains_same_package_and_retry_observes_it(self):
        import install
        original = install.rename_new
        def interrupted(*args):
            original(*args)
            raise OSError('injected lost publication reply')
        with patch.object(install, 'rename_new', side_effect=interrupted), self.assertRaises(OSError):
            delivery.acquire(self.cache,expected_sha256=digest(self.archive))
        result = delivery.acquire(self.cache,expected_sha256=digest(self.archive))
        self.assertEqual(result['manifest_sha256'], self.identity)
        self.assertEqual(len([url for url in self.requests if '/assets/' in url]), 1)
        self.assertEqual(len(list(self.cache.iterdir())), 1)

    def test_wrong_remote_digest_removes_only_owned_construction(self):
        self.metadata['assets'][0]['digest'] = 'sha256:' + 'a' * 64
        with self.assertRaisesRegex(ValueError, 'release_download_identity'):
            delivery.acquire(self.cache,expected_sha256='a'*64)
        self.assertEqual(list(self.cache.iterdir()), [])
        self.assertEqual((self.package / 'manifest.json').read_bytes(), self.raw)


if __name__ == '__main__':
    unittest.main()
