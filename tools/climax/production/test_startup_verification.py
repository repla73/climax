"""Real file/hash/race tests with explicit root-custody metadata modeling.

The fixture does not chown files, install a package, or claim installed-host
qualification. Only uid and shared ancestor directory permissions are modeled;
file bytes, modes, inode replacement, links and timestamps are real.
"""
import contextlib
import json
import os
from pathlib import Path
import stat
import tempfile
import types
import unittest
from unittest.mock import patch
import sys
sys.path.insert(0,str(Path(__file__).parent))
import install
import platform_contract
import release_closure as closure


class InstalledVerificationTests(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory();self.addCleanup(self.temp.cleanup)
        self.root=Path(self.temp.name);self.package=self.root/'package';self.package.mkdir(mode=0o755)
        self.uid_overrides={}
        names=['install.py','collection.py','facade.py','bin/climax','activation.py','host.py','upgrade.py',
            'release_closure.py','release_compatibility.py','bin/climax-authority','bin/climax-admin','setup.py',
            'setup_questions.py','material_volume.py','local_cli.py','guided_connections.py','operator_service.py',
            'provider_enrollment.py','guided_access.py','runtime/python/bin/python3.13']
        rows=[]
        for name in names:
            path=self.package/name;path.parent.mkdir(parents=True,exist_ok=True,mode=0o755)
            raw=('immutable fixture '+name).encode();path.write_bytes(raw)
            mode=0o555 if '/bin/' in name or name.startswith('bin/') else 0o444;path.chmod(mode)
            rows.append(dict(path=name,bytes=len(raw),mode=mode,sha256=closure.digest(raw)))
        # These disposable code directories model the public-readable package,
        # independently of the caller's umask. Keep the private temp root alone.
        for directory in [self.package,*(p for p in self.package.rglob('*') if p.is_dir())]:
            directory.chmod(0o755)
        python=rows[-1]
        self.manifest=dict(schema='climax.linux-release/1',platform='linux-x86_64-glibc',
            code_layout=closure.ROOT_READABLE,files=rows,runtime_python=dict(path=python['path'],sha256=python['sha256']),
            installer=dict(schema='climax.installer-assets/1',entrypoint='bin/climax',native_bootstrap=True))
        raw=closure.canonical(self.manifest);(self.package/'manifest.json').write_bytes(raw)
        (self.package/'manifest.json').chmod(0o444);self.expected=closure.digest(raw)
        real_lstat=Path.lstat
        fixture=self
        class Metadata:
            def __init__(self,path,actual):
                self.actual=actual;self.st_uid=fixture.uid_overrides.get(path,0)
                self.st_mode=actual.st_mode
                if path in fixture.package.parents:
                    self.st_mode=(self.st_mode&~0o777)|0o755
            def __getattr__(self,name):return getattr(self.actual,name)
        self.metadata=patch.object(Path,'lstat',lambda path,*a,**kw:Metadata(path,real_lstat(path,*a,**kw)))
        self.metadata.start();self.addCleanup(self.metadata.stop)
        self.enterContext(patch.object(closure, 'lstat', lambda name: Path(name).lstat()))

    def change(self,name,raw=b'changed payload'):
        path=self.package/name;mode=path.stat().st_mode&0o777
        path.chmod(0o600);path.write_bytes(raw);path.chmod(mode)

    def test_scope_hashes_once_and_never_reuses_a_later_invocation(self):
        for _ in range(2):
            with patch.object(closure, 'digest', wraps=closure.digest) as hashed:
                with closure.installed_code_verification(self.package, self.expected) as manifest:
                    self.assertEqual(manifest, self.manifest)
                self.assertEqual(hashed.call_count, len(self.manifest['files']) + 1)

    def test_only_authenticated_manifest_bytes_are_decoded(self):
        digest = closure.digest
        replacement = closure.canonical(dict(self.manifest, unverified=True))

        def replace_after_hash(raw):
            result = digest(raw)
            if result == self.expected:
                self.change('manifest.json', replacement)
            return result

        with patch.object(closure, 'digest', replace_after_hash):
            self.assertEqual(closure.verify_release(self.package, self.expected), self.manifest)
        with self.assertRaisesRegex(ValueError, 'manifest_identity'):
            closure.verify_release(self.package, self.expected)

    @unittest.skipIf(os.geteuid() == 0, 'requires unprivileged directory traversal')
    def test_inaccessible_subtree_cannot_hide_extra_files(self):
        hidden = self.package / 'unlisted'
        hidden.mkdir()
        (hidden / 'extra').write_bytes(b'extra')
        self.addCleanup(hidden.chmod, 0o700)
        hidden.chmod(0)
        with self.assertRaises(PermissionError):
            closure.verify_release(self.package, self.expected)
        with self.assertRaises(PermissionError):
            closure._installed_code_snapshot(self.package)

    def test_same_length_mutation_with_restored_mtime_cannot_pass(self):
        path=self.package/'facade.py';before=path.stat()
        with self.assertRaisesRegex(ValueError,'installed_code_changed'):
            with closure.installed_code_verification(self.package,self.expected):
                self.change('facade.py',b'x'*before.st_size)
                os.utime(path,ns=(before.st_atime_ns,before.st_mtime_ns))

    def test_mutation_during_hash_pass_is_rejected_before_yield(self):
        original=closure.verify_release
        def raced(*args):
            manifest=original(*args);self.change('facade.py');return manifest
        with patch.object(closure,'verify_release',side_effect=raced),self.assertRaisesRegex(ValueError,'installed_code_changed'):
            with closure.installed_code_verification(self.package,self.expected):
                self.fail('verification yielded raced package')

    def test_inventory_growth_inode_replacement_and_custody_changes_fail(self):
        for mutation in ['extra','replace','mode','uid','parent']:
            with self.subTest(mutation=mutation):
                case=InstalledVerificationTests();case.setUp()
                try:
                    with self.assertRaises(ValueError):
                        with closure.installed_code_verification(case.package,case.expected):
                            path=case.package/'facade.py'
                            if mutation=='extra':(case.package/'extra').write_bytes(b'unlisted')
                            elif mutation=='replace':
                                other=case.root/'replacement';other.write_bytes(path.read_bytes());other.chmod(0o444);other.replace(path)
                            elif mutation=='mode':path.chmod(0o666)
                            elif mutation=='uid':case.uid_overrides[path]=1234
                            else:case.uid_overrides[case.package.parent]=1234
                finally:case.doCleanups()

    def installed_call(self,probe=lambda *a,**k:None,privileged=lambda *a,**k:None):
        releases=self.root/'releases';releases.mkdir(mode=0o755)
        target=releases/self.expected;self.package.rename(target);self.package=target
        group=dict(name='climax-api',gid=2001,members=['owner'])
        owner=dict(name='owner',uid=2000,gid=2000)
        locator=dict(schema='climax.installation-locator/1',hostname='fixture',accounts=dict(host=owner,operator=owner),
            native_group=group,layout=dict(host_root='/fixture-host',release_store=str(releases)))
        record=dict(hostname='fixture',release_store=str(releases),release=self.expected)
        system=types.SimpleNamespace(path=Path,journal_uid=0,allowed_owners={0},find_group=lambda _:group,privileged=privileged)
        with patch.object(install,'RELEASES',releases),patch.object(install,'file_bytes',side_effect=[json.dumps(locator).encode(),json.dumps(record).encode()]*2),\
            patch.object(platform_contract,'require_artifact'),patch.object(install,'require_runtime_closure',side_effect=probe):
            return install.installed_inputs(system)

    def test_installed_inputs_has_one_content_pass_and_preserves_all_validation(self):
        calls=[]
        with patch.object(closure,'verify_release',wraps=closure.verify_release) as verify:
            result=self.installed_call(probe=lambda *a,**k:calls.append('runtime'),privileged=lambda *a,**k:calls.append('privileged'))
        verify.assert_called_once();self.assertEqual(result[3],self.manifest)
        self.assertEqual(calls,['runtime','privileged'])

    def test_probe_or_privileged_check_cannot_mutate_preverified_code(self):
        for boundary in ['runtime','privileged']:
            with self.subTest(boundary=boundary):
                case=InstalledVerificationTests();case.setUp()
                try:
                    def mutation(*args,**kwargs):case.change('facade.py')
                    with self.assertRaisesRegex(ValueError,'installed_code_changed'):
                        case.installed_call(**{'probe' if boundary=='runtime' else 'privileged':mutation})
                finally:case.doCleanups()

    def test_staging_validation_still_hashes_untrusted_package_before_probe(self):
        self.change('facade.py')
        with patch.object(install,'require_runtime_closure') as probe:
            with self.assertRaisesRegex(ValueError,'package_file_identity:facade.py'):
                install.validate_package(self.package,self.expected)
            probe.assert_not_called()


if __name__=='__main__':unittest.main()
