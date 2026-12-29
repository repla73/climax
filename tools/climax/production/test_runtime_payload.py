"""Offline runtime assembly primitives use disposable archives only."""
import base64
import hashlib
import copy
import io
import json
from pathlib import Path
import sys
import tarfile
import tempfile
import unittest
from unittest.mock import patch
from urllib.request import Request
import zipfile

sys.path.insert(0, str(Path(__file__).parent))
import runtime_payload as payload
import runtime_contract as contract


class OptionalClientTests(unittest.TestCase):
    def test_native_build_verifies_only_selected_client_archives(self):
        for target, spec in payload.platform_contract.REGISTRY['targets'].items():
            lock = payload.selected_lock(Path(__file__).with_name(spec['runtime_inputs']['file']).read_bytes())
            core = [lock['python'], lock['node'], *lock['notices'], *lock['wheels']]
            openai = [lock['openai'][k] for k in ('archive', 'sbom', 'licenses', 'checksums', 'provenance')]
            for clients in ([], ['cloudflare'], ['openai'], ['cloudflare', 'openai']):
                with self.subTest(target=target, clients=clients):
                    expected = core + ([lock['cloudflared']] if 'cloudflare' in clients else [])
                    self.assertEqual(payload.artifacts(lock, clients), expected + (openai if 'openai' in clients else []))


class RuntimePayloadTests(unittest.TestCase):
    def test_selected_inputs_match_requirements_and_validation_hashes(self):
        root = Path(__file__).resolve().parents[3]
        requirements = root / 'requirements-runtime.txt'
        ci = {line.split()[0].lower(): line.split()[1:]
              for line in (root / 'requirements-validation.txt').read_text().splitlines() if '==' in line}
        for target, spec in payload.platform_contract.REGISTRY['targets'].items():
            with self.subTest(target=target):
                binding = spec['runtime_inputs']
                raw = Path(__file__).with_name(binding['file']).read_bytes()
                lock = payload.selected_lock(raw)
                versions, backend = contract.selected_versions(lock, target, binding['sha256'])
                self.assertEqual(lock['requirements_sha256'], payload.digest(requirements.read_bytes()))
                self.assertEqual(versions, payload.exact_requirements(requirements))
                for row in lock['wheels']:
                    if row['purpose'] == 'runtime':
                        key = row['name'].lower() + '==' + row['version']
                        self.assertIn('--hash=sha256:' + row['sha256'], ci[key])
                    else:
                        self.assertEqual(row['version'], backend)
                with self.assertRaisesRegex(ValueError, 'runtime_lock_identity'):
                    payload.selected_lock(raw + b' ')
                with self.assertRaisesRegex(ValueError, 'runtime_contract_lock_identity'):
                    contract.selected_versions(lock, target, '0' * 64)
                other = next(t for t in payload.platform_contract.REGISTRY['targets'] if t != target)
                with self.assertRaisesRegex(ValueError, 'runtime_node_archive_arch|runtime_node_archive_version'):
                    payload.validate_lock(dict(lock, target=other))
                for field in ('url', 'filename', 'license_url'):
                    bad = dict(lock['python'])
                    bad[field] += '.unreviewed'
                    with self.assertRaisesRegex(ValueError, 'runtime_python_archive_version'):
                        payload.validate_lock(dict(lock, python=bad))

    def test_redirects_only_to_selected_https_origin_or_github_assets(self):
        handler = payload.ArtifactRedirect()
        request = Request('https://github.com/example/releases/download/1/archive')
        asset = 'https://release-assets.githubusercontent.com/example?signature=valid'
        self.assertEqual(handler.redirect_request(request, None, 302, '', {}, asset).full_url, asset)
        for url in ('http://github.com/archive', 'https://github.com.example.org/archive',
                    'https://user@github.com/archive', 'https://github.com:8080/archive'):
            with self.assertRaisesRegex(ValueError, 'artifact_redirect_origin'):
                handler.redirect_request(request, None, 302, '', {}, url)
        with self.assertRaisesRegex(ValueError, 'artifact_redirect_origin'):
            handler.redirect_request(Request('https://nodejs.org/dist/archive'), None, 302, '', {}, asset)

    def test_cache_hit_stays_offline_and_rechecks_bytes(self):
        lock = payload.selected_lock(Path(__file__).with_name('runtime-inputs.linux-aarch64-development.json').read_bytes())
        raw = b'cache entry'
        entry = dict(lock['node'], sha256=payload.digest(raw))
        path = self.root / entry['sha256']
        path.write_bytes(raw)
        with patch.object(payload, 'artifacts', return_value=[entry]), patch.object(payload, 'acquisition_context') as tls:
            self.assertIsNone(payload.acquire(lock, self.root))
            path.write_bytes(b'corrupt')
            with self.assertRaisesRegex(ValueError, 'runtime_archive_digest'):
                payload.acquire(lock, self.root)
            tls.assert_not_called()

    def test_node_candidate_descriptor_matches_version_and_target(self):
        original = json.loads(Path(__file__).with_name('runtime-inputs.linux-aarch64-development.json').read_bytes())
        self.assertIs(payload.validate_lock(original), original)
        for version in ('22.19.0', '24.20.0', '26.0.0'):
            candidate = copy.deepcopy(original)
            candidate['node']['version'] = version
            if version != original['node']['version']:
                with self.assertRaisesRegex(ValueError, 'runtime_node_archive_version'):
                    payload.validate_lock(candidate)
            filename = f'node-v{version}-linux-arm64.tar.xz'
            candidate['node']['filename'] = filename
            candidate['node']['url'] = f'https://nodejs.org/dist/v{version}/{filename}'
            candidate['node']['license_url'] = f'https://github.com/nodejs/node/blob/v{version}/LICENSE'
            self.assertIs(payload.validate_lock(candidate), candidate)
            # Shape test only; no archive for these alternatives was acquired.

    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)

    def archive(self, entries):
        path = self.root / 'runtime.tar.gz'
        with tarfile.open(path, 'w:gz') as tar:
            for name, data, link in entries:
                info = tarfile.TarInfo(name)
                if link is not None:
                    info.type = tarfile.SYMTYPE
                    info.linkname = link
                else:
                    info.size = len(data)
                tar.addfile(info, io.BytesIO(data) if link is None else None)
        return path

    def test_internal_vendor_symlinks_become_regular_independent_files(self):
        archive = self.archive([('python/bin/python3.13', b'fixture', None), ('python/bin/python3', b'', 'python3.13')])
        out = self.root / 'out'
        payload.extract_runtime(archive, out, 'python')
        self.assertEqual((out / 'bin/python3').read_bytes(), b'fixture')
        self.assertFalse((out / 'bin/python3').is_symlink())
        self.assertEqual((out / 'bin/python3').stat().st_nlink, 1)

    def test_external_symlink_or_traversal_rejected_before_extraction(self):
        for name, link in [('python/escape', '../../outside'), ('python/escape', '/etc/passwd'), ('../escape', None)]:
            with self.subTest(name=name, link=link):
                archive = self.archive([(name, b'fixture', link)])
                with self.assertRaises(ValueError):
                    payload.extract_runtime(archive, self.root / 'out', 'python')
                self.assertFalse((self.root / 'out').exists())

    def test_archive_bytes_not_installed_directory_are_the_trust_source(self):
        path = self.root / ('a' * 64)
        path.write_bytes(b'not accepted')
        with self.assertRaisesRegex(ValueError, 'runtime_archive_digest'):
            payload.verified_archive(self.root, {'filename': 'python.tar.gz', 'sha256': 'a' * 64})

    def wheel(self, extra=None):
        path = self.root / 'example-1.0.0-py3-none-any.whl'
        with zipfile.ZipFile(path, 'w') as wheel:
            for name, raw in {'example/__init__.py': b'VALUE = 1\n', 'example-1.0.0.dist-info/METADATA': b'Metadata-Version: 2.1\nName: example\nVersion: 1.0.0\n',
                              'example-1.0.0.dist-info/RECORD': b'', 'example-1.0.0.data/data/share/example/data.json': b'{}', **(extra or {})}.items():
                wheel.writestr(name, raw)
        return path

    def test_wheel_data_and_record_are_relocatable(self):
        out = self.root / 'python'
        result = payload.install_wheel(self.wheel(), out, expected_name='example', expected_version='1.0.0')
        self.assertEqual(result['version'], '1.0.0')
        self.assertEqual((out / 'share/example/data.json').read_bytes(), b'{}')
        record = (out / 'lib/python3.13/site-packages/example-1.0.0.dist-info/RECORD').read_text()
        self.assertIn('../../../share/example/data.json,sha256=', record)
        self.assertNotIn(str(out), record)
        with self.assertRaisesRegex(ValueError, 'wheel_file_collision'):
            payload.install_wheel(self.wheel(), out)

    def test_large_wheel_member_record_binds_installed_bytes_and_corruption_fails(self):
        data = bytes(range(256)) * 8193
        archive = self.wheel({'example/asset': data})
        out = self.root / 'python'
        payload.install_wheel(archive, out)
        site = out / 'lib/python3.13/site-packages'
        self.assertEqual((site / 'example/asset').read_bytes(), data)
        record = (site / 'example-1.0.0.dist-info/RECORD').read_text()
        checksum = base64.urlsafe_b64encode(hashlib.sha256(data).digest()).decode().rstrip('=')
        self.assertIn(f'example/asset,sha256={checksum},{len(data)}', record.splitlines())
        raw = archive.read_bytes()
        archive.write_bytes(raw.replace(data, data[:-1] + b'!', 1))
        with self.assertRaises(zipfile.BadZipFile):
            payload.install_wheel(archive, self.root / 'other')

    def test_unpinned_wheel_version_and_script_scheme_fail(self):
        with self.assertRaisesRegex(ValueError, 'wheel_version'):
            payload.install_wheel(self.wheel(), self.root / 'python', expected_name='example', expected_version='2.0.0')
        with self.assertRaisesRegex(ValueError, 'wheel_unsupported_install_scheme'):
            payload.install_wheel(self.wheel({'example-1.0.0.data/scripts/do-anything': b'code'}), self.root / 'python2')

    def test_runtime_minimization_does_not_leave_embedding_stub(self):
        root = self.root/'python'
        for name in ['bin/python3.13','bin/python3','include/python3.13/Python.h',
                     'lib/libpython3.so','lib/libpython3.13.so','lib/libpython3.13.so.1.0',
                     'lib/python3.13/lib-dynload/_ssl.so','lib/python3.13/LICENSE.txt']:
            path = root/name;path.parent.mkdir(parents=True,exist_ok=True);path.write_bytes(b'fixture')
        payload.minimize_python_runtime(root)
        self.assertEqual(list((root/'lib').glob('libpython*.so*')),[])
        self.assertEqual([p.name for p in (root/'bin').iterdir()],['python3.13'])
        self.assertFalse((root/'include').exists())
        self.assertTrue((root/'lib/python3.13/lib-dynload/_ssl.so').exists())
        self.assertTrue((root/'lib/python3.13/LICENSE.txt').exists())

    def headless_fixture(self,arch,destination='package'):
        package=self.root/destination;root=package/'runtime/python'
        removed=['bin/python3','bin/idle3.13','include/python3.13/Python.h','lib/libpython3.so',
            'lib/libpython3.13.so','lib/libpython3.13.so.1.0','lib/libtcl9.0.so','lib/libtcl9tk9.0.so',
            'lib/tcl9/tdbc/pkgIndex.tcl','lib/tcl9.0/init.tcl','lib/tk9.0/tk.tcl',
            'lib/itcl4.3.8/libtcl9itcl4.3.8.so','lib/thread3.0.6/libtcl9thread3.0.6.so',
            'lib/python3.13/lib-dynload/_tkinter.cpython-313-'+arch+'-linux-gnu.so',
            'lib/python3.13/tkinter/__init__.py','lib/python3.13/idlelib/__main__.py',
            'lib/python3.13/turtle.py','lib/python3.13/turtledemo/__main__.py',
            'lib/python3.13/__pycache__/turtle.cpython-313.pyc']
        kept=['bin/python3.13','lib/python3.13/lib-dynload/_ssl.so','lib/python3.13/LICENSE.txt',
              'lib/python3.13/threading.py','lib/python3.13/concurrent/futures/thread.py',
              'lib/python3.13/asyncio/__init__.py','lib/python3.13/ctypes/__init__.py',
              'lib/python3.13/sqlite3/__init__.py','lib/pkgconfig/python-3.13.pc',
              'lib/libtclish.so','lib/threading/data','lib/python3.13/idlelib_extra.py']
        for name in removed+kept:
            path=root/name;path.parent.mkdir(parents=True,exist_ok=True);path.write_bytes(('source fixture:'+name).encode())
        notice=package/'runtime/licenses/tcl.txt';notice.parent.mkdir(parents=True);notice.write_bytes(b'upstream notice')
        return package,root,removed,kept

    def selected_fixture(self,arch='x86_64',destination='package'):
        package,root,removed,kept=self.headless_fixture(arch,destination)
        selection=payload.minimize_python_runtime(root);selection['source_archive_sha256']='a'*64
        files={'runtime/python/'+name:{} for name in kept};files['runtime/licenses/tcl.txt']={}
        return package,root,selection,files,{'python':{'sha256':'a'*64}},removed,kept

    def test_headless_selection_is_complete_deterministic_and_preserves_retained_bytes(self):
        for arch in ['x86_64','aarch64']:
            package,root,removed,kept=self.headless_fixture(arch,arch)
            before={name:(root/name).read_bytes() for name in removed+kept}
            selection=payload.minimize_python_runtime(root);selection['source_archive_sha256']='a'*64
            self.assertEqual(selection['profile'],'headless-cli')
            self.assertEqual([row['path'] for row in selection['removed']],sorted(removed))
            for row in selection['removed']:
                raw=before[row['path']]
                self.assertEqual((row['bytes'],row['sha256']),(len(raw),hashlib.sha256(raw).hexdigest()))
                self.assertEqual(row['component'],contract.python_runtime_component(row['path']))
                self.assertFalse((root/row['path']).exists())
            for name in kept:self.assertEqual((root/name).read_bytes(),before[name])
            for name in ['lib/tcl9','lib/tcl9.0','lib/tk9.0','lib/itcl4.3.8','lib/thread3.0.6',
                         'lib/python3.13/tkinter','lib/python3.13/idlelib','lib/python3.13/turtledemo']:
                self.assertFalse((root/name).exists())
            self.assertEqual((package/'runtime/licenses/tcl.txt').read_bytes(),b'upstream notice')
            files={'runtime/python/'+name:{} for name in kept}
            contract.require_python_selection(package,files,{'python':{'sha256':'a'*64}},selection)
            second=self.selected_fixture(arch,arch+'-second')[2]
            self.assertEqual(selection,second)

    def test_selection_cannot_claim_wrong_archive_component_or_malformed_removed_rows(self):
        package,root,selection,files,lock,_,_=self.selected_fixture()
        changes=[lambda p:p.update(source_archive_sha256='b'*64),lambda p:p.update(profile='full-python'),
                 lambda p:p.update(omitted_components=[]),lambda p:p.update(removed=[]),
                 lambda p:p['removed'].append(p['removed'][0].copy()),
                 lambda p:p['removed'][0].update(component='tk-gui'),
                 lambda p:p['removed'][0].update(path='../escape'),
                 lambda p:p['removed'][0].update(bytes=True),
                 lambda p:p['removed'][0].update(sha256='not-a-digest')]
        for index,change in enumerate(changes):
            bad=copy.deepcopy(selection);change(bad)
            with self.subTest(change=index),self.assertRaises(ValueError):
                contract.require_python_selection(package,files,lock,bad)
        bad=copy.deepcopy(selection);bad['removed'][0].update(path='lib/python3.13/threading.py',component='tk-gui')
        with self.assertRaises(ValueError):contract.require_python_selection(package,files,lock,bad)

    def test_verifier_rejects_reintroduced_and_unrecorded_gui_payloads(self):
        package,root,selection,files,lock,removed,_=self.selected_fixture()
        name='lib/python3.13/tkinter/__init__.py';path=root/name;path.parent.mkdir(parents=True);path.write_bytes(b'reintroduced')
        with self.assertRaisesRegex(ValueError,'runtime_python_selection_present'):
            contract.require_python_selection(package,files,lock,selection)
        path.unlink()
        files['runtime/python/lib/tcl9.1/new.tcl']={}
        with self.assertRaisesRegex(ValueError,'runtime_python_unselected_component'):
            contract.require_python_selection(package,files,lock,selection)

    def test_selection_rejects_links_before_removing_any_member(self):
        package,root,removed,kept=self.headless_fixture('x86_64')
        path=root/'lib/tcl9.0/alias';path.symlink_to(root/'bin/python3.13')
        with self.assertRaisesRegex(ValueError,'runtime_selection_nonregular'):payload.minimize_python_runtime(root)
        self.assertTrue(all((root/name).is_file() for name in removed+kept))

    def test_wheel_filename_metadata_and_target_abi_are_bound(self):
        tag='cp313-cp313-manylinux_2_28_aarch64'
        wheel=self.wheel({'example-1.0.0.dist-info/WHEEL':('Wheel-Version: 1.0\nTag: '+tag+'\n').encode()})
        row={'name':'example','version':'1.0.0','filename':'example-1.0.0-'+tag+'.whl','sha256':payload.digest(wheel.read_bytes())}
        self.assertEqual(payload.verify_wheel_tags(wheel,row,'linux-aarch64-glibc')['tags'],[tag])
        with self.assertRaisesRegex(ValueError,'runtime_wheel_platform'):payload.verify_wheel_tags(wheel,row,'linux-x86_64-glibc')
        with self.assertRaisesRegex(ValueError,'runtime_wheel_identity'):payload.verify_wheel_tags(wheel,row|{'version':'2.0.0'},'linux-aarch64-glibc')
        with self.assertRaisesRegex(ValueError,'runtime_wheel_tags'):payload.verify_wheel_tags(wheel,row|{'filename':'example-1.0.0-py3-none-any.whl'},'linux-aarch64-glibc')
        tag='cp313t-cp313t-manylinux_2_28_aarch64'
        wheel=self.wheel({'example-1.0.0.dist-info/WHEEL':('Wheel-Version: 1.0\nTag: '+tag+'\n').encode()})
        row=row|{'filename':'example-1.0.0-'+tag+'.whl','sha256':payload.digest(wheel.read_bytes())}
        with self.assertRaisesRegex(ValueError,'runtime_wheel_python_abi'):payload.verify_wheel_tags(wheel,row,'linux-aarch64-glibc')

    def test_no_ranges_or_implicit_transitive_resolution(self):
        path = self.root / 'requirements.txt'
        path.write_text('example>=1.0\n')
        with self.assertRaisesRegex(ValueError, 'requirements_exact_version'):
            payload.exact_requirements(path)
        path.write_text('Example==1.0.0\n')
        self.assertEqual(payload.exact_requirements(path), {'example': '1.0.0'})


if __name__ == '__main__':
    unittest.main()
