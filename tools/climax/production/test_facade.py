"""Facade mapping and bounded real version probes; no host installation effects."""
import contextlib
import hashlib
import io
import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest
from unittest.mock import patch
import sys
sys.path.insert(0,str(Path(__file__).parent))
import facade

class FacadeTests(unittest.TestCase):
    def test_help_and_existing_product_version(self):
        output=io.StringIO()
        with contextlib.redirect_stdout(output):self.assertEqual(facade.main(['--help']),0)
        self.assertIn('climax update',output.getvalue())
        with contextlib.redirect_stdout(output):self.assertEqual(facade.main(['--version']),0)
        self.assertIn('CLImax '+json.loads((facade.PACKAGE/'product-version.json').read_bytes())['version'],output.getvalue())

    def test_command_help_uses_cli_names_and_applicable_options(self):
        for command, expected in [('status', 'readiness'), ('recovery', 'repair'),
                                  ('configure', 'configure import'), ('configure execution', '--skip-setup'),
                                  ('setup', 'climax setup'), ('repair', 'climax repair'), ('update', 'climax update'),
                                  ('reinstall', 'climax reinstall'), ('uninstall', 'climax uninstall'),
                                  ('configure connections', 'climax configure connections'), ('backup', '--key-file'),
                                  ('configure --advanced', 'climax configure --advanced'),
                                  ('materials', 'climax materials [OPTIONS]')]:
            args = [*command.split(), '--help']
            with self.subTest(command=command), patch.object(facade, 'dispatch_current') as dispatch, \
                    contextlib.redirect_stdout(io.StringIO()) as output:
                try:
                    code = facade.main(args)
                except SystemExit as result:
                    code = result.code
                self.assertEqual(code, 0)
                dispatch.assert_called_once()
                self.assertIn(expected, output.getvalue())
                self.assertNotIn('.py', output.getvalue())
                if command == 'backup':
                    self.assertNotIn('--plan', output.getvalue())
                    self.assertNotIn('--approve', output.getvalue())

    def test_advanced_options_cannot_skip_control_session(self):
        for args in [['configure','--advanced','stage','--help'], ['materials','--help','init']]:
            with self.subTest(args=args), patch.object(facade,'dispatch_current'), \
                    patch.object(facade,'configuration_session',side_effect=ValueError('session required')):
                with self.assertRaisesRegex(ValueError, 'session required'):
                    facade.main(args)

    def test_missing_operation_id_needs_no_client_and_keeps_json(self):
        with patch.object(facade,'dispatch_current'), patch.object(facade,'_execution_current',return_value=None), \
                patch('local_cli.installed_client',side_effect=AssertionError('no request')), \
                contextlib.redirect_stdout(io.StringIO()) as out, contextlib.redirect_stderr(io.StringIO()) as err:
            self.assertEqual(facade.main(['operation','status']),2)
            self.assertIn('climax operation list',err.getvalue())
            self.assertEqual(out.getvalue(),'')
            self.assertEqual(facade.main(['operation','status','--json']),2)
            self.assertEqual(json.loads(out.getvalue()),{'error':'operation_id_required'})

    def test_missing_backup_input_and_key_are_distinct_and_private(self):
        with tempfile.TemporaryDirectory() as tmp, patch.object(facade, 'dispatch_current'):
            absent = str(Path(tmp)/'must-never-appear')
            for args, message in [(['configure','validate',absent], 'input file'),
                                  (['backup','verify',absent,'--key-file',absent], 'passphrase file')]:
                with self.subTest(message=message), contextlib.redirect_stdout(io.StringIO()) as output:
                    self.assertEqual(facade.main(args),2)
                    self.assertIn(message, output.getvalue())
                    self.assertNotIn('must-never-appear', output.getvalue())

    def test_machine_version_distinguishes_product_and_protocol(self):
        out = io.StringIO()
        with contextlib.redirect_stdout(out), patch.object(facade, 'dispatch_current', side_effect=AssertionError):
            self.assertEqual(facade.main(['--version', '--json']), 0)
        metadata = json.loads(out.getvalue())
        self.assertEqual(metadata['product'], 'CLImax')
        for field, filename in [('version','product-version.json'),('compatibility','compatibility.json')]:
            self.assertEqual(metadata[field], json.loads((facade.PACKAGE/filename).read_bytes())['version'])

    def test_candidate_repair_enters_before_current_dispatch(self):
        with patch.object(facade.os,'getuid',return_value=0),patch.object(facade.os,'geteuid',return_value=0), \
             patch.object(facade,'_readonly_current',side_effect=AssertionError('current reader')), \
             patch.object(facade,'dispatch_current',side_effect=AssertionError('current dispatch')), \
             patch('setup.repair_main',return_value=0) as repair:
            for args in (['--artifact','/cache/candidate','--plan'],['--artifact=/cache/candidate','--yes']):
                self.assertEqual(facade.main(['repair',*args]),0)
                repair.assert_called_with(args)

    def test_timeout_uses_existing_guided_connections_entry(self):
        args=['timeout','--connection','work','--request-timeout-ms','8000']
        with patch.object(facade,'dispatch_current'),patch('guided_connections.main',return_value=0) as change:
            self.assertEqual(facade.main(['configure',*args]),0)
            change.assert_called_once_with(args)

    def test_lifecycle_uses_only_installed_owner_and_selected_private_runtime(self):
        locator={'layout':{'host_root':'/var/lib/climax/host'},'hostname':'fixture-host'}
        record={'release':'a'*64};release=Path('/opt/climax/releases')/record['release']
        manifest={'runtime_python':{'path':'runtime/python/bin/python3.13','sha256':'b'*64}}
        # Mapping is isolated from any real installation on the test host.
        with patch.object(facade,'dispatch_current'),patch.object(facade,'installed',return_value=(locator,record,release,manifest)),patch.object(facade.os,'execv',side_effect=RuntimeError('captured')) as execute:
            with self.assertRaisesRegex(RuntimeError,'captured'):facade.main(['recovery','resume-activation','--activation-request','/private/request.json'])
        image,args=execute.call_args.args
        self.assertEqual(image,str(release/'runtime/python/bin/python3.13'))
        self.assertEqual(args[4],'resume-activation');self.assertIn('/var/lib/climax/host',args)
        self.assertEqual(args[-2:],['--activation-request','/private/request.json'])

    def test_operator_cannot_override_native_installation_binding(self):
        for option in ['--root','--hostname','--manifest-sha','--package']:
            with self.subTest(option=option),patch.object(facade,'dispatch_current'),patch.object(facade,'installed') as installed:
                with self.assertRaisesRegex(ValueError,'installation_binding_override'):facade.main(['recovery','resume-activation',option+'=/foreign'])
                installed.assert_not_called()

    def test_update_routes_only_to_fixed_privileged_cohort_installer(self):
        with patch.object(facade,'dispatch_current'),patch.object(facade.os,'execv',side_effect=RuntimeError('captured')) as execute:
            with self.assertRaisesRegex(RuntimeError,'captured'):
                facade.main(['update','--package','/staged/pkg','--activation-request','/private/request.json','--manifest-sha256','1'*64])
        image,args=execute.call_args.args
        self.assertEqual(args[3:],[str(facade.PACKAGE/'install.py'),'switch-release','--package','/staged/pkg','--activation-request','/private/request.json','--manifest-sha256','1'*64])


class ControlSessionTests(unittest.TestCase):
    def locator(self):return {'accounts':{'operator':{'name':'operator','uid':2001,'gid':2001}},'native_group':{'name':'climax-api','gid':2010,'members':['operator']}}
    def test_existing_shell_gets_explicit_refresh_instruction(self):
        with patch.object(facade.os,'getuid',return_value=2001),patch.object(facade.os,'geteuid',return_value=2001),patch.object(facade.os,'getgid',return_value=2001),patch.object(facade.os,'getegid',return_value=2001),patch.object(facade.os,'getgroups',return_value=[2001]):
            with self.assertRaisesRegex(SystemExit,'new login session'):facade.control_session(self.locator())
    def test_refreshed_selected_operator_passes_without_changing_primary_group(self):
        with patch.object(facade.os,'getuid',return_value=2001),patch.object(facade.os,'geteuid',return_value=2001),patch.object(facade.os,'getgid',return_value=2001),patch.object(facade.os,'getegid',return_value=2001),patch.object(facade.os,'getgroups',return_value=[2001,2010]):
            facade.control_session(self.locator())
    def test_another_uid_is_not_granted_access_by_group_membership(self):
        with patch.object(facade.os,'getuid',return_value=2002),patch.object(facade.os,'geteuid',return_value=2002),patch.object(facade.os,'getgroups',return_value=[2010]):
            with self.assertRaisesRegex(ValueError,'native_control_owner_required'):facade.control_session(self.locator())


class MaterialsSessionTests(unittest.TestCase):
    def test_ordinary_material_path_directs_primary_gid_session_to_bounded_installer(self):
        import install
        locator=ControlSessionTests().locator()
        with patch.object(install,'file_bytes',return_value=__import__('json').dumps(locator).encode()),patch.object(facade,'control_session'),patch.object(facade.os,'getegid',return_value=2001):
            with self.assertRaisesRegex(SystemExit,'climax install materials'):facade.configuration_session(materials=True)
        with patch.object(install,'file_bytes',return_value=__import__('json').dumps(locator).encode()),patch.object(facade,'control_session'),patch.object(facade.os,'getegid',return_value=2010):
            facade.configuration_session(materials=True)


class PackageVersionTests(unittest.TestCase):
    def test_exact_version_is_terminal_invoked_package_metadata(self):
        output=io.StringIO()
        with patch.object(facade,'dispatch_current',side_effect=AssertionError('dispatch forbidden')) as dispatch,contextlib.redirect_stdout(output):
            self.assertEqual(facade.main(['--version']),0)
        dispatch.assert_not_called()
        self.assertEqual(output.getvalue(),'CLImax '+json.loads((facade.PACKAGE/'product-version.json').read_bytes())['version']+'\n')

    def test_all_other_arguments_keep_installed_dispatch(self):
        for args in [['--help','extra'],['-h','extra'],['--help=other'],['--version','extra'],['--version=other'],['setup','status'],['run','--help'],['run','--shell','printf hello']]:
            with self.subTest(args=args), \
                 patch.object(facade,'_readonly_current',return_value=None), \
                 patch.object(facade,'_policy_json_current',return_value=None), \
                 patch.object(facade,'_execution_current',return_value=None), \
                 patch.object(facade,'dispatch_current',side_effect=RuntimeError('normal dispatch')) as dispatch:
                with self.assertRaisesRegex(RuntimeError,'normal dispatch'):facade.main(args)
                dispatch.assert_called_once_with(args)

    def test_missing_or_invalid_invoked_version_cannot_select_another_release(self):
        with tempfile.TemporaryDirectory() as tmp,patch.object(facade,'PACKAGE',Path(tmp)),patch.object(facade,'dispatch_current') as dispatch:
            with self.assertRaises(FileNotFoundError):facade.main(['--version'])
            (Path(tmp)/'product-version.json').write_text('{}')
            with self.assertRaises(KeyError):facade.main(['--version'])
            dispatch.assert_not_called()

    def test_actual_runtime_contract_still_requires_facade_version(self):
        import runtime_host
        self.assertIn(('facade_version',['bin/climax','--version']),runtime_host._probe_specs(['core']))


class VersionProbeProcessTests(unittest.TestCase):
    """Run the unchanged C launcher and facade in private disposable packages.

    The copied local Python executable uses an explicit test venv pointing to
    its existing stdlib; this is not the packaged Python 3.13 qualification.
    The child install adapter models root identity and the installed locator,
    then fails immediately at installed_inputs. It bounds the old recursion
    without recursive children or privileged effects. Package hashes, modes,
    the launcher, isolated Python invocation and subprocess probe are real.
    """
    facade_source=Path(facade.__file__)

    @classmethod
    def setUpClass(cls):
        compiler=shutil.which('cc')
        if compiler is None:raise unittest.SkipTest('C compiler unavailable for unchanged launcher fixture')
        cls.compiled=tempfile.TemporaryDirectory()
        cls.addClassCleanup(cls.compiled.cleanup)
        cls.launcher=Path(cls.compiled.name)/'climax'
        subprocess.run([compiler,'-O2','-Wall','-Wextra','-Werror',str(Path(__file__).with_name('climax.c')),'-o',str(cls.launcher)],check=True,capture_output=True,timeout=30)

    def setUp(self):
        self.temp=tempfile.TemporaryDirectory();self.addCleanup(self.temp.cleanup)
        self.root=Path(self.temp.name)
        self.package=self.root/'invoked';self.package.mkdir(mode=0o755)
        self.selected=self.root/'selected';self.selected.mkdir()
        (self.selected/'compatibility.json').write_text('{"version":"selected-B"}')
        self.config=self.root/'installed';self.config.mkdir()
        self.locator=self.config/'installation.json'
        self.select(self.selected)
        self.log=self.root/'dispatch.log'
        self.write('facade.py',self.facade_source.read_bytes())
        self.write('compatibility.json',b'{"version":"compat"}')
        self.write('product-version.json',b'{"version":"1.2.3"}')
        self.write('bin/climax',self.launcher.read_bytes(),0o555)
        self.write('runtime/python/bin/python3.13',Path(sys.executable).read_bytes(),0o555)
        self.write('runtime/python/pyvenv.cfg',('home = '+str(Path(sys.executable).resolve().parent)+'\ninclude-system-site-packages = false\n').encode())
        self.write('install.py',('import json,os\nfrom pathlib import Path\n'
            f'CONFIG=Path({str(self.config)!r})\nLOG=Path({str(self.log)!r})\n'
            '# Test-only root identity adapter. Never create another child.\n'
            'os.getuid=lambda:0\nos.geteuid=lambda:0\n'
            'class System:\n    def path(self,value):return Path(value)\n'
            'def installed_inputs(system,*,dispatch=False):\n    assert dispatch is True\n'
            '    selected=json.loads((CONFIG/"installation.json").read_bytes())\n'
            '    with LOG.open("a") as out:out.write(json.dumps(selected)+"\\n")\n'
            '    raise RuntimeError("bounded_installed_validation_reentry")\n').encode())

    def write(self,name,data,mode=0o444):
        path=self.package/name;path.parent.mkdir(parents=True,exist_ok=True);path.write_bytes(data);path.chmod(mode)

    def select(self,release):
        self.locator.write_text(json.dumps({'schema':'climax.installation-locator/1','selected':str(release)}))

    def invoke(self,*args):
        return subprocess.run([str(self.package/'bin/climax'),*args],stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,stderr=subprocess.PIPE,timeout=10,
            env={'PATH':'/usr/bin:/bin','LANG':'C','LC_ALL':'C','PYTHONPATH':'/nonexistent/hostile'})

    def test_real_launcher_returns_invoked_version_with_same_or_other_selected_release(self):
        for selected in [self.package,self.selected]:
            with self.subTest(selected=selected):
                self.select(selected);result=self.invoke('--version')
                self.assertEqual(result.returncode,0,result.stderr.decode())
                self.assertEqual(result.stdout,b'CLImax 1.2.3\n')
                self.assertEqual(result.stderr,b'')
                self.assertFalse(self.log.exists(),'version entered installed_inputs')

    def test_other_real_invocations_still_enter_installed_validation(self):
        for args in [('--version','extra'),('--help','extra'),('setup','status')]:
            with self.subTest(args=args):
                result=self.invoke(*args)
                self.assertNotEqual(result.returncode,0)
                self.assertIn(b'bounded_installed_validation_reentry',result.stderr)
        rows=[json.loads(line) for line in self.log.read_text().splitlines()]
        self.assertEqual(rows,[json.loads(self.locator.read_text())]*3)

    def test_exact_help_and_no_arguments_never_enter_installed_validation(self):
        for args in [(), ('--help',), ('-h',)]:
            with self.subTest(args=args):
                result=self.invoke(*args)
                self.assertEqual(result.returncode,0,result.stderr.decode())
                self.assertIn(b'climax run --shell COMMAND',result.stdout)
                self.assertEqual(result.stderr,b'')
                self.assertFalse(self.log.exists())

    def test_help_has_no_install_import_or_binding_dependency(self):
        (self.package/'install.py').chmod(0o600)
        self.write('install.py',b'raise AssertionError("help must not import installer")\n')
        self.locator.unlink()
        self.assertEqual(self.invoke('--help').returncode,0)
        self.assertNotEqual(self.invoke('run','--help').returncode,0)

    def package_manifest(self):
        from release_closure import canonical,digest,ROOT_READABLE
        import platform_contract
        # Model the authenticated installed runtime inputs, not a synthetic
        # version-only package: native admission requires the exact target lock.
        target=platform_contract.target('linux-x86_64-glibc')
        runtime_raw=Path(__file__).with_name(target['runtime_inputs']['file']).read_bytes()
        self.assertEqual(digest(runtime_raw),target['runtime_inputs']['sha256'])
        self.write('provenance/runtime-inputs.json',runtime_raw)
        # Runtime probes consume the complete semantic policy as well as version.
        (self.package/'compatibility.json').chmod(0o600)
        self.write('compatibility.json',Path(__file__).with_name('compatibility.json').read_bytes())
        for name in ['collection.py','activation.py','host.py','upgrade.py','release_closure.py',
                     'release_compatibility.py','bin/climax-authority','bin/climax-admin','setup.py','setup_questions.py',
                     'material_volume.py','local_cli.py','guided_connections.py','operator_service.py','provider_enrollment.py','guided_access.py']:
            self.write(name,b'fixture asset\n',0o555 if name.startswith('bin/') else 0o444)
        rows=[{'path':p.relative_to(self.package).as_posix(),'bytes':p.stat().st_size,
               'mode':p.stat().st_mode&0o777,'sha256':digest(p.read_bytes())}
              for p in sorted(self.package.rglob('*')) if p.is_file() and p.name!='manifest.json']
        python='runtime/python/bin/python3.13'
        manifest={'schema':'climax.linux-release/1','platform':'linux-x86_64-glibc','code_layout':ROOT_READABLE,
            'files':rows,'runtime_python':{'path':python,'sha256':next(row['sha256'] for row in rows if row['path']==python)},
            'installer':{'schema':'climax.installer-assets/1','entrypoint':'bin/climax','native_bootstrap':True}}
        raw=canonical(manifest);self.write('manifest.json',raw)
        return manifest,digest(raw)

    def validate_with_real_version_probe(self,expected):
        import install,platform_contract,runtime_host
        specs=[row for row in runtime_host._probe_specs(['core']) if row[0]=='facade_version']
        self.assertEqual(specs,[('facade_version',['bin/climax','--version'])])
        def runtime_probe(package,manifest,*,probe=True):
            self.assertTrue(probe)
            # The full target/dependency closure needs the actual release.
            # This bounded fixture isolates its unchanged facade subprocess.
            with patch.object(runtime_host,'_probe_specs',return_value=specs):
                results,core=runtime_host._probes(package,['core'],{row['path']:row for row in manifest['files']})
            self.assertIsNone(core)
            expected=('CLImax '+json.loads((package/'product-version.json').read_bytes())['version']+'\n').encode()
            self.assertEqual(results[0]['stdout_sha256'],hashlib.sha256(expected).hexdigest())
            self.assertEqual(results[0]['image_sha256'],hashlib.sha256((package/'bin/climax').read_bytes()).hexdigest())
        with patch.object(platform_contract,'require_artifact'),patch.object(install,'require_runtime_closure',side_effect=runtime_probe) as probe:
            result=install.validate_package(self.package,expected,purpose='qualification',probe_runtime=True)
            probe.assert_called_once()
            return result

    def test_package_validation_keeps_real_inventory_and_version_subprocess(self):
        manifest,expected=self.package_manifest()
        locked=next(row for row in manifest['files'] if row['path']=='provenance/runtime-inputs.json')
        self.assertEqual(locked['mode'],0o444)
        self.assertEqual(locked['sha256'],hashlib.sha256((self.package/locked['path']).read_bytes()).hexdigest())
        self.assertEqual(self.validate_with_real_version_probe(expected),manifest)
        self.assertFalse(self.log.exists())

    def test_changed_facade_launcher_or_runtime_rejected_before_probe(self):
        import install,platform_contract
        _,expected=self.package_manifest()
        for name in ['facade.py','bin/climax','runtime/python/bin/python3.13']:
            with self.subTest(name=name):
                path=self.package/name;original=path.read_bytes();mode=path.stat().st_mode&0o777
                path.chmod(0o600);path.write_bytes(original+b'changed');path.chmod(mode)
                with patch.object(platform_contract,'require_artifact') as target,patch.object(install,'require_runtime_closure') as probe:
                    with self.assertRaisesRegex(ValueError,'package_file_identity:'+name):install.validate_package(self.package,expected,purpose='qualification')
                    target.assert_not_called();probe.assert_not_called()
                path.chmod(0o600);path.write_bytes(original);path.chmod(mode)
        self.assertFalse(self.log.exists())
