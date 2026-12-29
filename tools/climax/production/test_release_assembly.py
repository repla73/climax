"""Build metadata binding uses explicit fixture reports, never native stores."""
import copy
import importlib.util
import json
from pathlib import Path
import struct
import sys
import tempfile
import unittest
from unittest.mock import patch
sys.path.insert(0,str(Path(__file__).parent))
import release_assembly as a
import runtime_payload as runtime
import release_closure as closure


class AssemblyTests(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory();self.addCleanup(self.temp.cleanup);self.root=Path(self.temp.name)
        (self.root/'provenance').mkdir();(self.root/'bin').mkdir()
        self.policy=json.loads(Path(__file__).with_name('compatibility.json').read_bytes())
        # Deliberately nonlexical source order: preservation must not depend on
        # the repository template happening to be sorted.
        self.policy['domains']['broker']['reads']=list(reversed(sorted(self.policy['domains']['broker']['reads'])))
        self.raw=closure.canonical(self.policy);(self.root/'compatibility.json').write_bytes(self.raw)
        self.reports={}
        for domain,spec in self.policy['domains'].items():
            (self.root/closure.NATIVE[domain]).write_bytes(('fixture-image-'+domain).encode())
            self.reports[domain]={key:copy.deepcopy(spec[key]) for key in ['store_format','reads','writes','recovery']}
            self.reports[domain].update(schema='climax.reader-capabilities/1',domain=domain)
    def response(self,binary,**kwargs):
        value=self.reports[next(k for k,v in closure.NATIVE.items() if str(binary).endswith(v))]
        raw=closure.canonical(value);return {'response':value,'frame_hex':(struct.pack('!I',len(raw))+raw).hex()}
    def test_report_sets_bind_images_and_raw_frames_without_reordering_source_policy(self):
        self.assertTrue(any(spec[field]!=sorted(spec[field]) for spec in self.policy['domains'].values()
                            for field in ['reads','writes','recovery']))
        for report in self.reports.values():
            for field in ['reads','writes','recovery']:report[field].reverse()
        # Exercise the real framed subprocess reader with disposable fixtures.
        for domain,report in self.reports.items():
            binary=self.root/closure.NATIVE[domain];raw=closure.canonical(report)
            binary.write_text(f'#!{sys.executable} -B\nimport struct,sys\nassert sys.argv[1:]==["--reader-capabilities"]\nb={raw!r}\nsys.stdout.buffer.write(struct.pack("!I",len(b))+b)\n')
            binary.chmod(0o700)
        proof=a.bind_compiled_capabilities(self.root)
        raw_policy=(self.root/'compatibility.json').read_bytes();policy=json.loads(raw_policy)
        self.assertEqual(raw_policy,self.raw);self.assertEqual(policy,self.policy)
        self.assertEqual(proof['template_policy_sha256'],closure.digest(self.raw))
        self.assertEqual(proof['policy_sha256'],closure.digest(self.raw))
        self.assertEqual(proof['domains'],self.reports)
        self.assertEqual(policy['version'],'0.4.2')
        for domain in self.reports:
            for field in ['reads','writes','recovery']:
                self.assertEqual(set(policy['domains'][domain][field]),set(self.reports[domain][field]))
            self.assertEqual(proof['images'][domain],closure.digest((self.root/closure.NATIVE[domain]).read_bytes()))
            raw=(self.root/proof['raw_responses'][domain]['path']).read_bytes()
            self.assertEqual(struct.unpack('!I',raw[:4])[0],len(raw)-4)
            self.assertEqual(json.loads(raw[4:]),self.reports[domain]);self.assertEqual(closure.digest(raw),proof['raw_responses'][domain]['sha256'])
        self.assertEqual(json.loads((self.root/'provenance/compiled-capabilities.json').read_bytes()),proof)

    def test_explicit_checkpoint_profile_uses_its_real_format_query_and_keeps_source_bytes(self):
        self.raw=Path(__file__).with_name('compatibility-checkpoint.json').read_bytes()
        self.policy=json.loads(self.raw);(self.root/'compatibility.json').write_bytes(self.raw)
        for domain,spec in self.policy['domains'].items():
            report={key:copy.deepcopy(spec[key]) for key in ['store_format','reads','writes','recovery']}
            report.update(schema='climax.reader-capabilities/1',domain=domain);self.reports[domain]=report
            raw=closure.canonical(report)
            argv=['--reader-capabilities','--store-format','climax.broker-store/2'] if domain=='broker' else ['--reader-capabilities']
            binary=self.root/closure.NATIVE[domain]
            binary.write_text(f'#!{sys.executable} -B\nimport struct,sys\nassert sys.argv[1:]=={argv!r}\nb={raw!r}\nsys.stdout.buffer.write(struct.pack("!I",len(b))+b)\n')
            binary.chmod(0o700)
        proof=a.bind_compiled_capabilities(self.root)
        self.assertEqual((self.root/'compatibility.json').read_bytes(),self.raw)
        self.assertEqual(proof['domains'],self.reports)
        self.assertEqual(proof['domains']['broker']['store_format'],'climax.broker-store/2')
        self.assertIn('broker.checkpoint/1',proof['domains']['broker']['writes'])

    def test_builder_selects_only_exact_compiled_declarations_before_assembly(self):
        source=Path(__file__).resolve().parents[3]
        for format,name in [('climax.broker-store/1','compatibility.json'),
                            ('climax.broker-store/2','compatibility-checkpoint.json')]:
            raw=Path(__file__).with_name(name).read_bytes()
            self.assertEqual(a.selected_compatibility(source,format),raw)
        with self.assertRaisesRegex(ValueError,'build_storage_profile'):
            a.selected_compatibility(self.root/'absent','climax.broker-store/999')

    def test_unknown_format_never_spawns_and_profile_substitution_publishes_no_receipt(self):
        with patch.object(closure.subprocess,'Popen') as child,self.assertRaisesRegex(ValueError,'native_capability_format'):
            closure.compiled_capabilities(self.root/'bin/climax-broker-service',store_format='climax.broker-store/999')
        child.assert_not_called()
        self.raw=Path(__file__).with_name('compatibility-checkpoint.json').read_bytes()
        (self.root/'compatibility.json').write_bytes(self.raw)
        with patch.object(a,'compiled_capabilities',side_effect=self.response),self.assertRaisesRegex(ValueError,'native_capability_format'):
            a.bind_compiled_capabilities(self.root)
        self.assertEqual((self.root/'compatibility.json').read_bytes(),self.raw)
        self.assertEqual(list((self.root/'provenance').iterdir()),[])

    def test_source_policy_bytes_and_permissions_are_preserved_without_reserialization(self):
        raw=(json.dumps(self.policy,indent=2)+'\n').encode();path=self.root/'compatibility.json'
        path.write_bytes(raw);path.chmod(0o444)
        with patch.object(a,'compiled_capabilities',side_effect=self.response):proof=a.bind_compiled_capabilities(self.root)
        self.assertEqual(path.read_bytes(),raw);self.assertEqual(path.stat().st_mode & 0o777,0o444)
        self.assertEqual(proof['template_policy_sha256'],closure.digest(raw))
        self.assertEqual(proof['policy_sha256'],closure.digest(raw))

    def test_previously_approved_extensions_cannot_be_added_after_compilation(self):
        extensions=[('authority','authority-restore-intent/1'),
                    ('supervisor','supervisor.separated-workload/2'),('supervisor','supervisor.material-identity/2')]
        original=copy.deepcopy(self.reports)
        for domain,capability in extensions:
            with self.subTest(domain=domain,capability=capability):
                source=copy.deepcopy(self.policy);self.reports=copy.deepcopy(original)
                for field in ['reads','writes']:
                    source['domains'][domain][field]=[item for item in source['domains'][domain][field] if item!=capability]
                    if capability not in self.reports[domain][field]:self.reports[domain][field].append(capability)
                raw=closure.canonical(source);(self.root/'compatibility.json').write_bytes(raw)
                with patch.object(a,'compiled_capabilities',side_effect=self.response),self.assertRaisesRegex(ValueError,'compiled_unreviewed_capability'):
                    a.bind_compiled_capabilities(self.root)
                self.assertEqual((self.root/'compatibility.json').read_bytes(),raw)
                self.assertEqual(list((self.root/'provenance').iterdir()),[])

    def test_extensions_already_declared_in_compiled_source_policy_are_verified(self):
        capability='authority-restore-intent/1'
        for field in ['reads','writes']:
            if capability not in self.policy['domains']['authority'][field]:
                self.policy['domains']['authority'][field].append(capability)
            self.reports['authority'][field]=list(reversed(self.policy['domains']['authority'][field]))
        raw=closure.canonical(self.policy);(self.root/'compatibility.json').write_bytes(raw)
        with patch.object(a,'compiled_capabilities',side_effect=self.response):proof=a.bind_compiled_capabilities(self.root)
        self.assertEqual((self.root/'compatibility.json').read_bytes(),raw)
        self.assertEqual(json.loads(raw),self.policy);self.assertEqual(proof['domains'],self.reports)
        self.assertEqual(proof['policy_sha256'],closure.digest(raw))

    def test_every_domain_rejects_missing_unexpected_altered_or_duplicate_capability_sets(self):
        original=copy.deepcopy(self.reports)
        changes=[lambda values:values.pop(),lambda values:values.append('unreviewed/1'),
                 lambda values:values.__setitem__(0,'altered/1'),lambda values:values.append(values[0])]
        for domain in self.reports:
            for field in ['reads','writes','recovery']:
                for mutate in changes:
                    with self.subTest(domain=domain,field=field,change=mutate):
                        self.reports=copy.deepcopy(original);mutate(self.reports[domain][field])
                        with patch.object(a,'compiled_capabilities',side_effect=self.response),self.assertRaises(ValueError):
                            a.bind_compiled_capabilities(self.root)
                        self.assertEqual((self.root/'compatibility.json').read_bytes(),self.raw)
                        self.assertEqual(list((self.root/'provenance').iterdir()),[])

    def test_missing_unknown_conflicting_schema_domain_or_capability_never_changes_policy(self):
        original=copy.deepcopy(self.reports)
        changes=[lambda r:r.update(schema='climax.reader-capabilities/2'),lambda r:r.update(domain='foreign'),
                 lambda r:r.update(store_format='changed/1'),lambda r:r['reads'].pop(),
                 lambda r:r['writes'].append('unreviewed/1'),lambda r:r['reads'].append(r['reads'][0]),
                 lambda r:r.update(extra=True)]
        for mutate in changes:
            with self.subTest(change=mutate):
                self.reports=copy.deepcopy(original);mutate(self.reports['broker'])
                with patch.object(a,'compiled_capabilities',side_effect=self.response),self.assertRaises(ValueError):a.bind_compiled_capabilities(self.root)
                self.assertEqual((self.root/'compatibility.json').read_bytes(),self.raw);self.assertEqual(list((self.root/'provenance').iterdir()),[])
    def test_clean_baseline_requires_configuration3_and_workload2_without_legacy_claims(self):
        self.assertIn('configuration/3',self.policy['domains']['authority']['reads'])
        self.assertNotIn('configuration/1',self.policy['domains']['authority']['reads'])
        self.assertNotIn('configuration/2',self.policy['domains']['authority']['reads'])
        self.assertIn('supervisor.separated-workload/2',self.policy['domains']['supervisor']['writes'])
        for domain,capability in [('authority','configuration/2'),('supervisor','supervisor.separated-workload/1')]:
            with self.subTest(domain=domain):
                self.reports[domain]['writes'].append(capability)
                with patch.object(a,'compiled_capabilities',side_effect=self.response),self.assertRaisesRegex(ValueError,'compiled_unreviewed_capability'):
                    a.bind_compiled_capabilities(self.root)
                self.reports[domain]['writes'].remove(capability)
                self.assertEqual((self.root/'compatibility.json').read_bytes(),self.raw)

    def test_old_policy_is_not_silently_reinterpreted_by_current_builder(self):
        old=dict(self.policy,schema='climax.runtime-compatibility/2',pi_update='same_worker_only',legacy_releases=[])
        raw=closure.canonical(old);(self.root/'compatibility.json').write_bytes(raw)
        with patch.object(a,'compiled_capabilities') as query,self.assertRaisesRegex(ValueError,'current_compatibility_required'):
            a.bind_compiled_capabilities(self.root)
        query.assert_not_called();self.assertEqual((self.root/'compatibility.json').read_bytes(),raw)
        self.assertEqual(list((self.root/'provenance').iterdir()),[])

    def test_image_change_during_metadata_query_is_rejected_before_policy_write(self):
        def mutate(binary,**kwargs):
            result=self.response(binary,**kwargs);binary.write_bytes(b'changed-image');return result
        with patch.object(a,'compiled_capabilities',side_effect=mutate),self.assertRaisesRegex(ValueError,'native_capability_image_changed'):
            a.bind_compiled_capabilities(self.root)
        self.assertEqual((self.root/'compatibility.json').read_bytes(),self.raw)
        self.assertEqual(list((self.root/'provenance').iterdir()),[])

    def test_framed_metadata_preserves_raw_response_and_rejects_duplicate_keys(self):
        for raw,accepted in [(b'{"schema":"fixture/1","domain":"broker"}',True),(b'{"schema":"fixture/1","schema":"conflicting/1"}',False)]:
            binary=self.root/'metadata-fixture'
            binary.write_text(f'#!{sys.executable} -B\nimport struct,sys\nassert sys.argv[1:]==["--reader-capabilities"]\nb={raw!r}\nsys.stdout.buffer.write(struct.pack("!I",len(b))+b)\n')
            binary.chmod(0o700)
            if accepted:
                result=closure.compiled_capabilities(binary,include_raw=True)
                self.assertEqual(bytes.fromhex(result['frame_hex']),struct.pack('!I',len(raw))+raw)
                self.assertEqual(result['response'],json.loads(raw))
            else:
                with self.assertRaisesRegex(ValueError,'native_capability_duplicate_key'):closure.compiled_capabilities(binary)

    def test_foreign_architecture_fails_before_runtime_output_or_archive_access(self):
        lock=json.loads(Path(__file__).with_name('runtime-inputs.linux-aarch64-development.json').read_bytes())
        with patch.object(runtime.platform,'system',return_value='Linux'),patch.object(runtime.platform,'machine',return_value='x86_64'),patch.object(runtime.platform,'libc_ver',return_value=('glibc','2.39')),patch.object(runtime,'verified_archive') as archive:
            with self.assertRaisesRegex(ValueError,'runtime_execution_target_mismatch'):runtime.assemble(lock,self.root,self.root/'out',self.root/'requirements')
            archive.assert_not_called();self.assertFalse((self.root/'out').exists())


if __name__=='__main__':unittest.main()
