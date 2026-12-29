"""Reader-declaration semantics and actual builder emission statements.

Not a full package build or target-platform qualification. Package authenticity
is a separate caller obligation; these tests exercise the shared declaration
producer against the actual supporting install/setup source bytes.
"""
import ast
import copy
from pathlib import Path
import unittest
import install as i


def staged_sources():
    root=Path(i.__file__).resolve().parent
    return {**{name:(root/name).read_bytes() for name in (*i.STAGED_READER_MODULES,*i.PRESERVATION_MODULES)},
            i.CONFIGURATION_READER:(root.parents[2]/'src/arch_gpt/configuration.py').read_bytes(),
            i.STAGED_BOOTSTRAP:(root.parents[2]/'src/arch_gpt/native_bootstrap.py').read_bytes()}


class ReaderContractTests(unittest.TestCase):
    def manifest(self):
        rows=[]
        for name in ('install.py','setup.py','host.py','completion_storage.py','release_compatibility.py','installer_checkpoint.py',
                     'services/climax-host-initial-ready.service.in',*i.STAGED_READER_MODULES,i.STAGED_BOOTSTRAP,
                     *i.PRESERVATION_MODULES,i.CONFIGURATION_READER):
            path=Path(i.__file__).parent/name
            if name in (i.STAGED_BOOTSTRAP,i.CONFIGURATION_READER):
                path=Path(i.__file__).resolve().parents[3]/'src/arch_gpt'/Path(name).name
            raw=path.read_bytes()
            rows.append({'path':name,'bytes':len(raw),'sha256':i.digest(raw),'mode':0o444})
        return {'files':rows}

    def test_exact_supporting_sources_emit_independent_declaration(self):
        manifest=self.manifest()
        manifest['guided_update_contract']=i.guided_update_reader_contract(manifest)
        self.assertEqual(i.require_guided_update_reader(manifest),i.GUIDED_UPDATE_READER)
        manifest['guided_update_contract']['read'].insert(1,'climax.guided-update/10')
        self.assertNotIn('climax.guided-update/10',i.GUIDED_UPDATE_READER['read'])
        self.assertEqual(i.require_guided_update_reader(manifest)['read'][1],'climax.guided-update/10')

    def test_preservation_reader_keeps_historical_and_staged_formats(self):
        manifest = self.manifest()
        declaration = i.guided_update_reader_contract(manifest)
        manifest['guided_update_contract'] = declaration
        self.assertEqual(declaration['schema'], 'climax.guided-update-reader/2')
        for n in range(1, 10):
            version = f'climax.guided-update/{n}'
            with self.subTest(version=version):
                self.assertEqual(i.require_guided_update_reader(manifest, version), declaration)

    def test_legacy_declaration_cannot_opt_into_preservation_by_listing_nine(self):
        manifest = self.manifest()
        legacy = {'schema': 'climax.guided-update-reader/1',
                  'read': [f'climax.guided-update/{n}' for n in range(1, 9)]}
        manifest['guided_update_contract'] = legacy
        self.assertEqual(i.require_guided_update_reader(manifest, 'climax.guided-update/8'), legacy)
        legacy['read'].append('climax.guided-update/9')
        with self.assertRaisesRegex(ValueError, 'incompatible_reader'):
            i.require_guided_update_reader(manifest, 'climax.guided-update/9')

    def test_lifecycle_reader_requires_capacity_and_capability_sources(self):
        for name in ('completion_storage.py', 'release_compatibility.py','installer_checkpoint.py'):
            manifest = self.manifest()
            manifest['guided_update_contract'] = i.guided_update_reader_contract(manifest)
            manifest['files'] = [row for row in manifest['files'] if row['path'] != name]
            with self.subTest(name=name), self.assertRaisesRegex(ValueError, 'incompatible_reader'):
                i.require_guided_update_reader(manifest, 'climax.guided-update/7')

    def test_lifecycle_reader_cannot_omit_any_retained_plan_format(self):
        for version in range(1, 8):
            manifest = self.manifest()
            manifest['guided_update_contract'] = i.guided_update_reader_contract(manifest)
            manifest['guided_update_contract']['read'].remove('climax.guided-update/' + str(version))
            with self.subTest(version=version), self.assertRaisesRegex(ValueError, 'incompatible_reader'):
                i.require_guided_update_reader(manifest, 'climax.guided-update/7')

    def test_projection_activation_and_operator_sources_are_bound_only_for_new_reader(self):
        manifest=self.manifest()
        manifest['guided_update_contract']=i.guided_update_reader_contract(manifest)
        for name in (*i.PRESERVATION_MODULES,i.CONFIGURATION_READER):
            with self.subTest(name=name):
                other=copy.deepcopy(manifest)
                other['files']=[f for f in other['files'] if f['path']!=name]
                i.require_guided_update_reader(other,'climax.guided-update/8')
                with self.assertRaisesRegex(ValueError,'guided_update_reader_source'):
                    i.guided_update_reader_contract(other)
                with self.assertRaisesRegex(ValueError,'incompatible_reader'):
                    i.require_guided_update_reader(other,i.PRESERVATION_FORMAT)

    def test_builder_cannot_declare_missing_mixed_or_changed_reader(self):
        variants=[]
        value=self.manifest();value['files'].pop();variants.append(value)
        value=self.manifest();value['files'].append(copy.deepcopy(value['files'][0]));variants.append(value)
        value=self.manifest();value['files'][0]['sha256']='0'*64;variants.append(value)
        value=self.manifest();value['files'][1]['bytes']+=1;variants.append(value)
        for value in variants:
            with self.subTest(value=value),self.assertRaisesRegex(ValueError,'guided_update_reader_source'):
                i.guided_update_reader_contract(value)

    def test_missing_unsupported_or_malformed_declaration_refuses(self):
        declarations=[None,{},True,{'schema':'other','read':['climax.guided-update/4']},
            {'schema':'climax.guided-update-reader/1','read':['climax.guided-update/3']},
            {'schema':'climax.guided-update-reader/1','read':['climax.guided-update/4']*2},
            {'schema':'climax.guided-update-reader/1','read':['climax.guided-update/4'],'extra':True},
            {'schema':'climax.guided-update-reader/1','read':[True]}]
        for declaration in declarations:
            value=self.manifest();value['guided_update_contract']=declaration
            with self.subTest(declaration=declaration),self.assertRaisesRegex(ValueError,'incompatible_reader'):
                i.require_guided_update_reader(value)
        value=self.manifest();value['guided_update_contract']=copy.deepcopy(i.GUIDED_UPDATE_READER)
        value['files'].pop(0)
        with self.assertRaisesRegex(ValueError,'incompatible_reader'):i.require_guided_update_reader(value)

    def test_both_real_builder_emission_statements_use_source_bound_producer(self):
        for name in ('release_builder.py','private-release.py'):
            path=Path(i.__file__).parent/name;tree=ast.parse(path.read_bytes())
            assignments=[]
            for node in ast.walk(tree):
                if isinstance(node,ast.Assign) and len(node.targets)==1:
                    target=node.targets[0]
                    if (isinstance(target,ast.Subscript) and isinstance(target.value,ast.Name)
                        and target.value.id=='manifest' and isinstance(target.slice,ast.Constant)
                        and target.slice.value=='guided_update_contract'):
                        assignments.append(node)
            self.assertEqual(len(assignments),1,name)
            call=assignments[0].value
            self.assertEqual(ast.dump(call),ast.dump(ast.parse('guided_update_reader_contract(manifest)',mode='eval').body))
            imports=[node for node in ast.walk(tree) if isinstance(node,ast.ImportFrom)
                and node.module=='install' and any(row.name=='guided_update_reader_contract' and row.asname is None for row in node.names)]
            self.assertEqual(len(imports),1,name)
            code=compile(ast.fix_missing_locations(ast.Module(body=[imports[0],assignments[0]],type_ignores=[])),str(path),'exec')
            value=self.manifest();scope={'manifest':value};exec(code,scope)
            self.assertEqual(value['guided_update_contract'],i.GUIDED_UPDATE_READER)
            changed=self.manifest();changed['files'][1]['sha256']='0'*64
            with self.assertRaisesRegex(ValueError,'guided_update_reader_source'):exec(code,{'manifest':changed})


class ReactivationReaderContractTests(unittest.TestCase):
    manifest=ReaderContractTests.manifest

    def declared(self):
        value=self.manifest()
        value['guided_update_contract']=i.guided_update_reader_contract(value)
        value['guided_reactivation_contract']=i.guided_reactivation_reader_contract(value)
        return value

    def test_explicit_source_bound_declaration_preserves_update_contract_and_constants(self):
        value=self.manifest();value['guided_update_contract']=i.guided_update_reader_contract(value)
        before=copy.deepcopy(value)
        declaration=i.guided_reactivation_reader_contract(value)
        self.assertEqual(value,before)
        self.assertEqual(declaration,{'schema':'climax.guided-reactivation-reader/1',
            'read':['climax.guided-reactivation/1','climax.guided-reactivation/2']})
        value['guided_reactivation_contract']=declaration
        self.assertEqual(i.require_guided_reactivation_reader(value),i.GUIDED_REACTIVATION_READER)
        self.assertEqual(value['guided_update_contract'],before['guided_update_contract'])
        self.assertEqual(set(value['guided_update_contract']),{'schema','read'})
        declaration['read'].append('climax.guided-reactivation/3')
        self.assertNotIn('climax.guided-reactivation/3',i.GUIDED_REACTIVATION_READER['read'])
        self.assertEqual(i.guided_reactivation_reader_contract(value),i.GUIDED_REACTIVATION_READER)

    def test_update_seven_never_implies_reactivation_two(self):
        value=self.manifest();value['guided_update_contract']=i.guided_update_reader_contract(value)
        before=copy.deepcopy(value)
        i.require_guided_update_reader(value,'climax.guided-update/7')
        with self.assertRaisesRegex(ValueError,'incompatible_reader'):
            i.require_guided_reactivation_reader(value)
        self.assertEqual(value,before)
        value['guided_reactivation_contract']={'schema':'climax.guided-reactivation-reader/1',
            'read':['climax.guided-reactivation/1']}
        with self.assertRaisesRegex(ValueError,'incompatible_reader'):
            i.require_guided_reactivation_reader(value)

    def test_reactivation_two_requires_both_retained_formats_and_update_seven(self):
        for version in (1,2):
            value=self.declared()
            value['guided_reactivation_contract']['read'].remove('climax.guided-reactivation/'+str(version))
            with self.subTest(reactivation=version),self.assertRaisesRegex(ValueError,'incompatible_reader'):
                i.require_guided_reactivation_reader(value)
        for version in range(1,8):
            value=self.declared();value['guided_update_contract']['read'].remove('climax.guided-update/'+str(version))
            with self.subTest(update=version),self.assertRaisesRegex(ValueError,'incompatible_reader'):
                i.require_guided_reactivation_reader(value)
        value=self.declared();value.pop('guided_update_contract')
        with self.assertRaisesRegex(ValueError,'incompatible_reader'):
            i.require_guided_reactivation_reader(value)

    def test_explicit_legacy_reader_commitment_is_not_rewritten_as_new_format(self):
        value=self.manifest();legacy={'schema':'climax.guided-reactivation-reader/1',
            'read':['climax.guided-reactivation/1']}
        value['guided_reactivation_contract']=copy.deepcopy(legacy);before=copy.deepcopy(value)
        self.assertEqual(i.require_guided_reactivation_reader(value,'climax.guided-reactivation/1'),legacy)
        self.assertEqual(value,before)
        with self.assertRaisesRegex(ValueError,'incompatible_reader'):
            i.require_guided_reactivation_reader(value,'climax.guided-reactivation/2')
        self.assertEqual(value,before)

    def test_missing_malformed_and_mixed_reactivation_declarations_refuse(self):
        declarations=[None,{},True,{'schema':'climax.guided-update-reader/1','read':['climax.guided-update/7']},
            {'schema':'climax.guided-reactivation-reader/1','read':[]},
            {'schema':'climax.guided-reactivation-reader/1','read':['climax.guided-reactivation/1','climax.guided-update/7']},
            {'schema':'climax.guided-reactivation-reader/1','read':['climax.guided-reactivation/1','climax.guided-reactivation/2']*2},
            {'schema':'climax.guided-reactivation-reader/1','read':['climax.guided-reactivation/2','climax.guided-reactivation/1']},
            {'schema':'climax.guided-reactivation-reader/1','read':[True]},
            {'schema':'climax.guided-reactivation-reader/1','read':'climax.guided-reactivation/2'},
            {'schema':'climax.guided-reactivation-reader/1','read':['climax.guided-reactivation/1','climax.guided-reactivation/2'],'extra':True}]
        for declaration in declarations:
            value=self.declared();value['guided_reactivation_contract']=declaration
            with self.subTest(declaration=declaration),self.assertRaisesRegex(ValueError,'incompatible_reader'):
                i.require_guided_reactivation_reader(value)

    def test_source_producer_rejects_missing_duplicate_and_mixed_supporting_bytes(self):
        for name in ('install.py','setup.py','host.py','completion_storage.py','release_compatibility.py',
                     'installer_checkpoint.py','services/climax-host-initial-ready.service.in'):
            for change in ('missing','duplicate','hash','bytes'):
                value=self.manifest();row=next(row for row in value['files'] if row['path']==name)
                if change=='missing':value['files'].remove(row)
                elif change=='duplicate':value['files'].append(copy.deepcopy(row))
                elif change=='hash':row['sha256']='0'*64
                else:row['bytes']+=1
                with self.subTest(name=name,change=change),self.assertRaisesRegex(ValueError,'guided_update_reader_source'):
                    i.guided_reactivation_reader_contract(value)

    def test_authenticated_reader_requires_every_update_seven_supporting_asset(self):
        for name in ('install.py','setup.py','host.py','completion_storage.py','release_compatibility.py',
                     'installer_checkpoint.py','services/climax-host-initial-ready.service.in'):
            value=self.declared();value['files']=[row for row in value['files'] if row['path']!=name]
            with self.subTest(name=name),self.assertRaisesRegex(ValueError,'incompatible_reader'):
                i.require_guided_reactivation_reader(value)

    def test_both_real_builders_emit_separate_source_bound_contracts(self):
        fields={'guided_update_contract':'guided_update_reader_contract',
                'guided_reactivation_contract':'guided_reactivation_reader_contract'}
        for name in ('release_builder.py','private-release.py'):
            path=Path(i.__file__).parent/name;tree=ast.parse(path.read_bytes());assignments={}
            for node in ast.walk(tree):
                if not isinstance(node,ast.Assign) or len(node.targets)!=1:continue
                target=node.targets[0]
                if (isinstance(target,ast.Subscript) and isinstance(target.value,ast.Name)
                    and target.value.id=='manifest' and isinstance(target.slice,ast.Constant)
                    and target.slice.value in fields):
                    self.assertNotIn(target.slice.value,assignments,name);assignments[target.slice.value]=node
            self.assertEqual(set(assignments),set(fields),name)
            self.assertLess(assignments['guided_update_contract'].lineno,assignments['guided_reactivation_contract'].lineno)
            for field,producer in fields.items():
                self.assertEqual(ast.dump(assignments[field].value),
                    ast.dump(ast.parse(producer+'(manifest)',mode='eval').body))
            imports=[node for node in ast.walk(tree) if isinstance(node,ast.ImportFrom) and node.module=='install'
                and any(row.name in fields.values() for row in node.names)]
            for producer in fields.values():
                self.assertEqual(sum(row.name==producer and row.asname is None for node in imports for row in node.names),1)
            body=sorted([*imports,*assignments.values()],key=lambda node:node.lineno)
            code=compile(ast.fix_missing_locations(ast.Module(body=body,type_ignores=[])),str(path),'exec')
            value=self.manifest();exec(code,{'manifest':value})
            self.assertEqual(value['guided_update_contract'],i.GUIDED_UPDATE_READER)
            self.assertEqual(value['guided_reactivation_contract'],i.GUIDED_REACTIVATION_READER)
            self.assertEqual(set(value['guided_update_contract']),{'schema','read'})
            i.require_guided_reactivation_reader(value)
            changed=self.manifest();changed['files'][1]['sha256']='0'*64
            with self.assertRaisesRegex(ValueError,'guided_update_reader_source'):exec(code,{'manifest':changed})


if __name__=='__main__':unittest.main()
