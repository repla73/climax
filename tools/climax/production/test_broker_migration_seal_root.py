"""Actual root archive custody fixture; invoked only in the private /etc mount."""
from contextlib import contextmanager, ExitStack
import errno
import fcntl
import hashlib
import json
import os
from pathlib import Path
import signal
import subprocess
import stat
import sys


def source_json(raw):
    def unique(pairs):
        value={}
        for key,item in pairs:
            assert key not in value,'controller_provenance_duplicate_key'
            value[key]=item
        return value
    return json.loads(raw,object_pairs_hook=unique)


def source_rows(value,mode=False):
    import re
    assert type(value) is list and value,'controller_provenance_files'
    result={}
    for row in value:
        assert type(row) is dict and set(row)==({'path','sha256','mode'} if mode else {'path','sha256'}),'controller_provenance_row'
        name=row['path']
        assert type(name) is str and name and not Path(name).is_absolute() and Path(name).as_posix()==name
        assert not any(part in ('','..','.') for part in name.split('/')) and name not in result,'controller_provenance_path'
        assert type(row['sha256']) is str and re.fullmatch('[0-9a-f]{64}',row['sha256']),'controller_provenance_digest'
        if mode:assert type(row['mode']) is int and 0<=row['mode']<=0o777,'controller_provenance_mode'
        result[name]=row
    return result


# Each exact producer pair authenticates the same retained non-input rows.
# Each whole-guest assembly verified the same 72 extra paths,
# modes and hashes against the cf9d7a69 checkout. Git verifies tracked inputs.
# Both record digests and the closed group counts must match.
CONTROLLER_RETAINED_NON_INPUTS = dict.fromkeys((
    ('35f86556aae0ecf1e23052ceb3c8ebe99f6f8100989053dde8357327c37c28bc',
     '3c34cc7d69a2326df539273644aede40591cf79f8be210886e75ac4169279a9b'),
    ('0b4d1258eb24ec071af3c6a8f395892a68c25b66567fb338b27d9ad624e3e07c',
     'bb7850fae289c70f70c718973a4db4fa88e7491c12c2484fca4d1ce881519b37'),
    ('1db414fded8b13dc62fa71ec366a0c09eeb16b12663b3ef9fd322dbd852f485f',
     '916f3dc4f06e6dcd800cc5c989c2d04aa0a2c152ce2fb65a1e1b02c61edba099'),
    ('63bd779b25efc138382df41c5ad29f1a829d044ea0e6e4dfa31d2c202fad8474',
     'e023dadbe885dfd99e05781f1879fb1c202b736cd032ba610abbbdf2a36ebf1c'),
    ('c11e5e83daed47052ab553e0bf6578853c1b88255413c9347196b9faa8e4ef5b',
     '9ea3fbeca5a21b7deb4c3a6f5cb7771d7d87a8e5f1bf6b39a9b9e9614b5510d0'),
    ('170b4fc413b1ac3f5a7ff7c301e2ff92e80a72c86936d8b8fd086c5b848130ab',
     '241325d40818b8ada7b3132faf539d61cb234297562c0030a8b4abd0bc1ed89d'),
    ('d7017af47fffed1adc408671b7e9ae70251a7710d6ad2b20fed2825d0c036c05',
     'b1a768f445cee42918b2958a9854b977f19b4bd9f302066742d7e153cacf6810'),
    ('f0bde201f3965643f024fca38eb00df6655f2413ecb7516bac3f58ffe855dbb5',
     'dce658f5014b264df533f40e1bc4fb5a1404ed339adfd0fd9f70a363a4f8249a'),
    ('e560ab160a0229577695a64776ee369a676bce15a63f38d430885abfa34408f4',
     'c128968ad673405c5efc20451ebb1003f3e3f1b05123b3a331c5d592807a4654'),
    ('7382e5467bb25d5e0fbab4d2a71fb102b4ddb1762e889d7f807e1bafe8bd019c',
     '0800d75bf4bf5c8186940869d9a5244248bafc203dab2c48f5d791969dc93916'),
    ('0dc9e33746e920d0b91d74fa5d3abf8e0076fe479b2a1b21700d420ddd4218c2',
     '887750c06ad0729df037b26ca787962558620fc582b79d25c34f44ef168865f0'),
    ('588bf75cca247119d1f6c92f97162170287af8381cf4347ad1f783f08d3a574f',
     'c8693568f2f6c32a079d3800c8192326aa7a58f3b04f2ea19457fc61d1b18e1e'),
    ('5aefc8113c9965452bc8ec7b68781146f0b2277721100e4d7485be2825bd430d',
     'de66482774369e6223fe0f2797897b97d286486a2151b969c13d00a8b66a2960'),
    ('fc62b14665277e55b9b351eef16fe94d8161db85d24d7ad64e0e6bb581057b38',
     'd8f236fcd6b4a2d42e3f6f46092d3a7a394e43a90452564876592fecbae29c86'),
    ('c6c7340df1537a777f76fd98b36779c01b3d3cf06ddd9488f947cf15d3dcb9ef',
     'e1ee14d5e64b26ea634385821dec96f876fb9abc8555c7ae31f2f89c29149dda'),
    ('35f92930a7f71c4a32f5fca5aa12246d7bccfcb712e979e5615fe94a6148cf44',
     'dc36b9b3c671aede1dd89c6494361b8fa99383cf886aa83aac3e632868d6df63'),
    ('601a8d3bf3ffb1b7f3095975ee89831f72f88f15ffb7c540743b6c183e3c509c',
     '9c14c133e7cabaff4d987a9a69bc66aece856b6661448cddf9cb49439cf32f03'),
    ('2df8be107de92ca54397426c2f3bc155aff81850eec51ee6f74c47e89be7c56d',
     '9f57f20aa003a8ef3a9d10a85ca9d119721410d67bee24797f2ce7dbc160b199'),
), {
        '.cache/home-only-release/':34,
        '.cache/ubuntu-qualification/':15,
        '.cache/github-administration-review/':3,
        '.cache/github-native-build/':3,
        'tests/security/':9,
        'tests/mcp/':4,
        'tests/adapter_registry/':3,
        'scripts/__pycache__/':1,
})


# This exact fresh producer retains the same 72 paths, NOT the same bytes:
# 59 rows are unchanged; 13 qualification/review/build evidence rows changed.
# The preserved old/new-row reconciliation is authenticated by SHA256
# 63dc409570c54d4b9234f4e6beea6e6c3dfcdedd6b45f4a8db6c5c3456898d1c.
# No historical evidence was restored or exempted to manufacture equality.
CONTROLLER_RETAINED_NON_INPUTS[(
    '723c443fe7420e9aadc8413e01cc997ccd07a5b4559ee0b1a77f98832a5d28b8',
    'f3fd4631dcd1da5b4f6459ebc100b8a1af96647b3c8aa9af4579216f0c23540b',
)] = {
    '.cache/home-only-release/':34,
    '.cache/ubuntu-qualification/':15,
    '.cache/github-administration-review/':3,
    '.cache/github-native-build/':3,
    'tests/security/':9,
    'tests/mcp/':4,
    'tests/adapter_registry/':3,
    'scripts/__pycache__/':1,
}


def controller_checkout_membership(raw,files,captured,tracked):
    # Every source input must remain a committed file; no recorded extra can
    # become source merely by appearing in the authenticated checkout inventory.
    assert set(files)<=set(tracked),'controller_untracked_source'
    extra=set(captured)-set(tracked)-{'.git'}
    if extra:
        identity=tuple(hashlib.sha256(raw[key]).hexdigest() for key in ('source','checkout'))
        groups=CONTROLLER_RETAINED_NON_INPUTS.get(identity)
        assert groups is not None,'controller_checkout_membership'
        observed={prefix:0 for prefix in groups}
        for name in extra:
            matches=[prefix for prefix in groups if name.startswith(prefix)]
            assert len(matches)==1,'controller_checkout_membership'
            observed[matches[0]]+=1
        assert observed==groups,'controller_checkout_membership'
    # Equality still applies after accounting for the exact retained non-input
    # record. In particular, missing or substituted tracked files cannot pass.
    assert set(captured)-{'.git'}-extra==set(tracked),'controller_checkout_membership'


def controller_source_contract(value,raw,commit,tracked):
    """Compare producer records with independently read immutable Git contents."""
    source=source_json(raw['source']);checkout=source_json(raw['checkout']);proof=source_json(raw['build'])
    assert set(source)=={'schema','base_revision','files'} and source['schema']=='climax.development-source/1','controller_source_schema'
    assert source['base_revision']==value['source'],'controller_source_revision'
    assert hashlib.sha1(b'commit '+str(len(commit)).encode()+b'\0'+commit).hexdigest()==value['source'],'controller_source_commit'
    assert commit.split(b'\n',1)[0]==b'tree '+value['tree'].encode(),'controller_source_tree'
    assert set(checkout)=={'schema','files'} and checkout['schema']=='climax.development-checkout/1','controller_checkout_schema'
    files=source_rows(source['files']);captured=source_rows(checkout['files'],mode=True)
    # The producer inventories the ordinary .git pointer as inert metadata and
    # disables Git discovery in build children. It is never a build input.
    assert '.git' not in files,'controller_git_pointer_is_not_source'
    controller_checkout_membership(raw,files,captured,tracked)
    for name,row in tracked.items():
        assert captured[name]['sha256']==row['sha256'],'controller_checkout_contents'
        assert bool(captured[name]['mode']&0o100)==(row['mode']=='100755'),'controller_checkout_mode'
    assert all(name in captured and row['sha256']==captured[name]['sha256'] for name,row in files.items()),'controller_source_contents'
    assert proof['schema']=='climax.native-target-build-proof/1','controller_native_build_required'
    assert proof['source_manifest_sha256']==hashlib.sha256(raw['source']).hexdigest(),'controller_source_build_binding'
    workspace=proof['development_workspace']
    assert workspace['schema']=='climax.development-workspace/1','controller_workspace_build_required'
    assert workspace['checkout_manifest_sha256']==hashlib.sha256(raw['checkout']).hexdigest(),'controller_checkout_build_binding'
    assert workspace['cargo_ran_in_this_assembly'] is True and workspace['artifact_reuse'] is False,'controller_build_completion_required'
    complete=source_json(raw['complete'])
    assert set(complete)=={'schema','candidate_manifest_sha256','generated','wheel','home'} and complete['schema']==workspace['schema'],'controller_completion_schema'
    assert complete['candidate_manifest_sha256']==value['package']['sha256'],'controller_completed_package_binding'
    return workspace['attempt']


def controller_git_source(value):
    """Read existing Git objects only: no checkout, index, ref, fetch or repair."""
    import re
    ref=value['git'];executable=Path(ref['path']);repository=Path(value['source_repository'])
    assert set(ref)=={'path','sha256'} and executable.is_absolute() and executable.resolve(strict=True)==executable
    info=executable.lstat()
    assert stat.S_ISREG(info.st_mode) and info.st_uid==0 and not info.st_mode&0o022
    assert re.fullmatch('[0-9a-f]{64}',ref['sha256']) and hashlib.sha256(executable.read_bytes()).hexdigest()==ref['sha256']
    assert repository.is_absolute() and repository.resolve(strict=True)==repository and repository.is_dir()
    owner=repository.stat()
    # Keep Git's ownership protection: read as the existing repository owner,
    # with no supplementary groups, rather than overriding safe.directory.
    credentials={'user':owner.st_uid,'group':owner.st_gid,'extra_groups':[]}
    command=[str(executable),'--no-replace-objects','-C',str(repository)]
    env={'LANG':'C','LC_ALL':'C','GIT_CONFIG_NOSYSTEM':'1','GIT_CONFIG_SYSTEM':'/dev/null',
         'GIT_CONFIG_GLOBAL':'/dev/null','GIT_OPTIONAL_LOCKS':'0','GIT_NO_LAZY_FETCH':'1',
         'GIT_ALLOW_PROTOCOL':'','GIT_TERMINAL_PROMPT':'0'}
    def read(*args):
        return subprocess.run([*command,*args],env=env,stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,stderr=subprocess.PIPE,check=True,**credentials).stdout
    commit=read('cat-file','commit',value['source'])
    entries=read('ls-tree','-rz','--full-tree',value['source']).split(b'\0')
    assert entries.pop()==b''
    tracked={}
    # Stream one object at a time through the existing Git process. No source
    # export, second checkout/cache, or whole-repository byte buffer is created.
    with subprocess.Popen([*command,'cat-file','--batch'],env=env,stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.PIPE,**credentials) as process:
        for entry in entries:
            header,path=entry.split(b'\t',1);mode,kind,oid=header.split(b' ')
            name=path.decode('utf-8')
            assert mode in (b'100644',b'100755') and kind==b'blob' and re.fullmatch(b'[0-9a-f]{40}',oid),'controller_git_entry'
            assert name not in tracked,'controller_git_duplicate'
            process.stdin.write(oid+b'\n');process.stdin.flush()
            response=process.stdout.readline(256).split()
            assert len(response)==3 and response[:2]==[oid,b'blob'] and response[2].isdigit(),'controller_git_object'
            remaining=int(response[2]);sha=hashlib.sha256()
            identity=hashlib.sha1(b'blob '+response[2]+b'\0')
            while remaining:
                chunk=process.stdout.read(min(remaining,1024*1024));assert chunk,'controller_git_object_truncated'
                remaining-=len(chunk);sha.update(chunk);identity.update(chunk)
            assert process.stdout.read(1)==b'\n' and identity.hexdigest()==oid.decode(),'controller_git_object_identity'
            tracked[name]={'mode':mode.decode(),'sha256':sha.hexdigest()}
        process.stdin.close()
        assert process.wait()==0,'controller_git_read_failed'
    return commit,tracked


def controller_observation_modules(value):
    """Authenticate exact committed helper bytes before executing definitions."""
    import importlib.util
    commit,tracked=controller_git_source(value)
    names=('controller_native_observation','controller_observation_assembly',
           'controller_observation_descriptor','controller_observation_realizer','qualification_controller_dispatch')
    paths={}
    for name in names:
        path=root/(name+'.py');info=path.lstat()
        relative='tools/climax/production/'+name+'.py'
        assert relative in tracked and path.resolve(strict=True)==path
        assert stat.S_ISREG(info.st_mode) and info.st_uid==0 and info.st_nlink==1
        assert stat.S_IMODE(info.st_mode)==0o444 and 0<info.st_size<=1048576
        assert hashlib.sha256(path.read_bytes()).hexdigest()==tracked[relative]['sha256']
        paths[name]=path
    result={}
    for name,path in paths.items():
        if name in sys.modules:
            module=sys.modules[name]
            assert Path(module.__file__)==path,'observation_existing_module'
        else:
            spec=importlib.util.spec_from_file_location(name,path)
            module=importlib.util.module_from_spec(spec);sys.modules[name]=module
            spec.loader.exec_module(module)
        result[name]=module
    return result,commit,tracked


def controller_observation_boundary(value):
    expected=value['observation_boundary']
    assert type(expected) is dict and set(expected)=={'path','identity'}
    assert expected['path']==str(root.parent)
    pin=expected['identity'];info=root.parent.lstat()
    assert type(pin) is dict and set(pin)=={'dev','ino','uid','gid','mode'}
    assert all(type(n) is int and n>=0 for n in pin.values())
    assert pin=={k:getattr(info,'st_'+k) for k in pin}
    assert stat.S_ISDIR(info.st_mode) and info.st_uid==info.st_gid==0 and stat.S_IMODE(info.st_mode) in (0o700,0o755)
    assert root.parent.resolve(strict=True)==root.parent
    state=value['observation_state_boundary']
    assert type(state) is dict and set(state)=={'path','identity'} and state['path']=='/var/lib/climax'
    actual=Path(state['path']).lstat();backing=(root.parent/'var-lib-climax').lstat()
    pin=state['identity'];assert type(pin) is dict and set(pin)=={'dev','ino','uid','gid','mode'}
    assert all(type(n) is int and n>=0 for n in pin.values())
    assert pin=={k:getattr(actual,'st_'+k) for k in pin}=={k:getattr(backing,'st_'+k) for k in pin}
    assert stat.S_ISDIR(actual.st_mode) and actual.st_uid==actual.st_gid==0 and stat.S_IMODE(actual.st_mode) in (0o700,0o755)
    return expected


def controller_provenance(value,package,rows):
    raw={}
    for key,name in [('source','source.json'),('checkout','development-checkout.json'),('build','build-inputs.json')]:
        relative='provenance/'+name;path=package/relative;info=path.lstat()
        assert path.resolve(strict=True)==path and stat.S_ISREG(info.st_mode) and info.st_uid==0 and info.st_nlink==1 and not info.st_mode&0o222
        raw[key]=path.read_bytes()
        assert hashlib.sha256(raw[key]).hexdigest()==rows[relative]['sha256'],'controller_packaged_provenance_identity'
    # This is the retained producer completion record, separately authenticated
    # and staged by the operator; never synthesize it from a candidate's manifest.
    ref=value['build_complete'];path=Path(ref['path'])
    assert set(ref)=={'path','sha256'} and path.is_absolute() and path.resolve(strict=True)==path and path.is_relative_to(root.parent)
    info=path.lstat()
    assert stat.S_ISREG(info.st_mode) and info.st_uid==0 and info.st_nlink==1 and stat.S_IMODE(info.st_mode)==0o444
    raw['complete']=path.read_bytes()
    assert hashlib.sha256(raw['complete']).hexdigest()==ref['sha256'],'controller_completion_identity'
    commit,tracked=controller_git_source(value)
    if value.get('schema') in ('climax.broker-controller-s0/5','climax.broker-controller-fixture/5'):
        import types
        controller_observation_boundary(value)
        modules,actual_commit,actual_tracked=controller_observation_modules(value)
        descriptor=modules['controller_observation_descriptor']
        descriptor.validate_observation(value['observation'],{'head':value['source'],'tree':value['tree']})
        matches=[]
        for ref in value['observation']['compositions'].values():
            composition,observed=s0_record(Path(ref['path']))
            assert observed==ref,'observation_composition_reference'
            if composition['fixture_package']['sha256']==value['package']['sha256']:
                matches.append((ref,Path(ref['path']).read_bytes()))
        assert len(matches)==1,'observation_package_composition'
        ref,composition_raw=matches[0]
        modules['controller_observation_assembly'].verify_staged_composition(
            value=value,package=package,composition_raw=composition_raw,
            expected_composition_sha256=ref['sha256'],original_complete_raw=raw['complete'],
            contracts=types.SimpleNamespace(controller_source_contract=controller_source_contract),
            commit=actual_commit,tracked=actual_tracked)
        return
    attempt=controller_source_contract(value,raw,commit,tracked)
    import re
    assert type(attempt) is str and re.fullmatch('[0-9a-f]{32}',attempt) and path.parent.name==attempt and path.name=='complete.json','controller_build_attempt_binding'


def source_contract_tests():
    """Bounded record-contract checks; no root, services, Git or controller run."""
    import copy
    import unittest
    def encode(value):return json.dumps(value,sort_keys=True,separators=(',',':')).encode()
    def digest(raw):return hashlib.sha256(raw).hexdigest()
    class SourceContracts(unittest.TestCase):
        def setUp(self):
            self.commit=b'tree '+b'1'*40+b'\nauthor Fixture <fixture@example.invalid> 0 +0000\ncommitter Fixture <fixture@example.invalid> 0 +0000\n\nfixture\n'
            self.value={'source':hashlib.sha1(b'commit '+str(len(self.commit)).encode()+b'\0'+self.commit).hexdigest(),'tree':'1'*40,'package':{'sha256':'2'*64}}
            self.source={'schema':'climax.development-source/1','base_revision':self.value['source'],'files':[{'path':'Cargo.toml','sha256':digest(b'[workspace]\n')}]}
            self.checkout={'schema':'climax.development-checkout/1','files':[dict(self.source['files'][0],mode=0o644),
                {'path':'.git','sha256':digest(b'gitdir: /fixture/control\n'),'mode':0o644}]}
            self.tracked={'Cargo.toml':{'sha256':digest(b'[workspace]\n'),'mode':'100644'}}
            self.raw={'source':encode(self.source),'checkout':encode(self.checkout)}
            self.proof={'schema':'climax.native-target-build-proof/1','source_manifest_sha256':digest(self.raw['source']),
                'development_workspace':{'schema':'climax.development-workspace/1','attempt':'3'*32,
                    'checkout_manifest_sha256':digest(self.raw['checkout']),'cargo_ran_in_this_assembly':True,'artifact_reuse':False}}
            self.complete={'schema':'climax.development-workspace/1','candidate_manifest_sha256':'2'*64,'generated':{},'wheel':{},'home':{}}
            self.raw.update(build=encode(self.proof),complete=encode(self.complete))
        def test_closed_producer_manifest_and_committed_contents(self):
            self.assertEqual(controller_source_contract(self.value,self.raw,self.commit,self.tracked),'3'*32)
        def retained_fixture(self):
            # Synthetic contract data, not installed or original VM evidence.
            checkout=copy.deepcopy(self.checkout)
            additions=[
                {'path':'.cache/home-only-release/result.bin','sha256':digest(b'retained output'),'mode':0o600},
                {'path':'tests/security/__pycache__/test_example.cpython-313.pyc','sha256':digest(b'retained bytecode'),'mode':0o644},
            ]
            checkout['files'].extend(additions)
            raw=dict(self.raw,checkout=encode(checkout));proof=copy.deepcopy(self.proof)
            proof['development_workspace']['checkout_manifest_sha256']=digest(raw['checkout'])
            raw['build']=encode(proof)
            identity=(digest(raw['source']),digest(raw['checkout']))
            groups={'.cache/home-only-release/':1,'tests/security/':1}
            return raw,checkout,proof,identity,groups
        def test_exact_retained_non_input_record_preserves_original_binding(self):
            from unittest import mock
            raw,checkout,proof,identity,groups=self.retained_fixture();original=dict(raw)
            with mock.patch.dict(CONTROLLER_RETAINED_NON_INPUTS,{identity:groups}):
                self.assertEqual(controller_source_contract(self.value,raw,self.commit,self.tracked),'3'*32)
            self.assertEqual(raw,original)
            self.assertEqual(raw['complete'],self.raw['complete'])
            self.assertEqual(checkout['files'][:len(self.checkout['files'])],self.checkout['files'])
        def test_retained_non_input_record_is_not_an_ignore_rule(self):
            from unittest import mock
            raw,checkout,proof,identity,groups=self.retained_fixture()
            with mock.patch.dict(CONTROLLER_RETAINED_NON_INPUTS,{identity:groups}):
                for label,change in (
                    ('extra_contents',lambda rows:rows[-1].update(sha256='4'*64)),
                    ('extra_mode',lambda rows:rows[-1].update(mode=0o755)),
                    ('another_file_in_same_group',lambda rows:rows.append(
                        {'path':'tests/security/untracked.py','sha256':'4'*64,'mode':0o644})),
                    ('different_output',lambda rows:rows[-1].update(path='tests/security/other.bin')),
                    ('missing_tracked',lambda rows:rows.pop(0)),
                ):
                    altered=copy.deepcopy(checkout);change(altered['files'])
                    candidate=dict(raw,checkout=encode(altered));bound=copy.deepcopy(proof)
                    # Rebinding the build proof to a different checkout cannot
                    # extend the separately selected original record.
                    bound['development_workspace']['checkout_manifest_sha256']=digest(candidate['checkout'])
                    candidate['build']=encode(bound)
                    with self.subTest(case=label),self.assertRaisesRegex(AssertionError,'^controller_checkout_membership$'):
                        controller_source_contract(self.value,candidate,self.commit,self.tracked)
                candidate=dict(raw);completion=copy.deepcopy(self.complete)
                completion['candidate_manifest_sha256']='4'*64;candidate['complete']=encode(completion)
                with self.assertRaisesRegex(AssertionError,'^controller_completed_package_binding$'):
                    controller_source_contract(self.value,candidate,self.commit,self.tracked)
        def test_retained_classification_cannot_admit_source_or_other_groups(self):
            from unittest import mock
            raw,checkout,proof,identity,groups=self.retained_fixture()
            for name in ('src/arch_gpt/untracked.py','tools/climax/production/producer.py',
                         'crates/broker/src/untracked.rs','setup.py','untracked.py',
                         '.cache/not-the-recorded-producer/output.bin'):
                altered=copy.deepcopy(checkout);altered['files'][-1]['path']=name
                candidate=dict(raw,checkout=encode(altered));bound=copy.deepcopy(proof)
                bound['development_workspace']['checkout_manifest_sha256']=digest(candidate['checkout'])
                candidate['build']=encode(bound)
                key=(digest(candidate['source']),digest(candidate['checkout']))
                # Even a fixture-selected digest must satisfy the closed
                # non-input classification; a digest is not an input waiver.
                with mock.patch.dict(CONTROLLER_RETAINED_NON_INPUTS,{key:groups}),self.subTest(path=name),self.assertRaisesRegex(AssertionError,'^controller_checkout_membership$'):
                    controller_source_contract(self.value,candidate,self.commit,self.tracked)
            source=copy.deepcopy(self.source)
            source['files'].append({key:value for key,value in checkout['files'][-1].items() if key!='mode'})
            candidate=dict(raw,source=encode(source));bound=copy.deepcopy(proof)
            bound['source_manifest_sha256']=digest(candidate['source']);candidate['build']=encode(bound)
            key=(digest(candidate['source']),digest(candidate['checkout']))
            with mock.patch.dict(CONTROLLER_RETAINED_NON_INPUTS,{key:groups}),self.assertRaisesRegex(AssertionError,'^controller_untracked_source$'):
                controller_source_contract(self.value,candidate,self.commit,self.tracked)
        def test_mismatched_or_unbound_records_refuse(self):
            cases=[]
            def changed(key,value,code):
                raw=dict(self.raw);raw[key]=encode(value);cases.append((key+':'+code,self.value,raw,self.commit,self.tracked,code))
            for field in ('head','dirty'):
                value=copy.deepcopy(self.source);value[field]=self.value['source'] if field=='head' else False
                changed('source',value,'controller_source_schema')
            value=copy.deepcopy(self.source);value['base_revision']='0'*40;changed('source',value,'controller_source_revision')
            for name in ('source','checkout'):
                value=copy.deepcopy(getattr(self,name));value['files'].append(dict(value['files'][0]));changed(name,value,'controller_provenance_path')
            value=copy.deepcopy(self.checkout);value['files'].append({'path':'untracked.py','sha256':'4'*64,'mode':0o644});changed('checkout',value,'controller_checkout_membership')
            value=copy.deepcopy(self.checkout);value['files'].pop(0);changed('checkout',value,'controller_checkout_membership')
            value=copy.deepcopy(self.checkout);value['files'][0]['sha256']='4'*64;changed('checkout',value,'controller_checkout_contents')
            value=copy.deepcopy(self.checkout);value['files'][0]['mode']=0o755;changed('checkout',value,'controller_checkout_mode')
            value=copy.deepcopy(self.source);value['files'][0]['sha256']='4'*64;changed('source',value,'controller_source_contents')
            value=copy.deepcopy(self.proof);value['source_manifest_sha256']='4'*64;changed('build',value,'controller_source_build_binding')
            value=copy.deepcopy(self.proof);value['development_workspace']['checkout_manifest_sha256']='4'*64;changed('build',value,'controller_checkout_build_binding')
            value=copy.deepcopy(self.proof);value['development_workspace']['artifact_reuse']=True;changed('build',value,'controller_build_completion_required')
            value=copy.deepcopy(self.proof);value['development_workspace']['cargo_ran_in_this_assembly']=False;changed('build',value,'controller_build_completion_required')
            raw=dict(self.raw);raw['source']=b'{"schema":"ignored",'+raw['source'][1:]
            cases.append(('duplicate_json_key',self.value,raw,self.commit,self.tracked,'controller_provenance_duplicate_key'))
            value=copy.deepcopy(self.complete);value['candidate_manifest_sha256']='4'*64;changed('complete',value,'controller_completed_package_binding')
            cases.extend([('tree',dict(self.value,tree='0'*40),self.raw,self.commit,self.tracked,'controller_source_tree'),
                          ('commit',self.value,self.raw,self.commit+b'\n',self.tracked,'controller_source_commit')])
            for label,value,raw,commit,tracked,code in cases:
                with self.subTest(case=label),self.assertRaisesRegex(AssertionError,'^'+code+'$'):
                    controller_source_contract(value,raw,commit,tracked)
    result=unittest.TextTestRunner(verbosity=2).run(unittest.defaultTestLoader.loadTestsFromTestCase(SourceContracts))
    raise SystemExit(0 if result.wasSuccessful() else 1)


if sys.argv[1:]==['--source-contracts']:
    source_contract_tests()


def s0_campaign_subject(value):
    """Keep package provenance distinct from the source-running test consumer."""
    subject=value.get('test_source',{'head':value['source'],'tree':value['tree']})
    assert type(subject) is dict and set(subject)=={'head','tree'}
    assert all(type(v) is str and __import__('re').fullmatch('[0-9a-f]{40}',v) for v in subject.values())
    return subject


def s0_quiescent_contract(reports,history,terminal):
    """Evidence contract only; its callers must run the actual native producers."""
    assert set(reports)=={'broker','supervisor'},'s0_native_roles'
    for report in reports.values():
        assert report['outcome']=='compatible' and report['proof']['floor']==report['floor'],'s0_native_floor'
        assert report['proof']['quiescent'] is True,'s0_pending_original'
    broker=reports['broker'];owner=terminal['owner'];native=broker['owner']
    assert owner['runtime']=='climax-target' and all(owner[a]==native[b] for a,b in (
        ('broker_ref','ref'),('broker_generation','generation'),
        ('store_uuid','store_uuid'),('store_generation','store_generation'))),'s0_original_owner'
    # The inventory retains completed originals too. Bind its sole real
    # original to the collected native receipt; do not erase or reinterpret it.
    originals=broker['completion_observation']['originals']
    assert broker['proof']['operations']==1 and len(originals)==1,'s0_completed_history_required'
    assert originals[0]['operation_id']==owner['operation_id'] and originals[0]['broker']==native,'s0_pending_original'
    assert reports['supervisor']['completion_observation']['originals']==originals,'s0_pending_original'
    assert terminal['settlement']['owner']==terminal['receipt']['owner']==owner
    assert terminal['settlement']['terminal'] is True and terminal['settlement']['facts']==terminal['receipt']['facts']
    facts=terminal['receipt']['facts']
    assert facts['start']=='started' and facts['exit'] in ('zero','nonzero') and facts['cleanup']=='proven'
    assert facts['residue']=='none' and facts['output']=='proven' and facts['truncated'] is False
    assert terminal['output_evidence']=='native_eof' and terminal['eof'] is True,'s0_native_completion_required'
    assert history['schema']=='climax.legacy-readonly-inspection/1' and history['wal_bytes']==0
    assert history['floor']==history['history']['old_independent_floor']==broker['floor'],'s0_independent_floor'
    return True


def s0_contract_tests():
    """Modeled evidence refusal contracts; never installed/controller evidence."""
    import copy
    import unittest
    class S0Contracts(unittest.TestCase):
        def setUp(self):
            native=dict(ref='broker',generation='1',store_uuid='original-store',store_generation='1')
            self.owner=dict(runtime='climax-target',broker_ref='broker',broker_generation='1',
                            store_uuid='original-store',store_generation='1',operation_id='original')
            floor={'revision':3,'fixture':'not authenticated native data'}
            broker=dict(owner=native,outcome='compatible',floor=floor,
                proof=dict(floor=floor,quiescent=True,operations=1),completion_observation=dict(originals=[{'operation_id':'original','broker':native}]))
            self.reports={'broker':broker,'supervisor':copy.deepcopy(broker)}
            facts=dict(start='started',exit='zero',cleanup='proven',residue='none',output='proven',truncated=False)
            self.terminal=dict(owner=self.owner,settlement=dict(owner=self.owner,terminal=True,facts=facts),
                receipt=dict(owner=self.owner,facts=facts),output_evidence='native_eof',eof=True)
            self.history=dict(schema='climax.legacy-readonly-inspection/1',wal_bytes=0,floor=floor,
                history=dict(old_independent_floor=floor))
        def test_separate_quiescent_composition_contract(self):
            self.assertTrue(s0_quiescent_contract(self.reports,self.history,self.terminal))
        def test_pending_owner_missing_eof_and_foreign_floor_refused(self):
            for case in ('broker_pending','physical_pending','obligation','owner','eof','floor','empty'):
                with self.subTest(case=case):
                    reports,history,terminal=copy.deepcopy((self.reports,self.history,self.terminal))
                    if case=='broker_pending':reports['broker']['proof']['quiescent']=False
                    elif case=='physical_pending':reports['supervisor']['proof']['quiescent']=False
                    elif case=='obligation':reports['broker']['completion_observation']['originals'].append({'operation_id':'pending-original'})
                    elif case=='owner':terminal['owner']['store_uuid']='replacement'
                    elif case=='eof':terminal['eof']=False
                    elif case=='floor':history['history']['old_independent_floor']={'revision':4}
                    else:reports['broker']['proof']['operations']=0
                    with self.assertRaises(AssertionError):s0_quiescent_contract(reports,history,terminal)
    result=unittest.TextTestRunner(verbosity=2).run(unittest.defaultTestLoader.loadTestsFromTestCase(S0Contracts))
    raise SystemExit(0 if result.wasSuccessful() else 1)


def s0_source_contract_tests():
    import unittest
    class S0SourceContracts(unittest.TestCase):
        def test_campaign_uses_current_test_source_without_relabeling_packages(self):
            value={'source':'a'*40,'tree':'b'*40,
                   'test_source':{'head':'c'*40,'tree':'d'*40}}
            self.assertEqual(s0_campaign_subject(value),{'head':'c'*40,'tree':'d'*40})
            self.assertEqual((value['source'],value['tree']),('a'*40,'b'*40))
            for bad in ({'head':'c'*40},{'head':'c'*40,'tree':'d'*40,'package':'a'*40},
                        {'head':'c'*39,'tree':'d'*40}):
                with self.subTest(bad=bad),self.assertRaises(AssertionError):
                    s0_campaign_subject(dict(value,test_source=bad))
    result=unittest.TextTestRunner(verbosity=2).run(unittest.defaultTestLoader.loadTestsFromTestCase(S0SourceContracts))
    raise SystemExit(0 if result.wasSuccessful() else 1)


if sys.argv[1:]==['--s0-source-contracts']:
    s0_source_contract_tests()

if sys.argv[1:]==['--s0-contracts']:
    s0_contract_tests()

# HOST-ONLY source-ready fixture helpers, pending independent review.
"""Host-only test-fixture reservation guard, never a quota.
Caller authenticates fixed owned roots and obtains original from genuine saved
state. No future plan anchors are predeclared. All plan anchors are derived
beneath held approved roots, and all owned allocations counted read-only.
No ledger, allocation_profile, fallocate, replay, or native launch.
"""
from contextlib import contextmanager
import copy
import os
from pathlib import Path
import stat
OBSERVATION_BUDGET_FLOOR = 8000000000
OBSERVATION_BUDGET_MAX = 2 ** 63 - 1

def observation_budget_need(ok, code):
    if not ok:
        raise ValueError('fixture_budget_' + code)

def observation_budget_integer(v, *, positive=False):
    observation_budget_need(type(v) is int and (1 if positive else 0) <= v <= OBSERVATION_BUDGET_MAX, 'integer')
    return v

def observation_budget_pin(s):
    return dict(device=s.st_dev, inode=s.st_ino, uid=s.st_uid, gid=s.st_gid, mode=stat.S_IMODE(s.st_mode))

def observation_budget_identity(v):
    observation_budget_need(type(v) is dict and set(v) == {'device', 'inode', 'uid', 'gid', 'mode'}, 'identity')
    for x in v.values():
        observation_budget_integer(x)
    observation_budget_need(v['inode'] > 0 and v['mode'] <= 4095, 'identity')

def observation_budget_path(v):
    observation_budget_need(type(v) is str and v.startswith('/') and (str(Path(v)) == v) and ('\x00' not in v) and ('..' not in Path(v).parts), 'path')
    return Path(v)

@contextmanager
def observation_budget_held_anchor(anchor):
    """Reopen exact named ancestry without symlinks, retain and recheck all FDs."""
    p = observation_budget_path(anchor['path'])
    fds = []
    names = []
    try:
        fd = os.open('/', os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
        fds.append(fd)
        names.append(Path('/'))
        for part in p.parts[1:]:
            fd = os.open(part, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=fd)
            fds.append(fd)
            names.append(names[-1] / part)
        expected = []
        for name, fd in zip(names, fds):
            s = os.fstat(fd)
            observation_budget_need(s.st_uid == 0 and s.st_gid == 0 and (not stat.S_IMODE(s.st_mode) & 18 or (name == Path('/tmp') and stat.S_IMODE(s.st_mode) == 1023)), 'ancestry')
            expected.append(observation_budget_pin(s))

        def check():
            for name, fd, saved in zip(names, fds, expected):
                now = os.stat(name, follow_symlinks=False)
                observation_budget_need(stat.S_ISDIR(now.st_mode) and observation_budget_pin(now) == observation_budget_pin(os.fstat(fd)) == saved, 'anchor_changed')
            observation_budget_need(observation_budget_pin(os.fstat(anchor['fd'])) == expected[-1] == anchor['identity'], 'anchor_changed')
        check()
        yield (fds[-1], check)
    finally:
        for fd in reversed(fds):
            os.close(fd)

def observation_budget_existing_installer_bytes(anchor_fd, plan, steps, measured, seen, owner_uid):
    """Credit only full extents of this exact installer plan already in the scan."""
    import hashlib
    import json
    raw = json.dumps(plan, sort_keys=True, separators=(',', ':'), ensure_ascii=False, allow_nan=False).encode()
    name = '.climax-capacity-' + hashlib.sha256(raw).hexdigest()
    try:
        bundle = os.open(name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=anchor_fd)
    except FileNotFoundError:
        return 0
    def open_record(leaf):
        fd = os.open(leaf, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC, dir_fd=bundle)
        info = os.fstat(fd)
        if not (stat.S_ISREG(info.st_mode) and info.st_uid == owner_uid
                and stat.S_IMODE(info.st_mode) == 0o600 and info.st_nlink == 1):
            os.close(fd)
            raise ValueError('fixture_budget_installer_extent_custody')
        return fd, info
    try:
        info = os.fstat(bundle)
        observation_budget_need(info.st_uid == owner_uid and stat.S_IMODE(info.st_mode) == 0o700
                                and info.st_dev == os.fstat(anchor_fd).st_dev, 'installer_bundle_custody')
        try:
            os.stat('released.json', dir_fd=bundle, follow_symlinks=False)
        except FileNotFoundError:
            pass
        else:
            return 0
        try:
            intent, info = open_record('intent.json')
        except FileNotFoundError:
            return 0
        try:
            observation_budget_need(info.st_size == len(raw) and os.pread(intent, len(raw) + 1, 0) == raw,
                                    'installer_plan_changed')
        finally:
            os.close(intent)
        credit = 0
        for step in steps:
            leaf = hashlib.sha256(step['name'].encode()).hexdigest() + '.reserve'
            try:
                extent, info = open_record(leaf)
            except FileNotFoundError:
                continue
            try:
                key = info.st_dev, info.st_ino
                if info.st_size != step['bytes'] or info.st_blocks * 512 < step['bytes']:
                    continue
                named = os.stat(leaf, dir_fd=bundle, follow_symlinks=False)
                observation_budget_need((named.st_dev, named.st_ino, named.st_size, named.st_blocks, named.st_ctime_ns)
                                        == (*key, info.st_size, info.st_blocks, info.st_ctime_ns),
                                        'installer_extent_changed')
                observation_budget_need(key not in seen, 'installer_extent_duplicate')
                seen.add(key)
                credit += min(step['bytes'], measured.get(key, 0))
            finally:
                os.close(extent)
        return credit
    finally:
        os.close(bundle)


@contextmanager
def observation_budget_reservation_budget(module, *, context, original, roots, roots_sha256, anchor_roots_sha256, measurement_keys, growth_limit, noninstaller_headroom, headroom_provenance, mount_check, phase_check, overlap=None, native_ceiling=0, special_files=None, timeout_seconds=10, max_entries=2000000, floor=OBSERVATION_BUDGET_FLOOR):
    """Caller authenticates fixed private roots and runtime same-original identity.

    original is obtained from genuine saved state, NOT predeclared in a descriptor.
    This wrapper never resets roots or grants transaction authorization. Each actual
    pure-validated plan anchor is derived beneath fixed roots; no future FD pins.
    """
    import hashlib, json
    from contextlib import ExitStack
    observation_budget_need(type(context) is str and 0 < len(context) <= 200 and (type(original) is str) and (0 < len(original) <= 200), 'context')
    observation_budget_integer(growth_limit, positive=True)
    observation_budget_integer(noninstaller_headroom, positive=True)
    observation_budget_integer(native_ceiling)
    observation_budget_need(overlap is None or callable(overlap), 'overlap_callback')
    observation_budget_need(callable(mount_check) and callable(phase_check), 'topology_phase')
    observation_budget_integer(floor, positive=True)
    observation_budget_need(floor >= OBSERVATION_BUDGET_FLOOR, 'floor')
    observation_budget_need(type(headroom_provenance) is str and len(headroom_provenance) == 64 and all((c in '0123456789abcdef' for c in headroom_provenance)), 'headroom_provenance')
    observation_budget_need(type(roots) is dict and roots, 'roots')
    for r in roots.values():
        observation_budget_need(type(r) is dict and set(r) == {'path', 'fd', 'identity'}, 'root')
        observation_budget_path(r['path'])
        observation_budget_integer(r['fd'])
        observation_budget_identity(r['identity'])
    declared = {k: {'path': r['path'], 'identity': r['identity']} for k, r in roots.items()}
    observation_budget_need(hashlib.sha256(json.dumps(declared, sort_keys=True, separators=(',', ':'), allow_nan=False).encode()).hexdigest() == anchor_roots_sha256, 'anchor_roots_binding')
    observation_budget_need(type(measurement_keys) is tuple and measurement_keys == ('fixture',) and ('fixture' in roots), 'measurement_keys')
    measured_declared = {k: declared[k] for k in measurement_keys}
    observation_budget_need(hashlib.sha256(json.dumps(measured_declared, sort_keys=True, separators=(',', ':'), allow_nan=False).encode()).hexdigest() == roots_sha256, 'roots_binding')
    roots = {k: dict(v, identity=dict(v['identity'])) for k, v in roots.items()}
    saved_admit = module.admit_capacity
    saved_replenish = module.replenish_capacity

    @contextmanager
    def preflight(plan, lease_check, selection=None, *, owner_uid=0):
        observation_budget_need(callable(lease_check), 'lease')
        lease_check()
        module.validate_plan(plan)
        mount_check()
        phase_check()
        with ExitStack() as stack:
            held = {k: stack.enter_context(observation_budget_held_anchor(r)) for k, r in roots.items()}
            requests = {}
            free = {}
            anchors_held = {}
            seen = set()
            matched = 0
            for fs in plan['filesystems']:
                observation_budget_integer(fs['device'])
                p = observation_budget_path(fs['directory'])
                key = fs['key']
                observation_budget_need(key not in seen, 'filesystem')
                seen.add(key)
                eligible = [k for k, r in roots.items() if p.is_relative_to(observation_budget_path(r['path'])) and fs['device'] == r['identity']['device']]
                observation_budget_need(bool(eligible), 'filesystem_binding')
                rk = max(eligible, key=lambda k: len(Path(roots[k]['path']).parts))
                fd = os.dup(held[rk][0])
                stack.callback(os.close, fd)
                for part in p.relative_to(roots[rk]['path']).parts:
                    fd = os.open(part, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=fd)
                    stack.callback(os.close, fd)
                    info = os.fstat(fd)
                    observation_budget_need(info.st_dev == fs['device'] and info.st_uid == 0 and (info.st_gid == 0) and (not stat.S_IMODE(info.st_mode) & 18), 'anchor_custody')
                info = os.fstat(fd)
                observation_budget_need(info.st_dev == fs['device'], 'anchor_device')
                anchor = dict(path=str(p), fd=fd, identity=observation_budget_pin(info))
                checked, check = stack.enter_context(observation_budget_held_anchor(anchor))
                v = os.fstatvfs(checked)
                block = observation_budget_integer(v.f_frsize, positive=True)
                avail = observation_budget_integer(v.f_bavail) * block
                observation_budget_integer(avail)
                observation_budget_need(avail >= floor, 'free_floor')
                steps = fs['steps'] if selection is None else [x for x in fs['steps'] if (key, x['name']) == selection]
                if steps:
                    matched += len(steps)
                charge = sum((observation_budget_integer(x['bytes']) + (observation_budget_integer(x['inodes']) + 4) * block + 4096 for x in steps))
                if steps:
                    plan_bytes = len(json.dumps(plan, sort_keys=True, separators=(',', ':'), allow_nan=False).encode())
                    charge += (plan_bytes + block - 1) // block * block + 4 * block
                observation_budget_integer(charge)
                requests[fs['device']] = requests.get(fs['device'], 0) + charge
                free[fs['device']] = min(free.get(fs['device'], avail), avail)
                anchors_held[fs['device']] = (checked, check, steps)
                check()
            if selection is not None:
                observation_budget_need(matched == 1, 'selection')
            for dev in requests:
                observation_budget_need(free[dev] >= floor, 'free_floor')
            measured = observation_budget_measure_fixed_roots({k: roots[k] for k in measurement_keys}, roots_sha256, timeout_seconds=timeout_seconds, max_entries=max_entries, special_files=special_files)
            credit = 0
            overlap_check = None
            if overlap is not None:
                result, overlap_check, metadata = stack.enter_context(overlap())
                observation_budget_need(callable(result) and callable(overlap_check) and (type(metadata) is dict), 'overlap_context')
                credit = observation_budget_maintenance_credit(result(), measured, context=context, original=original, roots_sha256=roots_sha256, native_ceiling=native_ceiling, headroom=noninstaller_headroom)
            lease_check()
            mount_check()
            phase_check()
            if overlap_check is not None:
                overlap_check()
            seen_extents = set()
            for _, check in held.values():
                check()
            for dev, (fd, check, steps) in anchors_held.items():
                check()
                requests[dev] -= observation_budget_existing_installer_bytes(
                    fd, plan, steps, measured.get('regular_allocations', {}), seen_extents, owner_uid)
                v = os.fstatvfs(fd)
                avail = observation_budget_integer(v.f_bavail) * observation_budget_integer(v.f_frsize, positive=True)
                observation_budget_need(avail >= floor + requests[dev], 'free_floor')
            observation_budget_need(observation_budget_integer(measured['allocated_bytes']) + sum(requests.values()) + noninstaller_headroom - credit <= growth_limit, 'growth')
            yield

    def lease_argument(args, kwargs):
        observation_budget_need(not (args and 'lease_check' in kwargs), 'lease_argument')
        lease = args[0] if args else kwargs.get('lease_check')
        observation_budget_need(callable(lease), 'lease')
        return lease

    def admit(plan, *args, **kwargs):
        lease = lease_argument(args, kwargs)
        with preflight(plan, lease, owner_uid=kwargs.get('owner_uid', 0)):
            return saved_admit(plan, *args, **kwargs)

    def replenish(plan, filesystem_key, step_name, *args, **kwargs):
        observation_budget_need(type(filesystem_key) is str and type(step_name) is str, 'selection')
        with preflight(plan, lease_argument(args, kwargs), (filesystem_key, step_name),
                       owner_uid=kwargs.get('owner_uid', 0)):
            return saved_replenish(plan, filesystem_key, step_name, *args, **kwargs)
    module.admit_capacity = admit
    module.replenish_capacity = replenish
    try:
        yield
    finally:
        module.admit_capacity = saved_admit
        module.replenish_capacity = saved_replenish

def observation_budget_maintenance_credit(value, measured, *, context, original, roots_sha256, native_ceiling, headroom):
    """Authority of maintenance classification belongs to authenticated caller.
    Only distinct currently measured regular inodes can offset native headroom;
    ordinary reserve, future release and requested installer bytes receive no credit.
    """
    observation_budget_integer(native_ceiling)
    observation_budget_integer(headroom)
    observation_budget_need(type(value) is dict and set(value) == {'schema', 'context', 'original', 'roots_sha256', 'records'} and (value['schema'] == 'climax.fixture-maintenance-overlap/1') and (value['context'] == context) and (value['original'] == original) and (value['roots_sha256'] == roots_sha256 == measured['roots_sha256']), 'overlap_binding')
    observation_budget_need(type(value['records']) is list, 'overlap_records')
    seen = set()
    credit = 0
    for record in value['records']:
        observation_budget_need(type(record) is dict and set(record) == {'kind', 'device', 'inode', 'bytes'} and (record['kind'] == 'maintenance'), 'overlap_kind')
        key = (observation_budget_integer(record['device']), observation_budget_integer(record['inode'], positive=True))
        amount = observation_budget_integer(record['bytes'], positive=True)
        observation_budget_need(key not in seen and key in measured['regular_allocations'], 'overlap_inode')
        seen.add(key)
        observation_budget_need(amount <= measured['regular_allocations'][key], 'overlap_allocation')
        credit += amount
    observation_budget_need(credit <= native_ceiling and credit <= headroom, 'overlap_ceiling')
    return credit

def observation_budget_measure_fixed_roots(roots, roots_sha256, *, timeout_seconds, max_entries, special_files=None):
    """Read-only bounded allocated-block scan of authenticated owned roots.

    Caller supplies exact roots from persisted campaign authority, including
    every separately owned mount. No new baseline or ownership inference.
    Symlinks are counted, never followed; aliases/hardlinks counted once.
    Sampled scan; caller must hold genuine lease/phase and verify mounts.
    Detected races/errors refuse, but scanning is not a filesystem snapshot/quota.
    """
    import time
    from contextlib import ExitStack
    observation_budget_need(type(roots) is dict and roots, 'scan_roots')
    observation_budget_integer(timeout_seconds, positive=True)
    observation_budget_integer(max_entries, positive=True)
    observation_budget_need(type(roots_sha256) is str and len(roots_sha256) == 64 and all((c in '0123456789abcdef' for c in roots_sha256)), 'roots_digest')
    import hashlib, json
    declared = {k: {'path': r['path'], 'identity': r['identity']} for k, r in roots.items()}
    observation_budget_need(hashlib.sha256(json.dumps(declared, sort_keys=True, separators=(',', ':'), allow_nan=False).encode()).hexdigest() == roots_sha256, 'roots_binding')
    observation_budget_need(special_files is None or special_files == {}, 'obsolete_special_allowlist')
    start = time.monotonic()
    seen = set()
    total = 0
    entries = 0
    regular = {}
    retained = []
    allowed = set()
    for r in roots.values():
        observation_budget_need(type(r) is dict and set(r) == {'path', 'fd', 'identity'}, 'scan_root')
        observation_budget_identity(r['identity'])
        allowed.add(r['identity']['device'])

    def stamp(s):
        return (s.st_dev, s.st_ino, s.st_mode, s.st_uid, s.st_gid, s.st_nlink, s.st_size, s.st_blocks, s.st_mtime_ns, s.st_ctime_ns, s.st_rdev)

    def tick():
        nonlocal entries
        entries += 1
        observation_budget_need(entries <= max_entries and time.monotonic() - start <= timeout_seconds, 'scan_bound')

    def count(s):
        nonlocal total
        observation_budget_need(s.st_dev in allowed, 'scan_mount')
        key = (s.st_dev, s.st_ino)
        if key in seen:
            return False
        seen.add(key)
        total += observation_budget_integer(s.st_blocks) * 512
        observation_budget_integer(total)
        if stat.S_ISREG(s.st_mode):
            regular[key] = s.st_blocks * 512
        return True

    def walk(fd, current):
        tick()
        before = os.fstat(fd)
        retained.append((current, stamp(before)))
        if not count(before):
            return
        with os.scandir(fd) as rows:
            for row in rows:
                tick()
                s = os.stat(row.name, dir_fd=fd, follow_symlinks=False)
                if stat.S_ISDIR(s.st_mode):
                    child = os.open(row.name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=fd)
                    try:
                        observation_budget_need(stamp(s) == stamp(os.fstat(child)), 'scan_changed')
                        walk(child, current / row.name)
                        observation_budget_need(stamp(s) == stamp(os.stat(row.name, dir_fd=fd, follow_symlinks=False)), 'scan_changed')
                    finally:
                        os.close(child)
                else:
                    observation_budget_need(stat.S_ISREG(s.st_mode) or stat.S_ISLNK(s.st_mode) or stat.S_ISSOCK(s.st_mode) or stat.S_ISFIFO(s.st_mode) or stat.S_ISCHR(s.st_mode) or stat.S_ISBLK(s.st_mode), 'scan_kind')
                    count(s)
                    retained.append((current / row.name, stamp(s)))
                    observation_budget_need(stamp(s) == stamp(os.stat(row.name, dir_fd=fd, follow_symlinks=False)), 'scan_changed')
        observation_budget_need(stamp(before) == stamp(os.fstat(fd)), 'scan_changed')
    with ExitStack() as stack:
        holds = [stack.enter_context(observation_budget_held_anchor(r)) for r in roots.values()]
        for r, (fd, check) in zip(roots.values(), holds):
            walk(fd, Path(r['path']))
            check()
        for name, saved in retained:
            tick()
            eligible = [(r, h) for r, h in zip(roots.values(), holds) if name.is_relative_to(Path(r['path']))]
            r, (rootfd, _) = max(eligible, key=lambda item: len(Path(item[0]['path']).parts))
            parts = name.relative_to(r['path']).parts
            fds = []
            fd = rootfd
            try:
                for part in parts[:-1]:
                    fd = os.open(part, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=fd)
                    fds.append(fd)
                now = os.stat(parts[-1], dir_fd=fd, follow_symlinks=False) if parts else os.fstat(fd)
                observation_budget_need(stamp(now) == saved, 'scan_changed')
            finally:
                for fd in reversed(fds):
                    os.close(fd)
        for _, check in holds:
            check()
    return dict(roots_sha256=roots_sha256, allocated_bytes=total, regular_allocations=regular)


"""HOST-ONLY immutable maintenance receipt reader; no Book/native calls.
Actual caller authenticates approved_plan against both S0 input and approvals,
RootRecord class and completion_storage.validate against committed source.
Context keeps records/extents held until caller finishes allocated-block scan.
"""
from contextlib import contextmanager,ExitStack
from pathlib import Path
import hashlib,json,os,stat,re

def maintenance_need(ok,code):
    if not ok:raise ValueError('fixture_maintenance_'+code)
def maintenance_sha(v):return hashlib.sha256(json.dumps(v,sort_keys=True,separators=(',',':'),ensure_ascii=False,allow_nan=False).encode()).hexdigest()
def maintenance_identity(s):return dict(dev=s.st_dev,ino=s.st_ino,uid=s.st_uid,gid=s.st_gid,mode=s.st_mode)

def maintenance_extent(path,stack):
    """Exact root-owned, nonwritable ancestry; nofollow every component."""
    p=Path(path);maintenance_need(str(p)==path and p.is_absolute() and '..' not in p.parts,'path')
    fd=os.open('/',os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW|os.O_CLOEXEC);stack.callback(os.close,fd);held=[];cur=Path('/')
    for part in p.parent.parts[1:]:
        fd=os.open(part,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW|os.O_CLOEXEC,dir_fd=fd);stack.callback(os.close,fd);cur/=part
        s=os.fstat(fd);maintenance_need(s.st_uid==s.st_gid==0 and (not s.st_mode&0o022 or cur==Path('/tmp') and stat.S_IMODE(s.st_mode)==0o1777),'ancestor')
        held.append((cur,fd,maintenance_identity(s)))
    leaf=os.open(p.name,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK|os.O_CLOEXEC,dir_fd=fd);stack.callback(os.close,leaf)
    s=os.fstat(leaf);maintenance_need(stat.S_ISREG(s.st_mode) and s.st_uid==s.st_gid==0 and stat.S_IMODE(s.st_mode)==0o600 and s.st_nlink==1,'extent')
    saved=maintenance_identity(s);allocation=(s.st_size,s.st_blocks,s.st_ctime_ns,s.st_mtime_ns)
    def check():
        for name,h,pin in held:maintenance_need(maintenance_identity(os.stat(name,follow_symlinks=False))==maintenance_identity(os.fstat(h))==pin,'ancestor_changed')
        now=os.stat(p.name,dir_fd=fd,follow_symlinks=False);opened=os.fstat(leaf)
        maintenance_need(maintenance_identity(now)==maintenance_identity(opened)==saved and now.st_nlink==opened.st_nlink==1 and (now.st_size,now.st_blocks,now.st_ctime_ns,now.st_mtime_ns)==(opened.st_size,opened.st_blocks,opened.st_ctime_ns,opened.st_mtime_ns)==allocation,'extent_changed')
    check();return leaf,check

@contextmanager
def maintenance_overlap_reader(root,approved_plan,*,RootRecord,validate_plan,context,original,roots_sha256,expected_producer):
    """Missing ready/retired extent yields zero credit; malformed proof refuses.
    No current mutable ledger state or full ordinary receipts are interpreted.
    Caller must use returned check() after block scan and before accepting credit.
    """
    with ExitStack() as stack:
        plan=RootRecord(Path(root)/'s0-capacity-plan.json','climax.completion-install-plan/1',stack)
        validate_plan(plan.value);maintenance_need(plan.value==approved_plan,'approved_plan')
        maintenance_need(type(expected_producer) is dict and set(expected_producer)=={'release_sha256','image_sha256'} and all(type(x) is str and re.fullmatch('[0-9a-f]{64}',x) for x in expected_producer.values()) and expected_producer['release_sha256']==plan.value['policy']['qualification']['release_sha256'],'producer_authority')
        tx=plan.value['transaction_id'];maintenance_need(type(tx) is str and re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9_-]{0,63}',tx),'transaction')
        base=Path('/etc/climax')/('completion-install-'+tx)
        checks=[plan.check];records=[];metadata={'ordinary_credit':False,'originals_count':None,'originals_sha256':None}
        def result():return dict(schema='climax.fixture-maintenance-overlap/1',context=context,original=original,roots_sha256=roots_sha256,records=records)
        def check():
            for c in checks:c()
        try:ready=RootRecord(str(base)+'.ready.json','climax.completion-install-ready/1',stack)
        except FileNotFoundError:
            check();yield result,check,metadata;check();return
        checks.append(ready.check);v=ready.value
        maintenance_need(set(v)=={'schema','transaction_id','plan','book','runtime','initial_usage_sha256','originals','maintenance'} and v['transaction_id']==tx and v['plan']==plan.reference,'ready')
        book=RootRecord(str(base)+'.book.json','climax.completion-capacity/1',stack)
        runtime=RootRecord(str(base)+'.runtime.json','climax.completion-runtime/1',stack)
        usage=RootRecord(str(base)+'.usage-proof.json','climax.completion-native-proof/1',stack)
        checks += [book.check,runtime.check,usage.check]
        maintenance_need(usage.value.get('producer')==expected_producer,'usage_producer')
        maintenance_need(v['book']==book.reference and v['runtime']==runtime.reference,'references')
        policy=dict(book.value);native=policy.pop('native_usage',None)
        maintenance_need(type(native) is dict and policy==plan.value['policy'] and all(native[k]==plan.value['usage'][k] for k in ('path','parent_identity','floors')),'policy')
        short={k:book.reference[k] for k in ('path','sha256')}
        expected=dict(plan.value['runtime']);expected['book']=short
        maintenance_need(runtime.value==expected and usage.value['transaction_id']==tx and usage.value['book']==short and maintenance_sha(usage.value['value'])==v['initial_usage_sha256'],'runtime_usage')
        maintenance_need(type(v['originals']) is dict and type(v['maintenance']) is dict,'receipts')
        summary=v['originals'];maintenance_need(set(summary)=={'originals','receipts_sha256','native_grants_created','native_settlements_created'} and type(summary['originals']) is int and 0<=summary['originals']<=4096 and re.fullmatch('[0-9a-f]{64}',summary['receipts_sha256']) and summary['native_grants_created'] is False and summary['native_settlements_created'] is False,'original_summary')
        metadata.update(originals_count=summary['originals'],originals_sha256=summary['receipts_sha256'])
        stores=runtime.value['stores'];maintenance_need(type(stores) is dict and set(v['maintenance'])==set(stores),'stores')
        seen=set()
        for name,store in stores.items():
            receipt=v['maintenance'][name];m=store['maintenance'];binding=m['original']
            key=maintenance_sha([binding['host'],binding['broker'],binding['operation_id']])
            maintenance_need(set(receipt)=={'schema','key','original','policy_sha256','profile','native_binding','parts'} and receipt['schema']=='climax.completion-admission/1' and receipt['key']==key and receipt['original']==binding and binding['route']=='maintenance' and receipt['profile']==m['profile'] and receipt['policy_sha256']==book.reference['sha256'],'admission')
            profiles=[p for p in policy['profiles'] if p['name']==m['profile']];areas=[s for s in policy['stores'] if s['name']==name]
            maintenance_need(len(profiles)==len(areas)==1 and profiles[0]['route']=='maintenance' and len(profiles[0]['parts'])==1 and profiles[0]['parts'][0]['store']==name,'profile')
            maintenance_need(receipt['native_binding']=={name:usage.value['value'][name]} and len(receipt['parts'])==1,'native_binding')
            part=receipt['parts'][0];bound=profiles[0]['parts'][0]
            maintenance_need(part['store']==name and all(part[k]==bound[k] and type(part[k]) is int and part[k]>=0 for k in ('bytes','slots','inodes')),'part')
            area=areas[0];extent=str(Path(area['directory'])/(key+'.extent'))
            def parent_check(area=area):maintenance_need(maintenance_identity(os.stat(area['directory'],follow_symlinks=False))==area['identity'],'store_identity')
            parent_check();checks.append(parent_check)
            try:fd,recheck=maintenance_extent(extent,stack)
            except FileNotFoundError:continue
            checks.append(recheck);s=os.fstat(fd);pin=part['extent_identity']
            maintenance_need(type(pin) is dict and set(pin)=={'dev','ino','uid','gid','mode'} and maintenance_identity(s)==pin,'extent_identity')
            pair=(s.st_dev,s.st_ino);maintenance_need(pair not in seen,'duplicate_extent');seen.add(pair)
            amount=min(part['bytes'],s.st_blocks*512)
            if amount:records.append(dict(kind='maintenance',device=s.st_dev,inode=s.st_ino,bytes=amount))
        check();yield result,check,metadata;check()


"""Fixture-only native admission allowance; never launches an extra operation."""
from contextlib import contextmanager, ExitStack
import inspect, json, hashlib

@contextmanager
def observation_native_allowance(completion, *, byte_ceiling, metadata_ceiling, inspect_request):
    """Caller authenticates fixture/source and supplies a read-only budget check.

    Maintenance and original byte bounds are combined, never independent grants.
    Original producer and every argument/result/error remain unchanged.
    """
    assert type(byte_ceiling) is int and byte_ceiling > 0
    assert type(metadata_ceiling) is int and metadata_ceiling > 0
    original = completion.Provision.native
    signature = inspect.signature(original)
    def wrapped(self, action, *args, **kwargs):
        if action not in ('admit_maintenance', 'admit_originals'):
            return original(self, action, *args, **kwargs)
        bound = signature.bind(self, action, *args, **kwargs); bound.apply_defaults()
        self.check(); self.plan.check()
        assert completion.validate(self.value) == self.value
        book, runtime, proof = (bound.arguments[k] for k in ('book', 'runtime', 'proof'))
        assert all(x is not None for x in (book, runtime, proof))
        for record in (book, runtime, proof): record.check()
        short = {k:book.reference[k] for k in ('path','sha256')}
        policy = dict(book.value); native_usage = policy.pop('native_usage', None)
        assert type(native_usage) is dict and policy == self.value['policy']
        expected_runtime = dict(self.value['runtime']); expected_runtime['book'] = short
        assert runtime.value == expected_runtime
        assert policy['qualification']['release_sha256'] == self.binding['release']
        expected_producer = {'release_sha256':self.binding['release'],
                             'image_sha256':self.assets['bin/climax-broker-service']}
        def proof_value(record):
            record.check(); v = record.value
            assert set(v) == {'schema','transaction_id','book','producer','value'}
            assert v['schema'] == 'climax.completion-native-proof/1'
            assert v['transaction_id'] == self.tx and v['book'] == short and v['producer'] == expected_producer
            return v['value']
        supplied = proof_value(proof)
        profiles = {p['name']:p for p in book.value['profiles']}
        assert len(profiles) == len(book.value['profiles'])
        stores = runtime.value['stores']; maintenance = []
        def parts(profile):
            assert type(profile['parts']) is list and profile['parts']
            result = []
            for part in profile['parts']:
                assert all(type(part[k]) is int and part[k] >= 0 for k in ('bytes','inodes','slots'))
                result.append(part)
            return result
        for name, store in stores.items():
            profile = profiles[store['maintenance']['profile']]
            assert profile['route'] == 'maintenance'
            selected = parts(profile)
            assert len(selected) == 1 and selected[0]['store'] == name
            maintenance.extend(selected)
        with ExitStack() as stack:
            earlier = None
            if action == 'admit_originals':
                value = supplied
            else:
                from pathlib import Path
                location = Path('/etc/climax') / ('completion-install-'+self.tx+'.originals-proof.json')
                try: earlier = completion.RootRecord(location,'climax.completion-native-proof/1',stack)
                except FileNotFoundError:
                    assert not location.is_symlink(), 'fixture_native_proof_symlink'
                    value = None
                else: value = proof_value(earlier)
            ordinary = []; keys = set(); owners = 0
            if value is not None:
                assert type(value) is dict and set(value) == {'usage','originals'}
                assert type(value['originals']) is list and len(value['originals']) <= 4096
                for binding in value['originals']:
                    route = binding['route']; assert route in ('ordinary','admin')
                    owner = 'supervisor' if route == 'ordinary' else 'admin'
                    assert binding['native_owner'] == stores[owner]['owner'] and binding['native_owner'] is not None
                    key = hashlib.sha256(json.dumps([binding['host'],binding['broker'],binding['operation_id']],sort_keys=True,separators=(',',':'),ensure_ascii=False,allow_nan=False).encode()).hexdigest()
                    assert key not in keys; keys.add(key); owners += 1
                    profile = profiles[runtime.value['profiles'][route]]
                    assert profile['route'] == route
                    ordinary.extend(parts(profile))
            # Full request bounds, no credit for existing or retired ordinary extents.
            all_parts = maintenance + ordinary
            physical = sum(p['bytes'] for p in all_parts)
            metadata = sum((p['inodes']+4)*4096 for p in all_parts) + (len(stores)+owners)*2*65536
            assert physical <= byte_ceiling and metadata <= metadata_ceiling, 'fixture_native_allowance_exceeded'
            with inspect_request(action, physical, metadata, book, runtime, proof):
                self.check(); self.plan.check()
                for record in (book, runtime, proof): record.check()
                if earlier is not None: earlier.check()
                return original(self, action, *args, **kwargs)
    completion.Provision.native = wrapped
    try: yield
    finally: completion.Provision.native = original


@contextmanager
def controller_reservation_budget_context():
    """/5-only, sampled pre-reservation refusal; never a filesystem quota.

    The unchanged installer/native producers retain every original and lease.
    Uncertain custody, insufficient allowance, or observed races terminate this
    attempt. No ordinary-credit reconstruction, release inference, or retry.
    """
    if not observation_isolated:
        yield; return
    import completion_storage
    import installer_capacity
    descriptor = s0[0] if s0 is not None else controller_input
    assert type(descriptor) is dict
    modules, _, _ = controller_observation_modules(descriptor)
    dispatcher = modules['qualification_controller_dispatch']
    recovery_digest = os.environ.get('CLIMAX_ROOT_S0_RECOVERY_SHA256')
    if recovery_digest is not None:
        import importlib.util
        recovery, recovery_ref = s0_record(root/'s0-recovery.json')
        assert recovery_ref['sha256'] == recovery_digest and action in ('s0-status','s0-setup','s0-capacity')
        assert recovery['original'] == descriptor['test_source'] and recovery['input_sha256'] == s0[1]['sha256']
        driver = dict(descriptor, source=recovery['driver']['head'], tree=recovery['driver']['tree'])
        commit, successor = controller_git_source(driver)
        assert commit.startswith(('tree '+driver['tree']+'\n').encode())
        path = root/'recovery-dispatch.py'
        assert path.resolve(strict=True) == path
        info = path.lstat()
        assert stat.S_ISREG(info.st_mode) and info.st_uid == 0 and info.st_nlink == 1 and stat.S_IMODE(info.st_mode) == 0o444
        relative = 'tools/climax/production/qualification_controller_dispatch.py'
        assert hashlib.sha256(path.read_bytes()).hexdigest() == successor[relative]['sha256']
        spec = importlib.util.spec_from_file_location('climax_s0_recovery_dispatch', path)
        dispatcher = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(dispatcher)
    budget = descriptor['observation_budget']
    original_input, original_ref = s0_record(root/'s0-input.json')
    assert original_input['observation_budget'] == budget
    assert original_input['source'] == descriptor['source'] and original_input['tree'] == descriptor['tree']
    request = {'subject':descriptor['test_source'], 'limits':{
        'minimum_free_bytes':budget['minimum_free_bytes'],
        'maximum_growth_bytes':budget['maximum_owned_bytes']}}
    # The authenticated runtime bind selects the immutable record for this epoch.
    isolation_binding, isolation_ref = s0_record(root.parent/'run'/'observation-isolation.json')
    assert set(isolation_binding) == {'schema','request_sha256','prepared_sha256','isolation','execution_authority'}
    assert isolation_binding['schema'] == 'climax.controller-observation-isolation/1'
    assert isolation_binding['request_sha256'] == budget['request_sha256']
    assert isolation_binding['prepared_sha256'] == budget['prepared_sha256']
    assert isolation_binding['execution_authority'] == original_input['execution_authority']
    isolation_path = Path(isolation_binding['isolation']['path'])
    assert isolation_path.parent == root and isolation_path.name.startswith('isolation-') and isolation_path.suffix == '.json'
    isolation, observed_ref = s0_record(isolation_path)
    assert observed_ref == isolation_binding['isolation']
    assert isolation['execution_authority'] == isolation_binding['execution_authority']
    assert isolation['schema'] == 'climax.root-controller-isolation/2'
    assert isolation_path.name == 'isolation-' + isolation['epoch'] + '.json'
    def phase_check():
        assert s0_record(root/'s0-input.json')[1] == original_ref
        assert s0_record(root.parent/'run'/'observation-isolation.json')[1] == isolation_ref
        assert s0_record(isolation_path)[1] == observed_ref
    def mount_check():
        phase_check()
        dispatcher._controller_isolation(isolation,root.parent,dispatcher._controller_device_programs())
        assert dispatcher._controller_observation_budget(request,descriptor,root.parent,isolation) == budget
    mount_check()
    # Declared finite allowance, not a claim that the whole campaign fits.
    # The native wrapper checks actual combined profile requests before spawn.
    native_ceiling = 4_196_597_760
    miscellaneous_allowance = 1024**3  # existing prepare's explicit allowance
    with ExitStack() as stack:
        anchors = {}
        declarations = [('fixture', budget['fixture_boundary']['path'],budget['fixture_boundary']['identity'])]
        aliases = [*budget['aliases'], isolation['runtime_alias']]
        declarations += [('alias-'+str(n),row['path'],row['identity']) for n,row in enumerate(aliases)]
        for key,path,pin in declarations:
            fd=os.open(path,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW|os.O_CLOEXEC);stack.callback(os.close,fd)
            info=os.fstat(fd)
            assert os.fstatvfs(fd).f_frsize == 4096, 'fixture_budget_block_geometry'
            assert {k:getattr(info,'st_'+k) for k in pin} == pin
            anchors[key]={'path':path,'fd':fd,'identity':observation_budget_pin(info)}
        def roots_digest(items):
            return hashlib.sha256(custody.canonical({k:{'path':v['path'],'identity':v['identity']} for k,v in items.items()})).hexdigest()
        measured_roots={'fixture':anchors['fixture']}; roots_sha=roots_digest(measured_roots)
        anchor_sha=roots_digest(anchors)
        manifests={}
        for role in ('legacy','candidate'):
            ref=original_input[role]['package'];package=Path(ref['path'])
            assert package.is_relative_to(root.parent)
            info=(package/'manifest.json').lstat()
            assert stat.S_ISREG(info.st_mode) and info.st_uid==0 and info.st_nlink==1 and not info.st_mode&0o222
            raw=(package/'manifest.json').read_bytes();assert hashlib.sha256(raw).hexdigest()==ref['sha256']
            manifests[role]=(package,source_json(raw),len(raw))
        # Source staging_footprint rounding, conservatively assume every file
        # and directory of one candidate copy is still absent. No reuse credit.
        candidate,manifest,manifest_bytes=manifests['candidate']
        block=os.fstatvfs(anchors['alias-1']['fd']).f_frsize
        assert type(block) is int and block>0
        rows=manifest['files']+[{'path':'manifest.json','bytes':manifest_bytes}]
        dirs={'.'}
        for row in rows:
            assert type(row['bytes']) is int and row['bytes']>=0
            dirs.update(str(p) for p in Path(row['path']).parents)
        future_package=sum(((r['bytes']+block-1)//block)*block for r in rows)+len(dirs)*block+(len(rows)+len(dirs))*block
        headroom=native_ceiling+miscellaneous_allowance+future_package
        producer={'release_sha256':original_input['legacy']['package']['sha256'],
                  'image_sha256':next(r['sha256'] for r in manifests['legacy'][1]['files'] if r['path']=='bin/climax-broker-service')}
        context=budget['request_sha256']; original=original_ref['sha256']
        @contextmanager
        def overlap():
            phase_check()
            path=root/'s0-capacity-plan.json'
            if not path.exists():
                # Before this original has a capacity plan, no receipt credit.
                assert not path.is_symlink()
                empty={'schema':'climax.fixture-maintenance-overlap/1','context':context,'original':original,'roots_sha256':roots_sha,'records':[]}
                yield lambda:empty,phase_check,{'ordinary_credit':False}; return
            approved,reference=s0_record(path)
            approvals=s0_read_approvals(root,original_ref,s0_record)
            assert approvals.get('completion_capacity')==reference['sha256']
            with maintenance_overlap_reader(root,approved,RootRecord=completion_storage.RootRecord,
                    validate_plan=completion_storage.validate,context=context,original=original,
                    roots_sha256=roots_sha,expected_producer=producer) as retained:
                yield retained
        @contextmanager
        def native_preflight(action,physical,metadata,book,runtime,proof):
            mount_check()
            measured=observation_budget_measure_fixed_roots(measured_roots,roots_sha,timeout_seconds=10,max_entries=100000)
            with overlap() as (result,check,_):
                credit=observation_budget_maintenance_credit(result(),measured,context=context,original=original,
                    roots_sha256=roots_sha,native_ceiling=native_ceiling,headroom=headroom)
                requested=physical+metadata
                # Native metadata is covered by the same allowance. The actual
                # physical request still includes both bytes and metadata.
                assert measured['allocated_bytes']+physical+max(metadata,miscellaneous_allowance)+future_package-credit<=budget['maximum_owned_bytes'],'fixture_native_owned_budget'
                check();mount_check()
                v=os.fstatvfs(anchors['fixture']['fd'])
                assert v.f_bavail*v.f_frsize>=budget['minimum_free_bytes']+max(0,requested-credit),'fixture_native_free_floor'
                yield
        provenance=hashlib.sha256(custody.canonical({'source':descriptor['source'],'tree':descriptor['tree'],
            'native_ceiling':native_ceiling,'miscellaneous_allowance':miscellaneous_allowance,
            'future_package_bound':future_package,'candidate_manifest':original_input['candidate']['package']['sha256']})).hexdigest()
        with observation_budget_reservation_budget(installer_capacity,context=context,original=original,
                roots=anchors,roots_sha256=roots_sha,anchor_roots_sha256=anchor_sha,measurement_keys=('fixture',),
                growth_limit=budget['maximum_owned_bytes'],noninstaller_headroom=headroom,headroom_provenance=provenance,
                mount_check=mount_check,phase_check=phase_check,overlap=overlap,native_ceiling=native_ceiling,
                timeout_seconds=10,max_entries=100000,floor=budget['minimum_free_bytes']):
            with observation_native_allowance(completion_storage,byte_ceiling=native_ceiling,
                    metadata_ceiling=miscellaneous_allowance,inspect_request=native_preflight):
                yield


root=Path(sys.argv[1]);action=sys.argv[2]
assert action in ('access','admission','archive','bridge','native-source',
                  'controller','controller-step','controller-status','controller-history','controller-startup',
                  's0-setup','s0-capacity','s0-native','s0-stop','s0-seal','s0-status')
assert os.getuid()==os.geteuid()==0
GUEST_BOUNDARY='incus-guest-native/1'
boundary=os.environ.get('CLIMAX_ROOT_BOUNDARY')
assert boundary in (None,GUEST_BOUNDARY,'private-systemd-current/1','private-systemd-observation/1'),'unknown controller boundary'
current_isolated=boundary=='private-systemd-current/1'
observation_isolated=boundary=='private-systemd-observation/1'
guest_mode=boundary==GUEST_BOUNDARY
if guest_mode:
    assert root.parent.parent==Path('/var/lib/climax-qualification')
    assert __import__('re').fullmatch('controller-[0-9a-f]{32}',root.parent.name)
else:
    assert root.parent.name.startswith('climax-migration-root-') and root.parent.parent==Path('/tmp')
    assert (Path('/etc').stat().st_dev,Path('/etc').stat().st_ino)==(
        (root.parent/'etc').stat().st_dev,(root.parent/'etc').stat().st_ino)


def guest_guard(reference=None):
    assert guest_mode
    import importlib.util
    module_path=Path(__file__).with_name('qualification_controller_guest_native.py')
    spec=importlib.util.spec_from_file_location('qualification_controller_guest_native',module_path)
    module=importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    validate_observation=module.validate_observation
    witness=root/'guest-boundary.json'
    m=witness.lstat()
    assert stat.S_ISREG(m.st_mode) and m.st_uid==0 and m.st_nlink==1 and stat.S_IMODE(m.st_mode)==0o444
    raw=witness.read_bytes()
    digest=hashlib.sha256(raw).hexdigest()
    assert digest==os.environ.get('CLIMAX_ROOT_GUEST_EVIDENCE_SHA256')
    if reference is not None:assert reference=={'path':str(witness),'sha256':digest}
    row=source_json(raw)
    assert row['schema']=='climax.incus-guest-boundary/1' and row['root']==str(root.parent)
    assert row['original_installation_absent'] is True
    assert Path('/sys/class/dmi/id/product_uuid').read_text().strip().lower()==row['product_uuid']
    assert Path('/etc/machine-id').read_text().strip()==row['machine_id']
    assert Path('/proc/sys/kernel/random/boot_id').read_text().strip().lower()==row['boot_id']
    assert Path('/proc/1/comm').read_text().strip()=='systemd'
    assert stat.S_ISSOCK(Path('/run/systemd/private').stat().st_mode)
    assert stat.S_ISSOCK(Path('/run/dbus/system_bus_socket').stat().st_mode)
    for kind,old in row['namespaces'].items():
        now=Path('/proc/self/ns/'+kind).stat()
        assert [now.st_dev,now.st_ino]==old
        assert now.st_ino==Path('/proc/1/ns/'+kind).stat().st_ino
    assert Path('/').stat().st_dev==row['root_device']==root.parent.stat().st_dev
    owner=row['owner_observation'];path=Path(owner['path'])
    assert path==root.parent/'owner-observation.json'
    raw=path.read_bytes();assert hashlib.sha256(raw).hexdigest()==owner['sha256']
    check=lambda valid,code:None if valid else (_ for _ in ()).throw(AssertionError(code))
    validate_observation({'target':dict({k:row[k] for k in ('product_uuid','machine_id','boot_id')},
       instance_uuid=row['instance']['instance_uuid'],
       instance_generation=row['instance']['instance_generation'])},source_json(raw),check)
    return row


def controller_fixture():
    """Closed controller input from the separately produced genuine S0."""
    path=root/'controller-fixture.json';info=path.lstat()
    assert stat.S_ISREG(info.st_mode) and info.st_uid==0 and info.st_nlink==1 and stat.S_IMODE(info.st_mode)==0o444
    assert info.st_size<=262144
    value=json.loads(path.read_bytes())
    fields={'schema','source','tree','package','plan','activation_request','outside_namespaces',
            'source_repository','git','build_complete'}
    if guest_mode:fields.add('guest')
    if current_isolated:fields.add('test_source')
    if observation_isolated:fields.update(('test_source','observation','observation_boundary','observation_state_boundary','observation_budget'))
    assert set(value)==fields
    assert value['schema']==('climax.broker-controller-fixture/3' if guest_mode
                             else 'climax.broker-controller-fixture/5' if observation_isolated
                             else 'climax.broker-controller-fixture/4' if current_isolated else 'climax.broker-controller-fixture/2')
    if current_isolated:s0_campaign_subject(value)
    if observation_isolated:
        assert s0_campaign_subject(value)=={'head':value['source'],'tree':value['tree']}
        controller_observation_boundary(value)
    if guest_mode:guest_guard(value['guest'])
    import re
    assert all(re.fullmatch('[0-9a-f]{40}',value[k]) for k in ('source','tree'))
    # The public installer has fixed /opt, /var and service paths. A private
    # /etc alone cannot authorize its writes or systemctl calls on the host.
    if guest_mode:
        observed=guest_guard(value['guest'])
        assert set(value['outside_namespaces'])=={'mnt','pid'}
        for kind,old in value['outside_namespaces'].items():
            assert old==observed['namespaces'][kind]
    else:
        for live,backing in [('/etc','etc'),('/opt/climax','opt-climax'),
                              ('/var/lib/climax','var-lib-climax'),('/run','run'),
                              ('/usr/local/bin','usr-local-bin'),('/usr/libexec/climax','usr-libexec-climax')]:
            a=Path(live).stat();b=(root.parent/backing).stat()
            assert (a.st_dev,a.st_ino)==(b.st_dev,b.st_ino),('controller_private_binding_required',live)
        assert set(value['outside_namespaces'])=={'mnt','pid'}
        for kind,before in value['outside_namespaces'].items():
            assert type(before) is list and len(before)==2 and all(type(n) is int and n>=0 for n in before)
            info=Path('/proc/self/ns/'+kind).stat()
            assert [info.st_dev,info.st_ino]!=before,('controller_private_namespace_required',kind)
        assert Path('/proc/1/comm').read_text().strip()=='systemd'
        assert stat.S_ISSOCK(Path('/run/systemd/private').stat().st_mode),'private systemd IPC required'
    package=Path(value['package']['path'])
    assert package.is_absolute() and package.resolve(strict=True)==package
    staged=Path('/var/lib/climax-qualification-packages')/root.parent.name/'packages/candidate'
    if guest_mode and package==staged:
        for parent in (package,*package.parents):
            info=parent.lstat()
            assert stat.S_ISDIR(info.st_mode) and info.st_uid==0 and not info.st_mode&0o022
    else:
        assert package.is_relative_to(Path('/opt/climax/releases')) or package.is_relative_to(root.parent)
    manifest_raw=(package/'manifest.json').read_bytes()
    assert hashlib.sha256(manifest_raw).hexdigest()==value['package']['sha256']
    manifest=json.loads(manifest_raw);rows={r['path']:r for r in manifest['files']}
    # Validate the source-built module preimages before importing installer code.
    code=root/'controller-code.json';info=code.lstat()
    assert stat.S_ISREG(info.st_mode) and info.st_uid==0 and info.st_nlink==1 and stat.S_IMODE(info.st_mode)==0o444
    expected=json.loads(code.read_bytes())
    for name,wanted in expected.items():
        assert name in rows and rows[name]['sha256']==wanted
        path=package/name;info=path.lstat()
        assert stat.S_ISREG(info.st_mode) and info.st_uid==0 and not info.st_mode&0o222
        assert hashlib.sha256(path.read_bytes()).hexdigest()==wanted
    controller_provenance(value,package,rows)
    interpreter=package/manifest['runtime_python']['path']
    assert Path(sys.executable).resolve()==interpreter
    assert hashlib.sha256(interpreter.read_bytes()).hexdigest()==manifest['runtime_python']['sha256']
    for key in ('plan','activation_request'):
        ref=value[key];path=Path(ref['path'])
        assert set(ref)=={'path','sha256'} and path.is_absolute() and path.resolve(strict=True)==path
        assert path.is_relative_to(root.parent) or path.is_relative_to(Path('/etc/climax')) or path.is_relative_to(Path('/var/lib/climax'))
        assert hashlib.sha256(path.read_bytes()).hexdigest()==ref['sha256']
    def private_path(raw):
        path=Path(raw)
        assert path.is_absolute() and path.resolve()==path
        assert any(path.is_relative_to(base) for base in (root.parent,Path('/etc/climax'),
            Path('/var/lib/climax'),Path('/opt/climax'),Path('/run'),
            Path('/usr/local/bin'),Path('/usr/libexec/climax'))),('controller_fixture_path_required',raw)
    plan=json.loads(Path(value['plan']['path']).read_bytes())
    for raw in [plan['archive_parent'],*[s['directory'] for s in plan['stores']],
                *[s['directory'] for s in plan['installer_capacity']['filesystems']]]:
        private_path(raw)
    reference=plan['expected']['book'];private_path(reference['path'])
    book_raw=Path(reference['path']).read_bytes()
    assert hashlib.sha256(book_raw).hexdigest()==reference['sha256']
    book=json.loads(book_raw);private_path(book['ledger']['path']);private_path(book['gate']['path'])
    for store in book['stores']:
        private_path(store['directory']);private_path(store['data'])
        for row in store.get('auxiliary_files',[]):private_path(row['path'])
        for row in store.get('data_alternatives',[]):private_path(row['path'])
    return value,package


def s0_record(path):
    info=path.lstat()
    assert path.resolve(strict=True)==path and path.is_relative_to(root.parent)
    assert stat.S_ISREG(info.st_mode) and info.st_uid==0 and info.st_nlink==1
    assert stat.S_IMODE(info.st_mode)==0o444 and 0<info.st_size<=1048576
    raw=path.read_bytes();value=source_json(raw)
    assert json.dumps(value,sort_keys=True,separators=(',',':'),ensure_ascii=False,allow_nan=False).encode()==raw
    return value,{'path':str(path),'sha256':hashlib.sha256(raw).hexdigest()}


def s0_input():
    value,reference=s0_record(root/'s0-input.json')
    fields={'schema','source','tree','source_repository','git','outside_namespaces',
        'legacy','candidate','choices','startup_wait_seconds','initial_ready_wait_seconds','campaign',
        'execution_authority'}
    if value.get('schema') in ('climax.broker-controller-s0/2','climax.broker-controller-s0/3','climax.broker-controller-s0/4','climax.broker-controller-s0/5'):fields.add('test_source')
    if observation_isolated:fields.update(('observation','observation_boundary','observation_state_boundary','observation_budget'))
    if guest_mode:fields.update(('guest','workspace'))
    assert set(value)==fields and value['schema'] in ('climax.broker-controller-s0/1','climax.broker-controller-s0/2','climax.broker-controller-s0/3','climax.broker-controller-s0/4','climax.broker-controller-s0/5')
    assert guest_mode==(value['schema']=='climax.broker-controller-s0/3')
    assert current_isolated==(value['schema']=='climax.broker-controller-s0/4'),'s0_version_binding'
    assert observation_isolated==(value['schema']=='climax.broker-controller-s0/5'),'observation_s0_version'
    if observation_isolated:
        assert s0_campaign_subject(value)=={'head':value['source'],'tree':value['tree']}
        controller_observation_boundary(value)
    if guest_mode:guest_guard(value['guest'])
    s0_campaign_subject(value)
    assert type(value['execution_authority']) is str and value['execution_authority'].strip()
    # Never create a namespace or alter a security setting. The existing launcher
    # must supply a genuinely separate service manager, IPC and cgroup namespace.
    if guest_mode:
        observed=guest_guard(value['guest'])
        assert set(value['outside_namespaces'])=={'mnt','pid','cgroup'}
        for kind,old in value['outside_namespaces'].items():
            assert old==observed['namespaces'][kind]
    else:
        for live,backing in [('/etc','etc'),('/opt/climax','opt-climax'),('/var/lib/climax','var-lib-climax'),
                             ('/run','run'),('/usr/local/bin','usr-local-bin'),('/usr/libexec/climax','usr-libexec-climax')]:
            a=Path(live).stat();b=(root.parent/backing).stat()
            assert (a.st_dev,a.st_ino)==(b.st_dev,b.st_ino),('s0_private_binding_required',live)
        assert set(value['outside_namespaces'])=={'mnt','pid','cgroup'}
        for kind,before in value['outside_namespaces'].items():
            assert type(before) is list and len(before)==2 and all(type(n) is int and n>=0 for n in before)
            actual=Path('/proc/self/ns/'+kind).stat()
            assert [actual.st_dev,actual.st_ino]!=before,('s0_private_namespace_required',kind)
        assert Path('/proc/1/comm').read_text().strip()=='systemd'
        assert Path('/proc/self/ns/pid').stat().st_ino==Path('/proc/1/ns/pid').stat().st_ino
        assert stat.S_ISSOCK(Path('/run/systemd/private').stat().st_mode)
        assert Path('/sys/fs/cgroup/cgroup.controllers').is_file(),'s0_private_cgroup_required'
    expected,_=s0_record(root/'controller-code.json');packages={}
    for name,store_format in [('legacy','climax.broker-store/1'),('candidate','climax.broker-store/2')]:
        selected=value[name];assert set(selected)=={'package','build_complete'}
        ref=selected['package'];assert set(ref)=={'path','sha256'}
        package=Path(ref['path']);assert package.is_absolute() and package.resolve(strict=True)==package
        if guest_mode:
            assert package==Path('/var/lib/climax-qualification-packages')/root.parent.name/'packages'/name
            for parent in (package,*package.parents):
                info=parent.lstat()
                assert stat.S_ISDIR(info.st_mode) and not parent.is_symlink() and info.st_uid==0
                assert not info.st_mode&0o022 and info.st_mode&0o055==0o055
        else:
            assert package.is_relative_to(root.parent) or package.is_relative_to(Path('/opt/climax/releases'))
        raw=(package/'manifest.json').read_bytes();assert hashlib.sha256(raw).hexdigest()==ref['sha256']
        manifest=source_json(raw);rows={r['path']:r for r in manifest['files']}
        for module,wanted in expected.items():
            entry=package/module;info=entry.lstat()
            assert rows[module]['sha256']==wanted and stat.S_ISREG(info.st_mode) and info.st_uid==0 and not info.st_mode&0o222
            assert hashlib.sha256(entry.read_bytes()).hexdigest()==wanted
        controller_provenance(dict(value,**selected),package,rows)
        compatibility=package/'compatibility.json'
        assert hashlib.sha256(compatibility.read_bytes()).hexdigest()==rows['compatibility.json']['sha256']
        assert source_json(compatibility.read_bytes())['domains']['broker']['store_format']==store_format
        packages[name]=(package,manifest)
    package,manifest=packages['legacy'];python=package/manifest['runtime_python']['path']
    assert Path(sys.executable).resolve()==python
    assert hashlib.sha256(python.read_bytes()).hexdigest()==manifest['runtime_python']['sha256']
    return value,reference,packages


controller_input=None
s0=None
if action.startswith('s0-'):
    s0=s0_input();sys.path.insert(0,str(s0[2]['legacy'][0]))
elif action.startswith('controller'):
    controller_input,controller_package=controller_fixture()
    sys.path.insert(0,str(controller_package))
else:
    sys.path.insert(0,str(root))

import install
import broker_migration_activation as custody
import broker_migration_publication as publication


class FixtureSystem(install.System):
    # Only replace the outer temporary-fixture ancestry rule. The production
    # no-replace publication, held FDs, modes, owner checks and barriers are real.
    anchor=root.parent
    @contextmanager
    def directory(self,path):
        assert path==root.parent or path.is_relative_to(root.parent)
        with ExitStack() as stack:
            fd=os.open(root.parent,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW|os.O_CLOEXEC)
            stack.callback(os.close,fd)
            for name in path.relative_to(root.parent).parts:
                m=os.fstat(fd);assert stat.S_ISDIR(m.st_mode) and not m.st_mode&0o022
                fd=os.open(name,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW|os.O_CLOEXEC,dir_fd=fd)
                stack.callback(os.close,fd)
            m=os.fstat(fd);assert stat.S_ISDIR(m.st_mode) and not m.st_mode&0o022
            yield fd

point=os.environ.get('CLIMAX_ROOT_SEAL_POINT','')
mode=os.environ.get('CLIMAX_ROOT_FAILURE_MODE','exit')
class InjectedFault(OSError):pass

def fault(name):
    if name!=point:return
    print('ROOT_ARCHIVE_SEAL_FAULT '+name+' '+mode,flush=True)
    if mode=='SIGKILL':os.kill(os.getpid(),signal.SIGKILL)
    if mode in ('EIO','ENOSPC','EDQUOT'):
        raise InjectedFault(getattr(errno,mode),'fixture injected after completed custody operation')
    os._exit(86)

archive=root/'archive'
for syscall,suffix in [('fchown','chown'),('fchmod','mode'),('fsync','sync'),('setxattr','acl')]:
    original=getattr(os,syscall)
    def intercepted(fd,*args,_original=original,_suffix=suffix):
        result=_original(fd,*args)
        path=Path(os.readlink('/proc/self/fd/'+str(fd)))
        if action=='access':
            if path==root and _suffix=='acl':fault('access_acl_set')
            if path==root and _suffix=='sync':fault('access_directory_synced')
            if path==root.parent and _suffix=='sync':fault('access_parent_synced')
        if action=='bridge' and _suffix=='sync':
            candidate=root/'host/state/.broker-migration-migration-original'
            if path==candidate/'broker.sqlite3':fault('bridge_database_synced')
            if path==candidate:fault('bridge_directory_synced')
            if path==candidate.parent:fault('bridge_parent_synced')
        if path==archive/'FORMAT':fault('seal_file_'+_suffix)
        elif path==archive/'original' and (_suffix!='sync' or stat.S_IMODE(os.fstat(fd).st_mode)==0o755):fault('seal_original_'+_suffix)
        elif path==archive and (_suffix!='sync' or stat.S_IMODE(os.fstat(fd).st_mode)==0o755):fault('seal_archive_'+_suffix)
        return result
    setattr(os,syscall,intercepted)
original_publish=install.atomic_new_file
def published(path,*args,**kwargs):
    result=original_publish(path,*args,**kwargs)
    if path==root/'intent.archive-prepared.json':fault('seal_draft_visible')
    if path==root/'manifest.json':fault('seal_manifest_visible')
    if path==root/'intent.allocation.json':fault('admission_receipt_visible')
    if path==root/'intent.json':fault('admission_intent_visible')
    if path==root/'intent.bridge.json':fault('bridge_visible')
    return result
install.atomic_new_file=published

def run_access():
    with ExitStack() as stack:
        original=custody.RootRecord(root.parent/'access-parent-intent.json','climax.broker-history-access/1',stack)
        value=original.value;uid=value['native_uid'];before=value['identity']
        assert value['path']==str(root)
        proof=publication.protect_archive_parent(FixtureSystem(),root,uid,before)
        assert publication.protect_archive_parent(FixtureSystem(),root,uid,before)==proof
        original.check()
        if not point:
            try:publication.protect_archive_parent(FixtureSystem(),root,uid+1,before)
            except ValueError as error:assert str(error)=='migration_archive_access_changed'
            else:raise AssertionError('another native UID was granted archive access')
            unavailable=root/'fixture-no-acl';unavailable.mkdir(mode=0o700)
            pin=publication._directory_pin(unavailable.lstat());real_setxattr=os.setxattr
            def unsupported(fd,*args):
                assert publication._directory_pin(os.fstat(fd))==pin
                raise OSError(errno.EOPNOTSUPP,'fixture filesystem does not support ACLs')
            try:
                os.setxattr=unsupported
                try:publication.protect_archive_parent(FixtureSystem(),unavailable,uid,pin)
                except OSError as error:assert error.errno==errno.EOPNOTSUPP
                else:raise AssertionError('unsupported ACL filesystem accepted')
                assert publication._directory_pin(unavailable.lstat())==pin
                fd=os.open(unavailable,os.O_RDONLY|os.O_DIRECTORY)
                try:assert publication._acl(fd,'system.posix_acl_access') is None
                finally:os.close(fd)
            finally:
                os.setxattr=real_setxattr;unavailable.rmdir()
        # Actual DAC: group 0 does not inherit the ACL_MASK's r-x permission.
        for who,gid,expected in [(0,0,0),(uid,uid,0),(65534 if uid!=65534 else 65533,0,1)]:
            result=subprocess.run(['/usr/bin/setpriv','--reuid',str(who),'--regid',str(gid),'--clear-groups','--',
                '/usr/bin/test','-r',str(root/'broker_migration_publication.py')],env={'PATH':'/usr/bin:/bin','LANG':'C'},
                stdin=subprocess.DEVNULL,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,timeout=10)
            assert result.returncode==expected,(who,gid,result.returncode)
        assert not point,'requested archive access fault was not reached'
        print('ROOT_ARCHIVE_ACCESS original_uid_allowed=true root_allowed=true other_uid_in_root_group_denied=true foreign_uid_refused=true unsupported_acl_refused=true no_public_fallback=true',flush=True)

def run():
    with ExitStack() as stack:
        intent=custody.RootRecord(root/('intent.preflight.json' if action in ('admission','native-source') else 'intent.json'),
            'climax.broker-migration-preflight/1' if action in ('admission','native-source') else 'climax.broker-migration-intent/1',stack)
        guard=custody.RootRecord(custody.ROOT_GUARD,'climax.broker-migration-guard/1',stack)
        paths=[custody.INSTALLER_LOCK,root/'host/run/launcher.lock',root/'host/lifecycle/writer.lock',
               root/'host/state/broker/writer.lock',root/'host/state/.broker-migration-migration-original/writer.lock']
        fds=[int(os.environ[name]) for name in custody.LEASE_ENV]
        pins=[custody.identity(os.fstat(fd)) for fd in fds]
        source=intent.value['source'];source_before={}
        for name in source['files']:
            p=Path(source['path'])/name
            source_before[p]=(custody.identity(p.stat()),hashlib.sha256(p.read_bytes()).hexdigest())
        def check():
            intent.check();guard.check()
            assert guard.value['intent']==str(root/'intent.json')
            for p,fd,pin in zip(paths,fds,pins):
                assert custody.identity(os.fstat(fd))==custody.identity(p.lstat())==pin
                fcntl.flock(fd,fcntl.LOCK_EX|fcntl.LOCK_NB)
        check()

        if action=='native-source':
            import subprocess
            release=root.parent
            image=release/'bin/climax-broker-service'
            image_pin=(custody.identity(image.lstat()),hashlib.sha256(image.read_bytes()).hexdigest())
            assert image_pin[1]==intent.value['reader']['broker_image_sha256']
            manifest={'files':[{'path':'bin/climax-broker-service','sha256':image_pin[1]}]}
            class FixtureCode:
                # Test only the invocation boundary with the actual source-built
                # native image. Packaged closure qualification is a later stage.
                def check(self,path,digest):
                    assert path==release and digest==intent.value['reader']['release_sha256']
                    assert (custody.identity(image.lstat()),hashlib.sha256(image.read_bytes()).hexdigest())==image_pin
                    return manifest
            system=FixtureSystem();system.installer_lease_check=check
            locator={'layout':{'host_root':str(root/'host')},'hostname':intent.value['hostname'],
                     'accounts':{'host':{'uid':source['root']['uid']}},'native_group':{'gid':source['root']['gid']}}
            leases=dict(zip(custody.LEASE_ENV,fds))
            real_spawn=subprocess.Popen;spawns=[]
            def spawn(argv,**kwargs):
                assert argv==[str(image),'--inspect-migration-source']
                assert kwargs['user']==source['root']['uid'] and kwargs['group']==source['root']['gid']
                assert kwargs['extra_groups']==[] and kwargs['pass_fds']==tuple(fds)
                assert set(kwargs['env'])=={'PATH','LANG','LC_ALL',*custody.LEASE_ENV}
                assert all(kwargs['env'][name]==str(fd) for name,fd in leases.items())
                spawns.append(argv)
                return real_spawn(argv,**kwargs)
            ledger=root/'host/ledger'
            before={p:(custody.identity(p.lstat()),hashlib.sha256(p.read_bytes()).hexdigest()) for p in ledger.iterdir()}
            try:
                subprocess.Popen=spawn
                arguments=(system,release,manifest,locator,intent,leases,check,FixtureCode())
                report=publication.native_call(*arguments,'source')
                assert publication.native_call(*arguments,'source')==report
                for action_name,ref in [('online',None),('source',{'path':'/unexpected','sha256':'0'*64}),('select',None)]:
                    try:publication.native_call(*arguments,action_name,ref)
                    except ValueError:pass
                    else:raise AssertionError('unbound native action/reference admitted')
                for name in custody.LEASE_ENV:
                    bad=dict(leases);other=next(k for k in custody.LEASE_ENV if k!=name)
                    bad[name],bad[other]=bad[other],bad[name]
                    try:publication.native_call(system,release,manifest,locator,intent,bad,check,FixtureCode(),'source')
                    except ValueError:pass
                    else:raise AssertionError('wrong original native descriptor admitted')
                assert len(spawns)==2
            finally:subprocess.Popen=real_spawn
            assert report['schema']=='climax.broker-migration-source-inspection/1'
            assert report['completion_obligations']==['operation-a'] and report['safe_to_convert'] is False
            assert report['source']==source and report['source_history']['old_independent_floor']==source['floor']
            assert {p:(custody.identity(p.lstat()),hashlib.sha256(p.read_bytes()).hexdigest()) for p in ledger.iterdir()}==before
            for p,pin in source_before.items():
                assert (custody.identity(p.stat()),hashlib.sha256(p.read_bytes()).hexdigest())==pin
            for fd in fds:os.fstat(fd)
            print('ROOT_NATIVE_SOURCE_PROTOCOL actual_production_binary=true actual_uid_drop=true original_descriptors=5 fixed_arguments_environment=true repeated_original_readonly=true pending_original_refused=true source_ledger_unchanged=true package_qualification=false',flush=True)
            return
        if action=='admission':
            report=json.loads((root/'host/allocation-report.json').read_bytes())
            if not point:
                outputs=[root/'intent.allocation.json',root/'intent.json']
                before={p:(p.read_bytes(),custody.identity(p.lstat())) if p.exists() else None for p in outputs}
                bad=dict(report,admission_sha256=('0' if report['admission_sha256'][0]!='0' else '1')+report['admission_sha256'][1:])
                try:publication.seal_admission(FixtureSystem(),intent,bad,check)
                except ValueError as error:assert str(error)=='migration_allocation_receipt'
                else:raise AssertionError('foreign allocation receipt admitted')
                assert {p:(p.read_bytes(),custody.identity(p.lstat())) if p.exists() else None for p in outputs}==before
            reference=publication.seal_admission(FixtureSystem(),intent,report,check)
            assert reference['path']==str(root/'intent.json')
            assert publication.seal_admission(FixtureSystem(),intent,report,check)==reference
            for p,pin in source_before.items():
                assert (custody.identity(p.stat()),hashlib.sha256(p.read_bytes()).hexdigest())==pin
            for fd in fds:os.fstat(fd)
            assert not point,'requested admission publication fault was not reached'
            print('ROOT_ADMISSION_SEAL actual_installer_publication=true actual_allocation_receipt=true foreign_receipt_refused=true same_original_readonly_retry=true source_unchanged=true',flush=True)
            return
        if action=='bridge':
            report=json.loads((root/'host/report.json').read_bytes())
            path=root/'intent.bridge.json'
            if not point:
                before=(path.read_bytes(),custody.identity(path.lstat())) if path.exists() else None
                for damage,expected in [('old_floor','migration_bridge_report'),('logical_head','migration_bridge_history'),
                                        ('inode','migration_bridge_file_changed'),('revision','migration_bridge_target')]:
                    bad=json.loads(json.dumps(report))
                    if damage=='old_floor':bad['old_floor']['digest']='0'*64
                    elif damage=='logical_head':bad['target']['logical_head']['sha256']='0'*64
                    elif damage=='inode':bad['target']['files']['broker.sqlite3']['ino']+=1
                    else:bad['target']['floor']['revision']+=1
                    try:publication.seal_bridge(FixtureSystem(),intent,bad,check)
                    except ValueError as error:assert str(error)==expected,(damage,str(error))
                    else:raise AssertionError('foreign bridge '+damage+' admitted')
                    assert ((path.read_bytes(),custody.identity(path.lstat())) if path.exists() else None)==before
            reference=publication.seal_bridge(FixtureSystem(),intent,report,check)
            assert reference['path']==str(path)
            assert publication.seal_bridge(FixtureSystem(),intent,report,check)==reference
            for p,pin in source_before.items():
                assert (custody.identity(p.stat()),hashlib.sha256(p.read_bytes()).hexdigest())==pin
            for fd in fds:os.fstat(fd)
            assert not point,'requested bridge publication fault was not reached'
            print('ROOT_BRIDGE_SEAL actual_installer_publication=true native_logical_equivalence_bound=true original_floor_pinned=true foreign_source_head_inode_revision_refused=true same_original_readonly_retry=true',flush=True)
            return
        prior=publication.archive_prepared(intent)
        report=prior if prior is not None else json.loads((root/'host/archive-draft.json').read_bytes())
        if not point:
            # A same-byte replacement is not the independently retained old floor.
            floor=root/'host/state/broker-floor.json';held=root/'host/state/fixture-held-floor'
            before=(custody.identity(floor.lstat()),floor.read_bytes())
            outputs=[root/'intent.archive-prepared.json',root/'manifest.json']
            output_before={p:(p.read_bytes(),custody.identity(p.lstat())) if p.exists() else None for p in outputs}
            os.rename(floor,held)
            try:
                fd=os.open(floor,os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o600)
                try:
                    os.write(fd,before[1]);os.fchown(fd,before[0]['uid'],before[0]['gid']);os.fsync(fd)
                finally:os.close(fd)
                try:publication.seal_archive(FixtureSystem(),intent,report,check)
                except ValueError as error:assert str(error)=='migration_independent_floor_changed'
                else:raise AssertionError('substituted independent floor admitted')
                assert {p:(p.read_bytes(),custody.identity(p.lstat())) if p.exists() else None for p in outputs}==output_before
            finally:
                floor.unlink();os.rename(held,floor)
            assert (custody.identity(floor.lstat()),floor.read_bytes())==before
            print('ROOT_ARCHIVE_FLOOR_REFUSAL same_bytes_new_inode=true zero_publication=true',flush=True)
        reference=publication.seal_archive(FixtureSystem(),intent,report,check)
        assert reference['path']==str(root/'manifest.json')
        assert publication.archive_prepared(intent)==report
        # Repeat the actual publication after success to cover lost acknowledgement.
        assert publication.seal_archive(FixtureSystem(),intent,report,check)==reference
        for p,pin in source_before.items():
            assert (custody.identity(p.stat()),hashlib.sha256(p.read_bytes()).hexdigest())==pin
        for fd in fds:os.fstat(fd)
        assert not point,'requested root sealing fault was not reached'
    print('ROOT_ARCHIVE_SEAL actual_installer_publication=true actual_root_custody=true original_inodes_preserved=true readonly_retry=true source_unchanged=true',flush=True)


# Full controller composition in an already staged, quiescent native fixture.
# No modeled native reply, fabricated activation receipt, service double or
# in-memory installer checkpoint is accepted here.
CONTROLLER_POINTS=tuple('checkpoint.'+phase for phase in ('M0','M1','M2','M3','M4','M5','M6'))+(
    'native.allocate','native.archive','native.import','native.paths','native.select',
    'archive.sealed','bridge.sealed','runtime.published','guard.removed',
    'guard.unlink.before','guard.unlink.after','guard.parent_sync.before','guard.parent_sync.after')+tuple(label+'.'+timing for label in ["guard.publish","fence.publish","preflight.publish","allocation.publish","intent.publish","archive.draft_publish","archive.manifest_publish","bridge.publish","archive.database_sync","archive.original_database_sync","archive.original_directory_sync","archive.directory_sync","archive.parent_sync","candidate.database_sync","candidate.directory_sync","candidate.parent_sync"] for timing in ('before','after'))\
 +tuple(label+'.'+step+'.'+timing for label in ['guard.publish', 'fence.publish', 'preflight.publish', 'allocation.publish', 'intent.publish', 'archive.draft_publish', 'archive.manifest_publish', 'bridge.publish', 'completion.publish'] for step in ['temp.write_file_sync', 'temp.write_parent_sync', 'temp.verify_file_sync', 'temp.verify_parent_sync', 'rename', 'destination_sync', 'source_sync', 'existing.file_sync', 'existing.parent_sync'] for timing in ('before','after'))+tuple('runtime.publish.'+step+'.'+timing for step in ('rename','parent_sync','verify_file_sync','verify_parent_sync') for timing in ('before','after'))+('completion.publish.before','completion.publish.after')\
 +('cohort.reply.after','controller.reply.after')

def controller_json(path,value):
    raw=custody.canonical(value);fd=os.open(path,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600)
    with os.fdopen(fd,'wb') as out:out.write(raw);out.flush();os.fsync(out.fileno())
    parent=os.open(path.parent,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
    try:os.fsync(parent)
    finally:os.close(parent)


# Source-ready fixture function; globals are existing authenticated fixture APIs.
def controller_guard_status(migration,plan,saved):
    """Read-only /5 guard provenance. No lock acquisition or ownership claim."""
    with ExitStack() as stack:
        selected=migration.load_plan(Path(controller_input['plan']['path']),controller_input['plan']['sha256'],stack)
        selected.check();assert selected.value==plan,'controller_guard_plan_changed'
        try:before=migration.ROOT_GUARD.lstat()
        except FileNotFoundError:
            selected.check()
            assert not os.path.lexists(migration.ROOT_GUARD),'controller_guard_appeared'
            return {'present':False}
        record=custody.RootRecord(migration.ROOT_GUARD,'climax.broker-migration-guard/1',stack)
        record.check();value=record.value
        assert set(value)=={'schema','transaction_id','state','intent','installer_lease'},'controller_guard_shape'
        tx=plan['transaction_id'];host=Path(saved['locator']['layout']['host_root'])
        assert value['schema']=='climax.broker-migration-guard/1' and value['transaction_id']==tx
        assert value['state']==str(host/'state')
        assert value['intent']=='/etc/climax/broker-migration-'+tx+'.json'
        # The fixed installed lease is observed, never flocked, recreated or changed.
        path=Path(custody.INSTALLER_LOCK)
        fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK|os.O_CLOEXEC)
        stack.callback(os.close,fd)
        held=os.fstat(fd);pin=custody.identity(held)
        assert stat.S_ISREG(held.st_mode) and held.st_uid==0 and held.st_nlink==1,'controller_guard_lease_custody'
        assert custody.identity(path.lstat())==pin==value['installer_lease'],'controller_guard_lease_changed'
        assert custody.identity(migration.ROOT_GUARD.lstat())==custody.identity(before),'controller_guard_changed'
        result={'present':True,'guard':record.reference,'plan':selected.reference,
                'installer_lease':pin,'scope':'authenticated current guard and lease identity; no lock ownership claim'}
        selected.check();record.check()
        assert custody.identity(os.fstat(fd))==pin==custody.identity(path.lstat()),'controller_guard_lease_changed'
        return result


def controller_state():
    import broker_migration_controller as migration
    from installer_state_adapter import SelectedState
    system=install.System()
    path=system.path(install.CONFIG/'install-transaction.json')
    with install.checkpoint_observation(path,system) as state:
        assert type(state) is SelectedState,'real selected installer SQLite state required'
        saved=state.get('cohort_switch',{})
        progress=saved.get('broker_migration')
        plan=json.loads(Path(controller_input['plan']['path']).read_bytes())
        if progress is not None:
            assert saved['transaction']==plan['transaction_id']
            assert progress['plan']['path']==controller_input['plan']['path']
            assert progress['plan']['sha256']==controller_input['plan']['sha256']
        result=dict(transaction_id=plan['transaction_id'],phase=progress['phase'] if progress else None,
            installer_revision=state.engine_revision,selector_sha256=hashlib.sha256(state.selector_raw).hexdigest(),
            completion=progress.get('completion') if progress else None,
            guard_present=migration.ROOT_GUARD.exists())

        if observation_isolated:result['guard_status']=controller_guard_status(migration,plan,saved)
        return result


def controller_trace(name,**details):
    # One child owns this private append-only trace; fsync precedes the cut.
    fd=os.open(root/'controller-trace.jsonl',os.O_WRONLY|os.O_APPEND|os.O_CREAT|os.O_NOFOLLOW,0o600)
    with os.fdopen(fd,'ab') as out:
        out.write(custody.canonical(dict(event=name,**details))+b'\n');out.flush();os.fsync(out.fileno())
    if name==point:
        controller_json(root/'controller-fault.json',dict(point=point,mode=mode,details=details,
            scope='fault after completed real controller/publication boundary; not kernel power loss'))
        fault(point)


def controller_original():
    """Retain all source rows before M0; native source inspection authenticates them."""
    import sqlite3
    from contextlib import closing
    path=root/'controller-original.json'
    if path.exists():
        info=path.lstat()
        assert stat.S_ISREG(info.st_mode) and info.st_uid==0 and info.st_nlink==1 and stat.S_IMODE(info.st_mode)==0o600
        value=json.loads(path.read_bytes());assert value['input']==controller_input
        return value
    state=controller_state();assert state['phase'] is None and not state['guard_present']
    producer,_=s0_record(root/'s0-proof.json')
    assert producer['schema']=='climax.broker-controller-s0-proof/1' and producer['descriptor']==controller_input
    assert producer['installer']['revision']==state['installer_revision']
    assert producer['installer']['selector_sha256']==state['selector_sha256']
    s0_quiescent_contract(producer['reports'],producer['history'],producer['native_original'])
    plan=json.loads(Path(controller_input['plan']['path']).read_bytes())
    request=json.loads(Path(controller_input['activation_request']['path']).read_bytes())
    assert request['transaction_id']==plan['transaction_id'] and request['fallback'] is None
    assert request['current']==request['candidate']==controller_input['package']['sha256']
    host=Path('/var/lib/climax/host');source=host/'state/broker'
    floor=host/'state/broker-floor.json'
    raw=floor.read_bytes();assert hashlib.sha256(raw).hexdigest()==plan['expected']['source_floor_sha256']
    old=json.loads(raw);assert 'migration' not in old
    assert producer['independent_floor']=={'identity':custody.identity(floor.lstat()),'sha256':hashlib.sha256(raw).hexdigest()}
    # Fixed read-only SQL over the bounded legacy fixture. No writer, repair or
    # rewritten terminal row is used to make a pending original look quiescent.
    rows=[];total=0
    uri = (source/'broker.sqlite3').as_uri() + '?mode=ro&immutable=1'
    with closing(sqlite3.connect(uri, uri=True)) as db:
        for revision,image in db.execute('SELECT revision,image FROM history ORDER BY revision'):
            assert revision==len(rows) and len(rows)<64
            image=bytes(image);total+=len(image)
            assert 0<len(image)<=16*1024*1024 and total<=64*1024*1024
            rows.append(dict(revision=revision,image_sha256=hashlib.sha256(image).hexdigest()))
    assert len(rows)==old['revision']+1 and len(rows)>1,'retained-history positive fixture required'
    files={}
    for entry in source.iterdir():
        info=entry.lstat();assert stat.S_ISREG(info.st_mode)
        files[entry.name]=dict(identity=custody.identity(info),sha256=hashlib.sha256(entry.read_bytes()).hexdigest())
    original=dict(input=controller_input,request=request,history=rows,source_files=files,
        source_identity=custody.identity(source.lstat()),floor=old,
        floor_file=dict(identity=custody.identity(floor.lstat()),sha256=hashlib.sha256(raw).hexdigest()),
        installer=state)
    controller_json(path,original);return original


class ControllerGuardFaults:
    """Test-only cuts at real M6 guard calls, never arbitrary filesystem calls."""
    def __init__(self, api, guard, selected, emit):
        self.api=api;self.guard=guard;self.selected=selected;self.emit=emit
        self.real_unlink=api.unlink;self.real_fsync=api.fsync
        self.context=None;self.quiet=False

    def run(self, context, call, *args, **kwargs):
        previous=self.context;self.context=context
        try:return call(*args,**kwargs)
        finally:self.context=previous

    def parent(self, fd):
        if self.quiet or self.context not in ('finish','completed') or not isinstance(fd,int):return None
        try:
            held=self.api.fstat(fd);named=self.guard.parent.lstat()
        except OSError:return None
        if not stat.S_ISDIR(held.st_mode) or (held.st_dev,held.st_ino)!=(named.st_dev,named.st_ino):return None
        return dict(dev=held.st_dev,ino=held.st_ino,uid=held.st_uid,gid=held.st_gid,mode=held.st_mode)

    def leaf(self, fd):
        try:info=self.api.stat(self.guard.name,dir_fd=fd,follow_symlinks=False)
        except FileNotFoundError:return None
        return dict(dev=info.st_dev,ino=info.st_ino,uid=info.st_uid,gid=info.st_gid,mode=info.st_mode)

    def cut(self, operation, timing, parent, leaf, prior=None):
        name='guard.'+operation+'.'+timing
        if name!=self.selected:return
        self.quiet=True
        try:self.emit(name,dict(operation=operation,timing=timing,context=self.context,
            parent_identity=parent,guard_identity=leaf,prior_guard_identity=prior,
            scope='simulated call-boundary interruption; not kernel power loss'))
        finally:self.quiet=False

    def unlink(self, path, *args, **kwargs):
        fd=kwargs.get('dir_fd');parent=self.parent(fd)
        match=parent is not None and path==self.guard.name and not args
        prior=self.leaf(fd) if match else None
        match=match and prior is not None and stat.S_ISREG(prior['mode'])
        if match:self.cut('unlink','before',parent,prior,prior)
        result=self.real_unlink(path,*args,**kwargs)
        if match:self.cut('unlink','after',parent,self.leaf(fd),prior)
        return result

    def fsync(self, fd):
        parent=self.parent(fd)
        # finish reaches this only after unlink; completed verifies absence
        # before repeating the barrier. Other publications are not selected.
        match=parent is not None and self.leaf(fd) is None
        if match:self.cut('parent_sync','before',parent,None)
        result=self.real_fsync(fd)
        if match:self.cut('parent_sync','after',parent,None)
        return result


def controller_guard_cut(name, details):
    # The evidence write is outside the targeted call; hooks suppress recursion.
    # An error BEFORE a call skips it; AFTER means the real call returned.
    controller_json(root/'controller-fault.json',dict(point=name,mode=mode,details=details,
        scope=details['scope']))
    print('ROOT_CONTROLLER_GUARD_FAULT '+name+' '+mode,flush=True)
    if mode=='SIGKILL':os.kill(os.getpid(),signal.SIGKILL)
    if mode in ('EIO','ENOSPC','EDQUOT'):
        raise InjectedFault(getattr(errno,mode),'fixture simulated '+details['timing']+' call failure')
    os._exit(86)


def controller_archive_directory_barrier(function):
    """Locate the unique final-directory barrier in the exact loaded function."""
    import ast,inspect,textwrap
    lines,start=inspect.getsourcelines(function)
    tree=ast.parse(textwrap.dedent(''.join(lines)))
    found=[]
    for node in ast.walk(tree):
        if not (isinstance(node,ast.For) and isinstance(node.target,ast.Tuple)
                and [getattr(x,'id',None) for x in node.target.elts]==['path','fd','prepared','sealed']
                and isinstance(node.iter,ast.Call) and isinstance(node.iter.func,ast.Name)
                and node.iter.func.id=='reversed' and len(node.iter.args)==1
                and isinstance(node.iter.args[0],ast.Name) and node.iter.args[0].id=='directories'):continue
        for item in node.body:
            if not isinstance(item,ast.Expr) or not isinstance(item.value,ast.Call):continue
            call=item.value
            if (isinstance(call.func,ast.Attribute) and isinstance(call.func.value,ast.Name)
                    and call.func.value.id=='os' and call.func.attr=='fsync' and len(call.args)==1
                    and isinstance(call.args[0],ast.Name) and call.args[0].id=='fd'):
                found.append(start+item.lineno-1)
    assert len(found)==1,'controller_archive_directory_barrier_changed'
    return function.__code__,found[0]


class ControllerInternalPublicationFaults:
    """Test-only cuts at exact loaded publication syscall sites, not power loss."""
    ATOMIC_STEPS=('temp.write_file_sync','temp.write_parent_sync',
        'temp.verify_file_sync','temp.verify_parent_sync','rename',
        'destination_sync','source_sync','existing.file_sync','existing.parent_sync')
    RUNTIME_STEPS=('rename','parent_sync','verify_file_sync','verify_parent_sync')

    @staticmethod
    def site(function, call_name, argument=None, same_line=None):
        import ast,inspect,textwrap
        lines,start=inspect.getsourcelines(function)
        tree=ast.parse(textwrap.dedent(''.join(lines)))
        def name(node):
            if isinstance(node,ast.Name):return node.id
            if isinstance(node,ast.Attribute):return name(node.value)+'.'+node.attr
            return ''
        calls=[n for n in ast.walk(tree) if isinstance(n,ast.Call)]
        selected=[n for n in calls if name(n.func)==call_name
            and (argument is None or len(n.args)==1 and name(n.args[0])==argument)
            and (same_line is None or any(name(other.func)==same_line and
                 other.lineno==n.lineno for other in calls))]
        assert len(selected)==1,'controller_internal_site_changed'
        return function.__code__,start+selected[0].lineno-1

    def __init__(self, api, installer, selected, emit):
        self.api=api;self.installer=installer;self.selected=selected;self.emit=emit
        self.real_fsync=api.fsync;self.real_replace=api.replace
        self.real_rename=installer.rename_new;self.atomic_code=installer.atomic_new_file.__code__
        self.runtime_code=installer.replace_managed_file.__code__
        self.context=None;self.quiet=False;self.fired=False
        # Current releases hold the file across verification and sync via
        # contextlib. Older packages ran the same barriers in the caller.
        verifier = (installer._held_file.__wrapped__ if hasattr(installer, '_held_file')
                    else installer._verify_held_file)
        self.sites={
            'new.file':self.site(installer.new_file,'os.fsync','fd'),
            'new.parent':self.site(installer.new_file,'os.fsync','parent'),
            'verify.file':self.site(verifier,'os.fsync','fd'),
            'verify.parent':self.site(verifier,'os.fsync','parent'),
            'atomic.rename':self.site(installer.atomic_new_file,'rename_new'),
            'atomic.destination':self.site(installer.atomic_new_file,'os.fsync','destination'),
            'atomic.source':self.site(installer.atomic_new_file,'os.fsync','source'),
            'runtime.rename':self.site(installer.replace_managed_file,'os.replace'),
            'runtime.parent':self.site(installer.replace_managed_file,'os.fsync','parent',same_line='os.replace')}

    def run(self, label, transaction, path, kind, call, *args, **kwargs):
        assert kind in ('atomic','runtime')
        prior=self.context;self.context=(label,transaction,Path(path),kind)
        try:return call(*args,**kwargs)
        finally:self.context=prior

    def cut(self, step, timing, details):
        if self.quiet or self.context is None or self.fired:return
        point=self.context[0]+'.'+step+'.'+timing
        if point!=self.selected:return
        self.fired=True;self.quiet=True
        try:self.emit(point,dict(details,operation=step,timing=timing,
            transaction_id=self.context[1],target=str(self.context[2]),
            scope='simulated exact inner syscall boundary; before skips call, after returned; not kernel power loss'))
        finally:self.quiet=False

    def pin(self, fd, path, directory):
        held=self.api.fstat(fd);named=path.lstat()
        fields=('st_dev','st_ino','st_uid','st_gid','st_mode','st_nlink','st_size')
        assert tuple(getattr(held,k) for k in fields)==tuple(getattr(named,k) for k in fields),'controller_internal_identity'
        assert (stat.S_ISDIR(held.st_mode) if directory else stat.S_ISREG(held.st_mode) and held.st_nlink==1),'controller_internal_kind'
        return dict(dev=held.st_dev,ino=held.st_ino,uid=held.st_uid,gid=held.st_gid,
                    mode=held.st_mode,nlink=held.st_nlink,size=held.st_size)

    def atomic_frame(self, frame):
        for _ in range(12):
            if frame is None:return None
            if frame.f_code==self.atomic_code and Path(frame.f_locals['path'])==self.context[2]:return frame
            frame=frame.f_back
        return None

    def fsync(self, fd):
        matched=None
        if self.context is not None and not self.quiet:
            caller=__import__('sys')._getframe(1);site=(caller.f_code,caller.f_lineno)
            target=self.context[2]
            if self.context[3]=='atomic':
                frame=self.atomic_frame(caller)
                if frame is not None:
                    temporary=frame.f_locals.get('temporary')
                    for key,prefix in (('new','temp.write'),('verify','temp.verify')):
                        if site in (self.sites[key+'.file'],self.sites[key+'.parent']):
                            path=Path(caller.f_locals['path'])
                            if path==temporary:label=prefix
                            elif key=='verify' and path==target:label='existing'
                            else:continue
                            directory=site==self.sites[key+'.parent']
                            matched=(label+(('_parent_sync' if directory else '_file_sync')
                                             if label.startswith('temp.') else
                                             ('.parent_sync' if directory else '.file_sync')),
                                     path.parent if directory else path,directory)
                    # Both calls currently share one Python source line.
                    # Bind the actual argument FD too, never a call counter.
                    if site==self.sites['atomic.destination'] and fd==caller.f_locals.get('destination'):
                        matched=('destination_sync',target.parent,True)
                    if site==self.sites['atomic.source'] and fd==caller.f_locals.get('source'):
                        assert temporary is not None,'controller_internal_temporary'
                        matched=('source_sync',Path(temporary).parent,True)
            else:
                if site==self.sites['runtime.parent']:matched=('parent_sync',target.parent,True)
                elif site in (self.sites['verify.file'],self.sites['verify.parent']) and Path(caller.f_locals['path'])==target:
                    frame=caller
                    for _ in range(12):
                        if frame is None or frame.f_code==self.runtime_code:break
                        frame=frame.f_back
                    # Do not alias old-file verification BEFORE rename to the
                    # final new-file acknowledgement barrier AFTER replacement.
                    if (frame is not None and frame.f_code == self.runtime_code
                            and self.api.pread(caller.f_locals['fd'], len(frame.f_locals['after']) + 1, 0)
                            == frame.f_locals['after']):
                        directory=site==self.sites['verify.parent']
                        matched=('verify_parent_sync' if directory else 'verify_file_sync',
                                 target.parent if directory else target,directory)
        before=self.pin(fd,matched[1],matched[2]) if matched else None
        if matched:self.cut(matched[0],'before',{'held':before})
        result=self.real_fsync(fd)
        if matched:
            assert self.pin(fd,matched[1],matched[2])==before,'controller_internal_after_changed'
            self.cut(matched[0],'after',{'held':before})
        return result

    def rename_new(self, source, name, destination, target):
        caller=__import__('sys')._getframe(1)
        matched=(self.context is not None and not self.quiet and self.context[3]=='atomic'
                 and (caller.f_code,caller.f_lineno)==self.sites['atomic.rename'])
        if not matched:return self.real_rename(source,name,destination,target)
        assert Path(caller.f_locals['path'])==self.context[2],'controller_internal_target'
        temporary=Path(caller.f_locals['temporary']);path=self.context[2]
        assert name==temporary.name and target==path.name,'controller_internal_names'
        parents={'source':self.pin(source,temporary.parent,True),'destination':self.pin(destination,path.parent,True)}
        before=temporary.lstat();assert stat.S_ISREG(before.st_mode) and before.st_nlink==1
        assert not path.exists() and not path.is_symlink(),'controller_internal_destination_exists'
        leaf=dict(dev=before.st_dev,ino=before.st_ino,mode=before.st_mode,uid=before.st_uid,gid=before.st_gid)
        self.cut('rename','before',dict(parents,leaf=leaf))
        result=self.real_rename(source,name,destination,target)
        after=path.lstat()
        assert dict(dev=after.st_dev,ino=after.st_ino,mode=after.st_mode,uid=after.st_uid,gid=after.st_gid)==leaf
        assert not temporary.exists() and not temporary.is_symlink(),'controller_internal_source_remains'
        # Directory sizes change on rename; only custody/inode must persist.
        for fd,p,k in ((source,temporary.parent,'source'),(destination,path.parent,'destination')):
            now=self.pin(fd,p,True);assert all(now[x]==parents[k][x] for x in ('dev','ino','uid','gid','mode'))
        self.cut('rename','after',dict(parents,leaf=leaf));return result

    def replace(self, source, destination, *, src_dir_fd=None, dst_dir_fd=None):
        caller=__import__('sys')._getframe(1)
        matched=(self.context is not None and not self.quiet and self.context[3]=='runtime'
                 and (caller.f_code,caller.f_lineno)==self.sites['runtime.rename'])
        if not matched:return self.real_replace(source,destination,src_dir_fd=src_dir_fd,dst_dir_fd=dst_dir_fd)
        path=self.context[2];temporary=Path(caller.f_locals['temporary'])
        assert Path(caller.f_locals['path'])==path and temporary.parent==path.parent
        assert source==temporary.name and destination==path.name and src_dir_fd==dst_dir_fd
        parent=self.pin(src_dir_fd,path.parent,True)
        def leaf(p):
            s=p.lstat();assert stat.S_ISREG(s.st_mode) and s.st_nlink==1
            return dict(dev=s.st_dev,ino=s.st_ino,uid=s.st_uid,gid=s.st_gid,mode=s.st_mode,size=s.st_size)
        old,new=leaf(path),leaf(temporary)
        self.cut('rename','before',{'parent':parent,'old':old,'new':new})
        result=self.real_replace(source,destination,src_dir_fd=src_dir_fd,dst_dir_fd=dst_dir_fd)
        assert leaf(path)==new and not temporary.exists() and not temporary.is_symlink()
        now=self.pin(src_dir_fd,path.parent,True);assert all(now[x]==parent[x] for x in ('dev','ino','uid','gid','mode'))
        self.cut('rename','after',{'parent':parent,'old':old,'new':new});return result


class ControllerReplyFaults:
    """Migration-only reply ambiguity, not an inner native activation fault."""
    def __init__(self, installer, migration, selected, expected_plan, emit, completion_reader):
        self.real_cohort=installer.System.cohort_transition
        self.real_switch=installer._switch_release
        self.cohort_site=ControllerInternalPublicationFaults.site(self.real_switch,'system.cohort_transition')
        self.switch_site=ControllerInternalPublicationFaults.site(migration.main,'i._switch_release')
        self.selected=selected;self.expected_plan=expected_plan;self.emit=emit
        self.read_completion=completion_reader;self.guard=migration.ROOT_GUARD;self.fired=False

    def cohort(self, system, release, manifest, locator, request, exchange, *, migration=None, _caller_site=None):
        caller=__import__('sys')._getframe(1)
        caller_site=(caller.f_code,caller.f_lineno) if _caller_site is None else _caller_site
        armed=(not self.fired and self.selected=='cohort.reply.after' and migration is not None
            and caller_site==self.cohort_site
            and migration.plan.reference==self.expected_plan)
        if armed:
            assert migration.tx==request['transaction_id']==migration.plan.value['transaction_id'],'controller_reply_original'
            assert request['current']==migration.plan.value['qualification']['release_sha256'],'controller_reply_release'
        result=self.real_cohort(system,release,manifest,locator,request,exchange,migration=migration)
        if armed:
            assert result['release']==request['current'] and result['activation_digest']==migration.saved['activation_digest'],'controller_reply_activation'
            self.fired=True
            self.emit('cohort.reply.after',transaction_id=migration.tx,plan=self.expected_plan,
                release=result['release'],activation_digest=result['activation_digest'],
                scope='actual native cohort returned successfully before installer completion checkpoint; not kernel power loss')
        return result

    def switch(self, package, request_path, system=None, **kwargs):
        caller=__import__('sys')._getframe(1);storage=kwargs.get('storage')
        armed=(not self.fired and self.selected=='controller.reply.after' and storage is not None
            and (caller.f_code,caller.f_lineno)==self.switch_site
            and storage['plan'].reference==self.expected_plan)
        result=self.real_switch(package,request_path,system,**kwargs)
        if armed:
            plan=storage['plan'];plan.check()
            value,reference=self.read_completion(plan)
            assert value['transaction_id']==plan.value['transaction_id'] and value['plan']==self.expected_plan and value['phase']=='M6','controller_reply_completion'
            assert result['release_sha256']==plan.value['qualification']['release_sha256']==value['result']['release'],'controller_reply_release'
            assert value['activation_sha256']==value['result']['activation_digest'],'controller_reply_activation'
            assert result['services_start_requested'] is False and not self.guard.exists() and not self.guard.is_symlink(),'controller_reply_not_complete'
            self.fired=True
            self.emit('controller.reply.after',transaction_id=plan.value['transaction_id'],plan=self.expected_plan,
                completion=reference,release=result['release_sha256'],activation_digest=value['activation_sha256'],
                scope='complete successful switch return after readiness and finish_completion, before main lease recheck and reply; not kernel power loss')
        return result


def controller_reply_completion(plan):
    # The original main installer lease is still held here. Read only the exact
    # durable result; never call completed(), recover_checkpoint(), or Book.
    path=Path('/etc/climax')/('broker-migration-'+plan.value['transaction_id']+'.completion.json')
    with ExitStack() as stack:
        record=custody.RootRecord(path,'climax.broker-storage-migration-result/1',stack)
        record.check();plan.check()
        return record.value,record.reference


_PREFLIGHT_CONTINUITY_SOURCE='"""Host-only test-fixture draft. Producer bytes continuity, not independent inode proof.\nCallbacks must be bound to the existing authenticated fixture root and RootRecord.\n"""\nimport hashlib,json\nPOINT=\'preflight.publish.rename.before\'\nSCOPE=\'producer-declared full preflight continuity; not independent held-inode or zero-allocation proof\'\ndef sha(raw):return hashlib.sha256(raw).hexdigest()\nclass PreflightContinuity:\n def __init__(self,controller_input,planned,load,save,read_published,verified,canonicalize,recovering):\n  self.canonical=canonicalize;self.input_sha=sha(self.canonical(controller_input));self.planned=planned\n  self.load=load;self.save=save;self.read_published=read_published;self.verified=verified;self.active=None;self.expected=None;self.recovering=recovering\n  assert type(recovering) is bool\n  prior=self.load()\n  assert (prior is not None) if recovering else (prior is None),\'preflight_receipt_phase\'\n  self.prior=prior\n  if recovering:\n   assert type(prior) is dict and set(prior)=={\'schema\',\'point\',\'input_sha256\',\'transaction_id\',\'path\',\'raw_sha256\',\'raw_bytes\',\'scope\'},\'preflight_receipt_shape\'\n   assert prior[\'schema\']==\'climax.controller-preflight-producer-continuity/1\' and prior[\'point\']==POINT and prior[\'scope\']==SCOPE,\'preflight_receipt_scope\'\n   assert prior[\'input_sha256\']==self.input_sha,\'preflight_receipt_input\'\n   assert type(prior[\'raw_bytes\']) is int and 0<prior[\'raw_bytes\']<=1048576,\'preflight_receipt_size\'\n   assert type(prior[\'raw_sha256\']) is str and len(prior[\'raw_sha256\'])==64 and all(c in \'0123456789abcdef\' for c in prior[\'raw_sha256\']),\'preflight_receipt_digest\'\n   assert type(prior[\'transaction_id\']) is str and prior[\'transaction_id\'] and type(prior[\'path\']) is str,\'preflight_receipt_binding\'\n def bind(self,transaction,path):\n  selected=(transaction,str(path))\n  assert self.expected is None or self.expected==selected,\'preflight_controller_binding_changed\'\n  if self.recovering:\n   assert self.load()==self.prior,\'preflight_receipt_changed\'\n   assert (self.prior[\'transaction_id\'],self.prior[\'path\'])==selected,\'preflight_receipt_controller_binding\'\n  self.expected=selected\n def candidate(self,context,label,path,args):\n  assert context[0]==\'prepare\' and label==\'preflight.publish\'\n  assert self.expected==(context[1],str(path)), \'preflight_controller_binding\'\n  assert args and type(args[0]) is bytes,\'preflight_raw_argument_required\'\n  raw=args[0];assert 0<len(raw)<=1048576,\'preflight_raw_bound\'\n  value=json.loads(raw);assert self.canonical(value)==raw,\'preflight_raw_not_canonical\'\n  assert value[\'transaction_id\']==context[1],\'preflight_producer_transaction\'\n  return dict(schema=\'climax.controller-preflight-producer-continuity/1\',point=POINT,\n     input_sha256=self.input_sha,transaction_id=context[1],path=str(path),\n     raw_sha256=sha(raw),raw_bytes=len(raw),scope=SCOPE)\n def run(self,context,label,path,args,call):\n  # Normal publications forward unchanged. Resume selection point may be empty;\n  # authority is the fixed initial plan + retained receipt, never ambient env.\n  if not self.planned or label!=\'preflight.publish\':return call()\n  candidate=self.candidate(context,label,path,args)\n  prior=self.load()\n  assert (prior is not None) if self.recovering else (prior is None),\'preflight_receipt_phase\'\n  if prior is not None:assert prior==candidate,\'preflight_regenerated_bytes_changed\'\n  previous=self.active;self.active=candidate\n  try:\n   result=call()\n   if prior is not None:\n    raw=self.read_published(path,candidate[\'raw_sha256\'])\n    assert type(raw) is bytes and len(raw)==candidate[\'raw_bytes\'] and sha(raw)==candidate[\'raw_sha256\'],\'preflight_published_bytes_changed\'\n    self.verified(dict(candidate))\n   return result\n  finally:self.active=previous\n def cut(self,point,details):\n  if point!=POINT:return\n  assert self.planned and self.active is not None,\'preflight_unbound_cut\'\n  assert details[\'transaction_id\']==self.active[\'transaction_id\'] and details[\'target\']==self.active[\'path\']\n  assert details[\'operation\']==\'rename\' and details[\'timing\']==\'before\'\n  assert self.load() is None,\'preflight_continuity_already_recorded\'\n  self.save(dict(self.active))\n'
import types as _preflight_types
_preflight_continuity_module=_preflight_types.ModuleType('climax_fixture_preflight_continuity')
exec(compile(_PREFLIGHT_CONTINUITY_SOURCE,'<authenticated-preflight-continuity>','exec'),_preflight_continuity_module.__dict__)
_controller_preflight_continuity=[None]
# Source-ready integration fragments, NOT standalone executable authority.
# Embed PreflightContinuity in isolated static module dictionary as other helpers.

def controller_continuity_record(name,optional=False):
    # Fixed root receipt read under already-authenticated controller fixture.
    assert name in ('controller-run.json','controller-preflight-producer.json','controller-preflight-continuity.json')
    modules,_,_=controller_observation_modules(controller_input)
    realizer=modules['controller_observation_realizer'];boundary=controller_input['observation_boundary']
    with realizer.directory_chain(root,Path(boundary['path']),0,boundary['identity']) as (fd,_,check):
        try:value,_=realizer.read_record(fd,name,0,0o600,1048576)
        except FileNotFoundError:
            if optional:return None
            raise
        check();return value


def controller_preflight_continuity():
    # Called once by controller_hooks in actual /5 child, not from ambient env.
    if not observation_isolated:return None
    run=controller_continuity_record('controller-run.json')
    assert set(run)=={'input','point','mode'} and run['input']==controller_input
    planned=run['point']=='preflight.publish.rename.before'
    if not planned:return None
    assert point in ('',run['point']),'preflight_unplanned_invocation'
    recovering=point==''
    def load():return controller_continuity_record('controller-preflight-producer.json',True)
    def save(value):controller_json(root/'controller-preflight-producer.json',value)
    def published(path,digest):
        with ExitStack() as stack:
            record=custody.RootRecord(path,'climax.broker-migration-preflight/1',stack)
            record.check();assert record.reference['sha256']==digest
            raw=custody.canonical(record.value);assert 0<len(raw)<=1048576;record.check();return raw
    def verified(value):
        prior=controller_continuity_record('controller-preflight-continuity.json',True)
        if prior is None:controller_json(root/'controller-preflight-continuity.json',value)
        else:assert prior==value,'preflight_continuity_receipt_changed'
    return _preflight_continuity_module.PreflightContinuity(controller_input,planned,load,save,published,verified,custody.canonical,recovering)


class ControllerPublicationFaults:
    """Scope bounded root publication cuts to the current real controller call."""
    def __init__(self, api, publish, selected, emit):
        self.api=api;self.real_publish=publish;self.real_fsync=api.fsync
        self.selected=selected;self.emit=emit;self.context=None;self.quiet=False;self.internal=None;self.continuity=None

    def run(self, name, transaction, publications, barriers, call, *args, **kwargs):
        previous=self.context
        pins={}
        for path,spec in barriers.items():
            label,custody,site=(spec,None,None) if isinstance(spec,str) else spec
            info=path.lstat()
            pins[path]=(label,(info.st_dev,info.st_ino),custody,site)
        self.context=(name,transaction,publications,pins)
        try:return call(*args,**kwargs)
        finally:self.context=previous

    def cut(self, label, operation, timing, identity, prior=None):
        point=label+'.'+timing
        if self.quiet or self.context is None or point!=self.selected:return
        self.quiet=True
        try:self.emit(point,dict(operation=operation,timing=timing,context=self.context[0],
            transaction_id=self.context[1],identity=identity,prior_identity=prior,
            scope='simulated real publication-call boundary; not an inner rename failure or kernel power loss'))
        finally:self.quiet=False

    def publish(self,path,*args,**kwargs):
        label=None if self.quiet or self.context is None else self.context[2].get(path)
        if self.continuity is None:return self._publish(path,*args,**kwargs)
        return self.continuity.run(self.context,label,path,args,lambda:self._publish(path,*args,**kwargs))

    def _publish(self, path, *args, **kwargs):
        label=None if self.quiet or self.context is None else self.context[2].get(path)
        def observed():
            try:info=path.lstat()
            except FileNotFoundError:return None
            return dict(dev=info.st_dev,ino=info.st_ino,uid=info.st_uid,gid=info.st_gid,mode=info.st_mode)
        prior=observed() if label else None
        if label:self.cut(label,'atomic_new_file_call','before',prior,prior)
        if label and self.internal is not None:
            result=self.internal.run(label,self.context[1],path,'atomic',self.real_publish,path,*args,**kwargs)
        else:result=self.real_publish(path,*args,**kwargs)
        if label:self.cut(label,'atomic_new_file_call','after',observed(),prior)
        return result

    def fsync(self, fd):
        matched=None
        if not self.quiet and self.context is not None:
            held=self.api.fstat(fd)
            caller=__import__('sys')._getframe(1)
            for path,(label,pin,custody,site) in self.context[3].items():
                if (held.st_dev,held.st_ino)!=pin:continue
                if custody is not None and (held.st_uid,held.st_gid,held.st_mode)!=custody:continue
                if site is not None and (caller.f_code,caller.f_lineno)!=site:continue
                named=path.lstat()
                assert (named.st_dev,named.st_ino)==pin,'controller_barrier_path_replaced'
                assert (held.st_uid,held.st_gid,held.st_mode)==(named.st_uid,named.st_gid,named.st_mode),'controller_barrier_custody_changed'
                matched=(label,dict(dev=held.st_dev,ino=held.st_ino,uid=held.st_uid,gid=held.st_gid,mode=held.st_mode),path)
                break
        if matched:self.cut(matched[0],'fsync','before',matched[1])
        result=self.real_fsync(fd)
        if matched:
            held=self.api.fstat(fd);named=matched[2].lstat()
            expected=tuple(matched[1][k] for k in ('dev','ino','uid','gid','mode'))
            assert (held.st_dev,held.st_ino,held.st_uid,held.st_gid,held.st_mode)==expected,'controller_barrier_fd_changed'
            assert (named.st_dev,named.st_ino,named.st_uid,named.st_gid,named.st_mode)==expected,'controller_barrier_path_replaced'
            self.cut(matched[0],'fsync','after',matched[1])
        return result


def controller_publication_cut(name, details):
    if os.environ.get('CLIMAX_ROOT_CONTROLLER_ATTEMPT'):
        controller_sequence_fault(name,details)
        raise AssertionError('controller_sequence_cut_returned')
    if _controller_preflight_continuity[0] is not None:
        _controller_preflight_continuity[0].cut(name,details)
    # The evidence write is outside the targeted call; hooks suppress recursion.
    # An error BEFORE a call skips it; AFTER means the real call returned.
    controller_json(root/'controller-fault.json',dict(point=name,mode=mode,details=details,
        scope=details['scope']))
    print('ROOT_CONTROLLER_PUBLICATION_FAULT '+name+' '+mode,flush=True)
    if mode=='SIGKILL':os.kill(os.getpid(),signal.SIGKILL)
    if mode in ('EIO','ENOSPC','EDQUOT'):
        raise InjectedFault(getattr(errno,mode),'fixture simulated '+details['timing']+' call failure')
    os._exit(86)


def controller_observation_selected():
    if not observation_isolated or not point.startswith('native-observation.'):
        return None
    attempt=point.removeprefix('native-observation.')
    cuts=controller_input['observation']['cuts']
    selected=[cut for cut in cuts if cut['attempt']==attempt]
    assert len(selected)==1 and mode=='EIO','observation_unplanned_cut'
    return selected[0]


def controller_observation_quiescent(prior=None):
    # Actual current-process children, not a supplied JSON success flag.
    for task in Path('/proc/self/task').iterdir():
        assert not (task/'children').read_text().strip(),'observation_live_child'
    if prior is not None:
        path=root/('controller-native-quiescence.'+prior+'.json')
        info=path.lstat()
        assert stat.S_ISREG(info.st_mode) and info.st_uid==0 and info.st_nlink==1
        assert stat.S_IMODE(info.st_mode)==0o600 and 0<info.st_size<=4096
        record=source_json(path.read_bytes())
        assert record['attempt']==prior and type(record['process_group']) is int and record['process_group']>1
        try:os.killpg(record['process_group'],0)
        except ProcessLookupError:pass
        else:raise AssertionError('observation_prior_group_alive')


CONTROLLER_PENDING_LENGTH_SOURCE='"""Fixture-only size evidence; caller supplies existing authenticated native context.\nNo native invocation, reserve operation, or production path mutation is performed.\n"""\nimport contextlib,copy,os,stat\nfrom pathlib import Path\n\n\ndef pending_payload(native, bridge_value, bridge_reference, kind):\n    assert kind in (\'marker\',\'floor\')\n    assert bridge_value[\'schema\']==\'climax.broker-store-migration-bridge/1\'\n    if kind==\'marker\':\n        value={\'schema\':\'climax.broker-migration-selection/1\',\'bridge\':bridge_reference}\n    else:\n        value=copy.deepcopy(bridge_value[\'target\'][\'floor\'])\n        value.update(schema=\'climax.broker-floor/2\',format=\'climax.broker-store/2\',migration=bridge_reference)\n    raw=native.canonical(value)\n    assert 2<=len(raw)<=16384,\'pending_length_payload_bound\'\n    return len(raw),native.digest(raw)\n\n\ndef pending_snapshot(fd,parent,name,pin,uid,gid,check):\n    check()\n    held=os.fstat(fd);named=os.stat(name,dir_fd=parent,follow_symlinks=False)\n    def identity(m):return {k:getattr(m,\'st_\'+k) for k in (\'dev\',\'ino\',\'uid\',\'gid\',\'mode\')}\n    def stamp(m):return (identity(m),m.st_size,m.st_nlink,m.st_mtime_ns,m.st_ctime_ns)\n    assert stat.S_ISREG(held.st_mode) and held.st_nlink==1\n    assert held.st_uid==uid and held.st_gid==gid and stat.S_IMODE(held.st_mode)==0o600\n    assert identity(held)==pin and stamp(held)==stamp(named),\'pending_length_identity\'\n    assert 0<=held.st_size<=16384,\'pending_length_bound\'\n    assert stamp(os.fstat(fd))==stamp(held)==stamp(os.stat(name,dir_fd=parent,follow_symlinks=False)), \'pending_length_race\'\n    check()\n    return held.st_size\n\n\ndef verify_positive_lengths(site,before,after,total):\n    assert type(total) is int and 2<=total<=16384\n    assert type(before) is int and type(after) is int\n    if site.endswith(\'_prefix_write\'):\n        assert before==0 and after==total//2,\'pending_prefix_length\'\n        written=after-before\n    elif site.endswith(\'_remainder_write\'):\n        assert before==total//2 and after==total,\'pending_remainder_length\'\n        # This retry first writes half the remaining bytes before the targeted\n        # remainder write. Report only the latter call\'s proven positive length.\n        written=total-(before+(total-before)//2)\n    else:raise AssertionError(\'pending_length_site\')\n    assert written>0\n    return written\n\n\n@contextlib.contextmanager\ndef controller_pending_lengths(plan,intent,request,*,native,realizer,custody,state_boundary,quiescent):\n    """Use only inside the existing realized-request/native-call scope.\n    Returned finish(hit) is called only AFTER actual child reaping/quiescence and\n    existing hit authentication. The held fd is retained across the native call.\n    """\n    native.validate_plan(plan)\n    create=plan[\'site\'].endswith(\'_pending_create\')\n    measured=plan[\'timing\']==\'after\' and (create or plan[\'site\'].endswith((\'_prefix_write\',\'_remainder_write\')))\n    if not measured:\n        yield lambda hit:None\n        return\n    assert plan[\'site\'] in {f\'selection_{k}_{op}\' for k in (\'marker\',\'floor\') for op in (\'pending_create\',\'prefix_write\',\'remainder_write\')}\n    quiescent();intent.check()\n    kind=\'marker\' if plan[\'site\'].startswith(\'selection_marker_\') else \'floor\'\n    state=Path(intent.value[\'state\'])\n    final=Path(intent.value[\'source\'][\'path\'])/\'MIGRATION\' if kind==\'marker\' else state/\'broker-floor.json\'\n    pending=final.with_suffix(\'.pending\')\n    assert str(pending)==request[\'target\'][\'path\'],\'pending_length_target\'\n    uid=intent.value[\'source\'][\'root\'][\'uid\'];gid=intent.value[\'source\'][\'root\'][\'gid\']\n    with contextlib.ExitStack() as stack:\n        bridge=custody.RootRecord(intent.path.with_suffix(\'.bridge.json\'),\'climax.broker-store-migration-bridge/1\',stack)\n        bridge.check()\n        assert set(bridge.reference)=={\'custody\',\'path\',\'sha256\',\'identity\'}\n        assert bridge.reference[\'custody\']==\'climax.root-custody-record/1\'\n        assert set(bridge.reference[\'identity\'])=={\'dev\',\'ino\',\'uid\',\'gid\',\'mode\',\'links\'}\n        total,payload_sha=pending_payload(native,bridge.value,bridge.reference,kind)\n        parent,pin,check=stack.enter_context(realizer.directory_chain(pending.parent,Path(state_boundary[\'path\']),uid,state_boundary[\'identity\']))\n        assert pin==request[\'target\'][\'parent_identity\'],\'pending_length_parent\'\n        expected=request[\'target\'][\'before_identity\']\n        if create:\n            assert expected is None,\'pending_create_precondition\'\n            try:os.stat(pending.name,dir_fd=parent,follow_symlinks=False)\n            except FileNotFoundError:pass\n            else:raise AssertionError(\'pending_create_already_exists\')\n            fd=None;before=None\n        else:\n            fd=os.open(pending.name,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK|os.O_CLOEXEC,dir_fd=parent)\n            stack.callback(os.close,fd)\n            before=pending_snapshot(fd,parent,pending.name,expected,uid,gid,check)\n            assert before==(0 if plan[\'site\'].endswith(\'_prefix_write\') else total//2),\'pending_length_precondition\'\n        completed=False\n        def finish(hit):\n            nonlocal completed,fd,expected\n            assert not completed,\'pending_length_duplicate\';completed=True\n            quiescent();intent.check();bridge.check()\n            assert hit[\'request\']==request and hit[\'observed_path\']==str(pending)\n            assert hit[\'timing\']==\'after\' and hit[\'call_returned_success\'] is True\n            assert hit[\'before_identity\']==request[\'target\'][\'before_identity\'],\'pending_length_hit_before\'\n            if create:\n                expected=hit[\'observed_identity\']\n                fd=os.open(pending.name,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK|os.O_CLOEXEC,dir_fd=parent)\n                stack.callback(os.close,fd)\n            assert hit[\'observed_identity\']==expected,\'pending_length_hit_inode\'\n            after=pending_snapshot(fd,parent,pending.name,expected,uid,gid,check)\n            if create:\n                assert after==0,\'pending_create_not_empty\'\n                written=0\n            else:written=verify_positive_lengths(plan[\'site\'],before,after,total)\n            return dict(schema=\'climax.controller-pending-length/1\',kind=kind,\n                before_bytes=before,after_bytes=after,payload_bytes=total,\n                payload_sha256=payload_sha,bridge=bridge.reference,\n                identity=expected,targeted_write_bytes=written,\n                scope=\'quiescent held-inode length evidence; create=zero, targeted write=positive\')\n        yield finish\n        assert completed,\'pending_length_finish_omitted\'\n'


# Narrow /5 same-original barrier sequence; not execution authority.
CONTROLLER_SEQUENCE_CONTEXT=None

def controller_sequence_cases():
    assert observation_isolated,'controller_sequence_isolation'
    modules,_,_=controller_observation_modules(controller_input)
    cases=controller_input['observation'].get('controller_cuts')
    modules['controller_observation_descriptor'].validate_controller_cuts(cases,
        [c['attempt'] for c in controller_input['observation']['cuts']]+
        [c['attempt'] for c in controller_input['observation'].get('startup_negatives',[])])
    return cases

def controller_sequence_record(name):
    cases=controller_sequence_cases()
    allowed={'controller-run.json','controller-sequence-candidate-baseline.json'}|{f'controller-sequence-{kind}.{c["attempt"]}.json' for c in cases for kind in ('ready','hit','status','quiescence')}
    assert name in allowed,'controller_sequence_record_name'
    modules,_,_=controller_observation_modules(controller_input)
    realizer=modules['controller_observation_realizer'];boundary=controller_input['observation_boundary']
    with realizer.directory_chain(root,Path(boundary['path']),0,boundary['identity']) as (fd,_,check):
        value,_=realizer.read_record(fd,name,0,0o600,1048576);check();return value

def controller_sequence_sha(value):return hashlib.sha256(custody.canonical(value)).hexdigest()

def controller_sequence_group_gone(attempt):
    controller_observation_quiescent()
    row=controller_sequence_record('controller-sequence-quiescence.'+attempt+'.json')
    assert set(row)=={'attempt','process_group'} and row['attempt']==attempt
    assert type(row['process_group']) is int and row['process_group']>1
    try:os.killpg(row['process_group'],0)
    except ProcessLookupError:return row
    raise AssertionError('controller_sequence_group_alive')

def controller_sequence_binding():
    attempt=os.environ.get('CLIMAX_ROOT_CONTROLLER_ATTEMPT','')
    if not attempt:return None
    cases=controller_sequence_cases();indices=[i for i,c in enumerate(cases) if c['attempt']==attempt]
    assert len(indices)==1,'controller_sequence_attempt'
    index=indices[0];case=cases[index]
    assert point==case['point'] and mode==case['mode']=='EIO'
    run=controller_sequence_record('controller-run.json')
    assert run==dict(input=controller_input,point='controller-observation-sequence',mode='EIO')
    ready=controller_sequence_record('controller-sequence-ready.'+attempt+'.json')
    assert ready['case']==case and ready['index']==index
    assert ready['input_sha256']==controller_sequence_sha(controller_input)
    expected=None
    if index:
        prior=cases[index-1]['attempt'];controller_sequence_group_gone(prior)
        previous=controller_sequence_record('controller-sequence-status.'+prior+'.json')
        assert previous['case']==cases[index-1] and previous['index']==index-1
        assert previous['input_sha256']==ready['input_sha256']
        expected=controller_sequence_sha(previous)
    assert ready['predecessor_status_sha256']==expected
    assert not os.path.lexists(root/('controller-sequence-hit.'+attempt+'.json'))
    return case,index,ready

@contextmanager
def controller_sequence_seal(intent,report,context):
    global CONTROLLER_SEQUENCE_CONTEXT
    binding=controller_sequence_binding()
    if binding is None:
        yield
        return
    case,index,ready=binding
    required='archive' if case['point'].startswith('archive.') else 'bridge'
    if context!=required:
        yield
        return
    assert CONTROLLER_SEQUENCE_CONTEXT is None
    with ExitStack() as stack:
        intent.check();v=intent.value
        planref=controller_input['plan']
        plan=custody.RootRecord(Path(planref['path']),'climax.broker-storage-migration-plan/1',stack)
        plan.check();assert {k:plan.reference[k] for k in ('path','sha256')}=={k:planref[k] for k in ('path','sha256')}
        assert plan.value['transaction_id']==v['transaction_id']
        target=Path(v['archive']['manifest_path']) if context=='archive' else intent.path.with_suffix('.bridge.json')
        assert not os.path.lexists(target),'controller_sequence_already_published'
        baseline=None
        if context=='bridge':
            candidates=[(i,c) for i,c in enumerate(controller_sequence_cases()) if c['point'].startswith('candidate.')]
            first_index,first_case=candidates[0]
            candidate=Path(v['candidate']['path'])
            def candidate_pin():
                m=candidate.lstat()
                return {k:getattr(m,'st_'+k) for k in ('dev','ino','uid','gid','mode')}
            assert candidate_pin()==report['target']['root'],'controller_sequence_candidate_root'
            baseline=dict(input_sha256=controller_sequence_sha(controller_input),
                first_attempt=first_case['attempt'],intent=intent.reference,plan=plan.reference,
                candidate=v['candidate'],target=report['target'],report_sha256=controller_sequence_sha(report))
            name='controller-sequence-candidate-baseline.json'
            if index==first_index:
                assert not os.path.lexists(root/name),'controller_sequence_candidate_adopted'
                controller_json(root/name,baseline)
            else:assert controller_sequence_record(name)==baseline,'controller_sequence_candidate_changed'
        def capture(details):
            intent.check();plan.check()
            assert details['transaction_id']==v['transaction_id'] and details['context']==context
            assert details['operation']=='fsync' and details['timing']=='after'
            assert not os.path.lexists(target),'controller_sequence_published_early'
            if baseline is not None:
                assert controller_sequence_record('controller-sequence-candidate-baseline.json')==baseline
                assert candidate_pin()==baseline['target']['root']
            draft=None
            if context=='archive':
                held=custody.RootRecord(intent.path.with_suffix('.archive-prepared.json'),publication.ARCHIVE_SCHEMA,stack)
                held.check();assert held.value==report,'controller_sequence_draft_changed'
                draft=held.reference
            return dict(intent=intent.reference,plan=plan.reference,draft=draft,
                report_sha256=controller_sequence_sha(report),candidate=v['candidate'],candidate_baseline=baseline,
                final_record_absent=str(target),barrier=details)
        CONTROLLER_SEQUENCE_CONTEXT=(binding,capture)
        try:yield
        finally:CONTROLLER_SEQUENCE_CONTEXT=None

def controller_sequence_fault(name,details):
    binding=controller_sequence_binding()
    if binding is None:return False
    assert CONTROLLER_SEQUENCE_CONTEXT is not None,'controller_sequence_unbound_barrier'
    held,capture=CONTROLLER_SEQUENCE_CONTEXT
    assert held==binding
    case,index,ready=binding;assert name==case['point']
    proof=capture(details)
    controller_json(root/('controller-sequence-hit.'+case['attempt']+'.json'),dict(
        schema='climax.controller-barrier-hit/1',case=case,index=index,
        input_sha256=controller_sequence_sha(controller_input),ready_sha256=controller_sequence_sha(ready),
        custody=proof,scope='same-original ordered real barrier after-call EIO; not kernel power loss'))
    fault(name)
    raise AssertionError('controller_sequence_fault_returned')


def controller_observation_hooks():
    plan=controller_observation_selected()
    if plan is None:return
    modules,_,_=controller_observation_modules(controller_input)
    native=modules['controller_native_observation'];realizer=modules['controller_observation_realizer']
    length_scope={}
    exec(compile(CONTROLLER_PENDING_LENGTH_SOURCE,'<controller-pending-lengths>','exec'),length_scope)
    pending_lengths=length_scope['controller_pending_lengths']
    campaign={cut['attempt']:cut for cut in controller_input['observation']['cuts']}
    from broker_migration_activation import LEASE_ENV
    original=publication.native_call
    used=False
    def observed(*args,**kwargs):
        nonlocal used
        import inspect
        arguments=inspect.signature(original).bind(*args,**kwargs);arguments.apply_defaults()
        if arguments.arguments['action']!=plan['action']:return original(*args,**kwargs)
        assert not used,'observation_attempt_reused';used=True
        intent=arguments.arguments['intent']
        def quiescent():controller_observation_quiescent(plan.get('predecessor_attempt'))
        with realizer.realize_request(plan,campaign,intent,
                controller_input['observation_boundary'],controller_input['observation_state_boundary'],quiescent) as (fd,request):
            with pending_lengths(plan,intent,request,native=native,realizer=realizer,custody=custody,
                    state_boundary=controller_input['observation_state_boundary'],quiescent=quiescent) as finish_lengths:
                try:
                    result=native.invoke_with_request(original,publication,LEASE_ENV,fd,request,*args,**kwargs)
                except BaseException:
                    # native_call has already drained/stopped/reaped its child.
                    quiescent()
                    state_boundary=controller_input['observation_state_boundary']
                    with realizer.directory_chain(Path(request['evidence']['path']),Path(state_boundary['path']),
                            request['evidence']['identity']['uid'],state_boundary['identity']) as (parent,_,check):
                        hit,raw=realizer.read_record(parent,'hit.json',request['evidence']['identity']['uid'],0o600,native.MAX_RECEIPT)
                        assert hit['request']==request and hit['request_sha256']==native.digest(native.canonical(request))
                        assert hit['timing']==plan['timing'] and hit['kernel_fault_injected'] is False
                        assert hit['call_returned_success']==(plan['timing']=='after');check()
                    pending_length=finish_lengths(hit)
                    controller_json(root/('controller-native-fault.'+plan['attempt']+'.json'),dict(
                        schema='climax.controller-native-fault/1',attempt=plan['attempt'],
                        plan_sha256=native.digest(native.canonical(plan)),request_sha256=native.digest(native.canonical(request)),
                        hit_sha256=native.digest(raw),transaction_id=request['transaction_id'],
                        site=plan['site'],timing=plan['timing'],context=plan['context'],
                        pending_length=pending_length,
                        scope='authenticated controller native observation; simulated boundary cut, not kernel failure'))
                    os._exit(87)
                raise AssertionError('observation_requested_cut_not_observed')
    publication.native_call=observed


def controller_hooks():
    controller_sequence_binding()  # authenticate finite attempt before controller mutations
    import broker_migration_controller as migration
    controller_observation_hooks()
    guard_faults=ControllerGuardFaults(os,migration.ROOT_GUARD,point,controller_guard_cut)
    os.unlink=guard_faults.unlink;os.fsync=guard_faults.fsync
    original_completed=migration.completed
    def completed(*args,**kwargs):
        return guard_faults.run('completed',original_completed,*args,**kwargs)
    migration.completed=completed
    reply_faults=ControllerReplyFaults(install,migration,point,controller_input['plan'],controller_trace,controller_reply_completion)
    def cohort_reply(system,release,manifest,locator,request,exchange,*,migration=None):
        caller=__import__('sys')._getframe(1)
        return reply_faults.cohort(system,release,manifest,locator,request,exchange,migration=migration,
                                  _caller_site=(caller.f_code,caller.f_lineno))
    install.System.cohort_transition=cohort_reply;install._switch_release=reply_faults.switch
    internal_faults=ControllerInternalPublicationFaults(os,install,point,controller_publication_cut)
    publication_faults=ControllerPublicationFaults(os,install.atomic_new_file,point,controller_publication_cut)
    publication_faults.continuity=controller_preflight_continuity()
    _controller_preflight_continuity[0]=publication_faults.continuity
    publication_faults.internal=internal_faults
    internal_faults.real_fsync=publication_faults.fsync
    os.fsync=internal_faults.fsync;install.atomic_new_file=publication_faults.publish
    install.rename_new=internal_faults.rename_new;os.replace=internal_faults.replace
    runtime_transaction=[None]
    original_exchange=migration.Controller.exchange
    def exchange(self,base):
        callback=original_exchange(self,base)
        def invoke(*args,**kwargs):
            prior=runtime_transaction[0];runtime_transaction[0]=self.tx
            try:return callback(*args,**kwargs)
            finally:runtime_transaction[0]=prior
        return invoke
    migration.Controller.exchange=exchange
    original_prepare=migration.Controller.prepare
    def prepared(self):
        if publication_faults.continuity is not None:
            publication_faults.continuity.bind(self.tx,self.intent_path.with_suffix('.preflight.json'))
        paths={migration.ROOT_GUARD:'guard.publish',
            self.root/'lifecycle/transition.json':'fence.publish',
            self.intent_path.with_suffix('.preflight.json'):'preflight.publish'}
        return publication_faults.run('prepare',self.tx,paths,{},original_prepare,self)
    migration.Controller.prepare=prepared
    original_admission=publication.seal_admission
    def admitted(system,preflight,report,check):
        suffix='.preflight.json';raw=str(preflight.path)
        assert raw.endswith(suffix),'controller_preflight_path'
        target=Path(raw[:-len(suffix)]+'.json')
        return publication_faults.run('admission',preflight.value['transaction_id'],
            {target.with_suffix('.allocation.json'):'allocation.publish',target:'intent.publish'},
            {},original_admission,system,preflight,report,check)
    publication.seal_admission=admitted
    real_save=migration.Controller.save
    def save(self,phase):
        real_save(self,phase)
        # This is the actual SQLite-selected state, already committed by save.
        assert self.state.engine_revision==self.state.store.revision
        controller_trace('checkpoint.'+phase,phase=phase,installer_revision=self.state.engine_revision,
                         transaction_id=self.tx)
    migration.Controller.save=save
    real_call=migration.Controller.call
    def call(self,name,*args,**kwargs):
        native=self.native
        floor=json.loads((native/'broker-floor.json').read_bytes())
        forward=(floor.get('format')=='climax.broker-store/2' or
                 any((native/p).exists() for p in ('broker/MIGRATION','broker/MIGRATION.pending','broker-floor.pending')))
        assert not (forward and name in ('source','allocate','archive','import','verify','paths')),'controller attempted to rewind selected /2'
        # Actual independent open descriptions must be excluded by the original leases.
        for held in self.leases.values():
            descriptor=os.open(os.readlink('/proc/self/fd/'+str(held)),os.O_RDONLY|os.O_NOFOLLOW|os.O_CLOEXEC)
            try:
                try:fcntl.flock(descriptor,fcntl.LOCK_EX|fcntl.LOCK_NB)
                except BlockingIOError:pass
                else:raise AssertionError('second writer admitted')
            finally:os.close(descriptor)
        result=real_call(self,name,*args,**kwargs)
        if name=='source':
            assert result['safe_to_convert'] is True and result['activation_quiescent'] is True
            assert result['completion_obligations']==[]
            controller_trace('quiescent.source',report=result)
        if name=='inspect':
            assert result['proof']['quiescent'] is True and result['outcome']=='compatible'
        controller_trace('native.'+name,transaction_id=self.tx,forward_before=forward,result=result)
        return result
    migration.Controller.call=call
    for name,label in [('seal_archive','archive.sealed'),('seal_bridge','bridge.sealed')]:
        original=getattr(publication,name)
        def seal(*args,_original=original,_label=label,**kwargs):
            intent=args[1];v=intent.value
            if _label=='archive.sealed':
                archive=Path(v['archive']['path'])
                final_directory_site=controller_archive_directory_barrier(_original)
                paths={intent.path.with_suffix('.archive-prepared.json'):'archive.draft_publish',
                    Path(v['archive']['manifest_path']):'archive.manifest_publish'}
                barriers={archive/'broker.sqlite3':'archive.database_sync',
                    archive/'original/broker.sqlite3':'archive.original_database_sync',
                    archive/'original':('archive.original_directory_sync',tuple(v['archive']['original_root'][k] for k in ('uid','gid','mode')),final_directory_site),
                    archive:('archive.directory_sync',tuple(v['archive']['root'][k] for k in ('uid','gid','mode')),final_directory_site),archive.parent:'archive.parent_sync'}
                context='archive'
            else:
                candidate=Path(v['candidate']['path'])
                paths={intent.path.with_suffix('.bridge.json'):'bridge.publish'}
                barriers={candidate/'broker.sqlite3':'candidate.database_sync',
                    candidate:'candidate.directory_sync',candidate.parent:'candidate.parent_sync'}
                context='bridge'
            with controller_sequence_seal(intent,args[2],context):
                result=publication_faults.run(context,v['transaction_id'],paths,barriers,_original,*args,**kwargs)
            controller_trace(_label,reference=result);return result
        setattr(publication,name,seal)
    original=install.replace_managed_file
    def replaced(path,*args,**kwargs):
        if path==migration.RUNTIME:
            assert runtime_transaction[0] is not None,'controller_runtime_context'
            result=internal_faults.run('runtime.publish',runtime_transaction[0],path,'runtime',original,path,*args,**kwargs)
        else:result=original(path,*args,**kwargs)
        if path==migration.RUNTIME:controller_trace('runtime.published')
        return result
    install.replace_managed_file=replaced
    original_finish=migration.Controller.finish
    def finished(self,result):
        publication_faults.run('finish',self.tx,{self.intent_path.with_suffix('.completion.json'):'completion.publish'}, {},
            guard_faults.run,'finish',original_finish,self,result)
        assert not migration.ROOT_GUARD.exists()
        controller_trace('guard.removed',transaction_id=self.tx)
    migration.Controller.finish=finished


def controller_step():
    import broker_migration_controller as migration
    assert point=='' or point in CONTROLLER_POINTS or controller_observation_selected() is not None
    controller_original()
    targets=[(os,k) for k in ('unlink','fsync','replace')]
    targets += [(install,k) for k in ('atomic_new_file','rename_new','replace_managed_file','_switch_release')]
    targets += [(install.System,'cohort_transition'),(migration,'completed')]
    targets += [(migration.Controller,k) for k in ('exchange','prepare','save','call','finish')]
    targets += [(publication,k) for k in ('native_call','seal_admission','seal_archive','seal_bridge')]
    originals=[(obj,key,getattr(obj,key)) for obj,key in targets]
    try:
        controller_hooks()
        return migration.main(['resume','--plan-file',controller_input['plan']['path'],
            '--approve',controller_input['plan']['sha256'],'--package',controller_input['package']['path'],
            '--activation-request',controller_input['activation_request']['path']])
    finally:
        # A hard kill ends the process; normal return/error restores every
        # installed wrapper, including a partially failed hook installation.
        for obj,key,value in reversed(originals):setattr(obj,key,value)


def controller_completion_proof(value):
    """Exclude only the live journal counter, not durable completion evidence."""
    proof=dict(value)
    proof['installer']=dict(value['installer'])
    proof['installer'].pop('installer_revision',None)
    return proof


def controller_history():
    import broker_history
    import broker_migration_controller as migration
    from contextlib import redirect_stdout
    import io
    original=controller_original();state=controller_state()
    assert state['phase']=='M6' and state['completion'] and not state['guard_present']
    with ExitStack() as stack:
        plan=migration.load_plan(Path(controller_input['plan']['path']),controller_input['plan']['sha256'],stack)
        system=install.System()
        with system.broker_migration_lease(plan.value['transaction_id']) as (_,check):
            check()
            record=migration.completed(system,plan)
            check()
        assert record is not None and record['historical'] is True
        completion=record['migration'];bridge=custody.RootRecord(completion['bridge']['path'],
            'climax.broker-store-migration-bridge/1',stack)
        assert bridge.reference==completion['bridge'] and bridge.value['old_floor']==original['floor']
        assert bridge.value['source']['floor_file']==original['floor_file']
        assert bridge.value['target']['logical_head']['sha256']==original['history'][-1]['image_sha256']
    host=Path('/var/lib/climax/host');retained=host/'state'/('.broker-retained-'+state['transaction_id'])
    assert custody.identity(retained.lstat())==original['source_identity']
    for name,expected in original['source_files'].items():
        path=retained/name
        assert custody.identity(path.lstat())==expected['identity']
        assert hashlib.sha256(path.read_bytes()).hexdigest()==expected['sha256']
    results=[]
    for expected in original['history']:
        output=io.StringIO()
        with redirect_stdout(output):assert broker_history.main(['--revision',str(expected['revision'])])==0
        value=json.loads(output.getvalue())
        assert value['proof']['revision']==expected['revision']
        assert value['proof']['image_sha256']==expected['image_sha256']
        assert value['proof']['bridge']==completion['bridge']
        results.append(expected)
    result=dict(schema='climax.broker-controller-fixture-result/1',input=controller_input,
        original_transaction=state['transaction_id'],installer=state,completion=record,history=results,
        native_controller=True,native_history_retrieval=True,durable_installer=True,
        old_source_inodes_and_bytes_preserved=True,packaged_acceptance=False)
    path=root/'controller-result.json'
    if path.exists():assert controller_completion_proof(json.loads(path.read_bytes()))==controller_completion_proof(result)
    else:controller_json(path,result)
    print(custody.canonical(result).decode())


def bounded_controller_process(argv, env, lock, out, error, *, timeout=900, limit=32*1024*1024, quiescence=None):
    """Drain both streams with hard per-file limits; retain uncertain outcomes."""
    import selectors, time
    process=subprocess.Popen(argv,env=env,stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,stderr=subprocess.PIPE,pass_fds=(lock,),process_group=0)
    reason=None;written={"stdout":0,"stderr":0};deadline=time.monotonic()+timeout
    stop_requested=False
    def stop():
        nonlocal stop_requested
        if stop_requested:return
        stop_requested=True
        try:os.killpg(process.pid,signal.SIGKILL)
        except ProcessLookupError:pass
        try:process.wait(timeout=5)
        except subprocess.TimeoutExpired as exc:
            raise RuntimeError('controller_child_stop_uncertain') from exc
    def retain(target,data):
        offset=0
        while offset<len(data):
            count=target.write(data[offset:])
            if not isinstance(count,int) or count<=0 or count>len(data)-offset:
                raise OSError('controller_log_short_write')
            offset+=count
        target.flush();os.fsync(target.fileno())
    try:
        with selectors.DefaultSelector() as selector:
            for label,stream in (("stdout",process.stdout),("stderr",process.stderr)):
                os.set_blocking(stream.fileno(),False);selector.register(stream,selectors.EVENT_READ,label)
            while selector.get_map():
                remaining=deadline-time.monotonic()
                if remaining<=0:
                    reason="timeout";break
                for key,_ in selector.select(min(0.2,remaining)):
                    chunk=os.read(key.fileobj.fileno(),65536)
                    if not chunk:
                        selector.unregister(key.fileobj);continue
                    label=key.data;target=out if label=="stdout" else error
                    available=limit-written[label]
                    if len(chunk)>available:
                        if available:retain(target,chunk[:available])
                        reason=label+"_limit";break
                    retain(target,chunk);written[label]+=len(chunk)
                if reason:break
        if reason:
            stop();return -999,reason
        remaining=deadline-time.monotonic()
        if remaining<=0:
            stop();return -999,"timeout"
        try:
            code=process.wait(timeout=remaining)
            if quiescence is not None:
                try:os.killpg(process.pid,0)
                except ProcessLookupError:pass
                else:raise RuntimeError('controller_child_group_not_quiescent')
                quiescence(process.pid)
            return code,None
        except subprocess.TimeoutExpired:
            stop();return -999,"timeout"
    except BaseException:
        stop();raise
    finally:
        process.stdout.close();process.stderr.close()


CONTROLLER_STARTUP_SOURCES={'requests': '"""Host-only draft: root fixture request/receipt mechanics, no standalone authority.\nCaller authenticates finite /5 plan, private isolation, M6 completion and locks.\n"""\nimport hashlib,json,os,stat\nfrom pathlib import Path\nfrom contextlib import contextmanager\nKINDS={\'installation_release\':(\'runtime\',\'activation_selection\'),\n       \'activation_current\':(\'runtime\',\'activation_floor\'),\n       \'broker_floor_bridge\':(\'floor\',\'activation_migration_floor\')}\nSCOPE=\'persisted_prefix_inputs_with_synthetic_unused_transport\'\ndef canonical(v):return json.dumps(v,sort_keys=True,separators=(\',\',\':\'),ensure_ascii=False,allow_nan=False).encode()\ndef sha(raw):return hashlib.sha256(raw).hexdigest()\ndef identity(m):return dict(dev=m.st_dev,ino=m.st_ino,uid=m.st_uid,gid=m.st_gid,mode=m.st_mode)\ndef stamp(m):return (identity(m),m.st_nlink,m.st_size,m.st_mtime_ns,m.st_ctime_ns)\ndef digest(v,n=64):return type(v) is str and len(v)==n and all(c in \'0123456789abcdef\' for c in v) and v!=\'0\'*n\ndef validate_cases(cases,native_attempts=()):\n assert type(cases) is list and 1<=len(cases)<=3\n seen=set(native_attempts);kinds=set()\n for case in cases:\n  assert type(case) is dict and set(case)=={\'kind\',\'attempt\',\'replacement\'}\n  assert case[\'kind\'] in KINDS and case[\'kind\'] not in kinds\n  assert digest(case[\'attempt\'],32) and case[\'attempt\'] not in seen and digest(case[\'replacement\'])\n  seen.add(case[\'attempt\']);kinds.add(case[\'kind\'])\n return cases\n\ndef document(*,case,source,reader,manifest,config,completion,plan,state_pin,evidence_pin,mutation,current_value):\n # Inputs MUST be derived from authenticated actual records by the caller.\n validate_cases([case]);assert mutation[\'kind\']==case[\'kind\']\n fields={\'installation_release\':(\'release\',),\'activation_current\':(\'current\',),\'broker_floor_bridge\':(\'migration\',\'sha256\')}[case[\'kind\']]\n selected=current_value\n for field in fields:selected=selected[field]\n assert selected==case[\'replacement\'],\'startup_planned_replacement_changed\'\n assert sha(canonical(current_value))==mutation[\'current\'][\'sha256\'],\'startup_current_value_changed\'\n assert digest(source[\'head\'],40) and digest(source[\'tree\'],40) and digest(reader)\n host=Path(\'/var/lib/climax/host\');attempt=case[\'attempt\']\n return dict(schema=\'climax.controller-startup-observation/1\',feature=\'migration-fault-observation\',\n  attempt=attempt,transaction_id=completion[\'value\'][\'transaction_id\'],source=source,\n  reader_sha256=reader,manifest=manifest,config_sha256=sha(canonical(config)),host_root=str(host),\n  state=dict(path=str(host/\'state\'),identity=state_pin),completion=completion[\'reference\'],plan=plan,\n  evidence=dict(path=str(host/\'controller-startup-observation\'/attempt),identity=evidence_pin),mutation=mutation)\n\n@contextmanager\ndef publish_request(directory_fd,directory_path,directory_pin,value,check):\n assert os.getuid()==os.geteuid()==0\n path=Path(directory_path);assert path.name==\'observation-requests\'\n name=value[\'attempt\']+\'.startup.json\';assert digest(value[\'attempt\'],32)\n raw=canonical(value);assert 0<len(raw)<=16384\n def custody():\n  check();m=os.fstat(directory_fd)\n  assert identity(m)==directory_pin==identity(path.lstat())\n  assert stat.S_ISDIR(m.st_mode) and m.st_uid==m.st_gid==0 and stat.S_IMODE(m.st_mode)==0o700\n custody();fd=os.open(name,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW|os.O_CLOEXEC,0o444,dir_fd=directory_fd)\n try:\n  os.fchmod(fd,0o444);offset=0\n  while offset<len(raw):\n   n=os.write(fd,raw[offset:]);assert n>0;offset+=n\n  os.fsync(fd);pin=stamp(os.fstat(fd))\n finally:os.close(fd)\n os.fsync(directory_fd);custody()\n fd=os.open(name,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK|os.O_CLOEXEC,dir_fd=directory_fd)\n try:\n  assert stamp(os.fstat(fd))==pin==stamp(os.stat(name,dir_fd=directory_fd,follow_symlinks=False))\n  assert os.pread(fd,16385,0)==raw\n  yield fd,sha(raw)\n  custody();assert stamp(os.fstat(fd))==pin==stamp(os.stat(name,dir_fd=directory_fd,follow_symlinks=False))\n finally:os.close(fd)\n\ndef verified_receipt(directory_fd,directory_path,directory_pin,uid,gid,request,request_sha,result,check):\n check();path=Path(directory_path)\n directory=os.fstat(directory_fd)\n assert identity(directory)==directory_pin==identity(path.lstat())==request[\'evidence\'][\'identity\']\n assert str(path)==request[\'evidence\'][\'path\']\n assert stat.S_ISDIR(directory.st_mode) and directory.st_uid==uid and directory.st_gid==gid and stat.S_IMODE(directory.st_mode)==0o700\n fd=os.open(\'startup.json\',os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK|os.O_CLOEXEC,dir_fd=directory_fd)\n try:\n  m=os.fstat(fd);pin=stamp(m)\n  assert stat.S_ISREG(m.st_mode) and m.st_uid==uid and m.st_gid==gid and m.st_nlink==1 and stat.S_IMODE(m.st_mode)==0o600 and 0<m.st_size<=16384\n  raw=os.pread(fd,16385,0)\n  assert len(raw)==m.st_size and stamp(os.fstat(fd))==pin==stamp(os.stat(\'startup.json\',dir_fd=directory_fd,follow_symlinks=False))\n finally:os.close(fd)\n value=json.loads(raw);assert canonical(value)==raw\n assert set(value)=={\'schema\',\'attempt\',\'request_sha256\',\'source\',\'reader_sha256\',\'completion\',\'mutation\',\'stage\',\'outcome\',\'code\',\'durable_opened\',\'service_started\',\'config_scope\'}\n assert value[\'schema\']==\'climax.controller-startup-observation-result/1\'\n for key in (\'attempt\',\'source\',\'reader_sha256\',\'completion\',\'mutation\'):assert value[key]==request[key]\n assert value[\'request_sha256\']==request_sha==sha(canonical(request))\n stage,code=KINDS[request[\'mutation\'][\'kind\']]\n assert result[\'exit_code\']==1 and value[\'outcome\']==\'refused\' and value[\'stage\']==stage and value[\'code\']==code\n assert value[\'durable_opened\'] is False and value[\'service_started\'] is False and value[\'config_scope\']==SCOPE\n check();assert identity(os.fstat(directory_fd))==directory_pin==identity(path.lstat())\n return dict(receipt_sha256=sha(raw),stage=stage,code=code,scope=SCOPE)\n', 'substitution': '"""Draft fixture-only reversible substitutions; no launch or authority grant.\nCaller must hold original installer/native leases and authenticate completion.\n"""\nimport ctypes\nimport hashlib\nimport json\nimport os\nfrom pathlib import Path\nimport stat\nfrom contextlib import contextmanager\n\nTARGETS={\n \'installation_release\':(\'/var/lib/climax/host/installation.json\',(\'release\',)),\n \'activation_current\':(\'/var/lib/climax/host/lifecycle/activation.json\',(\'current\',)),\n \'broker_floor_bridge\':(\'/var/lib/climax/host/state/broker-floor.json\',(\'migration\',\'sha256\')),\n}\ndef identity(m):\n return dict(dev=m.st_dev,ino=m.st_ino,uid=m.st_uid,gid=m.st_gid,mode=m.st_mode)\ndef stamp(m):\n return (identity(m),m.st_nlink,m.st_size,m.st_mtime_ns,m.st_ctime_ns)\ndef canonical(v):\n return json.dumps(v,sort_keys=True,separators=(\',\',\':\'),ensure_ascii=False,allow_nan=False).encode()\ndef rename_new(parent,old,new):\n libc=ctypes.CDLL(None,use_errno=True)\n call=libc.renameat2;call.argtypes=[ctypes.c_int,ctypes.c_char_p,ctypes.c_int,ctypes.c_char_p,ctypes.c_uint];call.restype=ctypes.c_int\n if call(parent,os.fsencode(old),parent,os.fsencode(new),1):\n  error=ctypes.get_errno();raise OSError(error,os.strerror(error))\n os.fsync(parent)\ndef read_leaf(parent,name):\n fd=os.open(name,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK|os.O_CLOEXEC,dir_fd=parent)\n try:\n  before=os.fstat(fd)\n  assert stat.S_ISREG(before.st_mode) and before.st_nlink==1 and 0<before.st_size<=1048576\n  assert before.st_mode&0o022==0\n  data=bytearray()\n  while len(data)<=1048576:\n   part=os.read(fd,min(65536,1048577-len(data)))\n   if not part:break\n   data.extend(part)\n  assert len(data)==before.st_size and stamp(os.fstat(fd))==stamp(before)\n  assert stamp(os.stat(name,dir_fd=parent,follow_symlinks=False))==stamp(before)\n  return bytes(data),before\n finally:os.close(fd)\n@contextmanager\ndef substitution(kind,attempt,expected,replacement,check):\n """Requires trusted check callback; errors retain uncertain files, never repair.\n This utility alone does not authenticate a negative-case plan.\n """\n assert os.getuid()==os.geteuid()==0,\'startup_substitution_root_required\'\n assert kind in TARGETS and len(attempt)==32 and all(c in \'0123456789abcdef\' for c in attempt)\n assert len(replacement)==64 and all(c in \'0123456789abcdef\' for c in replacement)\n path,fields=TARGETS[kind];path=Path(path)\n backup=\'.startup-\'+attempt+\'.baseline\';retained=\'.startup-\'+attempt+\'.substituted\';intent=\'.startup-\'+attempt+\'.intent.json\';restoration=\'.startup-\'+attempt+\'.restored.json\';held=[];renamed=False;created=False;restored=False\n try:\n  fd=os.open(\'/\',os.O_RDONLY|os.O_DIRECTORY|os.O_CLOEXEC);held.append((Path(\'/\'),fd,identity(os.fstat(fd))))\n  prefix=Path(\'/\')\n  for part in path.parent.parts[1:]:\n   fd=os.open(part,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW|os.O_CLOEXEC,dir_fd=fd)\n   prefix=prefix/part;m=os.fstat(fd)\n   assert m.st_uid in (0,expected[\'identity\'][\'uid\']) and m.st_mode&0o022==0\n   held.append((prefix,fd,identity(m)))\n  parent=fd\n  def custody():\n   check()\n   for named,descriptor,pin in held:\n    assert identity(os.fstat(descriptor))==pin==identity(named.lstat())\n  custody();raw,before=read_leaf(parent,path.name)\n  assert identity(before)==expected[\'identity\'] and hashlib.sha256(raw).hexdigest()==expected[\'sha256\']\n  value=json.loads(raw);assert canonical(value)==raw\n  selected=value\n  for key in fields[:-1]:selected=selected[key]\n  assert isinstance(selected[fields[-1]],str) and selected[fields[-1]]!=replacement\n  selected[fields[-1]]=replacement;changed=canonical(value)\n  assert len(changed)<=1048576\n  for name in (backup,retained,intent,restoration):\n   try:os.stat(name,dir_fd=parent,follow_symlinks=False)\n   except FileNotFoundError:pass\n   else:raise RuntimeError(\'startup_substitution_destination_present\')\n  def record(name,value):\n   data=canonical(value);out=os.open(name,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW|os.O_CLOEXEC,0o600,dir_fd=parent)\n   try:\n    os.fchmod(out,0o600);offset=0\n    while offset<len(data):\n     n=os.write(out,data[offset:]);assert n>0;offset+=n\n    os.fsync(out)\n   finally:os.close(out)\n   os.fsync(parent)\n  record(intent,dict(schema=\'climax.startup-substitution-intent/1\',kind=kind,attempt=attempt,\n      target=str(path),baseline=expected,substituted_sha256=hashlib.sha256(changed).hexdigest()))\n  custody();rename_new(parent,path.name,backup);renamed=True\n  out=os.open(path.name,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW|os.O_CLOEXEC,0o600,dir_fd=parent);created=True\n  try:\n   os.fchown(out,before.st_uid,before.st_gid);os.fchmod(out,stat.S_IMODE(before.st_mode))\n   offset=0\n   while offset<len(changed):\n    n=os.write(out,changed[offset:]);assert n>0;offset+=n\n   os.fsync(out)\n  finally:os.close(out)\n  os.fsync(parent);actual,current=read_leaf(parent,path.name);assert actual==changed\n  custody()\n  yield dict(kind=kind,baseline=dict(path=str(path.parent/backup),sha256=expected[\'sha256\'],identity=identity(before)),\n             current=dict(sha256=hashlib.sha256(changed).hexdigest(),identity=identity(current)))\n  custody();actual,now=read_leaf(parent,path.name)\n  assert actual==changed and identity(now)==identity(current),\'startup_substitution_changed\'\n  original,old=read_leaf(parent,backup)\n  assert original==raw and identity(old)==identity(before),\'startup_baseline_changed\'\n  rename_new(parent,path.name,retained);created=False\n  rename_new(parent,backup,path.name);restored=True\n  original,old=read_leaf(parent,path.name)\n  assert original==raw and identity(old)==identity(before);custody()\n  retained_raw,retained_info=read_leaf(parent,retained)\n  assert retained_raw==changed and identity(retained_info)==identity(current)\n  record(restoration,dict(schema=\'climax.startup-substitution-restored/1\',kind=kind,attempt=attempt,\n       original=expected,retained=dict(path=str(path.parent/retained),identity=identity(retained_info),\n       sha256=hashlib.sha256(retained_raw).hexdigest())))\n finally:\n  # A failed body must NOT silently continue recovery or delete uncertain data.\n  # Caller treats any non-restored outcome as terminal and retains both records.\n  for _,fd,_ in reversed(held):os.close(fd)\n  if renamed and not restored:raise RuntimeError(\'startup_substitution_retained_for_inspection\')\n', 'custody': '"""Host-only draft. No top-level execution; not a campaign or launch authority.\nCaller supplies already authenticated finite controller input and original request.\nAll stop records must be durably published by the existing fixture recorder.\n"""\nimport os, stat, fcntl, hashlib, time\nfrom pathlib import Path\nfrom contextlib import contextmanager, ExitStack\n\n\ndef identity(m):\n    return (m.st_dev,m.st_ino,m.st_uid,m.st_gid,m.st_mode,m.st_nlink)\n\n\n# Exact native constant: crates/ipc/src/migration.rs::GUARD.\nNATIVE_GUARD=\'broker-migration-in-progress.json\'\n\ndef native_uid_absent(uid):\n    """Bounded kernel credential scan, not a path-prefix ownership inference.\n    Only valid inside the independently authenticated private PID namespace.\n    Any unreadable/disappearing/reused PID or changed inventory refuses.\n    """\n    deadline=time.monotonic()+2\n    def names():\n        values=sorted(n for n in os.listdir(\'/proc\') if n.isascii() and n.isdigit())\n        assert len(values)<=4096,\'startup_process_scan_bound\'\n        return values\n    def read(path,cap):\n        fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK|os.O_CLOEXEC)\n        try:\n            raw=bytearray()\n            while len(raw)<=cap:\n                assert time.monotonic()<deadline,\'startup_process_scan_timeout\'\n                chunk=os.read(fd,min(4096,cap+1-len(raw)))\n                if not chunk:break\n                raw.extend(chunk)\n            assert len(raw)<=cap,\'startup_process_scan_bound\'\n            return bytes(raw)\n        finally:os.close(fd)\n    def start(pid):\n        raw=read(\'/proc/\'+pid+\'/stat\',4096)\n        assert raw.split(b\' \',1)[0]==pid.encode()\n        fields=raw.rsplit(b\') \',1)[1].split()\n        assert len(fields)>=20\n        return int(fields[19])\n    def uids(pid):\n        rows=[line.split()[1:] for line in read(\'/proc/\'+pid+\'/status\',65536).splitlines() if line.startswith(b\'Uid:\')]\n        assert len(rows)==1 and len(rows[0])==4\n        return tuple(int(x) for x in rows[0])\n    inventory=names()\n    for pid in inventory:\n        before=start(pid);credentials=uids(pid)\n        assert start(pid)==before and uids(pid)==credentials,\'startup_process_scan_changed\'\n        assert credentials[1]!=uid,\'startup_native_owner_live\'\n    assert names()==inventory and time.monotonic()<deadline,\'startup_process_scan_changed\'\n\ndef stopped(host, install, root, uid, isolation_check):\n    isolation_check()\n    for name in install.OWNED_UNITS:host._stopped_unit(name)\n    # Original function is EUID-scoped: root caller checks ROOT helpers only.\n    assert not host.installation_processes(root),\'startup_root_helper_live\'\n    native_uid_absent(uid)\n\n\n@contextmanager\ndef stopped_startup_custody(*, install, host, custody, completion_storage,\n        system, controller_input, host_root, locator, binding, release, manifest,\n        completion_reference, request, record_stop, isolation_check, previous_stop=None):\n    """Yield authority check separately from original tuple check.\n    record_stop/previous_stop must use authenticated same-original fixture records.\n    No lifecycle EX lock; child uses genuine lifecycle admission. No launch here.\n    Precreate ALL authenticated evidence directories before entry; topology is pinned.\n    isolation_check must prove actual /5 private PID/mount/account authority each call.\n    During child life authority_check is safe; stopped_check is NOT (child is live).\n    Restore substitutions only after the caller proves child-group quiescence.\n    """\n    assert callable(isolation_check)\n    isolation_check()  # Actual authenticated /5 namespace/custody proof; no boolean token.\n    assert os.getuid()==os.geteuid()==0\n    root=Path(host_root);release=Path(release)\n    assert root==Path(\'/var/lib/climax/host\')==Path(locator[\'layout\'][\'host_root\'])\n    role=locator[\'accounts\'][\'host\'];uid=role[\'uid\'];gid=locator[\'native_group\'][\'gid\']\n    assert type(uid) is int and uid>0 and type(gid) is int and gid>0\n    tx=request[\'transaction_id\']\n    assert isinstance(tx,str) and tx and all(c.isalnum() or c in \'-_.\' for c in tx)\n    assert request[\'current\']==request[\'candidate\']==binding[\'release\']==controller_input[\'package\'][\'sha256\']\n    assert request[\'fallback\'] is None and callable(record_stop)\n    with ExitStack() as stack:\n        stack.enter_context(system.lease())\n        actual=stack.enter_context(install.installed_inputs_scope(system))\n        assert actual==(locator,binding,release,manifest), \'startup_installed_original_changed\'\n        code=stack.enter_context(install.installed_code_scope(release,binding[\'release\']))\n        assert code.check(release,binding[\'release\'])==manifest\n        result_path=Path(\'/etc/climax\')/(\'broker-migration-\'+tx+\'.completion.json\')\n        result=custody.RootRecord(result_path,\'climax.broker-storage-migration-result/1\',stack)\n        result.check();assert result.reference==completion_reference\n        value=result.value\n        plan_input=controller_input[\'plan\']\n        plan=custody.RootRecord(Path(plan_input[\'path\']),\'climax.broker-storage-migration-plan/1\',stack)\n        plan.check()\n        assert (plan_input==plan.reference or (set(plan_input)=={\'path\',\'sha256\'} and plan_input=={k:plan.reference[k] for k in (\'path\',\'sha256\')})), \'startup_plan_reference\'\n        assert plan.value[\'transaction_id\']==tx and plan.value[\'qualification\'][\'release_sha256\']==binding[\'release\']\n        assert value[\'transaction_id\']==tx and value[\'phase\']==\'M6\' and value[\'plan\']==plan.reference\n        assert value[\'result\'][\'release\']==binding[\'release\']\n        assert value[\'activation_sha256\']==value[\'result\'][\'activation_digest\']==binding[\'activation_digest\']\n        for guard in (Path(custody.ROOT_GUARD),root/\'state\'/NATIVE_GUARD):\n            assert not os.path.lexists(guard), \'startup_migration_not_complete\'\n        unit=install.file_bytes(install.UNIT_DIR/\'climax-host.service\',system,mode=0o644)\n        isolation_check()\n        with system.cohort_stop_guard(locator,[(name,True) for name in install.OWNED_UNITS],\n                current=binding,transaction=tx,cohort_sha256=install.digest(install.canonical(request)),\n                expected_unit=unit,previous=previous_stop,record_stop=record_stop) as stop_check:\n            for name in reversed(install.OWNED_UNITS):\n                if name==\'climax-connections.service\' and system.missing_unit(name):\n                    host._stopped_unit(name);continue\n                if name==\'climax-host.service\':stop_check()\n                isolation_check();system.service(\'stop\',name)\n        stopped(host,install,root,uid,isolation_check)\n        launcher_fd,launcher_check=stack.enter_context(completion_storage.launcher(system,root,uid,gid))\n        # Hold every existing ancestor. Never create or follow a writer path.\n        directories=[];fd=os.open(\'/\',os.O_RDONLY|os.O_DIRECTORY|os.O_CLOEXEC)\n        stack.callback(os.close,fd);directories.append((Path(\'/\'),fd,identity(os.fstat(fd))))\n        named=Path(\'/\')\n        for part in (root/\'state/broker\').parts[1:]:\n            fd=os.open(part,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW|os.O_CLOEXEC,dir_fd=fd)\n            stack.callback(os.close,fd);named=named/part;m=os.fstat(fd)\n            assert stat.S_ISDIR(m.st_mode) and m.st_uid in (0,uid) and not m.st_mode&0o022\n            directories.append((named,fd,identity(m)))\n        writer=root/\'state/broker/writer.lock\'\n        wfd=os.open(\'writer.lock\',os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK|os.O_CLOEXEC,dir_fd=fd)\n        stack.callback(os.close,wfd);m=os.fstat(wfd);wpin=identity(m)\n        assert m.st_mode==stat.S_IFREG|0o600 and m.st_uid==uid and m.st_gid==gid and m.st_nlink==1 and m.st_size==0\n        assert identity(writer.lstat())==wpin\n        fcntl.flock(wfd,fcntl.LOCK_EX|fcntl.LOCK_NB)\n        baseline={}\n        for relative in (\'installation.json\',\'lifecycle/activation.json\',\'lifecycle/floor.json\',\'state/broker-floor.json\'):\n            path=root/relative;raw=install.file_bytes(path,system,uid=uid,mode=0o600)\n            baseline[relative]=(identity(path.lstat()),hashlib.sha256(raw).hexdigest())\n        def authority_check():\n            isolation_check();system.installer_lease_check();launcher_check();result.check();plan.check()\n            assert code.check(release,binding[\'release\'])==manifest\n            for path,held,pin in directories:\n                assert identity(os.fstat(held))==pin==identity(path.lstat()), \'startup_directory_changed\'\n            assert identity(os.fstat(wfd))==wpin==identity(writer.lstat())\n            assert os.fstat(wfd).st_size==0\n            for guard in (Path(custody.ROOT_GUARD),root/\'state\'/NATIVE_GUARD):\n                assert not os.path.lexists(guard), \'startup_guard_appeared\'\n        def pristine_check():\n            authority_check()\n            for relative,(pin,digest) in baseline.items():\n                path=root/relative;raw=install.file_bytes(path,system,uid=uid,mode=0o600)\n                assert identity(path.lstat())==pin and hashlib.sha256(raw).hexdigest()==digest, \'startup_original_not_restored\'\n        def stopped_check():\n            authority_check();stopped(host,install,root,uid,isolation_check)\n        pristine_check();stopped_check()\n        try:\n            yield dict(launcher_fd=launcher_fd,writer_fd=wfd,uid=uid,gid=gid,\n                authority_check=authority_check,pristine_check=pristine_check,stopped_check=stopped_check,\n                baseline=baseline,completion=completion_reference)\n        finally:\n            # No repair, removal or unlock. Failure is terminal and files retained.\n            stopped_check();pristine_check()\n', 'caller': '"""HOST-ONLY integration skeleton; NOT an execution-ready campaign.\nReal authority/request/receipt factories are still required from fixture owner.\nNo launcher packet or service readiness claim. No top-level execution.\n"""\nimport os, signal, subprocess, time, selectors\nfrom pathlib import Path\n\n\ndef configuration(host, root, binding):\n    # These fields are the actual persisted inputs consumed before Durable.\n    cfg=dict(enrollment=str(root/\'config/enrollment.json\'),state=str(root/\'state\'),\n        socket=str(root/\'run/b.sock\'),supervisor_socket=str(root/\'run/s.sock\'),\n        policy_socket=str(root/\'run/p.sock\'),online=host.load(root/\'config/native.json\'),\n        supervisor_peer=None,clients=[],**host.upgrade_api().writer_fields(root,binding))\n    # supervisor_peer and clients are synthetic UNUSED prefix fields only.\n    admin=host.administrative_configuration(root)\n    if admin is not None:cfg[\'administrative\']=admin\n    return cfg\n\n\ndef no_live_owners(host, install, root):\n    # Real OS/cgroup inspection, not a boolean receipt. Only outside child life.\n    for name in install.OWNED_UNITS:host._stopped_unit(name)\n    assert not host.installation_processes(root),\'startup_owner_live\'\n\n\ndef bounded_prefix(executable,root,uid,gid,launcher_fd,request_fd,packet,check,quiescent):\n    """packet is genuine existing IPC frame bytes; no alternate serialization.\n    check validates held authority, not pristine mutable installation/activation.\n    quiescent must establish private cgroup/PGID absence after reap, not only leader.\n    """\n    assert launcher_fd>2 and request_fd>2 and launcher_fd!=request_fd\n    assert type(packet) is bytes and 0<len(packet)<=1024*1024\n    check();child=None;selection=selectors.DefaultSelector();counts={\'stdout\':0,\'stderr\':0}\n    try:\n        child=subprocess.Popen([str(executable),\'--online\'],user=uid,group=gid,extra_groups=[],\n            cwd=root,process_group=0,stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.PIPE,\n            pass_fds=(launcher_fd,request_fd),env={\'PATH\':\'/usr/bin:/bin\',\'LANG\':\'C\',\'LC_ALL\':\'C\',\n             \'CLIMAX_HOST_CUSTODY_FD\':str(launcher_fd),\'CLIMAX_CONTROLLER_STARTUP_OBSERVATION_FD\':str(request_fd)})\n        # Nonblocking duplex avoids write-before-drain deadlock. Never retain raw stderr.\n        for stream in (child.stdin,child.stdout,child.stderr):os.set_blocking(stream.fileno(),False)\n        selection.register(child.stdin,selectors.EVENT_WRITE,\'stdin\')\n        selection.register(child.stdout,selectors.EVENT_READ,\'stdout\');selection.register(child.stderr,selectors.EVENT_READ,\'stderr\')\n        sent=0;deadline=time.monotonic()+30\n        while selection.get_map() or child.poll() is None:\n            assert time.monotonic()<deadline,\'startup_timeout\'\n            for key,_ in selection.select(.05):\n                if key.data==\'stdin\':\n                    sent+=os.write(key.fd,packet[sent:])\n                    if sent==len(packet):selection.unregister(key.fileobj);key.fileobj.close()\n                else:\n                    data=os.read(key.fd,4096)\n                    if not data:selection.unregister(key.fileobj);key.fileobj.close()\n                    else:\n                        counts[key.data]+=len(data)\n                        assert sum(counts.values())<=16384,\'startup_output_bound\'\n        status=child.wait(timeout=1);check()\n    finally:\n        selection.close()\n        if child is not None:\n            # Own process group, never a user-supplied PID. Kill survivors even if leader exited.\n            try:os.killpg(child.pid,signal.SIGKILL)\n            except ProcessLookupError:pass\n            child.wait(timeout=5)\n            for stream in (child.stdin,child.stdout,child.stderr):\n                if stream is not None and not stream.closed:stream.close()\n            quiescent(child.pid)  # MUST fail if any descendant/group remains; no restore on failure.\n    return {\'exit_code\':status,\'output_bytes\':counts,\'receipt_verified\':False}\n\n\ndef caller_stages():\n    return (\n      \'Authenticate installed_inputs/code and immutable M6 completion/plan before substitution.\',\n      \'Build persisted config above; hash exact existing IPC decoded canonical config for request.\',\n      \'Hold system.lease and actual cohort stop guard; prove fixed units/cgroups and installation_processes empty.\',\n      \'Hold completion_storage.launcher existing native0600 singlelink zero-byte EX OFD; no creation/unlock.\',\n      \'Acquire selected broker writer existing-only EX with named/held identities; NEVER lifecycle EX.\',\n      \'Recheck stopped OS owners; retain immutable authority baseline without enforcing mutated tuple equality.\',\n      \'For clean or exactly declared two-kind mutation: publish authenticated bounded root0444 request; open NOFOLLOW.\',\n      \'Invoke bounded_prefix; authenticate fixed startup.json attempt/request/source/stage/outcome; nonzero alone is not proof.\',\n      \'Reap all private child descendants then fresh OS owner checks BEFORE substitution restoration.\',\n      \'Restore exact retained original via reviewed substitution context; retain substituted file and durable restoration receipt.\',\n      \'Recheck exact original baseline and all held identities, then close-only release leases.\',\n    )\n', 'orchestration': '"""HOST-ONLY wiring draft, no top-level execution or authority fabrication.\nInsert as controller-startup child AFTER recovered M6/history/lost-ack checks.\nRequired adapters below must be source-bound fixture functions, not env inputs.\nPending: frozen custody revision, pre-S0 descriptor field, prepared_dirs adapter,\nactual owned-cgroup drain, request module source staging and native receipt build.\n"""\nimport io, os\nfrom pathlib import Path\nfrom contextlib import ExitStack\n\n\ndef startup_cases_after_m6(*,root,controller_input,original,install,host,custody,\n        completion_storage,requests,substitution,caller,custody_helper,\n        s0_record,descriptor_module,isolation_check,prepared_dirs,quiescent,record_stop,\n        previous_stop,record_case):\n    # Full source-authenticated descriptor validator is required before use.\n    original_input,_=s0_record(root/\'s0-input.json\')\n    assert original_input[\'observation\']==controller_input[\'observation\']\n    descriptor_module.validate_observation(controller_input[\'observation\'],\n        {\'head\':controller_input[\'source\'],\'tree\':controller_input[\'tree\']})\n    cases=controller_input[\'observation\'].get(\'startup_negatives\',[])\n    if not cases:return {\'cases\':0,\'scope\':\'not_requested\'}\n    requests.validate_cases(cases,[p[\'attempt\'] for p in controller_input[\'observation\'][\'cuts\']])\n    assert controller_input[\'schema\']==\'climax.broker-controller-fixture/5\'\n    system=install.System();host_root=Path(\'/var/lib/climax/host\')\n    # Actual existing context performs full private isolation and immutable S0\n    # bindings before any stop action. No read-only receipt substitutes for it.\n    with ExitStack() as stack:\n        # These genuine installed scopes are read before any tuple substitution.\n        locator,binding,release,manifest=stack.enter_context(install.installed_inputs_scope(system))\n        code=stack.enter_context(install.installed_code_scope(release,binding[\'release\']))\n        assert code.check(release,binding[\'release\'])==manifest\n        assert host_root==Path(locator[\'layout\'][\'host_root\'])\n        uid=locator[\'accounts\'][\'host\'][\'uid\'];gid=locator[\'native_group\'][\'gid\']\n        assert binding[\'release\']==controller_input[\'package\'][\'sha256\']\n        tx=original[\'request\'][\'transaction_id\']\n        completion=stack.enter_context(completion_record(custody,stack,tx,controller_input))\n        # Precreate directories before recording identities. Adapter must use\n        # authenticated fixture/host ancestry and EXCL dirs, then hold all FDs.\n        # Return request_dir and evidence[attempt], each {fd,path,identity,check}.\n        isolation_check()\n        directories=stack.enter_context(prepared_dirs(cases,uid,gid))\n        cfg=caller.configuration(host,host_root,binding)\n        frame=io.BytesIO();host.frame_write(frame,cfg);packet=frame.getvalue()\n        assets={row[\'path\']:row for row in manifest[\'files\']}\n        reader=assets[\'bin/climax-broker-service\'][\'sha256\']\n        manifest_ref={\'path\':str(release/\'manifest.json\'),\'sha256\':binding[\'release\']}\n        source={\'head\':controller_input[\'source\'],\'tree\':controller_input[\'tree\']}\n        # Custody helper owns installer serialization, supported stop, existing\n        # launcher EX and selected writer EX. It must NOT take lifecycle EX.\n        with custody_helper.stopped_startup_custody(install=install,host=host,custody=custody,\n                completion_storage=completion_storage,system=system,controller_input=controller_input,\n                host_root=host_root,locator=locator,binding=binding,release=release,manifest=manifest,\n                completion_reference=completion.reference,request=original[\'request\'],record_stop=record_stop,\n                previous_stop=previous_stop,isolation_check=isolation_check) as held:\n            def authority():\n                held[\'authority_check\']();completion.check()\n                for item in [directories[\'request_dir\'],*directories[\'evidence\'].values()]:item[\'check\']()\n            def stopped():authority();held[\'stopped_check\']()\n            held[\'pristine_check\']();stopped()\n            for case in cases:\n                attempt=case[\'attempt\'];target=Path(substitution.TARGETS[case[\'kind\']][0])\n                relative=str(target.relative_to(host_root));pin,sha=held[\'baseline\'][relative]\n                # Custody helper tuple includes links; request identity is exact5.\n                expected={\'identity\':dict(zip((\'dev\',\'ino\',\'uid\',\'gid\',\'mode\'),pin[:5])),\'sha256\':sha}\n                evidence=directories[\'evidence\'][attempt];request_dir=directories[\'request_dir\']\n                with substitution.substitution(case[\'kind\'],attempt,expected,case[\'replacement\'],stopped) as mutation:\n                    raw=install.file_bytes(target,system,uid=uid,mode=0o600)\n                    current=__import__(\'json\').loads(raw)\n                    value=requests.document(case=case,source=source,reader=reader,manifest=manifest_ref,\n                        config=cfg,completion={\'value\':completion.value,\'reference\':{\'path\':str(Path(\'/etc/climax\')/(\'broker-migration-\'+tx+\'.completion.json\')),\'sha256\':completion.reference[\'sha256\']}},\n                        plan={k:controller_input[\'plan\'][k] for k in (\'path\',\'sha256\')},state_pin=requests.identity((host_root/\'state\').lstat()),\n                        evidence_pin=evidence[\'identity\'],mutation=mutation,current_value=current)\n                    with requests.publish_request(request_dir[\'fd\'],request_dir[\'path\'],request_dir[\'identity\'],value,authority) as (fd,request_sha):\n                        result=caller.bounded_prefix(release/\'bin/climax-broker-service\',host_root,uid,gid,\n                            held[\'launcher_fd\'],fd,packet,authority,quiescent)\n                        stopped()  # Actual no-live-owner proof BEFORE restoring any target.\n                        proof=requests.verified_receipt(evidence[\'fd\'],evidence[\'path\'],evidence[\'identity\'],uid,gid,\n                            value,request_sha,result,authority)\n                held[\'pristine_check\']();stopped()\n                restored=target.parent/(\'.startup-\'+attempt+\'.restored.json\')\n                pin=requests.stamp(restored.lstat())\n                restored_raw=install.file_bytes(restored,system,uid=0,mode=0o600)\n                assert 0<len(restored_raw)<=16384  # Post-read bound; underlying reader uses its existing default.\n                assert requests.stamp(restored.lstat())==pin\n                restored_value=__import__(\'json\').loads(restored_raw)\n                assert requests.canonical(restored_value)==restored_raw\n                assert restored_value[\'schema\']==\'climax.startup-substitution-restored/1\'\n                assert restored_value[\'kind\']==case[\'kind\'] and restored_value[\'attempt\']==attempt\n                assert restored_value[\'original\']==expected\n                assert restored_value[\'retained\'][\'sha256\']==mutation[\'current\'][\'sha256\']\n                assert restored_value[\'retained\'][\'identity\']==mutation[\'current\'][\'identity\']\n                proof[\'restoration\']={\'path\':str(restored),\'sha256\':requests.sha(restored_raw)}\n                record_case(case,result,proof)  # Only after exact restoration and stopped proof.\n\n    return {\'cases\':len(cases),\'scope\':requests.SCOPE,\'full_launcher_packet\':False}\n\n\nfrom contextlib import contextmanager\n@contextmanager\ndef completion_record(custody,stack,tx,controller_input):\n    path=Path(\'/etc/climax\')/(\'broker-migration-\'+tx+\'.completion.json\')\n    record=custody.RootRecord(path,\'climax.broker-storage-migration-result/1\',stack)\n    record.check()\n    assert record.value[\'transaction_id\']==tx and record.value[\'phase\']==\'M6\'\n    plan_ref=controller_input[\'plan\']\n    plan=custody.RootRecord(Path(plan_ref[\'path\']),\'climax.broker-storage-migration-plan/1\',stack)\n    plan.check();assert plan_ref==plan.reference or plan_ref=={k:plan.reference[k] for k in (\'path\',\'sha256\')}\n    assert record.value[\'plan\']==plan.reference\n    assert record.value[\'result\'][\'release\']==controller_input[\'package\'][\'sha256\']\n    yield record\n    record.check();plan.check()\n'}

def controller_startup_isolation_check():
    descriptor = s0[0] if s0 is not None else controller_input
    assert type(descriptor) is dict
    modules, _, _ = controller_observation_modules(descriptor)
    dispatcher = modules['qualification_controller_dispatch']
    budget = descriptor['observation_budget']
    original_input, original_ref = s0_record(root/'s0-input.json')
    assert original_input['observation_budget'] == budget
    assert original_input['source'] == descriptor['source'] and original_input['tree'] == descriptor['tree']
    request = {'subject':descriptor['test_source'], 'limits':{
        'minimum_free_bytes':budget['minimum_free_bytes'],
        'maximum_growth_bytes':budget['maximum_owned_bytes']}}
    # The authenticated runtime bind selects the immutable record for this epoch.
    isolation_binding, isolation_ref = s0_record(root.parent/'run'/'observation-isolation.json')
    assert set(isolation_binding) == {'schema','request_sha256','prepared_sha256','isolation','execution_authority'}
    assert isolation_binding['schema'] == 'climax.controller-observation-isolation/1'
    assert isolation_binding['request_sha256'] == budget['request_sha256']
    assert isolation_binding['prepared_sha256'] == budget['prepared_sha256']
    assert isolation_binding['execution_authority'] == original_input['execution_authority']
    isolation_path = Path(isolation_binding['isolation']['path'])
    assert isolation_path.parent == root and isolation_path.name.startswith('isolation-') and isolation_path.suffix == '.json'
    isolation, observed_ref = s0_record(isolation_path)
    assert observed_ref == isolation_binding['isolation']
    assert isolation['execution_authority'] == isolation_binding['execution_authority']
    assert isolation['schema'] == 'climax.root-controller-isolation/2'
    assert isolation_path.name == 'isolation-' + isolation['epoch'] + '.json'
    def phase_check():
        assert s0_record(root/'s0-input.json')[1] == original_ref
        assert s0_record(root.parent/'run'/'observation-isolation.json')[1] == isolation_ref
        assert s0_record(isolation_path)[1] == observed_ref
    def mount_check():
        phase_check()
        dispatcher._controller_isolation(isolation,root.parent,dispatcher._controller_device_programs())
        assert dispatcher._controller_observation_budget(request,descriptor,root.parent,isolation) == budget
    mount_check()
    return mount_check

def controller_startup_modules():
    import types
    result={}
    for name,source in CONTROLLER_STARTUP_SOURCES.items():
        module=types.ModuleType('climax_fixture_startup_'+name)
        exec(compile(source,'<authenticated-fixture-startup:'+name+'>','exec'),module.__dict__)
        result[name]=module
    return result

@contextmanager
def controller_startup_directories(cases,uid,gid):
    modules,_,_=controller_observation_modules(controller_input)
    realizer=modules['controller_observation_realizer']
    host_root=Path('/var/lib/climax/host')
    with ExitStack() as stack:
        def chain(path,boundary):
            return stack.enter_context(realizer.directory_chain(path,Path(boundary['path']),uid,boundary['identity']))
        rootfd,_,rootcheck=chain(root,controller_input['observation_boundary'])
        # This root-owned directory is pre-existing, already bound by /5 fixture.
        request_dir=Path(controller_input['observation_boundary']['path'])/'observation-requests'
        assert request_dir==root.parent/'observation-requests'
        rfd,rpin,rcheck=chain(request_dir,controller_input['observation_boundary'])
        assert rpin['uid']==rpin['gid']==0 and stat.S_IMODE(rpin['mode'])==0o700
        hfd,_,hcheck=chain(host_root,controller_input['observation_state_boundary'])
        realizer.create_directory(hfd,'controller-startup-observation',uid,gid)
        evidence_root=host_root/'controller-startup-observation'
        efd,_,echeck=chain(evidence_root,controller_input['observation_state_boundary'])
        for case in cases:realizer.create_directory(efd,case['attempt'],uid,gid)
        evidence={}
        for case in cases:
            path=evidence_root/case['attempt'];fd,pin,check=chain(path,controller_input['observation_state_boundary'])
            evidence[case['attempt']]={'fd':fd,'path':path,'identity':pin,'check':check}
        rootcheck();rcheck();hcheck();echeck()
        yield {'request_dir':{'fd':rfd,'path':request_dir,'identity':rpin,'check':rcheck},'evidence':evidence}
        rootcheck();rcheck();hcheck();echeck()

def controller_startup_group_gone(pid):
    # Same actual kernel group-existence check used by bounded_controller_process.
    try:os.killpg(pid,0)
    except ProcessLookupError:return
    raise RuntimeError('controller_child_group_not_quiescent')

def controller_startup():
    assert observation_isolated and point==''
    modules,_,_=controller_observation_modules(controller_input)
    helpers=controller_startup_modules()
    import host,completion_storage
    original=controller_original()
    isolation=controller_startup_isolation_check()
    isolation()
    previous=None
    # Prior records only same original; never substitute a caller-supplied stop token.
    realizer=modules['controller_observation_realizer']
    boundary=controller_input['observation_boundary']
    with realizer.directory_chain(root,Path(boundary['path']),0,boundary['identity']) as (fd,_,check):
        for phase in ('dispatched','stopped'):
            name='controller-startup-stop-'+phase+'.json'
            if os.path.lexists(root/name):
                value,_=realizer.read_record(fd,name,0,0o600,1048576)
                assert set(value)=={'input','request','stop'} and value['input']==controller_input and value['request']==original['request']
                assert value['stop']['phase']==('stop_dispatched' if phase=='dispatched' else 'stopped')
                previous=value['stop']
        check()
    def record_stop(value):
        label='dispatched' if value['phase']=='stop_dispatched' else 'stopped'
        assert value['phase'] in ('stop_dispatched','stopped')
        controller_json(root/('controller-startup-stop-'+label+'.json'),dict(input=controller_input,request=original['request'],stop=value))
    def record_case(case,result,proof):
        controller_json(root/('controller-startup-case-'+case['attempt']+'.json'),dict(input=controller_input,case=case,result=result,proof=proof))
    result=helpers['orchestration'].startup_cases_after_m6(root=root,controller_input=controller_input,original=original,
        install=install,host=host,custody=custody,completion_storage=completion_storage,
        requests=helpers['requests'],substitution=helpers['substitution'],caller=helpers['caller'],custody_helper=helpers['custody'],
        s0_record=s0_record,descriptor_module=modules['controller_observation_descriptor'],
        isolation_check=isolation,prepared_dirs=controller_startup_directories,quiescent=controller_startup_group_gone,
        record_stop=record_stop,previous_stop=previous,record_case=record_case)
    controller_json(root/'controller-startup-result.json',dict(input=controller_input,result=result))


def controller_run():
    """One original, one requested cut, read-only status before every resume."""
    controller_sequence=observation_isolated and point=='controller-observation-sequence'
    sequence=observation_isolated and point in ('native-observation-sequence','controller-observation-sequence')
    assert point=='' or point in CONTROLLER_POINTS or sequence
    assert mode in ('exit','SIGKILL','EIO','ENOSPC','EDQUOT')
    if sequence:assert mode=='EIO'
    lock=os.open(root/'controller-runner.lock',os.O_RDWR|os.O_CREAT|os.O_NOFOLLOW,0o600)
    try:
        fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
        binding=dict(input=controller_input,point=point,mode=mode)
        path=root/'controller-run.json'
        if path.exists():assert json.loads(path.read_bytes())==binding
        else:controller_json(path,binding)
        original=controller_original();assert original['input']==controller_input
        last_child={}
        def child(which,cut='',controller_attempt=''):
            n=len([p for p in root.glob('controller-attempt-*.json') if not p.name.endswith('.result.json')])
            stem=root/('controller-attempt-'+str(n).zfill(4))
            controller_json(stem.with_suffix('.json'),dict(action=which,point=cut,
                transaction_id=original['request']['transaction_id'],input=controller_input))
            env={'PATH':'/usr/bin:/bin','LANG':'C','LC_ALL':'C','CLIMAX_ROOT_SEAL_POINT':cut,
                 'CLIMAX_ROOT_FAILURE_MODE':mode}
            if controller_attempt:
                assert controller_sequence and which=='controller-step'
                env['CLIMAX_ROOT_CONTROLLER_ATTEMPT']=controller_attempt
            if guest_mode:
                env['CLIMAX_ROOT_BOUNDARY']=GUEST_BOUNDARY
                env['CLIMAX_ROOT_GUEST_EVIDENCE_SHA256']=os.environ['CLIMAX_ROOT_GUEST_EVIDENCE_SHA256']
            elif current_isolated:env['CLIMAX_ROOT_BOUNDARY']='private-systemd-current/1'
            elif observation_isolated:env['CLIMAX_ROOT_BOUNDARY']='private-systemd-observation/1'
            def quiescence(pid):
                if controller_attempt:
                    controller_json(root/('controller-sequence-quiescence.'+controller_attempt+'.json'),dict(attempt=controller_attempt,process_group=pid))
                elif observation_isolated and cut.startswith('native-observation.'):
                    attempt=cut.removeprefix('native-observation.')
                    controller_json(root/('controller-native-quiescence.'+attempt+'.json'),dict(attempt=attempt,process_group=pid))
            with stem.with_suffix('.stdout').open('xb') as out,stem.with_suffix('.stderr').open('xb') as error:
                os.chmod(out.name,0o600);os.chmod(error.name,0o600)
                code,reason=bounded_controller_process(
                    [sys.executable,'-I','-B',str(Path(__file__).resolve()),str(root),which],
                    env,lock,out,error,quiescence=quiescence if controller_attempt or (observation_isolated and cut.startswith('native-observation.')) else None)
                out.flush();error.flush();os.fsync(out.fileno());os.fsync(error.fileno())
            result=dict(exit_code=code)
            if reason is not None:result['stop_reason']=reason
            controller_json(stem.with_suffix('.result.json'),result)
            last_child.clear();last_child.update(stem=stem,result=result)
            return code
        # A fresh process queries actual selected persistence before any retry.
        assert child('controller-status')==0
        if controller_sequence:
            cases=controller_sequence_cases()
            # New finite campaign only. Never adopt an uncertain old attempt.
            for case in cases:
                for kind in ('ready','hit','status','quiescence'):
                    assert not os.path.lexists(root/('controller-sequence-'+kind+'.'+case['attempt']+'.json')),'controller_sequence_consumed'
            assert not os.path.lexists(root/'controller-sequence-candidate-baseline.json')
            previous=None
            def status_value():
                assert last_child['result']=={'exit_code':0}
                path=last_child['stem'].with_suffix('.stdout')
                fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK|os.O_CLOEXEC)
                try:
                    m=os.fstat(fd);assert stat.S_ISREG(m.st_mode) and m.st_uid==0 and m.st_nlink==1 and stat.S_IMODE(m.st_mode)==0o600 and 0<m.st_size<=65536
                    raw=os.pread(fd,65537,0)
                    stamp=lambda n:(n.st_dev,n.st_ino,n.st_uid,n.st_gid,n.st_mode,n.st_nlink,n.st_size,n.st_mtime_ns,n.st_ctime_ns)
                    assert len(raw)==m.st_size and stamp(os.fstat(fd))==stamp(m)==stamp(path.lstat())
                    value=json.loads(raw);assert raw==custody.canonical(value)+b'\n'
                finally:os.close(fd)
                assert value['transaction_id']==original['request']['transaction_id']
                return value,hashlib.sha256(raw).hexdigest()
            baseline,_=status_value()
            for index,case in enumerate(cases):
                attempt=case['attempt']
                ready=dict(case=case,index=index,input_sha256=controller_sequence_sha(controller_input),
                    transaction_id=original['request']['transaction_id'],
                    predecessor_status_sha256=None if previous is None else controller_sequence_sha(previous),
                    before=baseline)
                controller_json(root/('controller-sequence-ready.'+attempt+'.json'),ready)
                assert child('controller-step',case['point'],attempt)==87,'controller_sequence_cut_missing'
                assert last_child['result']=={'exit_code':87},'controller_sequence_bounded_failure'
                group=controller_sequence_group_gone(attempt)
                hit=controller_sequence_record('controller-sequence-hit.'+attempt+'.json')
                assert hit['case']==case and hit['index']==index and hit['ready_sha256']==controller_sequence_sha(ready)
                assert hit['input_sha256']==ready['input_sha256']
                assert child('controller-status')==0
                selected,status_sha=status_value()
                assert selected['installer_revision']>=baseline['installer_revision'] and selected['guard_present'] is True
                guard_status=selected['guard_status']
                assert guard_status['present'] is True,'controller_sequence_guard_required'
                assert {k:guard_status['plan'][k] for k in ('path','sha256')}=={k:controller_input['plan'][k] for k in ('path','sha256')},'controller_sequence_guard_plan'
                if index:
                    assert guard_status['guard']==baseline['guard_status']['guard'],'controller_sequence_guard_replaced'
                    assert guard_status['installer_lease']==baseline['guard_status']['installer_lease'],'controller_sequence_installer_replaced'
                previous=dict(case=case,index=index,input_sha256=ready['input_sha256'],
                    hit_sha256=controller_sequence_sha(hit),ready_sha256=controller_sequence_sha(ready),
                    quiescence=group,status_sha256=status_sha,selected=selected)
                controller_json(root/('controller-sequence-status.'+attempt+'.json'),previous)
                baseline=selected
        if sequence:
            for planned in controller_input['observation']['cuts']:
                attempt=planned['attempt'];fault=root/('controller-native-fault.'+attempt+'.json')
                assert not fault.exists(),'observation_attempt_already_consumed'
                assert child('controller-step','native-observation.'+attempt)==87,'requested native cut not observed'
                assert fault.exists(),'native cut receipt absent'
                controller_observation_quiescent(attempt)
                assert child('controller-status')==0
        else:
            fault_file=root/'controller-fault.json'
            attempted=any(json.loads(p.read_bytes()).get('point')==point and
                          json.loads(p.read_bytes()).get('action')=='controller-step'
                          for p in root.glob('controller-attempt-*.json') if not p.name.endswith('.result.json'))
            if point and not attempted:
                expected=-signal.SIGKILL if mode=='SIGKILL' else 87 if mode in ('EIO','ENOSPC','EDQUOT') else 86
                assert child('controller-step',point)==expected,'requested full-controller cut not observed'
                assert fault_file.exists() and json.loads(fault_file.read_bytes())['point']==point
                assert child('controller-status')==0
            elif point:
                assert fault_file.exists(),'uncertain prior cut retained; inspect original before another fixture'
        assert child('controller-step')==0
        assert child('controller-status')==0
        assert child('controller-history')==0
        # Lost final acknowledgement: same original, genuine completed() path.
        before=(root/'controller-result.json').read_bytes()
        assert child('controller-step')==0
        assert child('controller-history')==0
        assert (root/'controller-result.json').read_bytes()==before
        if observation_isolated and point=='preflight.publish.rename.before':
            declared=controller_continuity_record('controller-preflight-producer.json')
            recovered=controller_continuity_record('controller-preflight-continuity.json')
            assert declared==recovered
            assert declared['input_sha256']==hashlib.sha256(custody.canonical(controller_input)).hexdigest()
            assert declared['point']==point and declared['transaction_id']==original['request']['transaction_id']
        if observation_isolated and controller_input['observation'].get('startup_negatives'):
            assert child('controller-startup')==0,'startup_negative_proofs_required'
        print('ROOT_NATIVE_CONTROLLER actual_M0_M6=true durable_installer=true full_retained_history=true same_original_recovery=true second_writer_excluded=true forward_only=true packaged_acceptance=false',flush=True)
    finally:os.close(lock)



# S0 is a separate genuine installation. These selectors consume reviewed root
# inputs and retain originals; none enters the synthetic pending-import fixture.
def s0_publish(name,value,*,mode=0o444,uid=0,gid=0):
    path=root/name
    install.atomic_new_file(path,custody.canonical(value),mode,install.System(),uid,gid,
                            token='s0-'+s0[1]['sha256'][:32])
    return {'path':str(path),'sha256':hashlib.sha256(custody.canonical(value)).hexdigest()}


def s0_current_host_approval(saved, now_ms):
    # The installer owns challenge rotation. A pending current review can select
    # an existing approval record; archived or expired reviews cannot.
    if saved['phase'] != 'host_review':
        return None
    waiting = saved.get('waiting')
    request = saved['requests'].get('host-review')
    if (not waiting or waiting.get('kind') != 'approval' or waiting.get('step') != 'host'
            or request is None or request['expires_ms'] <= now_ms):
        return None
    published = saved.get('host_review')
    if published is None:
        return None
    details = published['review']
    token = waiting['review']['approval_token']
    # After recording a new request, the installer may still have the
    # previous presentation until the new native review is published.
    if (details['review_attempt'] != request['attempt']
            or details['challenge_expires_ms'] != request['expires_ms']
            or published['review_sha256'] != token):
        return None
    return token


def s0_read_approvals(directory, original, read_record, current_host=None):
    result = {}
    for path in sorted(directory.glob('s0-approval-*.json')):
        value, _ = read_record(path)
        assert set(value) == {'schema','input','approvals'} and value['schema'] == 'climax.broker-controller-s0-approval/1'
        assert value['input'] == original and type(value['approvals']) is dict
        for key, token in value['approvals'].items():
            assert type(token) is str and re.fullmatch('[0-9a-f]{64}', token)
            if key == 'host' and token != current_host:
                continue
            assert key not in result or result[key] == token, 's0_original_approval_changed'
            result[key] = token
    return result


def s0_approvals(current_host=None):
    return s0_read_approvals(root, s0[1], s0_record, current_host)


def s0_selected(system):
    import setup
    from installer_state_adapter import SelectedState
    with setup.setup_state_observation(system) as state:
        assert type(state) is SelectedState,'s0_selected_installer_required'
        original,_=s0_record(root/'s0-setup-plan.json')
        assert original['input']==s0[1] and state['setup']['intent']==original['planned']['plan'],'s0_setup_original_changed'
        return state['setup'],{'revision':state.engine_revision,
            'selector_sha256':hashlib.sha256(state.selector_raw).hexdigest(),
            'setup_intent_sha256':state['setup']['intent_sha256'],
            'cohort_transaction':state.get('cohort_switch',{}).get('transaction')}


def s0_setup():
    import time
    import setup
    system=install.System();value=s0[0];approvals=s0_approvals()
    assert value['choices']['purpose']=='qualification' and value['choices']['local_execution'] is True
    with system.lease():
        if (root/'s0-setup-plan.json').exists():
            original,_=s0_record(root/'s0-setup-plan.json');assert original['input']==s0[1]
            planned=original['planned']
        else:
            assert 'CLIMAX_ROOT_S0_RECOVERY_SHA256' not in os.environ,'s0_recovery_plan_required'
            # Never adopt/reset an existing installation, including a partial
            # account or selector publication that belongs to another original.
            for name in ('installation.json','account-transaction.json','account-transaction.json.pending',
                         'install-transaction.json','install-transaction.json.pending'):
                path=install.CONFIG/name;assert not (path.exists() or path.is_symlink()),'s0_fresh_installation_required'
            planned=setup.make_plan(s0[2]['legacy'][0],value['choices'],system,
                startup_wait_seconds=value['startup_wait_seconds'],
                initial_ready_wait_seconds=value['initial_ready_wait_seconds'])
            assert planned['plan']['release_sha256']==value['legacy']['package']['sha256']
            s0_publish('s0-setup-plan.json',dict(input=s0[1],planned=planned))
        if approvals.get('installation')!=planned['review']['approval_token']:
            print(custody.canonical({'waiting':'installation','review':planned['review']}).decode());return
        # The recovery path can only open the existing guided installer journal.
        # It never enters the resource creation path or creates a new setup intent.
        recovering='CLIMAX_ROOT_S0_RECOVERY_SHA256' in os.environ
        if recovering:
            state=setup.load_state(system)
            assert state['setup']['intent']==planned['plan'],'s0_recovery_setup_changed'
            assert state['setup']['approvals']['installation']==approvals['installation'],'s0_recovery_installation_approval'
            assert 'resources' in state['setup']['completed'],'s0_recovery_resources_required'
        else:
            state=setup.resources(planned['plan'],approvals['installation'],system)
        saved=state['setup']
        approvals=s0_approvals(s0_current_host_approval(saved,int(time.time()*1000)))
        if recovering and saved['phase'] in ('material_catalog','material_prepare'):
            import material_volume as volume
            material=state['material_volume']
            assert material['phase']=='writable' and material['pending'] is None,'s0_recovery_material_state'
            volume.provision(state,lambda:setup.checkpoint(state,system),
                             quiescent=lambda:setup.fresh_quiescent(state,system))
        result=setup.run_setup(system,interactive=False,approvals=approvals,output_fn=lambda _:None)
        print(custody.canonical(result).decode())


def s0_capacity():
    import completion_storage
    system=install.System();saved,_=s0_selected(system)
    assert saved['phase']=='management_start' and 'native_genesis' in saved['completed'],'s0_genesis_required'
    value,ref=s0_record(root/'s0-capacity-plan.json');completion_storage.validate(value)
    assert s0_approvals().get('completion_capacity')==ref['sha256'],'s0_capacity_approval_required'
    # Source/measurement qualification is supplied and reviewed, not estimated
    # or manufactured by this fixture. The existing provisioner verifies every
    # physical identity, native report, original, mount and allocation.
    assert value['policy']['qualification']['release_sha256']==s0[0]['legacy']['package']['sha256']
    package=s0[2]['legacy'][0]
    assert value['policy']['qualification']['source_sha256']==hashlib.sha256((package/'provenance/source.json').read_bytes()).hexdigest()
    for path in [value['usage']['path'],*value['usage']['floors'].values(),value['scratch']['path'],
                 value['policy']['ledger']['path'],value['policy']['gate']['path'],
                 *[row['directory'] for row in value['policy']['stores']],
                 *[row['data'] for row in value['policy']['stores']],
                 *[row['directory'] for row in value['installer_capacity']['filesystems']]]:
        s0_private_path(path)
    s0_publish('s0-capacity-original.json',{'input':s0[1],'plan':ref})
    # Query first, including a retained guard. Resume uses this exact transaction.
    completion_storage.main(['status'])
    completion_storage.main(['resume','--plan-file',ref['path'],'--approve',ref['sha256']])


def s0_private_path(raw):
    path=Path(raw)
    assert path.is_absolute() and path.resolve()==path
    assert any(path.is_relative_to(base) for base in (root.parent,Path('/etc/climax'),Path('/var/lib/climax'),
        Path('/opt/climax'),Path('/run'),Path('/usr/local/bin'),Path('/usr/libexec/climax'))),'s0_private_path_required'
    return path


def s0_measurements():
    # Reuse the existing consumer, not another operation runner or workload.
    import importlib.util
    path=Path(s0[0]['source_repository'])/'tools/climax/storage_measurements.py'
    captured=source_rows(source_json((s0[2]['legacy'][0]/'provenance/development-checkout.json').read_bytes())['files'],mode=True)
    assert hashlib.sha256(path.read_bytes()).hexdigest()==captured['tools/climax/storage_measurements.py']['sha256']
    spec=importlib.util.spec_from_file_location('s0_storage_measurements',path)
    module=importlib.util.module_from_spec(spec);spec.loader.exec_module(module)
    return module,path


def s0_native_input(system):
    value,ref=s0_record(root/'s0-native.json')
    assert set(value)=={'schema','input','cli','interpreter','evidence','profile','poll_seconds','owner_timeout'}
    assert value['schema']=='climax.broker-controller-s0-native/1' and value['input']==s0[1]
    assert value['profile']=='default' and 0.1<=value['poll_seconds']<=30 and 10<=value['owner_timeout']<=600
    locator,binding,release,manifest=install.installed_inputs(system)
    assert binding['release']==s0[0]['legacy']['package']['sha256']
    assert locator['accounts']['host']==locator['accounts']['operator'],'s0_original_operator_required'
    role=locator['accounts']['operator'];assert Path(s0[0]['source_repository']).stat().st_uid==role['uid']
    for key in ('cli','interpreter'):
        selected=value[key];path=s0_private_path(selected['path']);info=path.lstat()
        assert set(selected)=={'path','sha256'} and stat.S_ISREG(info.st_mode) and not info.st_mode&0o022
        assert hashlib.sha256(path.read_bytes()).hexdigest()==selected['sha256']
    assert value['cli']['path']=='/usr/local/bin/climax'
    assert Path(value['interpreter']['path']).is_relative_to(Path('/var/lib/climax/materials/store'))
    if guest_mode:
        # The private fixture remains root-only. The real operator's bounded
        # evidence lives in its existing, request-bound development workspace.
        workspace=Path(s0[0]['workspace']);evidence=Path(value['evidence'])
        assert workspace.is_absolute() and workspace.resolve(strict=True)==workspace
        assert evidence.is_absolute() and evidence.resolve(strict=True)==evidence
        assert evidence.is_relative_to(workspace/'evidence') and evidence!=workspace/'evidence'
        for ancestor in (evidence,*evidence.parents):
            info=ancestor.lstat()
            assert stat.S_ISDIR(info.st_mode) and not stat.S_ISLNK(info.st_mode)
            assert info.st_uid==role['uid'] and not info.st_mode&0o022
            if ancestor==workspace:break
        else:raise AssertionError('s0_workspace_evidence_escape')
    else:
        evidence=s0_private_path(value['evidence']);info=evidence.lstat()
        assert evidence.is_relative_to(root.parent) and evidence.resolve(strict=True)==evidence
    info=evidence.lstat()
    assert stat.S_ISDIR(info.st_mode) and info.st_uid==role['uid'] and stat.S_IMODE(info.st_mode)==0o700
    if guest_mode:
        # Ask the kernel under the exact credentials used by the consumer;
        # ancestor modes or ACLs can otherwise prevent traversal.
        access=subprocess.run(['/usr/bin/test','-x',str(evidence)], user=role['uid'],
            group=locator['native_group']['gid'], extra_groups=[], stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=10,
            env={'PATH':'/usr/bin:/bin','LANG':'C'})
        assert access.returncode==0,'s0_operator_evidence_not_traversable'
    return value,ref,locator,binding,release,manifest,role


def s0_native():
    system=install.System();saved,_=s0_selected(system)
    assert saved['phase']=='complete' and saved['completed']['local_access']['authorized'] is True,'s0_setup_completion_required'
    value,ref,locator,binding,release,manifest,role=s0_native_input(system)
    module,script=s0_measurements();plan=module.campaign_plan(s0[0]['campaign'])
    plan_path=root.parent/('s0-campaign-'+s0[1]['sha256'][:32]+'.json')
    install.atomic_new_file(plan_path,custody.canonical(plan),0o444,system,token='s0-'+s0[1]['sha256'][:32])
    s0_publish('s0-native-original.json',{'input':s0[1],'native':ref,
        'operation':plan['owners'][0],'binding_sha256':install.digest(install.canonical(binding))})
    subject=s0_campaign_subject(s0[0])
    # A guest operator cannot traverse the root-only fixture. Pass only a
    # pinned read-only plan descriptor; keep the legacy path unchanged.
    plan_fd=None;plan_reference=str(plan_path)
    if guest_mode:
        plan_fd=os.open(plan_path,os.O_RDONLY|os.O_NOFOLLOW|os.O_CLOEXEC)
        plan_info=os.fstat(plan_fd);named=plan_path.lstat()
        assert stat.S_ISREG(plan_info.st_mode) and plan_info.st_uid==0 and plan_info.st_nlink==1
        assert stat.S_IMODE(plan_info.st_mode)==0o444 and plan_info.st_size<=1048576
        assert (plan_info.st_dev,plan_info.st_ino)==(named.st_dev,named.st_ino)
        assert os.read(plan_fd,1048577)==custody.canonical(plan)
        assert (os.fstat(plan_fd).st_dev,os.fstat(plan_fd).st_ino)==(named.st_dev,named.st_ino)
        os.lseek(plan_fd,0,os.SEEK_SET);plan_reference='/proc/self/fd/'+str(plan_fd)
    command=[str(release/manifest['runtime_python']['path']),'-I','-B',str(script),'campaign-run',
        '--repository',s0[0]['source_repository'],'--source',subject['head'],'--tree',subject['tree'],
        '--plan',plan_reference,'--evidence',value['evidence'],'--profile',value['profile'],
        '--cli',value['cli']['path'],'--cli-sha256',value['cli']['sha256'],
        '--interpreter',value['interpreter']['path'],'--interpreter-sha256',value['interpreter']['sha256'],
        '--binding',str(Path(locator['layout']['host_root'])/'installation.json'),
        '--binding-sha256',install.digest(install.canonical(binding)),
        '--execution-authority',s0[0]['execution_authority'],
        '--bounded-owners','1','--concurrency','1','--poll-seconds',str(value['poll_seconds']),
        '--owner-timeout',str(value['owner_timeout'])]
    # The consumer persists the original before its sole run call. On any
    # uncertain reply or restart it queries that ID, never dispatches it again.
    try:
        result=subprocess.run(command,user=role['uid'],group=locator['native_group']['gid'],extra_groups=[],
            pass_fds=((plan_fd,) if plan_fd is not None else ()), stdin=subprocess.DEVNULL,
            env={'PATH':'/usr/bin:/bin','LANG':'C.UTF-8','LC_ALL':'C.UTF-8',
                 'GIT_CONFIG_NOSYSTEM':'1','GIT_CONFIG_GLOBAL':'/dev/null','GIT_OPTIONAL_LOCKS':'0',
                 'GIT_CONFIG_COUNT':'1','GIT_CONFIG_KEY_0':'core.fsmonitor','GIT_CONFIG_VALUE_0':'false'})
    finally:
        if plan_fd is not None:os.close(plan_fd)
    assert result.returncode==0,'s0_original_pending_query_only'


def s0_terminal(system):
    value,ref,locator,binding,release,manifest,role=s0_native_input(system)
    module,_=s0_measurements();row=module.campaign_plan(s0[0]['campaign'])['owners'][0]
    evidence=Path(value['evidence'])
    def read(path):
        info=path.lstat();assert stat.S_ISREG(info.st_mode) and info.st_uid==role['uid'] and info.st_nlink==1
        assert stat.S_IMODE(info.st_mode)==0o600 and info.st_size<=module.MAX_LOG
        return module.decode(path.read_bytes())
    original,_=s0_record(root/'s0-native-original.json')
    assert original=={'input':s0[1],'native':ref,'operation':row,'binding_sha256':install.digest(install.canonical(binding))}
    client=read(evidence/'campaign.json')['binding']
    subject=s0_campaign_subject(s0[0])
    assert client['source']==subject['head'] and client['tree']==subject['tree'] and client['owner_count']==1
    assert client['execution_authority']==s0[0]['execution_authority']
    assert client['plan_sha256']==module.digest(custody.canonical(module.campaign_plan(s0[0]['campaign'])))
    assert client['profile']==value['profile'] and client['concurrency']==1 and client['schedule']=='bounded accelerated'
    expected=[]
    for kind,reference in [('cli',value['cli']),('interpreter',value['interpreter']),
            ('binding',{'path':str(Path(locator['layout']['host_root'])/'installation.json'),
                        'sha256':install.digest(install.canonical(binding))})]:
        info=Path(reference['path']).lstat()
        expected.append(dict(kind=kind,path=reference['path'],sha256=reference['sha256'],device=info.st_dev,inode=info.st_ino))
    assert client['targets']==expected,'s0_original_native_binding_changed'
    owner=None;batches=[];status=None;collected=None
    events=sorted(evidence.glob('event-*.json'))
    for index,path in enumerate(events):
        event=read(path);assert event['sequence']==index
        if event.get('kind')!='call':continue
        assert event['operation_id']==row['operation_id']
        if event.get('result') is None:continue
        answer=module.campaign_reply(event['result'],row['operation_id'])
        if answer is None:continue
        owner=module.campaign_owner(owner,answer)
        if event['action']=='status':status=answer
        if event['action']=='collect':
            collected=answer
            if answer.get('output') is not None:batches.append(answer['output'])
    terminal=module.campaign_terminal(row,owner,status,collected,batches)
    assert read(evidence/(row['operation_id']+'.complete.json'))==terminal
    return terminal,locator,binding,release,manifest,role


def s0_stop():
    import host
    import setup
    system=install.System();terminal,locator,binding,release,manifest,role=s0_terminal(system)
    with system.lease():
        if (root/'s0-update-plan.json').exists():
            retained,_=s0_record(root/'s0-update-plan.json');assert retained['input']==s0[1]
            planned=retained['planned']
        else:
            planned=setup.update_plan(s0[2]['candidate'][0],system,
                startup_wait_seconds=s0[0]['startup_wait_seconds'],
                initial_ready_wait_seconds=s0[0]['initial_ready_wait_seconds'])
            request=planned['plan']['request']
            assert request['fallback'] is None and request['current']==s0[0]['candidate']['package']['sha256']
            # Only the new storage-format capabilities are added. Ordinary
            # dispatch, policy and owner selection stay as currently approved.
            target=source_json((s0[2]['candidate'][0]/'compatibility.json').read_bytes())
            added={'broker.checkpoint/1','broker.migrated-history/1'}
            assert added<=set(target['domains']['broker']['writes'])
            request['enabled_writes']['broker']=sorted(set(request['enabled_writes']['broker'])|added)
            planned['review']=setup.update_review(planned['plan'])
            s0_publish('s0-update-plan.json',{'input':s0[1],'planned':planned})
        if s0_approvals().get('migration_activation')!=planned['review']['approval_token']:
            print(custody.canonical({'waiting':'migration_activation','review':planned['review']}).decode());return
        request=planned['plan']['request'];assert request['expected_binding']==install.digest(install.canonical(binding))
        native,_,_,_,_,_,_=s0_native_input(system)
        if not system.inactive('climax-host.service'):
            module,_=s0_measurements()
            query=subprocess.run([native['cli']['path'],'operation','status',
                module.campaign_plan(s0[0]['campaign'])['owners'][0]['operation_id'],'--json'],
                user=role['uid'],group=locator['native_group']['gid'],extra_groups=[],stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,timeout=45,
                env={'PATH':'/usr/bin:/bin','LANG':'C.UTF-8','LC_ALL':'C.UTF-8'})
            assert query.returncode==0 and len(query.stdout)<=4*1024*1024,'s0_original_query_required'
            status=module.campaign_reply(module.decode(query.stdout),module.campaign_plan(s0[0]['campaign'])['owners'][0]['operation_id'])
            assert status['owner']==terminal['owner'] and status['terminal'] is True,'s0_original_query_required'
        else:
            assert (root/'s0-stop-dispatched.json').exists() or (root/'s0-stop-stopped.json').exists(),'s0_stop_original_required'
        previous=None
        for phase in ('dispatched','stopped'):
            path=root/('s0-stop-'+phase+'.json')
            if path.exists():
                record,_=s0_record(path);assert record['request']==request
                previous=record['stop']
        def record_stop(value):
            label='dispatched' if value['phase']=='stop_dispatched' else 'stopped'
            s0_publish('s0-stop-'+label+'.json',{'input':s0[1],'request':request,'stop':value})
        unit=install.file_bytes(install.UNIT_DIR/'climax-host.service',system,mode=0o644)
        with system.cohort_stop_guard(locator,[(name,True) for name in install.OWNED_UNITS],
                current=binding,transaction=request['transaction_id'],cohort_sha256=install.digest(install.canonical(request)),
                expected_unit=unit,previous=previous,record_stop=record_stop) as check:
            for name in reversed(install.OWNED_UNITS):
                if name=='climax-connections.service' and system.missing_unit(name):
                    host._stopped_unit(name)
                    continue
                if name=='climax-host.service':check()
                system.service('stop',name)
        assert all(system.inactive(name,allow_missing=True) for name in install.OWNED_UNITS)
        print(custody.canonical({'stopped':True,'original_transaction':request['transaction_id']}).decode())


def s0_history(system,locator,binding,release,manifest,fd,check):
    """Actual allocation-free /1 history proof, retaining the original floor."""
    import host
    host_root=Path(locator['layout']['host_root']);role=locator['accounts']['host']
    floor_path=host_root/'state/broker-floor.json';floor_identity=custody.identity(floor_path.lstat())
    before=install.file_bytes(floor_path,system,uid=role['uid'],mode=0o600)
    assets={row['path']:row['sha256'] for row in manifest['files']}
    child=subprocess.Popen([str(release/'bin/climax-broker-service'),'--verify-legacy-store'],
        user=role['uid'],group=locator['native_group']['gid'],extra_groups=[],cwd=host_root,pass_fds=(fd,),
        stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.PIPE,
        env={'PATH':'/usr/bin:/bin','LANG':'C','LC_ALL':'C','CLIMAX_HOST_CUSTODY_FD':str(fd)})
    try:
        with host.child_diagnostics(child,'broker','s0-history'):
            check()
            host.inspection_frame_write(child.stdin,{'state':str(host_root/'state'),
                'enrollment':str(host_root/'config/enrollment.json'),'activation':str(host_root/'lifecycle/activation.json'),
                'image':assets['bin/climax-broker-service'],
                'compatibility':source_json((release/'compatibility.json').read_bytes()),'maximum_bytes':64*1024*1024},
                deadline=__import__('time').monotonic()+20)
            history=host.frame_read(child.stdout,seconds=180);check()
            host.inspection_frame_write(child.stdin,{'action':'recheck'},deadline=__import__('time').monotonic()+20)
            assert host.frame_read(child.stdout,seconds=20)==history
            assert custody.canonical(history['floor'])==before
            assert install.file_bytes(floor_path,system,uid=role['uid'],mode=0o600)==before
            assert custody.identity(floor_path.lstat())==floor_identity,'s0_independent_floor_replaced'
            check();return history,{'identity':floor_identity,'sha256':hashlib.sha256(before).hexdigest()}
    finally:host.finish_child(child,10)


def s0_seal():
    import completion_storage
    import broker_migration_controller as migration
    import host
    system=install.System();terminal,locator,binding,release,manifest,role=s0_terminal(system)
    saved,selected=s0_selected(system);assert saved['phase']=='complete'
    planned,_=s0_record(root/'s0-update-plan.json');assert planned['input']==s0[1]
    plan=planned['planned']['plan'];request=plan['request']
    assert s0_approvals().get('migration_activation')==planned['planned']['review']['approval_token']
    migration_plan,reference=s0_record(root/'s0-migration-plan.json');migration.validate_plan(migration_plan)
    assert s0_approvals().get('migration_capacity')==reference['sha256'],'s0_migration_capacity_approval_required'
    capacity,_=s0_record(root/'s0-capacity-plan.json')
    host_root=Path(locator['layout']['host_root'])
    def stopped():
        for name in install.OWNED_UNITS:host._stopped_unit(name)
        assert install.file_bytes(host_root/'installation.json',system,uid=role['uid'],mode=0o600)==custody.canonical(binding)
    with system.lease():
        completion_storage.setup_runtime(system,locator,binding,release,manifest)
        # The legacy reader acquires the lifecycle lock shared under its
        # native runtime pin. Hold installer and launcher custody for that
        # read, then recheck the protected floor under the exclusive lock.
        gid=locator['native_group']['gid']
        floor=host_root/'state/broker-floor.json'
        with completion_storage.launcher(system,host_root,role['uid'],gid) as (fd,lease):
            def check_history():
                system.installer_lease_check();lease();stopped()
            history,independent_floor=s0_history(system,locator,binding,release,manifest,fd,check_history)
            check_history()
        with completion_storage.stopped_leases(system,locator,stopped) as (_,check):
            assert custody.identity(floor.lstat())==independent_floor['identity']
            assert hashlib.sha256(install.file_bytes(floor,system,uid=role['uid'],mode=0o600)).hexdigest()==independent_floor['sha256']
            with completion_storage.inspect_owners(host_root,release,manifest,locator,{'broker','supervisor'},
                    Path(capacity['scratch']['path']),check) as (reports,unchanged):
                s0_quiescent_contract(reports,history,terminal);unchanged()
                runtime=source_json(completion_storage.RUNTIME.read_bytes())
                assert migration_plan['expected']=={'binding_sha256':install.digest(custody.canonical(binding)),
                    'activation_sha256':binding['activation_digest'],
                    'source_floor_sha256':install.digest(custody.canonical(history['floor'])),'book':runtime['book']}
                assert migration_plan['transaction_id']==request['transaction_id']
                assert request['expected_binding']==migration_plan['expected']['binding_sha256']
                assert request['expected_activation']==migration_plan['expected']['activation_sha256']
                assert request['current']==request['candidate']==s0[0]['candidate']['package']['sha256'] and request['fallback'] is None
                assert migration_plan['qualification']['release_sha256']==request['current']
                assert migration_plan['qualification']['source_sha256']==hashlib.sha256((s0[2]['candidate'][0]/'provenance/source.json').read_bytes()).hexdigest()
                for path in [migration_plan['archive_parent'],*[row['directory'] for row in migration_plan['stores']],
                             *[row['directory'] for row in migration_plan['installer_capacity']['filesystems']]]:
                    s0_private_path(path)
                token=request['transaction_id']
                install.atomic_new_file(Path(request['qualification']['path']),custody.canonical(plan['evidence']),0o600,
                    system,role['uid'],locator['native_group']['gid'],token=token)
                install.atomic_new_file(Path(plan['request_path']),custody.canonical(request),0o600,
                    system,role['uid'],locator['native_group']['gid'],token=token)
                if observation_isolated:
                    modules,_,_=controller_observation_modules(s0[0]);realizer=modules['controller_observation_realizer']
                    state_boundary=s0[0]['observation_state_boundary']
                    native_uid=locator['accounts']['host']['uid']
                    with realizer.directory_chain(host_root,Path(state_boundary['path']),native_uid,state_boundary['identity']) as (host_fd,_,host_check):
                        realizer.create_directory(host_fd,'controller-observation',native_uid,locator['native_group']['gid']);host_check()
                descriptor={key:s0[0][key] for key in ('source','tree','source_repository','git')}
                descriptor.update(schema=('climax.broker-controller-fixture/3' if guest_mode
                    else 'climax.broker-controller-fixture/5' if observation_isolated
                             else 'climax.broker-controller-fixture/4' if current_isolated else 'climax.broker-controller-fixture/2'),
                    package={'path':plan['package'],'sha256':request['current']},
                    build_complete=s0[0]['candidate']['build_complete'],plan=reference,
                    activation_request={'path':plan['request_path'],'sha256':install.digest(custody.canonical(request))},
                    outside_namespaces={k:s0[0]['outside_namespaces'][k] for k in ('mnt','pid')})
                if guest_mode:descriptor['guest']=s0[0]['guest']
                if current_isolated:descriptor['test_source']=s0_campaign_subject(s0[0])
                if observation_isolated:
                    descriptor.update(test_source=s0_campaign_subject(s0[0]),observation=s0[0]['observation'],
                                      observation_boundary=s0[0]['observation_boundary'],
                                      observation_state_boundary=s0[0]['observation_state_boundary'],
                                      observation_budget=s0[0]['observation_budget'])
                unchanged();check()
                assert custody.identity((host_root/'state/broker-floor.json').lstat())==independent_floor['identity']
                s0_publish('s0-proof.json',dict(schema='climax.broker-controller-s0-proof/1',input=s0[1],
                    descriptor=descriptor,native_original=terminal,installer=selected,reports=reports,history=history,
                    independent_floor=independent_floor,migration_plan=reference,
                    native_completion_observed=True,controller_executed=False,packaged_acceptance=False))
                s0_publish('controller-fixture.json',descriptor)
                print(custody.canonical({'s0_produced':True,'descriptor':descriptor,'controller_executed':False}).decode())


def s0_status():
    import setup
    system=install.System()
    result={'input':s0[1],'setup':setup.status(system),'controller_descriptor_present':(root/'controller-fixture.json').exists()}
    if (root/'s0-setup-plan.json').exists() and (install.CONFIG/'install-transaction.json').exists():
        _,selected=s0_selected(system);result['installer']=selected
        locator,binding,release,manifest=install.installed_inputs(system)
        result['binding']=binding
        for name in ('broker-floor.json','supervisor-floor.json'):
            path=Path(locator['layout']['host_root'])/'state'/name
            if path.exists():
                raw=install.file_bytes(path,system,uid=locator['accounts']['host']['uid'],mode=0o600)
                result[name]={'value':source_json(raw),'sha256':hashlib.sha256(raw).hexdigest(),'identity':custody.identity(path.lstat())}
    print(custody.canonical(result).decode())


def s0_run():
    assert point=='','S0 faults use the existing production/fixture selectors; no unpublished fault point'
    lock=os.open(root/'s0-runner.lock',os.O_RDWR|os.O_CREAT|os.O_NOFOLLOW,0o600)
    try:
        fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
        # A status observation precedes every mutation/resume; retained effects
        # belong to their original setup, capacity, command and stop identities.
        s0_status()
        if action!='s0-status':
            {'s0-setup':s0_setup,'s0-capacity':s0_capacity,'s0-native':s0_native,
             's0-stop':s0_stop,'s0-seal':s0_seal}[action]()
    finally:os.close(lock)


with controller_reservation_budget_context():
    try:
        if action.startswith('s0-'):s0_run()
        elif action=='controller':controller_run()
        elif action=='controller-step':controller_step()
        elif action=='controller-status':print(custody.canonical(controller_state()).decode())
        elif action=='controller-history':controller_history()
        elif action=='controller-startup':controller_startup()
        elif action=='access':run_access()
        else:run()
    except InjectedFault as error:
        assert error.errno in (errno.EIO,errno.ENOSPC,errno.EDQUOT)
        sys.exit(87)
