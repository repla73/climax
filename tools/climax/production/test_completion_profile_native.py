"""Native-evidence verifier tests; modeled reports never qualify a release."""
from copy import deepcopy
from contextlib import contextmanager,ExitStack,nullcontext
import ctypes
import errno
import hashlib
import json
import os
from pathlib import Path
import tempfile
import struct
from types import SimpleNamespace
import unittest
from unittest.mock import Mock,patch

import completion_profile_native as subject
import platform_contract
import qualification_controller_dispatch as isolation_api
from test_lifecycle_completion import native_bounds_fixture


@contextmanager
def device_kernel(case,machine,*,count=2,fail_command=None,changed_identity=False):
    """Exercise the actual ctypes/UAPI reader; never issue a kernel syscall."""
    ids=[31,12];instructions={31:b'\x01\x02\x03\x04\x05\x06\x07\x08',12:b'\x08\x07\x06\x05\x04\x03\x02\x01'*2}
    observed={'calls':[],'clean_second_reads':0,'closed':[]}
    before_errno=ctypes.get_errno()
    def syscall(number,command,pointer,size):
        case.assertEqual(number,{'x86_64':321,'aarch64':280}[machine])
        observed['calls'].append((number,command,size))
        if command==fail_command:
            ctypes.set_errno(errno.EPERM);return -1
        raw=ctypes.string_at(pointer,size)
        if command==16:
            case.assertEqual(size,32)
            fd,attach,flags,attach_flags,address,capacity,pad=struct.unpack('=IIIIQII',raw)
            case.assertEqual((fd,attach,flags,attach_flags,capacity,pad),(73,6,1,0,64,0))
            array=ctypes.cast(address,ctypes.POINTER(ctypes.c_uint32))
            for i,ident in enumerate(ids[:max(0,min(count,2))]):array[i]=ident
            result=bytearray(raw);struct.pack_into('=I',result,24,count)
            ctypes.memmove(pointer,bytes(result),len(result));return 0
        if command==13:
            case.assertEqual(size,16);ident,fd,next_id,flags=struct.unpack('=IIII',raw)
            case.assertIn(ident,ids);case.assertEqual((fd,next_id,flags),(0,0,0));return 100+ident
        case.assertEqual(command,15);case.assertEqual(size,16)
        program,capacity,address=struct.unpack('=IIQ',raw)
        case.assertEqual(capacity,256);ident=program-100;case.assertIn(ident,ids)
        info=bytearray(ctypes.string_at(address,capacity));requested=struct.unpack_from('=I',info,20)[0]
        if requested==0:
            case.assertEqual(info,bytes(256))
            struct.pack_into('=II',info,0,15,ident);struct.pack_into('=I',info,20,len(instructions[ident]))
            # A real first reply can report unrequested arrays. The second
            # request must start clean, not reuse their nonzero output lengths.
            struct.pack_into('=I',info,52,9)
        else:
            destination=struct.unpack_from('=Q',info,32)[0]
            expected=bytearray(256);struct.pack_into('=I',expected,20,len(instructions[ident]))
            struct.pack_into('=Q',expected,32,destination)
            case.assertEqual(info,expected);case.assertTrue(destination)
            observed['clean_second_reads']+=1
            struct.pack_into('=II',info,0,15,ident+1 if changed_identity else ident)
            ctypes.memmove(destination,instructions[ident],len(instructions[ident]))
        ctypes.memmove(address,bytes(info),len(info));return 0
    libc=SimpleNamespace(syscall=Mock(side_effect=syscall))
    with ExitStack() as held:
        held.enter_context(patch.object(os,'uname',return_value=SimpleNamespace(machine=machine)))
        held.enter_context(patch.object(platform_contract.platform,'system',return_value='Linux'))
        held.enter_context(patch.object(platform_contract.platform,'machine',return_value=machine))
        held.enter_context(patch.object(platform_contract.platform,'libc_ver',return_value=('glibc','fixture')))
        observed['library']=held.enter_context(patch.object(ctypes,'CDLL',return_value=libc))
        observed['open']=held.enter_context(patch.object(os,'open',return_value=73))
        held.enter_context(patch.object(os,'close',side_effect=observed['closed'].append))
        observed['expected']=sorted(hashlib.sha256(instructions[ident]).hexdigest() for ident in ids)
        try:yield observed
        finally:ctypes.set_errno(before_errno)


class InputCustodyTests(unittest.TestCase):
    def test_exact_input_and_substitution(self):
        with tempfile.TemporaryDirectory() as root:
            path = Path(root).resolve() / "record"
            path.write_bytes(b"first")
            path.chmod(0o600)
            ref = {"path": str(path), "sha256": hashlib.sha256(b"first").hexdigest()}
            self.assertEqual(isolation_api._controller_read(ref), (path, b"first"))
            path.write_bytes(b"other")
            with self.assertRaisesRegex(RuntimeError, "controller_file_changed"):
                isolation_api._controller_read(ref)


class DeviceProgramArchitectureTests(unittest.TestCase):
    def test_default_x86_and_explicit_targets_use_real_query_and_clean_info_buffers(self):
        for target,machine in ((None,'x86_64'),('linux-x86_64-glibc','x86_64'),('linux-aarch64-glibc','aarch64')):
            with self.subTest(target=target),device_kernel(self,machine) as observed:
                result=isolation_api._controller_device_programs(**({} if target is None else {'target':target}))
                self.assertEqual(result,observed['expected']);self.assertEqual(observed['clean_second_reads'],2)
                self.assertEqual([command for _,command,_ in observed['calls']],[16,13,15,15,13,15,15])
                self.assertEqual(observed['closed'],[131,112,73])
                observed['open'].assert_called_once_with('/sys/fs/cgroup',
                    os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW|os.O_CLOEXEC)

    def test_foreign_unsupported_or_implicit_arm_target_refuses_before_device_access(self):
        for machine,target,error in (('x86_64','linux-aarch64-glibc','release_host_target_mismatch'),
                ('aarch64','linux-x86_64-glibc','release_host_target_mismatch'),
                ('x86_64','linux-riscv64-glibc','release_host_target_mismatch'),
                ('aarch64',None,'controller_x86_target')):
            with self.subTest(machine=machine,target=target),device_kernel(self,machine) as observed:
                with self.assertRaisesRegex((ValueError,RuntimeError),error):
                    isolation_api._controller_device_programs(**({} if target is None else {'target':target}))
                observed['library'].assert_not_called();observed['open'].assert_not_called()

    def test_missing_oversized_or_denied_effective_policy_never_passes(self):
        for target,machine in (('linux-x86_64-glibc','x86_64'),('linux-aarch64-glibc','aarch64')):
            for count in (0,65):
                with self.subTest(target=target,count=count),device_kernel(self,machine,count=count) as observed:
                    with self.assertRaisesRegex(RuntimeError,'controller_device_policy_required'):
                        isolation_api._controller_device_programs(target=target)
                    self.assertEqual(observed['closed'],[73])
            with self.subTest(target=target,denied=True),device_kernel(self,machine,fail_command=16) as observed:
                with self.assertRaisesRegex(OSError,'controller_device_policy_query'):
                    isolation_api._controller_device_programs(target=target)
                self.assertEqual(observed['closed'],[73])

    def test_changed_program_identity_closes_descriptors_and_refuses_both_targets(self):
        for target,machine in (('linux-x86_64-glibc','x86_64'),('linux-aarch64-glibc','aarch64')):
            with self.subTest(target=target),device_kernel(self,machine,changed_identity=True) as observed:
                with self.assertRaisesRegex(RuntimeError,'controller_device_policy_changed'):
                    isolation_api._controller_device_programs(target=target)
                self.assertEqual(observed['closed'],[131,73])


class NativeEvidenceTests(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory();self.addCleanup(self.temp.cleanup);self.root=Path(self.temp.name)
        self.images={'bin/climax-broker-service':'1'*64,'bin/climax-supervisor-service':'2'*64,
                     'bin/climax-workload-launcher':'3'*64}
        self.source_raw=b'{\n  "schema": "source-fixture",\n  "revision": "unchanged"\n}\n'
        self.source_sha=hashlib.sha256(self.source_raw).hexdigest();self.platform='linux-x86_64-glibc'
        self.manifest={'schema':'climax.linux-release/1','platform':self.platform,'files':[
            {'path':name,'sha256':value,'bytes':1,'mode':0o555} for name,value in self.images.items()]+[
            {'path':'provenance/source.json','sha256':self.source_sha,'bytes':len(self.source_raw),'mode':0o444}]}
        package_sha=subject.sha(self.manifest);self.package={'path':'/opt/climax/releases/'+package_sha,'sha256':package_sha}
        self.isolation={'schema':'climax.root-controller-isolation/2','root':'/retained/disposable-fixture',
                        'execution_authority':'authorized-fixture-only'}
        self.request={'schema':subject.REQUEST,'transaction_id':'completion-native-'+'a'*32,
            'execution_authority':self.isolation['execution_authority'],'fixture_root':self.isolation['root'],
            'isolation':{'path':self.isolation['root']+'/controller/isolation.json','sha256':subject.sha(self.isolation)},
            'package':self.package,'source_sha256':self.source_sha,'native_images':self.images,
            'platform':self.platform,'maximum_growth_bytes':512*1024**2}
        self.binding={'request_sha256':subject.sha(self.request),'package':self.package,
            'installation_sha256':'4'*64,'activation_sha256':'5'*64,'enrollment_sha256':'6'*64,'bootstrap_sha256':'7'*64}
        owner={'ref':'retained-supervisor','generation':4,'store_uuid':'original-store','store_generation':2}
        original={'host':{'host_ref':'unchanged','host_generation':1},'broker':{'ref':'retained-broker'},
                  'operation_id':'retained-operation','route':'ordinary'}
        self.floor_before={'sequence':11,'digest':'a'*64};self.floor_after={'sequence':12,'digest':'b'*64}
        pin={'dev':1,'ino':2,'uid':1001,'gid':1002,'mode':0o40700}
        report={'schema':'climax.store-inspection/1','outcome':'compatible','owner':owner,'floor':self.floor_after,
            'proof':{'floor':self.floor_after},'completion_observation':{
                'used':{'events':12,'attempts':1,'exchanges':2},'originals':[original]},
            'source':{'root':pin,'files':{'physical.sqlite3':{'identity':dict(pin,ino=3,mode=0o100600)}}}}
        broker=deepcopy(report);broker['owner']={'ref':'retained-broker'}
        brows=[];srows=[]
        for index in range(3):
            owned=deepcopy(original);owned['operation_id']+='-'+str(index)
            brow,srow=native_bounds_fixture(owned);srow['attempt_id']+='-'+str(index)
            brow['attempts'][0]['attempt_id']=srow['attempt_id']
            if index<2:
                brow['completion']=True
                brow['attempts'][0]['collection']={'evidence_kind':'receipt','cursor':2,'eof':True,
                    'stdout_bytes':4096,'stderr_bytes':4096}
                brow['retirement']={'original':deepcopy(owned),'terminal':True,'stdout_eof':True,'stderr_eof':True,
                    'cleanup_complete':True,'floor_published':True,'uncertain':False,
                    'receipts_sha256':subject.sha(['modeled-native-retirement',owned])}
            brows.append(brow);srows.append(srow)
        broker['completion_bounds']={'schema':'climax.broker-completion-bounds/1','originals':brows}
        report['completion_bounds']={'schema':'climax.supervisor-completion-bounds/1','attempts':srows}
        for row in (broker,report):
            row['completion_observation']['originals']=[deepcopy(value['original']) for value in srows]
            row['completion_observation']['used'].update(attempts=3,exchanges=6)
        self.before={'schema':subject.OBSERVATION,'subject':self.binding,'reports':{'broker':broker,'supervisor':report},
                     'protected_floor':self.floor_before,'wal':{'bytes':65536,'sha256':'c'*64}}
        self.after=deepcopy(self.before);self.after['protected_floor']=self.floor_after
        self.after['wal']={'bytes':0,'sha256':hashlib.sha256(b'').hexdigest()}
        self.checkpoint_request={'schema':'climax.supervisor-checkpoint/1','transaction_id':self.request['transaction_id'],
            'host_root':str(subject.FIXED_HOST),'installation_sha256':self.binding['installation_sha256'],
            'activation_sha256':self.binding['activation_sha256'],'enrollment_sha256':self.binding['enrollment_sha256'],
            'tool':{'manifest':{'path':self.package['path']+'/manifest.json','sha256':package_sha},
                    'image_sha256':self.images['bin/climax-supervisor-service'],'compatibility_sha256':'d'*64},
            'context_sha256':'e'*64,'floor_before':self.floor_before,'floor_after':self.floor_after,'leases':{}}
        self.checkpoint=deepcopy(report);self.checkpoint.pop('source')
        self.checkpoint['checkpoint']={'schema':'climax.supervisor-checkpoint-result/1',
            'transaction_id':self.request['transaction_id'],'request_sha256':subject.sha(self.checkpoint_request),
            'floor_before':self.floor_before,'floor_after':self.floor_after,'wal_before_bytes':65536,'wal_after_bytes':0,
            'database_reserved_bytes':4096,'native_identity_changed':False,'native_effects_replayed':False}
        self.repeated=deepcopy(self.checkpoint);self.repeated['checkpoint']['wal_before_bytes']=0
        self.values={'request':self.request,'isolation':self.isolation,'manifest':self.manifest,
                     'source':json.loads(self.source_raw),'before':self.before,'checkpoint':self.checkpoint,
                     'repeat':self.repeated,'after':self.after,'checkpoint_request':self.checkpoint_request}
        # Fixture files model root-owned exported artifacts only at the custody
        # boundary. All parsing, hashes, raw-source binding and invariants run.
        read=subject._read
        import completion_native_receipt
        for module in (subject,completion_native_receipt):
            patcher=patch.object(module,'_read',side_effect=lambda path,**kwargs:read(path,**dict(kwargs,root_owned=False)))
            patcher.start();self.addCleanup(patcher.stop)

    def write(self,name,value,*,raw=None):
        path=self.root/(name+'.json')
        if path.exists():path.chmod(0o600)
        encoded=subject.canonical(value) if raw is None else raw
        path.write_bytes(encoded);path.chmod(0o444)
        return {'path':path.name,'sha256':hashlib.sha256(encoded).hexdigest()}

    def receipt(self):
        artifacts={name:self.write(name,value,raw=self.source_raw if name=='source' else None)
                   for name,value in self.values.items()}
        verified=subject.verify_observations(self.before,self.checkpoint,self.repeated,self.after,self.checkpoint_request,
                                             history_case=self.request.get('history_case'))
        legacy=self.request['schema']==subject.LEGACY_REQUEST
        value={'schema':subject.LEGACY_RECEIPT if legacy else subject.RECEIPT,'request_sha256':subject.sha(self.request),'source_sha256':self.source_sha,
               'native_images':self.images,'platform':self.platform,'artifacts':artifacts,'verification':verified,
               'scope':subject.LEGACY_SCOPE if legacy else 'packaged-owner-maintenance-recovery/1'}
        self.write('receipt',value);return self.root/'receipt.json',value

    def legacy_case(self):
        """Modeled verifier inputs only; never export these as native evidence."""
        policy={'domains':{'broker':{'store_format':'climax.broker-store/1','writes':['broker.base/1']},
                           'supervisor':{'store_format':'climax.production-physical-receipts/1','writes':['supervisor.base/1']}}}
        manifest={'platform':self.platform,'files':[{'path':'compatibility.json','sha256':subject.sha(policy)}]}
        selected=subject.sha(manifest)
        self.request.update(schema=subject.LEGACY_REQUEST,history_case=subject.LEGACY_CASE,selected_release_sha256=selected)
        self.values.update(selected_manifest=manifest,selected_compatibility=policy)
        for observation in (self.before,self.after):
            observation['subject'].update(request_sha256=subject.sha(self.request),selected_release_sha256=selected)
            broker=observation['reports']['broker']['completion_bounds']['originals']
            supervisor=observation['reports']['supervisor']['completion_bounds']['attempts']
            for index,row in enumerate(broker):
                row.update(completion=False,retirement=None)
                row['attempts'][0]['collection']=None
                if index==2:
                    row['terminal']=False
                    row['attempts'][0].update(terminal=False,quiescent=False,output_proven=False,receipt_present=False)
                    supervisor[index].update(state='running',finished=False,receipt_present=False,
                        output_proven=False,cleanup_proven=False,residue_none=False,commands_completed=0)
        for report in (self.checkpoint,self.repeated):
            report['completion_bounds']=deepcopy(self.before['reports']['supervisor']['completion_bounds'])

    def test_legacy_case_preserves_uncollected_obligations_without_claiming_retirement(self):
        self.legacy_case();path,receipt=self.receipt()
        checks=subject.verify_receipt(path,self.source_sha,self.images,self.platform)
        self.assertEqual([r['route'] for r in checks],['maintenance','recovery'])
        self.assertEqual(receipt['schema'],subject.LEGACY_RECEIPT)
        proof=receipt['verification']
        self.assertEqual(proof['completed_originals_retained'],0)
        self.assertEqual(proof['unfinished_originals_retained'],3)
        self.assertEqual(proof['terminal_uncollected_originals_retained'],2)
        self.assertEqual(proof['nonterminal_originals_retained'],1)
        self.assertFalse(proof['native_retirement_qualified'])
        with self.assertRaisesRegex(ValueError,'completion_native_check_mixed_history_required'):
            subject.verify_observations(self.before,self.checkpoint,self.repeated,self.after,self.checkpoint_request)

    def test_legacy_case_requires_native_terminal_cleanup_and_real_nonterminal_attempt(self):
        self.legacy_case()
        originals,joined=subject.completion.native_completion_bounds(self.after['reports'])
        for field in ('finished','permit_consumed','receipt_present','output_proven','cleanup_proven','residue_none'):
            modified=deepcopy(joined);modified[subject.sha(originals[0]['original'])][originals[0]['attempts'][0]['attempt_id']][field]=False
            with self.subTest(field=field),self.assertRaisesRegex(ValueError,'completion_native_check_legacy_history'):
                subject.legacy_history(originals,modified)
        modified=deepcopy(joined)
        modified[subject.sha(originals[2]['original'])][originals[2]['attempts'][0]['attempt_id']]['finished']=True
        with self.assertRaisesRegex(ValueError,'completion_native_check_mixed_legacy_history_required'):
            subject.legacy_history(originals,modified)
        originals[0]['completion']=True
        with self.assertRaisesRegex(ValueError,'completion_native_check_legacy_history'):
            subject.legacy_history(originals,joined)

    def test_legacy_request_is_explicit_and_selected_original_package_is_authenticated(self):
        self.legacy_case();self.assertIs(subject.validate_request(self.request),self.request)
        ambiguous=deepcopy(self.request);ambiguous['schema']=subject.REQUEST
        with self.assertRaisesRegex(ValueError,'completion_native_check_request'):subject.validate_request(ambiguous)
        wrong=deepcopy(self.request);wrong['history_case']='retired'
        with self.assertRaisesRegex(ValueError,'completion_native_check_history_case'):subject.validate_request(wrong)
        path,_=self.receipt();self.values['selected_compatibility']['domains']['broker']['writes'].append('broker.output-collection/1')
        manifest=self.values['selected_manifest'];manifest['files'][0]['sha256']=subject.sha(self.values['selected_compatibility'])
        with self.assertRaisesRegex(ValueError,'completion_native_check_legacy_selection'):
            subject.legacy_selection(manifest,self.values['selected_compatibility'],subject.sha(manifest),self.platform)
        with self.assertRaisesRegex(ValueError,'completion_native_check_legacy_selection'):
            subject.legacy_selection(manifest,self.values['selected_compatibility'],'0'*64,self.platform)

    def test_real_verifier_derives_only_maintenance_and_recovery_checks(self):
        path,receipt=self.receipt()
        checks=subject.verify_receipt(path,self.source_sha,self.images,self.platform)
        self.assertEqual(checks,[{'route':route,'result':'pass','artifact_sha256':subject.sha(receipt)}
                                 for route in ('maintenance','recovery')])
        self.assertEqual((self.root/'source.json').read_bytes(),self.source_raw)
        self.assertEqual(receipt['verification']['completed_originals_retained'],2)
        self.assertEqual(receipt['verification']['unfinished_originals_retained'],1)

    def test_first_provision_copies_exact_native_retirement_digests(self):
        reports=deepcopy(self.after['reports'])
        reports['broker']['completion_observation']['head_bytes']=1024
        original=reports['broker']['completion_observation']['originals'][0]
        runtime={'stores':{name:{'owner':report['owner'],'limits':{'events':100,'attempts':10,'exchanges':100}}
                           for name,report in reports.items()},'host':original['host'],'broker':original['broker']}
        observed=subject.completion.observations({'max_owners':10},runtime,reports)
        proofs=[row['retirement'] for row in reports['broker']['completion_bounds']['originals'] if row['retirement'] is not None]
        self.assertEqual(observed['retirements'],proofs)
        self.assertEqual(len(observed['originals']),3)
        self.assertTrue(all(any(row==proof['original'] for row in observed['originals']) for proof in proofs))
        reports['broker']['completion_bounds']['originals'][0]['retirement']['receipts_sha256']='not-native-proof'
        with self.assertRaisesRegex(ValueError,'completion_native_retirement_required'):
            subject.completion.observations({'max_owners':10},runtime,reports)

    def test_receipt_cannot_substitute_claims_for_native_report_invariants(self):
        path,receipt=self.receipt();changed=deepcopy(self.checkpoint)
        changed['checkpoint']['native_effects_replayed']=True
        receipt['artifacts']['checkpoint']=self.write('checkpoint',changed);self.write('receipt',receipt)
        with self.assertRaisesRegex(ValueError,'completion_native_check_checkpoint_changed'):
            subject.verify_receipt(path,self.source_sha,self.images,self.platform)

    def test_changed_artifact_subject_owner_or_floor_refuses(self):
        path,_=self.receipt();self.write('after',dict(self.after,protected_floor=self.floor_before))
        with self.assertRaisesRegex(ValueError,'completion_native_check_artifact_changed'):
            subject.verify_receipt(path,self.source_sha,self.images,self.platform)
        path,_=self.receipt();changed=dict(self.images,**{'bin/climax-supervisor-service':'f'*64})
        with self.assertRaisesRegex(ValueError,'completion_native_check_receipt'):
            subject.verify_receipt(path,self.source_sha,changed,self.platform)
        changed=deepcopy(self.after);changed['reports']['supervisor']['owner']['generation']+=1
        with self.assertRaisesRegex(ValueError,'completion_native_check_history_required'):
            subject.verify_observations(self.before,self.checkpoint,self.repeated,changed,self.checkpoint_request)

    def test_blank_store_and_nonempty_repeat_are_not_qualification(self):
        before=deepcopy(self.before);before['wal']['bytes']=0
        with self.assertRaisesRegex(ValueError,'completion_native_check_wal_required'):
            subject.verify_observations(before,self.checkpoint,self.repeated,self.after,self.checkpoint_request)
        repeated=deepcopy(self.repeated);repeated['checkpoint']['wal_before_bytes']=65536
        with self.assertRaisesRegex(ValueError,'completion_native_check_checkpoint_changed'):
            subject.verify_observations(self.before,self.checkpoint,repeated,self.after,self.checkpoint_request)
        resumed=deepcopy(self.checkpoint);resumed['checkpoint']['wal_before_bytes']=0
        self.assertTrue(subject.verify_observations(self.before,resumed,self.repeated,self.after,self.checkpoint_request)
                        ['same_request_repeat_verified'])

    def test_replay_bounds_and_attempts_must_survive_checkpoint_unchanged(self):
        changed=deepcopy(self.after)
        changed['reports']['supervisor']['completion_bounds']['attempts'][2]['retained_batches']+=1
        with self.assertRaisesRegex(ValueError,'completion_native_check_history_required'):
            subject.verify_observations(self.before,self.checkpoint,self.repeated,changed,self.checkpoint_request)

    def test_completion_boolean_cannot_replace_native_retirement_receipt(self):
        before=deepcopy(self.before);after=deepcopy(self.after)
        for value in (before,after):
            value['reports']['broker']['completion_bounds']['originals'][0]['retirement']=None
        with self.assertRaisesRegex(ValueError,'completion_native_check_mixed_history_required'):
            subject.verify_observations(before,self.checkpoint,self.repeated,after,self.checkpoint_request)
        changed=deepcopy(self.after)
        changed['reports']['supervisor']['completion_bounds']['attempts']=[]
        with self.assertRaisesRegex(ValueError,'completion_retained_bounds_changed'):
            subject.verify_observations(self.before,self.checkpoint,self.repeated,changed,self.checkpoint_request)

    def test_no_native_action_without_existing_privileged_fixture_boundary(self):
        with patch.object(subject.os,'getuid',return_value=1000),patch.object(subject,'RootRecord') as record, \
             patch.object(subject.completion,'recover_supervisor_stopped') as native, \
             self.assertRaisesRegex(ValueError,'completion_native_check_root_required'):
            subject.produce(Path('/unrelated/request'),'a'*64)
        record.assert_not_called();native.assert_not_called()

    def test_lost_final_reply_reuses_verified_original_without_checkpoint_or_owner_copy(self):
        import host
        import install
        fixture=self.root;control=fixture/'controller';control.mkdir()
        self.root=control/(self.request['transaction_id']+'.evidence');self.root.mkdir()
        self.manifest['runtime_python']={'path':'runtime/python/bin/python3.13'}
        self.package={'path':'/opt/climax/releases/'+subject.sha(self.manifest),'sha256':subject.sha(self.manifest)}
        self.isolation['root']=str(fixture)
        self.request.update(fixture_root=str(fixture),package=self.package,
            isolation={'path':str(control/'isolation.json'),'sha256':subject.sha(self.isolation)})
        selected={'purpose':'qualification','release':self.package['sha256']}
        enrollment=subject.canonical({'original':'enrollment'});activation=subject.canonical({'original':'activation'})
        bootstrap=subject.canonical({'original':'bootstrap'})
        self.binding.update(request_sha256=subject.sha(self.request),package=self.package,
            installation_sha256=subject.sha(selected),enrollment_sha256=hashlib.sha256(enrollment).hexdigest(),
            activation_sha256=hashlib.sha256(activation).hexdigest(),bootstrap_sha256=hashlib.sha256(bootstrap).hexdigest())
        for row in (self.before,self.after):row['subject']=self.binding
        self.checkpoint_request.update(installation_sha256=self.binding['installation_sha256'],
            enrollment_sha256=self.binding['enrollment_sha256'],activation_sha256=self.binding['activation_sha256'])
        self.checkpoint_request['tool']['manifest']={'path':self.package['path']+'/manifest.json','sha256':self.package['sha256']}
        for row in (self.checkpoint,self.repeated):
            row['checkpoint']['request_sha256']=subject.sha(self.checkpoint_request)
        path,receipt=self.receipt()
        request_path=control/'request.json';request_path.write_bytes(subject.canonical(self.request));request_path.chmod(0o444)
        isolation_path=control/'isolation.json';isolation_path.write_bytes(subject.canonical(self.isolation));isolation_path.chmod(0o444)
        release=Path(self.package['path']);system=SimpleNamespace(lease=lambda:nullcontext(),installer_lease_check=Mock())
        locator={'purpose':'qualification','layout':{'host_root':str(subject.FIXED_HOST)},
            'accounts':{'host':{'uid':1001}},'native_group':{'gid':2001}}
        record=SimpleNamespace(path=request_path,value=self.request,digest=subject.sha(self.request),check=Mock())
        contents={'installation.json':subject.canonical(selected),'enrollment.json':enrollment,
            'activation.json':activation,'bootstrap.json':bootstrap}
        with ExitStack() as held:
            for target,name,value in ((subject.os,'getuid',0),(subject.os,'geteuid',0)):
                held.enter_context(patch.object(target,name,return_value=value))
            held.enter_context(patch.object(subject.os,'umask'))
            held.enter_context(patch.object(subject,'__file__',str(release/'completion_profile_native.py')))
            held.enter_context(patch.object(subject.sys,'executable',str(release/self.manifest['runtime_python']['path'])))
            held.enter_context(patch.object(subject,'RootRecord',return_value=record))
            held.enter_context(patch.object(platform_contract,'require_host'))
            held.enter_context(patch.object(isolation_api,'_controller_device_programs',return_value=[]))
            guard=held.enter_context(patch.object(isolation_api,'_controller_isolation'))
            held.enter_context(patch.object(install,'System',return_value=system))
            held.enter_context(patch.object(install,'installed_code_scope',return_value=
                nullcontext(SimpleNamespace(check=Mock(return_value=self.manifest)))))
            held.enter_context(patch.object(install,'installed_inputs_scope',return_value=
                nullcontext((locator,selected,release,self.manifest))))
            held.enter_context(patch.object(install,'file_bytes',side_effect=lambda p,*a,**k:contents[p.name]))
            held.enter_context(patch.object(host,'_stopped_unit'))
            held.enter_context(patch.object(subject.completion,'_release_asset',return_value=self.source_raw))
            held.enter_context(patch.object(subject.completion,'present',side_effect=
                lambda p:Path(p).is_relative_to(fixture) and Path(p).exists()))
            checkpoint=held.enter_context(patch.object(subject.completion,'recover_supervisor_stopped'))
            inspect=held.enter_context(patch.object(subject.completion,'inspect_owners'))
            write=held.enter_context(patch.object(install,'atomic_new_file'))
            result=subject.produce(request_path,record.digest)
            self.assertEqual(result,{'path':str(path),'sha256':subject.sha(receipt)})
            self.assertGreaterEqual(guard.call_count,2)
            checkpoint.assert_not_called();inspect.assert_not_called();write.assert_not_called()
            changed=deepcopy(self.after);changed['reports']['supervisor']['owner']['generation']+=1
            self.write('after',changed)
            with self.assertRaisesRegex(ValueError,'artifact_changed'):subject.produce(request_path,record.digest)
            checkpoint.assert_not_called();inspect.assert_not_called();write.assert_not_called()

    def test_producer_passes_bound_arm_target_to_actual_read_only_device_verifier(self):
        import install
        class IsolationBoundaryReached(Exception):pass
        request=deepcopy(self.request);request['platform']='linux-aarch64-glibc'
        path=Path(request['fixture_root'])/'controller/request.json'
        record=SimpleNamespace(value=request,digest=subject.sha(request),path=path,check=Mock())
        with device_kernel(self,'aarch64') as observed, \
             patch.object(subject.os,'getuid',return_value=0),patch.object(subject.os,'geteuid',return_value=0), \
             patch.object(subject.os,'umask'),patch.object(subject,'RootRecord',return_value=record), \
             patch.object(subject,'_read',side_effect=[(request,subject.canonical(request)),
                 (self.isolation,subject.canonical(self.isolation)),(self.isolation,subject.canonical(self.isolation))]), \
             patch.object(install,'System'),patch.object(install,'installed_code_scope') as code, \
             patch.object(subject.completion,'recover_supervisor_stopped') as recovery, \
             patch.object(isolation_api,'_controller_isolation',side_effect=IsolationBoundaryReached) as guard:
            with self.assertRaises(IsolationBoundaryReached):subject.produce(path,record.digest)
            guard.assert_called_once_with(self.isolation,Path(request['fixture_root']),observed['expected'])
            self.assertEqual(observed['clean_second_reads'],2)
            code.assert_not_called();recovery.assert_not_called()

    def test_producer_host_mismatch_refuses_before_isolation_or_owner_access(self):
        import install
        request=deepcopy(self.request);request['platform']='linux-aarch64-glibc'
        path=Path(request['fixture_root'])/'controller/request.json'
        record=SimpleNamespace(value=request,digest=subject.sha(request),path=path,check=Mock())
        with device_kernel(self,'x86_64') as observed, \
             patch.object(subject.os,'getuid',return_value=0),patch.object(subject.os,'geteuid',return_value=0), \
             patch.object(subject.os,'umask'),patch.object(subject,'RootRecord',return_value=record), \
             patch.object(subject,'_read',return_value=(request,subject.canonical(request))) as read,patch.object(install,'System'), \
             patch.object(install,'installed_code_scope') as code, \
             patch.object(subject.completion,'recover_supervisor_stopped') as recovery:
            with self.assertRaisesRegex(ValueError,'release_host_target_mismatch'):
                subject.produce(path,record.digest)
            read.assert_called_once_with(path,root_owned=True);code.assert_not_called();recovery.assert_not_called()
            observed['library'].assert_not_called();observed['open'].assert_not_called()

    def test_x86_native_receipt_cannot_be_relabelled_for_arm(self):
        self.platform='linux-aarch64-glibc';self.request['platform']=self.platform
        self.binding['request_sha256']=subject.sha(self.request)
        self.after['subject']=deepcopy(self.binding)
        path,_=self.receipt()
        with self.assertRaisesRegex(ValueError,'completion_native_check_subject_changed'):
            subject.verify_receipt(path,self.source_sha,self.images,self.platform)

    def test_wal_digest_is_bounded_and_rejects_symlink(self):
        path=self.root/'native-wal';path.write_bytes(b'retained native WAL')
        self.assertEqual(subject._wal(path),{'bytes':19,'sha256':hashlib.sha256(b'retained native WAL').hexdigest()})
        link=self.root/'linked-wal';link.symlink_to(path)
        with self.assertRaisesRegex(ValueError,'completion_native_check_wal_bound'):subject._wal(link)

    def test_interrupted_fixture_residue_counts_against_declared_growth(self):
        scratch=self.root/'retained-scratch';scratch.mkdir(mode=0o700)
        data=scratch/'original-copy';data.write_bytes(b'x'*4096);data.chmod(0o600)
        before=data.read_bytes();total=subject._retained_allocation(scratch,os.getuid(),1024*1024)
        self.assertGreaterEqual(total,8192)
        with self.assertRaisesRegex(ValueError,'completion_native_check_growth'):
            subject._retained_allocation(scratch,os.getuid(),4096)
        self.assertEqual(data.read_bytes(),before)
        (scratch/'unknown-link').symlink_to(data)
        with self.assertRaisesRegex(ValueError,'completion_native_check_residue_custody'):
            subject._retained_allocation(scratch,os.getuid(),1024*1024)

    def test_every_native_owner_copy_counts_before_inspection(self):
        stores=[]
        for name,size in (('broker',65536),('supervisor',4096)):
            directory=self.root/name;directory.mkdir(mode=0o700)
            path=directory/'native.sqlite3';path.write_bytes(b'x'*size);path.chmod(0o600)
            stores.append(directory)
        total=sum(subject._source_copy_bound(path,os.getuid(),1024*1024) for path in stores)
        self.assertEqual(total,65536+4096+4*4096)
        with self.assertRaisesRegex(ValueError,'completion_native_check_growth'):
            subject._source_copy_bound(stores[0],os.getuid(),8192)
        (stores[0]/'unknown-link').symlink_to(stores[1]/'native.sqlite3')
        with self.assertRaisesRegex(ValueError,'completion_native_check_source_custody'):
            subject._source_copy_bound(stores[0],os.getuid(),1024*1024)


if __name__=='__main__':unittest.main()
