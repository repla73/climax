"""Real disposable publication/lock tests; all root/native/service effects modeled.

No UID switch, systemctl, provider call, installed helper or native owner runs.
The real lifecycle commit, file writes, rename and fsync primitives run locally.
"""
from contextlib import contextmanager
import copy
import fcntl
import json
import os
from pathlib import Path
import shutil
import sys
import types
import unittest
from unittest.mock import patch

sys.path.insert(0,str(Path(__file__).parent))
import install as i
import host as h
import test_install as fixtures


class CohortSwitchTests(unittest.TestCase):
    setUp=fixtures.InstallerTests.setUp
    service_subject=fixtures.ServicePlanningTests.service_subject

    def write(self,path,value,mode=0o600):
        path.parent.mkdir(parents=True,exist_ok=True,mode=0o700)
        if path.exists():path.chmod(0o600)
        path.write_bytes(value if isinstance(value,bytes) else i.canonical(value));path.chmod(mode)

    def subject(self):
        locator,config,slots,status=self.service_subject()
        self.locator=dict(locator,schema='climax.installation-locator/1')
        self.root_native=self.system.path(locator['layout']['host_root'])
        for name in ['run','lifecycle','state','config','workspace']:(self.root_native/name).mkdir(parents=True,exist_ok=True,mode=0o700)
        self.root_native.chmod(0o700)
        profile=b'{"ref":"climax-separated-workload-verity-v1"}'
        def package(label):
            folder=self.root/'input'/label;folder.mkdir(mode=0o700)
            files={r['path']:label.encode() for r in self.manifest['files']}
            files.update({'bin/climax-workload-launcher':getattr(self,'helper_payload',(label+' helper').encode()),'bin/climax-supervisor-service':(label+' supervisor').encode(),
                'provenance/linux-separated-workload-profile.json':profile,'runtime/python/bin/python3.13':b'fixture python'})
            for path in (Path(__file__).parent/'services').glob('*.in'):files['services/'+path.name]=path.read_bytes()
            # Public-lifecycle fixtures may supply actual policy/reader bytes
            # before inventory and selection hashes are frozen. Native images
            # remain explicit inert fixtures rather than qualified binaries.
            files.update(getattr(self,'package_payloads',{}))
            rows=[]
            for name,raw in files.items():
                mode=0o555 if name.startswith(('bin/','runtime/')) else 0o444
                self.write(folder/name,raw,mode);rows.append(dict(path=name,bytes=len(raw),mode=mode,sha256=i.digest(raw)))
            manifest=dict(self.manifest,files=rows,host_dependencies=[dict(path='/lib/fixture',sha256='3'*64)])
            if label=='old' and hasattr(self,'old_guided_update_reader'):
                manifest['guided_update_contract']=copy.deepcopy(self.old_guided_update_reader)
            manifest['runtime_python']['sha256']=i.digest(b'fixture python')
            self.write(folder/'manifest.json',manifest,0o444);return folder,manifest,i.digest(i.canonical(manifest))
        old_source,old_manifest,self.old_sha=package('old');self.next_source,self.new_manifest,self.new_sha=package('new')
        old_release=self.system.path(i.RELEASES/self.old_sha);old_release.parent.mkdir(parents=True,mode=0o755);shutil.copytree(old_source,old_release)
        # Model stage_release's published directory modes, not copytree's
        # preserved private input modes. The input package remains private.
        for directory in [old_release,*[p for p in old_release.rglob('*') if p.is_dir()]]:directory.chmod(0o755)
        for slot in slots.values():slot['release_sha256']=self.old_sha
        old=dict(schema='climax.installation/3',hostname=locator['hostname'],release=self.old_sha,release_store=str(i.RELEASES),
            durable_release=self.old_sha,revision=1,activation_epoch=1,activation_digest='9'*64,bootstrap_sha256='b'*64)
        self.old=old;self.config=config;self.slots=slots
        status=dict(status,current=self.old_sha,epoch=1)
        publication=i.service_plan(old_release,old_manifest,locator,config,slots,status,'connection-0')['plan']
        rootconfig=self.system.path(i.CONFIG);rootconfig.mkdir(mode=0o755)
        self.write(rootconfig/'installation.json',self.locator,0o644);self.write(self.root_native/'installation.json',old)
        self.write(self.system.path(locator['layout']['desired_view']),config)
        tails={name:dict(socket_path='/run/tailscale/tailscaled.sock',owner_uid=0,issuer='fixture-issuer',client='fixture-client',application=slot['native']['application'],max_session_ms=300000) for name,slot in slots.items() if slot['provider']=='tailscale'}
        if tails:self.write(self.system.path(Path(locator['layout']['authority_parent'])/'tailscale-verifiers.json'),dict(schema='climax.tailscale-verifiers/1',instances=tails))
        resources=[]
        command=i.command_launcher({'release_sha256':self.old_sha})
        self.write(self.system.path(i.PUBLIC_COMMAND),command,0o755)
        resources.append(dict(kind='file',path=str(i.PUBLIC_COMMAND),sha256=i.digest(command),mode=0o755,uid=0,gid=0))
        for name,slot in slots.items():
            self.write(rootconfig/'connections'/(name+'.json'),slot,0o644)
            from arch_gpt.configuration import runtime_projection
            self.write(self.system.path(slot['configuration_ref']),i.canonical(runtime_projection(config['connections'][name])),0o640)
            self.system.path(slot['configuration_ref']).parent.chmod(0o750)
            resources.append(dict(kind='installed_slot',path=str(i.CONFIG/'connections'/(name+'.json')),sha256=i.digest(i.canonical(slot))))
        for kind,path,raw in [('launch_policy',locator['layout']['launch_policy'],i.canonical(publication['launch_policy']))]+[
                ('unit',str(i.UNIT_DIR/name),text.encode()) for name,text in publication['units'].items()]:
            self.write(self.system.path(path),raw,0o644);resources.append(dict(kind=kind,path=path,sha256=i.digest(raw)))
        old_assets={r['path']:r for r in old_manifest['files']}
        target=dict(principal='p',run_as={'ref':'uid-2003','generation':'1'},uid=2003,gid=2003,groups=[],
            workspace=dict(path='/var/lib/climax/workloads/default',device=7,inode=8),control_roots=['/var/lib/climax/host'])
        policy=dict(schema='climax.workload-launcher-policy/2',generation='1',release_sha256=self.old_sha,
            profile_sha256=i.digest(profile),launcher_sha256=old_assets['bin/climax-workload-launcher']['sha256'],
            supervisors=[dict(uid=2001,gid=locator['native_group']['gid'],image_sha256=old_assets['bin/climax-supervisor-service']['sha256'])],
            targets=[target],host_runtime=old_manifest['host_dependencies'])
        self.write(self.system.path(i.WORKLOAD_POLICY),policy,0o640)
        self.write(self.system.path(i.WORKLOAD_HELPER),(old_release/'bin/climax-workload-launcher').read_bytes(),0o4755)
        enrollment=dict(schema='climax.packaged-native-host/2',identity={'profile':{'generation':'1'}},workload=dict(schema='climax.workload-context/2',profile_sha256=i.digest(profile),target=target))
        self.write(self.root_native/'config/enrollment.json',enrollment)
        for name in ['users','grants','store','broker-floor','supervisor-floor']:self.write(self.root_native/'state'/name,{'preserve':name})
        self.preserved={p:p.read_bytes() for p in (self.root_native/'state').iterdir()}
        self.preserved[self.root_native/'config/enrollment.json']=(self.root_native/'config/enrollment.json').read_bytes()
        self.preserved[self.system.path(locator['layout']['desired_view'])]=self.system.path(locator['layout']['desired_view']).read_bytes()
        self.foreign=self.system.path(i.UNIT_DIR/'foreign.service');self.write(self.foreign,b'foreign',0o644);self.preserved[self.foreign]=b'foreign'
        state=dict(schema='climax.install-transaction/1',plan=self.plan,plan_sha256=i.digest(i.canonical(self.plan)),resources=resources,pending=None,
            phase='services_published',service_publication=dict(release_sha256=self.old_sha,activation_digest='9'*64,primary='connection-0'))
        i.checkpoint(rootconfig/'install-transaction.json',state,self.system)
        self.request=dict(schema='climax.activation-request/1',transaction_id='switch-one',expected_binding=i.digest(i.canonical(old)),
            expected_activation='9'*64,candidate=self.new_sha,fallback=self.old_sha,current=self.new_sha,mode='active',retained=[],
            enabled_writes={},required_recovery={},authority=None,qualification={'path':'/unused/fixture','sha256':'5'*64})
        self.request_path=self.root/'request.json';self.write(self.request_path,self.request)
        patch('platform_contract.profile_row',return_value=dict(path='provenance/linux-separated-workload-profile.json',sha256=i.digest(profile))).start()
        patch.object(i,'validate_package',side_effect=lambda path,sha,*,purpose='production',probe_runtime=True:json.loads((path/'manifest.json').read_bytes())).start()
        patch.object(i,'verify_installed_code',side_effect=lambda path,sha,*,purpose='production':json.loads((path/'manifest.json').read_bytes())).start()
        patch.object(self.system,'validate_slot',return_value=None).start()
        patch.object(self.system,'validate_cohort_policy',return_value=None).start()
        patch.object(self.system,'validate_verifiers',return_value=None).start()
        patch.object(h,'upgrade_api',return_value=types.SimpleNamespace(sync=i.sync,effective_enrollment=lambda value:value)).start()
        self.api=h.activation_api();self.events=[];self.cut=None
        self.system.cohort_transition=self.native
        def status_command(*args):
            current=json.loads((self.root_native/'installation.json').read_bytes())
            return dict(status,current=current['release'],activation_digest=current['activation_digest'])
        self.system.control_command=status_command
        self.system.current_status=lambda *args:dict(status_command(*args),schema='climax.current-deployment/1',current_bound=True)
        original_service=self.system.service
        def service(action,name):self.events.append('service.'+action+':'+str(name));original_service(action,name)
        self.system.service=service
        # Only service observations are modeled. Keep the production wait loop
        # and its deadline/error handling, but never inspect installed systemd
        # state after a fixture-only service start.
        def startup_pending(*,timeout,unit='climax-host.service',require_live=False):
            self.assertIn(unit,('climax-host.service','climax-authority.service'))
            self.assertGreater(timeout,0)
            self.assertIs(type(require_live),bool)
            self.assertIn(('start',unit),self.system.calls)
        def observer_ready(release,observed_locator):
            self.assertTrue(release.is_relative_to(self.root))
            self.assertEqual(observed_locator,self.locator)
            self.assertIn(('start','climax-host.service'),self.system.calls)
            return True
        self.system.host_startup_pending=startup_pending
        self.system.readiness_observer_can_start=observer_ready
        return state

    def event(self,name):
        self.events.append(name)
        if self.cut==name:self.cut=None;raise OSError('fixture-cut:'+name)

    def native(self,release,manifest,locator,request,exchange):
        root=self.root_native;path=root/'lifecycle/transition.json';api=self.api
        class Channel:
            def exchange(_,phase,intent):
                self.event('native.'+phase+'.before');exchange(phase,api.sha(intent['activation']));self.event('native.'+phase+'.ack')
        with h.launcher_lease(root):
            self.event('launcher.held')
            with api.lease(root) as locked:
                self.event('writer.held')
                receipt=root/'lifecycle/transactions'/request['transaction_id']
                receipt=receipt.with_suffix('.json')
                if receipt.exists() and not path.exists():
                    result=h.load(receipt)['result'];exchange('verify',result['activation_digest']);return result
                if path.exists():intent=h.load(path)
                else:
                    old=h.load(root/'installation.json');epoch=old['activation_epoch']+1
                    proofs={'authority':self.authority_report()} if hasattr(self,'authority_report') else {}
                    expected=request.get('cohort',{}).get('configuration')
                    if expected is not None:
                        proof=proofs['authority']
                        h.require(proof['control_revision']==expected['control_revision'] and proof['configuration']==
                            dict(desired_revision=expected['desired_revision'],desired_sha256=expected['desired_sha256']),'activation_configuration_changed')
                    value=dict(schema='climax.production-activation/1',root=str(root),release_store=str(i.RELEASES),current=request['current'],
                        transaction_id=request['transaction_id'],epoch=epoch,mode=request['mode'])
                    new=dict(old,release=request['current'],revision=old['revision']+1,activation_epoch=epoch,activation_digest=api.sha(value))
                    intent=dict(schema='climax.activation-transition/1',request=request,old=old,new=new,activation=value,proofs=proofs)
                    api.atomic(path,intent,locked,self.event,'intent')
                Channel().exchange('publish',intent)
                return api.commit(root,intent,locked,self.event,Channel())

    def switch(self,**kwargs):return i.switch_release(Path('/input/new'),self.request_path,self.system,**kwargs)

    def assert_complete(self):
        self.assertFalse((self.root_native/'lifecycle/transition.json').exists())
        current=json.loads((self.root_native/'installation.json').read_bytes());self.assertEqual(current['release'],self.new_sha)
        self.assertEqual(self.api.selection(self.root_native)['current'],self.new_sha)
        state=i.recover_checkpoint(self.system.path(i.CONFIG/'install-transaction.json'),self.system)
        self.assertEqual(state['cohort_switch']['phase'],'complete')
        self.assertEqual(self.system.path(i.PUBLIC_COMMAND).read_bytes(),i.command_launcher({'release_sha256':self.new_sha}))
        for row in state['cohort_switch']['files']:self.assertEqual(self.system.path(row['path']).read_bytes(),bytes.fromhex(row['after_hex']))
        self.assertEqual({p:p.read_bytes() for p in self.preserved},self.preserved)

    def selected_recovery_subject(self):
        state=self.subject();self.third_sha='c'*64
        self.third=self.system.path(i.RELEASES/self.third_sha)
        self.write(self.third/'historical-evidence',b'original evidence',0o444)
        self.request['retained']=sorted([self.old_sha,self.new_sha]);self.write(self.request_path,self.request)
        plan={'schema':'climax.guided-update/2','request':copy.deepcopy(self.request),
              'retention':{'mode':'selected-recovery','before':sorted([self.old_sha,self.third_sha])}}
        state['guided_update']={'plan':plan,'approval':i.digest(i.canonical(plan))}
        i.checkpoint(self.system.path(i.CONFIG/'install-transaction.json'),state,self.system)
        return state

    def test_selected_recovery_removes_only_logical_third_identity(self):
        self.selected_recovery_subject()
        roots={path:path.read_bytes() for path in self.system.path(i.RELEASES).rglob('*') if path.is_file()}
        self.switch();self.switch();self.assert_complete()
        saved=i.recover_checkpoint(self.system.path(i.CONFIG/'install-transaction.json'),self.system)
        self.assertEqual(saved['cohort_switch']['request']['retained'],sorted([self.old_sha,self.new_sha]))
        self.assertEqual({path:path.read_bytes() for path in roots},roots)
        self.assertEqual(saved['guided_update']['plan']['retention']['before'],sorted([self.old_sha,self.third_sha]))

    def test_selected_recovery_old_dependency_blocks_before_publication(self):
        self.selected_recovery_subject();original=i.prepare_cohort
        def with_dependency(*args,**kwargs):
            files,publication=original(*args,**kwargs)
            row=next(row for row in files if row['kind']=='workload_policy')
            value=json.loads(bytes.fromhex(row['after_hex']))
            value['host_runtime']=[{'path':str(i.RELEASES/self.third_sha/'lib.so'),'sha256':'1'*64}]
            raw=i.canonical(value);row.update(after_hex=raw.hex(),after_sha256=i.digest(raw))
            return files,publication
        with patch.object(i,'prepare_cohort',side_effect=with_dependency):
            with self.assertRaisesRegex(ValueError,'retention_dependency_required'):
                self.switch()
        self.assertFalse(any(action=='stop' for action,name in self.system.calls))
        self.assertFalse((self.root_native/'lifecycle/transition.json').exists())
        self.assertEqual(h.load(self.root_native/'installation.json'),self.old)
        # The frozen bad after-image cannot become admissible by resuming.
        with self.assertRaisesRegex(ValueError,'retention_dependency_required'):self.switch()
        self.assertEqual((self.third/'historical-evidence').read_bytes(),b'original evidence')

    def test_selected_recovery_does_not_bypass_live_owner_or_writer_lease(self):
        self.selected_recovery_subject()
        with patch.object(self.system,'inactive',return_value=False),patch.object(h,'code_custody'):
            with self.assertRaisesRegex(ValueError,'cohort_native_busy'):self.switch()
        lock=self.root_native/'lifecycle/writer.lock';self.write(lock,b'')
        with lock.open('rb') as shared:
            fcntl.flock(shared,fcntl.LOCK_SH|fcntl.LOCK_NB)
            with self.assertRaises(BlockingIOError):self.switch()
        self.assertFalse((self.root_native/'lifecycle/transition.json').exists())
        self.assertEqual(h.load(self.root_native/'installation.json'),self.old)
        self.assertEqual((self.third/'historical-evidence').read_bytes(),b'original evidence')

    def test_selected_recovery_resume_boundaries_keep_exact_request_and_data(self):
        for cut in ['intent.durable','native.publish.ack','activation.written','floor.written','receipt.written']:
            fixture=CohortSwitchTests();fixture.setUp()
            try:
                fixture.selected_recovery_subject();request=copy.deepcopy(fixture.request);fixture.cut=cut
                with self.subTest(cut=cut):
                    with self.assertRaisesRegex(OSError,'fixture-cut'):fixture.switch()
                    fixture.switch();fixture.switch();fixture.assert_complete()
                    saved=i.recover_checkpoint(fixture.system.path(i.CONFIG/'install-transaction.json'),fixture.system)
                    self.assertEqual(saved['cohort_switch']['request'],request)
                    self.assertEqual((fixture.third/'historical-evidence').read_bytes(),b'original evidence')
            finally:fixture.doCleanups()

    def test_reviewed_transaction_is_checked_on_both_sides_of_recovery(self):
        self.subject()
        other=dict(self.request,transaction_id='update-'+'e'*32)
        self.assertNotEqual(other,self.request)
        self.request_path.write_bytes(i.canonical(other))
        with patch.object(i,'recover_checkpoint') as recover:
            with self.assertRaisesRegex(ValueError,'lifecycle_approval_changed'):
                self.switch(reviewed_request=self.request)
            recover.assert_not_called()
        self.request_path.write_bytes(i.canonical(self.request))
        recover=i.recover_checkpoint
        def changed(*args,**kwargs):
            state=recover(*args,**kwargs)
            self.request_path.write_bytes(i.canonical(other))
            return state
        with patch.object(i,'recover_checkpoint',side_effect=changed),patch.object(i,'verify_cohort_candidate') as probe:
            with self.assertRaisesRegex(ValueError,'lifecycle_approval_changed'):
                self.switch(reviewed_request=self.request)
            probe.assert_not_called()
        self.assertFalse(self.system.calls)

    def test_migration_plan_binds_request_before_recovery_and_probe(self):
        self.subject()
        request=dict(self.request,fallback=None)
        plan=types.SimpleNamespace(check=lambda:None,value=dict(transaction_id=request['transaction_id'],
            qualification=dict(release_sha256=request['current']),
            expected=dict(binding_sha256=request['expected_binding'],activation_sha256=request['expected_activation'])))
        def migrate():
            i._switch_release(Path('/input/new'),self.request_path,self.system,storage={'plan':plan,'fd':9})
        with patch.object(i,'recover_checkpoint',side_effect=AssertionError('unexpected recovery')) as recover:
            for key,value in dict(transaction_id='other',candidate=self.old_sha,current=self.old_sha,
                                  fallback=self.old_sha,expected_binding='a'*64,expected_activation='b'*64).items():
                with self.subTest(field=key):
                    self.request_path.write_bytes(i.canonical(dict(request,**{key:value})))
                    with self.assertRaisesRegex(ValueError,'migration_original_cohort'):
                        migrate()
            recover.assert_not_called()
        self.request_path.write_bytes(i.canonical(request))
        recover=i.recover_checkpoint
        def changed(*args,**kwargs):
            state=recover(*args,**kwargs)
            self.request_path.write_bytes(i.canonical(dict(request,transaction_id='other')))
            return state
        with patch.object(i,'recover_checkpoint',side_effect=changed) as read,patch.object(i,'checkpoint') as save,patch.object(i,'verify_cohort_candidate') as probe:
            with self.assertRaisesRegex(ValueError,'migration_original_cohort'):
                migrate()
            read.assert_called_once();save.assert_not_called();probe.assert_not_called()
        self.assertFalse(self.system.calls)

    def test_advanced_switch_freezes_external_selection_before_checkpoint_or_runtime_probe(self):
        self.subject()
        def advanced(manifest,sidecar=None):
            return i._switch_release(Path('/input/new'),self.request_path,self.system,external_approval=(manifest,sidecar))
        with patch.object(i,'recover_checkpoint') as recover,patch.object(i,'verify_cohort_candidate') as probe:
            for pin,proof in [(None,None),(self.old_sha,'5'*64),(self.new_sha,None),(self.new_sha,'6'*64)]:
                with self.subTest(pin=pin,proof=proof),self.assertRaisesRegex(ValueError,'release_(approval_mismatch|independent_digest_required)'):
                    advanced(pin,proof)
            recover.assert_not_called();probe.assert_not_called()
        self.request['qualification']['sha256']=i.digest(i.canonical({}))
        self.write(self.request_path,self.request)
        with patch('platform_contract.read_qualification',return_value={'sha256':'5'*64}),patch.object(i,'verify_cohort_candidate') as probe:
            with self.assertRaisesRegex(ValueError,'release_evidence_digest_required'):advanced(self.new_sha)
            probe.assert_not_called()
        recover=i.recover_checkpoint
        def change(*args,**kwargs):
            self.write(self.request_path,dict(self.request,transaction_id='another-request'))
            return recover(*args,**kwargs)
        with patch.object(i,'recover_checkpoint',side_effect=change),patch.object(i,'verify_cohort_candidate') as probe:
            with self.assertRaisesRegex(ValueError,'release_approval_mismatch'):advanced(self.new_sha)
            probe.assert_not_called()
        self.write(self.request_path,self.request)
        advanced(self.new_sha);advanced(self.new_sha);self.assert_complete()

    def test_advanced_interruption_after_release_rename_recovers_only_original_evidence(self):
        from test_release_delivery import DeliveryFixture
        from platform_contract import read_qualification
        self.subject()
        external=types.SimpleNamespace(root=self.next_source.parent,identity=self.new_sha,
            target=f'linux-{os.uname().machine}-glibc',manifest={'target_build':{'build_lock_sha256':'b'*64}})
        evidence=DeliveryFixture.receipt(external)
        raw=i.canonical(evidence);pin=i.digest(raw)
        self.request['qualification']['sha256']=pin
        self.write(self.request_path,self.request)
        self.write(self.system.path(self.request['qualification']['path']),raw)
        release=self.system.path(i.RELEASES/self.new_sha)
        sidecar=release.with_suffix('.qualification.json')
        original=external.root/sidecar.name
        prior=i.validate_package
        def validate(path,identity,*,qualification_sha256=None,**options):
            if qualification_sha256 is None:return prior(path,identity,**options)
            self.assertEqual(qualification_sha256,pin)
            self.assertEqual(read_qualification(path,identity,expected_sha256=pin)['record'],evidence)
            self.assertEqual(i.digest((path/'manifest.json').read_bytes()),self.new_sha)
            return self.new_manifest
        prior_privilege=self.system.privileged
        def privileged(manifest,*,qualification=None,**options):
            if qualification is None:return prior_privilege(manifest,**options)
            self.assertEqual(qualification,evidence)
            self.assertEqual(manifest['qualification'],'fixture-only')
        def apply():
            return i._switch_release(Path('/input/new'),self.request_path,self.system,
                external_approval=(self.new_sha,pin))
        publish=i.atomic_new_file
        def interrupt(path,*args,**kwargs):
            if path==sidecar:raise OSError('cut-after-rename')
            return publish(path,*args,**kwargs)
        with patch.object(i,'validate_package',side_effect=validate),patch.object(self.system,'privileged',side_effect=privileged):
            with patch.object(i,'atomic_new_file',side_effect=interrupt):
                with self.assertRaisesRegex(OSError,'cut-after-rename'):apply()
            self.assertTrue(release.is_dir());self.assertFalse(sidecar.exists())
            self.write(original,dict(evidence,evidence_sha256='e'*64),0o444)
            with self.assertRaisesRegex(ValueError,'qualification_changed'):apply()
            self.assertFalse(sidecar.exists())
            self.write(original,raw,0o444)
            self.write(sidecar,dict(evidence,evidence_sha256='d'*64),0o444)
            with self.assertRaisesRegex(ValueError,'qualification_changed'):apply()
            self.assertNotEqual(sidecar.read_bytes(),raw)
            sidecar.unlink()  # remove only the substitution injected above
            apply();self.assertEqual(sidecar.read_bytes(),raw)
            original.unlink()  # completed replay must use the installed pair
            apply();self.assert_complete()
            self.assertEqual(sidecar.read_bytes(),raw)

    def test_advanced_switch_cli_requires_an_independent_digest_before_lease(self):
        with patch.object(sys,'argv',['install.py','switch-release','--package','/input/new','--activation-request','/request']), \
                patch.object(i,'System') as system,patch('sys.stderr'):
            with self.assertRaises(SystemExit) as error:i.main()
            self.assertEqual(error.exception.code,2);system.assert_not_called()

    def test_single_fence_publishes_complete_cohort_before_tuple_and_preserves_state(self):
        self.subject();result=self.switch();self.assertFalse(result['qualification']);self.assert_complete()
        self.assertLess(self.events.index('service.stop:climax-host.service'),self.events.index('writer.held'))
        self.assertLess(self.events.index('intent.durable'),self.events.index('native.publish.before'))
        self.assertLess(self.events.index('native.publish.ack'),self.events.index('legacy_fence.written'))
        self.assertFalse(any(action=='start' for action,name in self.system.calls))
        self.switch();self.switch();self.assert_complete()

    def test_ordinary_switch_and_completed_replay_never_dispatch_archive_pruning(self):
        self.subject()
        tx = self.request['transaction_id']
        history = [
            self.root_native / 'state/broker/receipt',
            self.root_native / f'state/.broker-{tx}.retired/receipt',
            self.root_native / f'lifecycle/.execution-{tx}/broker-control.json',
        ]
        for path in history:
            self.write(path, str(path).encode())

        def snapshot():
            return [(path.stat().st_ino, path.read_bytes()) for path in history]

        original = snapshot()
        for phase in ('commit', 'completed replay'):
            with self.subTest(phase=phase):
                self.assertTrue(self.switch()['stores_preserved'])
                self.assert_complete()
                self.assertEqual(snapshot(), original)

    def test_fixture_published_directories_match_installer_without_changing_private_inputs(self):
        self.subject();release=self.system.path(i.RELEASES/self.old_sha)
        self.assertEqual((self.root/'input/old').stat().st_mode & 0o777,0o700)
        self.assertEqual(self.next_source.stat().st_mode & 0o777,0o700)
        for directory in [release,*[p for p in release.rglob('*') if p.is_dir()]]:
            self.assertEqual(directory.stat().st_mode & 0o777,0o755)

    def test_prepared_guard_refusal_resumes_original_and_repeats_terminal(self):
        self.subject()
        original=self.request_path.read_bytes()
        with patch.object(self.system,'cohort_stop_guard',side_effect=ValueError('cohort_host_unit_changed')):
            with self.assertRaisesRegex(ValueError,'cohort_host_unit_changed'):self.switch(start=True)
        journal=self.system.path(i.CONFIG/'install-transaction.json')
        prepared=i.recover_checkpoint(journal,self.system)['cohort_switch']
        self.assertEqual(prepared['phase'],'prepared')
        self.assertFalse(prepared.get('safe_stop'))
        self.assertEqual(prepared['completed'],[])
        self.assertEqual(prepared['request'],json.loads(original))
        self.assertEqual(h.load(self.root_native/'installation.json'),self.old)
        self.switch(start=True);self.assert_complete()
        self.events.clear()
        self.switch(start=True);self.assert_complete()
        self.assertFalse(any(name.startswith('native.') for name in self.events))
        self.assertEqual(self.request_path.read_bytes(),original)
        final=i.recover_checkpoint(journal,self.system)['cohort_switch']
        self.assertEqual(final['transaction'],prepared['transaction'])
        self.assertEqual(final['request'],prepared['request'])

    def test_every_native_boundary_cut_reconciles_twice_without_mixed_start(self):
        probe=CohortSwitchTests();probe.setUp()
        try:probe.subject();probe.switch();events=list(dict.fromkeys(probe.events))
        finally:probe.doCleanups()
        cuts=[n for n in events if not n.startswith('service.')]
        for cut in cuts:
            fixture=CohortSwitchTests();fixture.setUp()
            try:
                fixture.subject();fixture.cut=cut
                with self.subTest(cut=cut):
                    with self.assertRaisesRegex(OSError,'fixture-cut'):fixture.switch()
                    fixture.switch();fixture.switch();fixture.assert_complete()
                    self.assertFalse(any(a=='start' for a,n in fixture.system.calls))
            finally:fixture.doCleanups()
        print('cohort native cuts:',len(cuts))

    def test_root_file_rename_ack_loss_reconciles_twice(self):
        probe=CohortSwitchTests();probe.setUp()
        try:probe.subject();probe.switch();paths=[r['path'] for r in i.recover_checkpoint(probe.system.path(i.CONFIG/'install-transaction.json'),probe.system)['cohort_switch']['files'] if r['kind']!='connection_projection']
        finally:probe.doCleanups()
        for path in paths:
            fixture=CohortSwitchTests();fixture.setUp()
            try:
                fixture.subject();original=i.replace_managed_file;failed=False
                def cut(target,*args,**kwargs):
                    nonlocal failed
                    original(target,*args,**kwargs)
                    if str(target)==str(fixture.system.path(path)) and not failed:failed=True;raise OSError('root-ack-loss')
                with patch.object(i,'replace_managed_file',side_effect=cut):
                    with self.assertRaisesRegex(OSError,'root-ack-loss'):fixture.switch()
                self.assertTrue((fixture.root_native/'lifecycle/transition.json').exists())
                fixture.switch();fixture.switch();fixture.assert_complete()
            finally:fixture.doCleanups()

    def test_unit_rename_loss_refreshes_stopped_manager_before_native_resume(self):
        self.subject()
        unit=self.system.path(i.UNIT_DIR/'climax-host.service')
        previous=unit.read_bytes()
        replace=i.replace_managed_file
        def cut(path,*args,**kwargs):
            replace(path,*args,**kwargs)
            if path==unit:raise OSError('unit-rename')
        with patch.object(i,'replace_managed_file',side_effect=cut):
            with self.assertRaisesRegex(OSError,'unit-rename'):self.switch()
        self.assertNotEqual(previous,unit.read_bytes())
        original=(self.root_native/'lifecycle/transition.json').read_bytes()
        native=self.system.cohort_transition
        service=self.system.service
        loaded=previous
        def reload(action,name):
            nonlocal loaded
            if action=='daemon-reload':
                self.assertEqual((self.root_native/'lifecycle/transition.json').read_bytes(),original)
                loaded=unit.read_bytes()
            service(action,name)
        def strict(*args,**kwargs):
            if loaded!=unit.read_bytes():raise ValueError('host_custody_unit')
            return native(*args,**kwargs)
        self.system.cohort_transition=strict
        self.system.service=reload
        successor=unit.read_bytes()
        unit.write_bytes(b'foreign')
        with self.assertRaisesRegex(ValueError,'managed_file_changed'):self.switch()
        self.assertEqual(loaded,previous)
        self.assertEqual(unit.read_bytes(),b'foreign')
        unit.write_bytes(successor)
        def lost(action,name):
            if action=='daemon-reload':raise OSError('lost-reload')
            service(action,name)
        with patch.object(self.system,'service',side_effect=lost):
            with self.assertRaisesRegex(OSError,'lost-reload'):self.switch()
        self.assertEqual(loaded,previous)
        self.assertEqual((self.root_native/'lifecycle/transition.json').read_bytes(),original)
        self.switch()
        self.assert_complete()
        self.switch()
        self.assert_complete()

    def test_unit_receipts_survive_interruption_before_reload(self):
        self.subject()
        service=self.system.service
        def interrupt(action,name):
            if action=='daemon-reload':raise OSError('before-reload')
            service(action,name)
        with patch.object(self.system,'service',side_effect=interrupt):
            with self.assertRaisesRegex(OSError,'before-reload'):self.switch()
        saved=i.recover_checkpoint(self.system.path(i.CONFIG/'install-transaction.json'),self.system)['cohort_switch']
        self.assertEqual(saved['phase'],'publishing')
        self.assertEqual(saved['completed'],[row['path'] for row in saved['files']])
        with patch.object(self.system,'service') as effect:
            def busy():raise ValueError('cohort_owner_live_or_unknown')
            with self.assertRaisesRegex(ValueError,'cohort_owner_live_or_unknown'):
                i.reload_interrupted_units(self.system,saved,busy,lambda:None)
            invalid=dict(saved,completed=saved['completed'][1:])
            with self.assertRaisesRegex(ValueError,'cohort_publication_prefix'):
                i.reload_interrupted_units(self.system,invalid,lambda:None,lambda:None)
            effect.assert_not_called()
        self.events.clear()
        native=self.system.cohort_transition
        def assert_reloaded(*args,**kwargs):
            self.assertIn('service.daemon-reload:None',self.events)
            return native(*args,**kwargs)
        self.system.cohort_transition=assert_reloaded
        self.switch()
        self.assert_complete()

    def test_foreign_root_edit_is_preserved_and_no_tuple_publication(self):
        self.subject();path=self.system.path(i.UNIT_DIR/'climax-host.service');path.write_bytes(b'root changed')
        with self.assertRaisesRegex(ValueError,'cohort_file_not_owned'):self.switch()
        self.assertEqual(path.read_bytes(),b'root changed');self.assertEqual(h.load(self.root_native/'installation.json'),self.old)

    def test_foreign_installed_command_refuses_before_native_publication(self):
        self.subject();path=self.system.path(i.PUBLIC_COMMAND);path.write_bytes(b'foreign command')
        with self.assertRaisesRegex(ValueError,'cohort_command_changed'):self.switch()
        self.assertEqual(path.read_bytes(),b'foreign command');self.assertEqual(h.load(self.root_native/'installation.json'),self.old)
        self.assertFalse(any(action=='stop' for action,name in self.system.calls))

    def test_live_or_unknown_service_and_racing_writer_publish_nothing(self):
        self.subject()
        with patch.object(self.system,'inactive',return_value=False),patch.object(h,'code_custody'):
            with self.assertRaisesRegex(ValueError,'cohort_native_busy'):self.switch()
        lock=self.root_native/'lifecycle/writer.lock';self.write(lock,b'')
        with lock.open('rb') as shared:
            fcntl.flock(shared,fcntl.LOCK_SH|fcntl.LOCK_NB)
            with self.assertRaises(BlockingIOError):self.switch()
        self.assertFalse((self.root_native/'lifecycle/transition.json').exists());self.assertEqual(h.load(self.root_native/'installation.json'),self.old)

    def test_desired_executable_and_stable_authority_override_rejected(self):
        self.subject();self.config['connections']['connection-0']['settings']['boundary']['tunnel_client']='/foreign'
        self.write(self.system.path(self.locator['layout']['desired_view']),self.config)
        with self.assertRaisesRegex(ValueError,'desired_executable_override'):self.switch()

    def test_unknown_bytes_after_partial_publication_stay_fenced(self):
        self.subject();self.cut='native.publish.ack'
        with self.assertRaises(OSError):self.switch()
        path=self.system.path(i.WORKLOAD_POLICY);foreign=b'foreign root bytes';path.write_bytes(foreign)
        with self.assertRaisesRegex(ValueError,'managed_file_changed'):self.switch()
        self.assertEqual(path.read_bytes(),foreign);self.assertTrue((self.root_native/'lifecycle/transition.json').exists())
        self.assertEqual(h.load(self.root_native/'installation.json'),self.old)

    def test_staging_abort_preserves_old_cohort_and_published_abort_refuses(self):
        self.subject()
        with patch.object(self.system,'inactive',return_value=False),patch.object(h,'code_custody'):
            with self.assertRaisesRegex(ValueError,'cohort_native_busy'):self.switch()
        self.assertTrue(i.abort_switch(self.system)['staging_aborted'])
        self.assertTrue(i.abort_switch(self.system)['staging_aborted'])
        self.assertEqual(h.load(self.root_native/'installation.json'),self.old)
        self.assertEqual({p:p.read_bytes() for p in self.preserved},self.preserved)
        with self.assertRaisesRegex(ValueError,'cohort_transaction_aborted'):self.switch()

    def test_explicit_start_happens_only_after_coherent_tuple_and_root_barriers(self):
        self.subject();self.switch(start=True);self.assert_complete()
        first_start=next(index for index,name in enumerate(self.events) if name.startswith('service.start:'))
        self.assertGreater(first_start,self.events.index('intent.removal_durable'))

    def test_each_root_replacement_fsync_failure_repeats_real_barriers(self):
        probe=CohortSwitchTests();probe.setUp();counter=0;active=False;real_fsync=os.fsync;real_replace=i.replace_managed_file
        def observed_fsync(fd):
            nonlocal counter
            if active:counter+=1
            return real_fsync(fd)
        def observed_replace(*args,**kwargs):
            nonlocal active
            active=True
            try:return real_replace(*args,**kwargs)
            finally:active=False
        try:
            probe.subject()
            with patch.object(i,'replace_managed_file',side_effect=observed_replace),patch.object(os,'fsync',side_effect=observed_fsync):probe.switch()
        finally:probe.doCleanups()
        for cut in range(1,counter+1):
            fixture=CohortSwitchTests();fixture.setUp();count=0;active=False;fired=False
            def fsync(fd):
                nonlocal count,fired
                if active:
                    count+=1
                    if count==cut and not fired:fired=True;raise OSError('root-fsync-cut')
                return real_fsync(fd)
            def replace(*args,**kwargs):
                nonlocal active
                active=True
                try:return real_replace(*args,**kwargs)
                finally:active=False
            try:
                fixture.subject()
                with patch.object(i,'replace_managed_file',side_effect=replace),patch.object(os,'fsync',side_effect=fsync):
                    with self.assertRaisesRegex(OSError,'root-fsync-cut'):fixture.switch()
                fixture.switch();fixture.switch();fixture.assert_complete()
            finally:fixture.doCleanups()
        print('cohort root replacement fsync cuts:',counter)


if __name__=='__main__':unittest.main()
