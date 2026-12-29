"""Guided update and live readiness. Native/service effects are modeled."""
import copy,json,os,tempfile,time,types,unittest
from contextlib import nullcontext
from pathlib import Path
from unittest.mock import patch
import install as i
import setup as s
import host as h
import test_cohort_switch as c

class GuidedUpdateTests(c.CohortSwitchTests):
    def subject(self):
        source=Path(__file__).parent
        self.package_payloads={name:(source/name).read_bytes() for name in (
            'install.py','setup.py','host.py','completion_storage.py','release_compatibility.py','installer_checkpoint.py','compatibility.json')}
        from test_guided_update_reader_contract import staged_sources
        self.package_payloads.update(staged_sources())
        if getattr(self,'checkpoint_profile',False):
            self.package_payloads['compatibility.json']=(source/'compatibility-checkpoint.json').read_bytes()
        self.manifest['guided_update_contract']=copy.deepcopy(i.GUIDED_UPDATE_READER)
        self.manifest['guided_reactivation_contract']=copy.deepcopy(i.GUIDED_REACTIVATION_READER)
        state=super().subject()
        import test_setup
        chosen=test_setup.selected();chosen['purpose']='production'
        intent=dict(schema=s.CURRENT_SCHEMA,startup_observation=i.startup_observation_policy(7),artifact='/input/old',release_sha256=self.plan['release_sha256'],platform='linux-x86_64-glibc',choices=chosen,
            operator=self.plan['accounts']['operator'],hostname=self.plan['hostname'],identity_seed='1'*32,created_ms=1,certificate_expires_ms=9999999999999,qualification=None,qualification_sha256=None)
        state['setup']=dict(schema='climax.guided-setup/1',intent=intent,intent_sha256=i.digest(i.canonical(intent)),phase='complete',approvals={'installation':i.digest(i.canonical(intent))},requests={},completed={'management':{}},waiting=None,last_error=None)
        evidence=dict(schema='climax.single-release-qualification/1',current=self.old_sha,interrupted_transition='passed',evidence_level='modeled_only')
        policy=json.loads(self.package_payloads['compatibility.json'])
        self.active=dict(current=self.old_sha,candidate=self.old_sha,fallback=None,mode='active',epoch=1,transaction_id='old',
            requirements={'schema':'climax.recovery-requirements/1','domains':{d:dict(store_format=policy['domains'][d]['store_format'],history=[v],enabled_writes=[v],recovery=[]) for d,v in [('authority','configuration/3'),('broker','broker.history/1'),('supervisor','supervisor.physical-journal/1')]}},
            qualification={'sha256':i.digest(i.canonical(evidence)),'record':evidence})
        self.old['activation_digest']=i.digest(i.canonical(self.active));self.write(self.root_native/'installation.json',self.old);self.write(self.root_native/'lifecycle/activation.json',self.active)
        status=self.system.current_status(self.package,self.manifest,self.locator)
        self.system.current_status=lambda *a,**kw:dict(status,activation_digest=h.load(self.root_native/'installation.json')['activation_digest'],current=h.load(self.root_native/'installation.json')['release'],fallback=None)
        patch('platform_contract.qualification_record',side_effect=lambda m,current,candidate,fallback,purpose,supplied=None,**kw:supplied or dict(schema='climax.single-release-qualification/1',current=current,interrupted_transition='passed',evidence_level='modeled_only')).start()
        # These tests own root publication/policy/resume behavior. Actual native
        # profile admission, stopped-store funding and live service observation
        # have separate focused tests; never execute fixture native images.
        patch('completion_storage.load_release_profile',return_value={'fixture':'profile admission modeled'}).start()
        patch('completion_storage.lifecycle_prepare_stopped',return_value={'fixture':'native funding modeled'}).start()
        patch('completion_storage.setup_runtime_handoff',side_effect=lambda system,saved,exchange,stopped:exchange).start()
        patch('completion_storage.setup_runtime',return_value=None).start()
        self.system.setup_readiness=lambda *args,**kwargs:{'management_available':True,
            'execution_ready':kwargs['execution'],'readiness':'execution_ready' if kwargs['execution'] else 'management_ready'}
        def verified(path,expected,**kwargs):
            raw=path.read_bytes() if path.name=='manifest.json' else (path/'manifest.json').read_bytes()
            self.assertEqual(i.digest(raw),expected)
            return json.loads(raw)
        patch.object(h,'verified_release_files',side_effect=verified).start()
        self.system.path(s.PRIVATE).mkdir(mode=0o700)
        state['service_publication']['activation_digest']=self.old['activation_digest']
        config=Path(self.locator['layout']['host_root'])/'config/native-execution.json'
        transport={'socket':'/var/lib/climax/ipc/host/native.sock','peer_uids':sorted(slot['backend']['uid'] for slot in self.slots.values()),'gid':self.locator['native_group']['gid']}
        self.write(self.system.path(config),transport)
        state['resources'].append({'kind':'native_execution','path':str(config),'sha256':i.digest(i.canonical(transport))})
        i.checkpoint(self.system.path(i.CONFIG/'install-transaction.json'),state,self.system);return state
    def test_generated_request_and_approval_bind_whole_successor(self):
        self.subject();planned=s.update_plan(Path('/input/new'),self.system);plan=planned['plan']
        self.assertEqual(plan['request']['expected_binding'],i.digest(i.canonical(self.old)))
        self.assertEqual(plan['request']['expected_activation'],self.old['activation_digest'])
        before=self.system.path(i.CONFIG/'install-transaction.json').read_bytes()
        with self.assertRaisesRegex(ValueError,'setup_approval_required'):s.apply_update(plan,'0'*64,self.system,start=False)
        self.assertEqual(self.system.path(i.CONFIG/'install-transaction.json').read_bytes(),before)
        result=s.apply_update(plan,planned['review']['approval_token'],self.system,start=False)
        self.assertTrue(result['stores_preserved']);self.assert_complete()
        self.assertEqual(s.load_state(self.system)['guided_update']['plan'],plan)
        self.assertEqual(self.system.path(plan['request_path']).read_bytes(),i.canonical(plan['request']))
    def test_changed_request_is_refused_before_switch_checkpoint(self):
        self.subject()
        planned=s.update_plan(Path('/input/new'),self.system)
        plan=planned['plan']
        publish=s.publish_activation_request
        def changed(system,reviewed):
            publish(system,reviewed)
            other=dict(reviewed['request'],transaction_id='update-'+'a'*32)
            self.assertNotEqual(other['transaction_id'],reviewed['request']['transaction_id'])
            h.activation_api().validate_request(other)
            system.path(reviewed['request_path']).write_bytes(i.canonical(other))
        with patch.object(s,'publish_activation_request',side_effect=changed):
            with self.assertRaisesRegex(ValueError,'lifecycle_approval_changed'):
                s.apply_update(plan,planned['review']['approval_token'],self.system,start=False)
        state=s.load_state(self.system)
        self.assertEqual(state['guided_update']['plan'],plan)
        self.assertNotIn('cohort_switch',state)
        self.assertEqual(self.system.calls,[])
        self.assertFalse(self.system.path(i.RELEASES/self.new_sha).exists())

    def test_installed_reinstall_and_resume_share_the_approved_update(self):
        self.subject()
        with patch.object(i,'System',return_value=self.system),patch.object(self.system,'lease',side_effect=nullcontext),patch('builtins.print'):
            self.assertEqual(s.reinstall_main(['--artifact','/input/new','--manifest-sha256',self.new_sha,'--yes','--json']),0)
            saved=s.load_state(self.system)['guided_update']
            calls=list(self.system.calls)
            with patch.object(i,'switch_release',side_effect=AssertionError('replayed activation')):
                self.assertEqual(s.reinstall_main(['--resume','--json']),0)
            self.assertEqual(s.load_state(self.system)['guided_update'],saved)
            self.assertEqual(self.system.calls,calls)
            self.assertEqual({path:path.read_bytes() for path in self.preserved},self.preserved)

    def test_ambiguous_reply_replays_original_generated_request(self):
        self.subject();planned=s.update_plan(Path('/input/new'),self.system);plan=planned['plan'];self.cut='native.publish.ack'
        with self.assertRaisesRegex(OSError,'fixture-cut') as caught:s.apply_update(plan,planned['review']['approval_token'],self.system,start=False)
        self.assertNotIn('recovery',h.cohort_diagnostic(caught.exception))
        saved=s.load_state(self.system)['guided_update'];self.assertEqual(saved['plan'],plan)
        with patch.object(s,'update_plan',side_effect=AssertionError('regenerated')):
            s.apply_update(saved['plan'],saved['approval'],self.system,start=False);s.apply_update(saved['plan'],saved['approval'],self.system,start=False)
        self.assert_complete()
    def test_reviewed_plan_still_cannot_choose_arbitrary_root_destination(self):
        self.subject();plan=s.update_plan(Path('/input/new'),self.system)['plan'];plan['request_path']='/etc/foreign.json'
        with self.assertRaisesRegex(ValueError,'guided_update_plan'):s.apply_update(plan,i.digest(i.canonical(plan)),self.system)
        self.assertFalse(self.system.path('/etc/foreign.json').exists())
    def test_committed_start_timeout_requires_original_update_without_republishing(self):
        self.subject();planned=s.update_plan(Path('/input/new'),self.system);plan=planned['plan']
        now=[0.];service=self.system.service
        def start(action,name):
            service(action,name)
            if (action,name)==('start','climax-host.service'):now[0]+=29.5
        def sleep(seconds):now[0]+=seconds
        with patch.object(i.time,'monotonic',side_effect=lambda:now[0]), \
                patch.object(i.time,'sleep',side_effect=sleep), \
                patch.object(self.system,'service',side_effect=start), \
                patch.object(self.system,'readiness_observer_can_start',return_value=False) as gate, \
                patch.object(self.system,'host_startup_pending'):
            for attempt in range(2):
                with self.assertRaises(h.StartupFailure) as caught:
                    s.apply_update(plan,planned['review']['approval_token'],self.system)
                diagnostic=h.cohort_diagnostic(caught.exception)
                self.assertEqual(diagnostic['recovery'],dict(operation='code_update',
                    publication='committed',original_operation_required=True))
                self.assertEqual(diagnostic['service_start']['stage'],'readiness_observer')
                self.assertEqual(diagnostic['service_start']['stage_elapsed_ms'],7000)
                self.assertEqual(diagnostic['service_start']['budget_elapsed_ms'],7000)
                self.assert_complete()
                self.assertNotIn(('start','climax-connections.service'),self.system.calls)
                self.assertEqual(s.load_state(self.system)['guided_update']['plan'],plan)
                if attempt==0:
                    committed=(self.root_native/'installation.json').read_bytes()
                    events=list(self.events)
                else:
                    self.assertEqual((self.root_native/'installation.json').read_bytes(),committed)
                    self.assertEqual([e for e in self.events if e.startswith('native.')],
                        [e for e in events if e.startswith('native.')])
            saved=s.load_state(self.system)['guided_update'];gate.return_value=True
            with patch.object(s,'update_plan',side_effect=AssertionError('must use original update')):
                result=s.apply_update(saved['plan'],saved['approval'],self.system)
        self.assertEqual(result['readiness'],'execution_ready')
        self.assertTrue(result['execution_ready'])
        self.assertEqual((self.root_native/'installation.json').read_bytes(),committed)
        self.assertEqual(self.system.path(plan['request_path']).read_bytes(),i.canonical(plan['request']))
        self.assertEqual([e for e in self.events if e.startswith('native.')],
            [e for e in events if e.startswith('native.')])
        self.assert_complete()

    def test_same_release_runtime_refresh_reuses_current_native_qualification(self):
        self.subject();planned=s.update_plan(i.RELEASES/self.old_sha,self.system)
        self.assertEqual(planned['plan']['evidence'],self.active['qualification']['record'])
        self.assertEqual(planned['plan']['request']['current'],self.old_sha)

    def test_committed_unready_observation_keeps_start_incomplete_until_original_resume(self):
        self.subject();planned=s.update_plan(Path('/input/new'),self.system);plan=planned['plan']
        with patch.object(self.system,'setup_readiness',side_effect=ValueError('fixture_execution_unavailable')):
            with self.assertRaises(h.StartupFailure):
                s.apply_update(plan,planned['review']['approval_token'],self.system)
        self.assert_complete()
        saved=s.load_state(self.system)['guided_update']
        self.assertIs(saved['services_start_complete'],False)
        self.assertEqual(saved['plan'],plan)
        committed=(self.root_native/'installation.json').read_bytes()
        publications=[event for event in self.events if event.startswith('native.')]
        with patch.object(s,'update_plan',side_effect=AssertionError('original intent only')):
            result=s._resume_update(s.load_state(self.system),self.system)
        self.assertTrue(result['execution_ready'])
        self.assertIs(s.load_state(self.system)['guided_update']['services_start_complete'],True)
        self.assertEqual((self.root_native/'installation.json').read_bytes(),committed)
        self.assertEqual([event for event in self.events if event.startswith('native.')],publications)

    def legacy_reader_subject(self):
        self.old_guided_update_reader={'schema':'climax.guided-update-reader/1',
            'read':['climax.guided-update/'+str(n) for n in range(1,9)]}
        return self.subject()

    def test_observation_precedes_lease_even_with_a_pending_checkpoint(self):
        self.subject()
        journal=self.system.path(i.CONFIG/'install-transaction.json')
        pending=journal.with_name(journal.name+'.pending')
        def snapshot():
            return {p:(p.lstat().st_ino,p.read_bytes()) for p in self.root.rglob('*') if p.is_file() and not p.is_symlink()}
        with patch.object(i,'System',return_value=self.system),patch('builtins.print'), \
             patch.object(self.system,'lease',side_effect=AssertionError('installer lease')), \
             patch.object(i,'recover_checkpoint',side_effect=AssertionError('checkpoint recovery')):
            before=snapshot()
            self.assertEqual(s._update_main(['--plan','--artifact','/input/new']),0)
            self.assertEqual(s.reactivation_main(['--plan'],reinstall=True),0)
            self.assertEqual(s.retention_main(['--plan']),0)
            with self.assertRaisesRegex(ValueError,'update_preview_requires_local_artifact'):
                s._update_main(['--plan'])
            self.assertEqual(snapshot(),before)
            current=json.loads(journal.read_bytes())
            self.write(pending,dict(current,journal_revision=current['journal_revision']+1))
            before=snapshot()
            for entry,args in ((s._update_main,['--plan','--artifact','/input/new']),(s._repair_main,['--plan']),
                               (s.reactivation_main,['--plan']),(s.retention_main,['--plan']),
                               (s.continuity_main,['plan']),(s.local_main,['status'])):
                with self.subTest(entry=entry.__name__),self.assertRaisesRegex(ValueError,'installer_checkpoint_pending'):
                    entry(args)
            self.assertEqual(snapshot(),before)

    def test_candidate_authentication_precedes_old_selection_and_pending_replay(self):
        self.legacy_reader_subject()
        journal=self.system.path(i.CONFIG/'install-transaction.json')
        pending=journal.with_name(journal.name+'.pending')
        current=json.loads(journal.read_bytes())
        self.write(pending,dict(current,journal_revision=current['journal_revision']+1))
        before=(journal.read_bytes(),pending.read_bytes())
        with patch.object(i,'System',return_value=self.system),patch.object(self.system,'lease',side_effect=lambda:nullcontext()):
            with patch.object(i,'installed_inputs',side_effect=AssertionError('legacy selection')), \
                 patch.object(s,'require_repair_code',side_effect=ValueError('lifecycle_repair_runner_changed')):
                with self.assertRaisesRegex(ValueError,'lifecycle_repair_runner_changed'):
                    s._repair_main(['--artifact','/input/new','--yes'])
            with patch.object(s,'require_repair_code'),patch.object(i,'recover_checkpoint',side_effect=AssertionError('replay')):
                with self.assertRaisesRegex(ValueError,'completion_original_lifecycle_required'):
                    s._repair_main(['--artifact','/input/new','--yes'])
        self.assertEqual((journal.read_bytes(),pending.read_bytes()),before)

    def test_preservation_approval_rechecks_observed_roles_and_required_store(self):
        self.subject()
        journal=self.system.path(i.CONFIG/'install-transaction.json');before=journal.read_bytes()
        planned=s.update_plan(Path('/input/new'),self.system)
        self.assertIn('Forward-only',json.dumps(planned['review']))
        self.assertEqual(planned['plan']['schema'],i.PRESERVATION_FORMAT)
        self.assertEqual(planned['plan']['lifecycle']['loss'],[])
        for field in ('roles','store_format'):
            plan=copy.deepcopy(planned['plan']);selection=plan['lifecycle']['selection']
            if field=='roles':
                self.assertTrue(selection['roles']);selection['roles'].pop()
            else:selection['requirements']['domains']['broker']['store_format']='climax.broker-store/2'
            plan['lifecycle']=i.reclassify_lifecycle(plan)
            with self.subTest(field=field),self.assertRaisesRegex(ValueError,'activation_stale_epoch|incompatible_store_format'):
                s.apply_update(plan,i.digest(i.canonical(plan)),self.system,start=False)
            self.assertEqual(journal.read_bytes(),before)
            self.assertFalse(self.system.path(plan['request_path']).exists())

    def test_legacy_selected_reader_requires_verified_package_entry(self):
        self.legacy_reader_subject()
        before=self.system.path(i.CONFIG/'install-transaction.json').read_bytes()
        with self.assertRaisesRegex(ValueError,'incompatible_reader'):
            s.update_plan(Path('/input/new'),self.system)
        with patch.object(s,'require_repair_code',side_effect=ValueError('lifecycle_repair_runner_changed')):
            with self.assertRaisesRegex(ValueError,'lifecycle_repair_runner_changed'):
                s.update_plan(Path('/input/new'),self.system,package_entry=True)
        self.assertEqual(self.system.path(i.CONFIG/'install-transaction.json').read_bytes(),before)
        self.assertEqual(self.system.calls,[])

    def test_legacy_healthy_install_updates_through_explicit_successor_package(self):
        self.legacy_reader_subject()
        # The fixture uses inert native/package images. Only executing-code
        # custody is modeled here; plan, reader, approval and cohort checks run.
        with patch.object(s,'require_repair_code') as runner:
            planned=s.update_plan(Path('/input/new'),self.system,package_entry=True)
            self.assertEqual(planned['plan']['completion_preparation']['entry'],'verified_package')
            self.assertIsNone(planned['plan']['completion_preparation']['repair'])
            result=s.apply_update(planned['plan'],planned['review']['approval_token'],self.system)
        self.assertTrue(result['execution_ready']);self.assertGreaterEqual(runner.call_count,2)
        self.assert_complete()

    def test_legacy_package_entry_resumes_same_request_after_pre_switch_cut(self):
        self.legacy_reader_subject()
        with patch.object(s,'require_repair_code'):
            planned=s.update_plan(Path('/input/new'),self.system,package_entry=True)
            self.cut='native.publish.before'
            with self.assertRaisesRegex(OSError,'fixture-cut'):
                s.apply_update(planned['plan'],planned['review']['approval_token'],self.system)
            self.assertEqual(h.load(self.root_native/'installation.json')['release'],self.old_sha)
            saved=s.load_state(self.system)['guided_update']
            self.assertEqual(saved['plan'],planned['plan'])
            request=self.system.path(saved['plan']['request_path']).read_bytes()
            with patch.object(i,'System',return_value=self.system),patch.object(self.system,'lease',side_effect=lambda:nullcontext()), \
                    patch.object(s,'update_plan',side_effect=AssertionError('new request')),patch('builtins.print'):
                self.assertEqual(s._repair_main(['--artifact','/input/new','--json']),0)
            self.assertEqual(self.system.path(saved['plan']['request_path']).read_bytes(),request)
            self.assertIs(s.load_state(self.system)['guided_update']['services_start_complete'],True)
            self.assert_complete()
for _name in tuple(c.CohortSwitchTests.__dict__):
    if _name.startswith('test_') and _name not in GuidedUpdateTests.__dict__:setattr(GuidedUpdateTests,_name,None)

class GuidedRetentionTests(GuidedUpdateTests):
    def subject(self):
        state=super().subject()
        # Native publication is modeled, but its retained requirements have the
        # complete real wire shape. Reinstallation runs the production semantic
        # capability calculation against these frozen retained requirements.
        atomic=self.api.atomic
        def retained_requirements(path,value,*args,**kwargs):
            if isinstance(value,dict) and value.get('schema')=='climax.activation-transition/1':
                request=value['request'];active=value['activation']
                previous=self.active['requirements']['domains']
                active['requirements']={'schema':'climax.recovery-requirements/1','domains':{
                    name:{'store_format':previous[name]['store_format'],'history':previous[name]['history'],
                        'enabled_writes':writes,'recovery':request['required_recovery'][name]}
                    for name,writes in request['enabled_writes'].items()}}
                value['new']['activation_digest']=i.digest(i.canonical(active))
            return atomic(path,value,*args,**kwargs)
        patch.object(self.api,'atomic',side_effect=retained_requirements).start()
        state['cohort_switch']={'phase':'complete','request':{'transaction_id':'initial-complete'}}
        i.checkpoint(self.system.path(i.CONFIG/'install-transaction.json'),state,self.system)
        def observed(*args):
            record=h.load(self.root_native/'installation.json');active=h.load(self.root_native/'lifecycle/activation.json')
            return dict(mode=active['mode'],launch_ready=active['mode']=='active',activation_digest=record['activation_digest'])
        self.system.control_command=observed
        return state
    def test_retention_uses_native_fence_then_only_owned_unit_removal(self):
        self.subject();planned=s.retention_plan(self.system)
        result=s.apply_retention(planned['plan'],planned['review']['approval_token'],self.system)
        self.assertTrue(result['data_retained']);self.assertEqual(h.load(self.root_native/'lifecycle/activation.json')['mode'],'recovery_only')
        self.assertEqual(s.load_state(self.system)['guided_retention']['phase'],'complete')
        self.assertEqual({p:p.read_bytes() for p in self.preserved},self.preserved)
        self.assertLess(self.events.index('native.publish.ack'),next(n for n,e in enumerate(self.events) if e.startswith('service.disable:')))
        self.assertFalse(any(a=='start' for a,n in self.system.calls))
        self.assertEqual(s.apply_retention(planned['plan'],planned['review']['approval_token'],self.system),result)
    def test_retention_busy_owner_is_not_stopped(self):
        self.subject();planned=s.retention_plan(self.system)
        with patch.object(self.system,'inactive',return_value=False),patch('host.code_custody'):
            with self.assertRaisesRegex(ValueError,'cohort_native_busy'):
                s.apply_retention(planned['plan'],planned['review']['approval_token'],self.system)
        self.assertFalse(any(a in ['stop','disable','start'] for a,n in self.system.calls))
        self.assertEqual(h.load(self.root_native/'lifecycle/activation.json')['mode'],'active')
    def test_retention_lost_native_ack_replays_exact_request_twice(self):
        self.subject();planned=s.retention_plan(self.system);self.cut='native.publish.ack'
        with self.assertRaisesRegex(OSError,'fixture-cut'):s.apply_retention(planned['plan'],planned['review']['approval_token'],self.system)
        saved=s.load_state(self.system)['guided_retention']
        with patch.object(s,'retention_plan',side_effect=AssertionError('must not regenerate')):
            for _ in range(2):s.apply_retention(saved['plan'],saved['approval'],self.system)
        self.assertEqual(s.load_state(self.system)['phase'],'uninstalled_retained')
    def test_retention_decline_has_no_service_effect(self):
        self.subject();planned=s.retention_plan(self.system)
        with self.assertRaisesRegex(ValueError,'setup_approval_required'):s.apply_retention(planned['plan'],'0'*64,self.system)
        self.assertEqual(self.system.calls,[])
for _name in tuple(GuidedUpdateTests.__dict__):
    if _name.startswith('test_') and _name not in GuidedRetentionTests.__dict__:setattr(GuidedRetentionTests,_name,None)

class ObservedReadinessTests(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory();self.addCleanup(self.temp.cleanup);self.root=Path(self.temp.name);self.root.chmod(0o700);(self.root/'run').mkdir(mode=0o700)
        self.launcher=h.peer(os.getpid());self.revision=8;self.record=dict(release='a'*64,activation_digest='b'*64)
        self.cohort=dict(peers=[self.launcher],sockets=[],safe_update=dict(launcher=self.launcher))
        self.proof=dict(schema='climax.host-readiness-observation/1',release_sha256='a'*64,activation_digest='b'*64,control_revision=8,policy_digest='c'*64,execution_ready=True,reason=None,observed_at_ms=int(time.time()*1000),launcher=self.launcher)
        self.plan=dict(layout=dict(host_root=str(self.root),authority_parent=str(self.root)),accounts={'host':{'uid':os.getuid()}},native_group={'gid':os.getgid()})
        test=self
        class Client:
            def __init__(self,path):pass
            def request(self,body):return dict(revision=test.revision,installation={'initialized':True})
            def inspect(self):return dict(configuration={'desired_revision':1})
        module=types.ModuleType('arch_gpt.configuration');module.ControlClient=Client
        import sys
        self.addCleanup(patch.stopall);patch.dict(sys.modules,{'arch_gpt.configuration':module}).start()
        patch.object(h,'activation_api',return_value=types.SimpleNamespace(selection=lambda root:dict(mode='active',deployment={'stage':'execution'}))).start();self.publish()
    def publish(self):
        for path,value in [('installation.json',self.record),('run/cohort.json',self.cohort),('run/readiness.json',self.proof)]:
            target=self.root/path;target.write_bytes(i.canonical(value));target.chmod(0o600)
    def test_current_live_launcher_revision_and_freshness_required(self):
        self.assertTrue(s.observe_readiness(self.plan)['execution_ready'])
        for mutation in [lambda:self.proof.update(control_revision=7),lambda:self.proof.update(observed_at_ms=0),lambda:self.proof.update(launcher=dict(self.launcher,start_ticks=self.launcher['start_ticks']+1)),lambda:self.proof.update(activation_digest='d'*64),lambda:self.proof.update(execution_ready=False)]:
            before=copy.deepcopy(self.proof);mutation();self.publish();self.assertFalse(s.observe_readiness(self.plan)['execution_ready']);self.proof=before
    def test_orphan_ready_record_does_not_prove_execution(self):
        (self.root/'run/cohort.json').unlink();result=s.observe_readiness(self.plan)
        self.assertTrue(result['management_available']);self.assertFalse(result['execution_ready'])
if __name__=='__main__':unittest.main()
