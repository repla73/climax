"""Portable correction tests; privileged/native effects use explicit adapters."""
from contextlib import contextmanager
import copy
import fcntl
import json
from pathlib import Path
import types
import unittest
from unittest.mock import patch
import install as i
import host as h
import test_install as fixtures
import test_cohort_switch as cohort
import test_native_only_services as local


class CustodyAndOrderingTests(unittest.TestCase):
    setUp=fixtures.InstallerTests.setUp
    service_subject=fixtures.ServicePlanningTests.service_subject

    def test_candidate_metadata_consumer_is_root_only_and_closes_on_failure(self):
        locator,config,slots,status=self.service_subject(('cloudflare_tunnel',))
        self.system.path(i.CONFIG).mkdir(mode=0o755)
        observed=[]
        def run(argv,**kw):
            observed.append((argv,kw));compile(argv[4],'<fixed candidate consumer>','exec')
            self.assertEqual((kw['user'],kw['group'],kw['extra_groups']),(0,0,[]))
            self.assertEqual(argv[1:4],['-I','-B','-c'])
            self.assertIn('finally:policy.close()',argv[4])
            self.assertEqual(kw['input'],i.canonical(config))
            self.assertEqual(set(kw['env']),{'PATH','LANG','LC_ALL','PYTHONDONTWRITEBYTECODE'})
            return types.SimpleNamespace(returncode=0)
        with patch.object(i.subprocess,'run',side_effect=run):
            self.system.validate_cohort_policy(self.package,self.manifest,locator,{'release_sha256':self.identity},config)
        self.assertEqual(len(observed),1)
        self.assertFalse(list(self.system.path(i.CONFIG).glob('.cohort-policy-*.json')))

    def test_slot_provenance_need_not_equal_selected_current_code(self):
        locator,config,slots,status=self.service_subject(('cloudflare_tunnel',))
        import shutil
        shutil.copytree(Path(__file__).parent/'services',self.package/'services')
        slots['connection-0']['release_sha256']='a'*64
        result=i.service_plan(self.package,self.manifest,locator,config,slots,status,'connection-0')['plan']
        self.assertEqual(result['release_sha256'],self.identity)
        self.assertEqual(slots['connection-0']['release_sha256'],'a'*64)


class CorrectionSwitchTests(unittest.TestCase):
    setUp=fixtures.InstallerTests.setUp
    service_subject=fixtures.ServicePlanningTests.service_subject
    write=cohort.CohortSwitchTests.write
    subject=cohort.CohortSwitchTests.subject
    native=cohort.CohortSwitchTests.native
    event=cohort.CohortSwitchTests.event
    switch=cohort.CohortSwitchTests.switch
    assert_complete=cohort.CohortSwitchTests.assert_complete

    def test_code_update_preserves_all_slot_provenance_bytes(self):
        self.subject();before={name:self.system.path(i.CONFIG/'connections'/(name+'.json')).read_bytes() for name in self.slots}
        self.switch();self.assert_complete()
        self.assertEqual(before,{name:self.system.path(i.CONFIG/'connections'/(name+'.json')).read_bytes() for name in self.slots})

    def test_live_owner_is_not_stopped_and_pre_stop_status_does_not_inspect_store(self):
        self.subject();real=self.system.control_command
        def forbidden(*args):self.fail('full native inspection ran while owners were live')
        self.system.control_command=forbidden
        with patch.object(self.system,'inactive',return_value=False),patch.object(h,'code_custody'):
            with self.assertRaisesRegex(ValueError,'cohort_native_busy'):self.switch()
        self.assertFalse(any(action=='stop' for action,_ in self.system.calls))
        self.assertEqual(h.load(self.root_native/'installation.json'),self.old)
        self.system.control_command=real

    def test_code_update_cannot_implicitly_change_provider_authority_projection(self):
        self.subject();self.config['connections']['connection-1']['settings']['connection']['endpoint']='https://other.invalid/mcp'
        self.write(self.system.path(self.locator['layout']['desired_view']),self.config)
        with self.assertRaisesRegex(ValueError,'configuration_requires_reconfigure'):self.switch()
        self.assertFalse(any(action=='stop' for action,_ in self.system.calls))

    def test_completed_retry_before_or_after_start_never_reopens_old_owner_handoff(self):
        self.subject();self.switch()
        for start in [False,True]:
            self.system.calls.clear()
            with patch.object(self.system,'cohort_stop_guard',side_effect=AssertionError('completed stop')),\
                 patch.object(self.system,'control_command',side_effect=AssertionError('offline inspect')),\
                 patch.object(i.subprocess,'run',side_effect=AssertionError('fixture queried real service')):
                result=self.switch(start=start)
            self.assertEqual(result['readiness'],'not_observed')
            self.assertFalse(any(action=='stop' for action,_ in self.system.calls))
        self.system.calls.clear();status=self.system.current_status
        self.system.current_status=lambda *args:dict(status(*args),activation_digest='e'*64)
        with self.assertRaisesRegex(ValueError,'cohort_completion'):self.switch(start=True)
        self.assertEqual(self.system.calls,[])
        self.system.current_status=status
        path=self.system.path(i.WORKLOAD_POLICY);path.write_bytes(b'foreign bytes')
        with self.assertRaisesRegex(ValueError,'managed_file_changed'):self.switch(start=True)
        self.assertEqual(self.system.calls,[])


class ExplicitSetupTests(unittest.TestCase):
    setUp=fixtures.InstallerTests.setUp
    write=cohort.CohortSwitchTests.write
    event=cohort.CohortSwitchTests.event
    native=cohort.CohortSwitchTests.native
    switch=cohort.CohortSwitchTests.switch
    assert_complete=cohort.CohortSwitchTests.assert_complete
    def service_subject(self,*args):return fixtures.ServicePlanningTests.service_subject(self,())

    def subject(self):
        local.NativeOnlySwitchTests.subject(self)
        self.receipt=dict(schema='climax.installer-accounts/1',release_sha256=self.plan['release_sha256'],operator=self.roles['operator'],
            accounts={'host':self.roles['host'],'workload':self.roles['workload']},native_group=self.plan['native_group'],connections={},transaction=self.plan['transaction'])
        self.write(self.system.path(i.CONFIG/'accounts.json'),self.receipt,0o644)
        self.write(self.system.path(i.CONFIG/'install-plan.json'),dict(schema='climax.installed-plan/1',plan=self.plan,plan_sha256=i.digest(i.canonical(self.plan))),0o644)
        self.old_plan=self.system.path(i.CONFIG/'install-plan.json').read_bytes()
        patch.object(i,'installed_inputs',side_effect=lambda system:(self.locator,h.load(self.root_native/'installation.json'),
            self.system.path(i.RELEASES/h.load(self.root_native/'installation.json')['release']),self.manifest)).start()
        self.native_revision=7
        self.target=dict(host_ref='host-a',host_generation='1',broker_ref='broker-a',broker_generation='1')
        def query(release,locator,view,after=None):
            if view=='status':return {'revision':self.native_revision}
            if view=='hosts':return dict(revision=self.native_revision,next=None,items=[dict(id='host-a',value=dict(revoked=False,registration={'enrollment':{'target':self.target}}))])
            return dict(revision=self.native_revision,configuration=dict(desired_revision=3,desired=self.config))
        self.system.authority_query=query
        patch.object(i,'account',side_effect=lambda name:next((v for v in self.roles.values() if v['name']==name),None) or self.system.users[name]['account']).start()
        self.setup_args=dict(provider='cloudflare_tunnel',expected_accounts=i.digest(i.canonical(self.receipt)),expected_binding=i.digest(i.canonical(self.old)),
            expected_activation='9'*64,expected_native_revision=7,application='app-first',application_generation=1,
            admission='reviewed-admission',project_id='project-a',host_ref='host-a',system=self.system)

    def test_empty_install_can_create_real_account_and_slot_without_rewriting_plan(self):
        self.subject();result=i.setup_connection('first',**self.setup_args)
        self.assertFalse(result['native_admission_created']);self.assertTrue(result['native_configuration_required'])
        self.assertEqual(len(self.system.users),1)
        current=json.loads(self.system.path(i.CONFIG/'accounts.json').read_bytes())
        for role,account in self.receipt['accounts'].items():self.assertEqual(current['accounts'][role],account)
        self.assertEqual(current['release_sha256'],self.receipt['release_sha256'])
        slot=json.loads(self.system.path(i.CONFIG/'connections/first.json').read_bytes());self.assertEqual(slot['release_sha256'],self.receipt['release_sha256'])
        self.assertEqual(self.system.path(i.CONFIG/'install-plan.json').read_bytes(),self.old_plan)
        self.assertEqual(i.setup_connection('first',**self.setup_args),result)

    def test_stale_receipt_and_foreign_account_reject_before_new_account_effect(self):
        self.subject()
        with self.assertRaisesRegex(ValueError,'connection_accounts_changed'):i.setup_connection('first',**dict(self.setup_args,expected_accounts='a'*64))
        self.assertEqual(self.system.users,{})
        name='climax-c-'+i.digest(b'first')[:12];self.system.users[name]={'foreign':True}
        with self.assertRaisesRegex(ValueError,'installation_account_exists'):i.setup_connection('first',**self.setup_args)
        self.assertEqual(self.system.users[name],{'foreign':True})

    def test_account_creation_ack_loss_recovers_exact_owned_identity(self):
        self.subject();create=self.system.create_account;once=True
        def cut(*args):
            nonlocal once
            value=create(*args)
            if once:once=False;raise OSError('account-created-ack-lost')
            return value
        with patch.object(self.system,'create_account',side_effect=cut):
            with self.assertRaisesRegex(OSError,'account-created-ack-lost'):i.setup_connection('first',**self.setup_args)
        account=copy.deepcopy(self.system.users)
        i.setup_connection('first',**self.setup_args);i.setup_connection('first',**self.setup_args)
        self.assertEqual(self.system.users,account)
        self.assertEqual(self.system.path(i.CONFIG/'install-plan.json').read_bytes(),self.old_plan)

    def test_unknown_or_revoked_host_rejects_before_account_intent_or_effect(self):
        self.subject();query=self.system.authority_query
        for revoked in [False,True]:
            with self.subTest(revoked=revoked):
                def changed(release,locator,view,after=None):
                    value=query(release,locator,view,after)
                    if view=='hosts':
                        if revoked:value['items'][0]['value']['revoked']=True
                        else:value['items']=[]
                    return value
                with patch.object(self.system,'authority_query',side_effect=changed):
                    with self.assertRaisesRegex(ValueError,'registered_host_required'):i.setup_connection('first',**self.setup_args)
                self.assertEqual(self.system.users,{})
                self.assertFalse(self.system.path(i.CONFIG/'slot-transaction-first.json').exists())

    def test_native_revision_drift_before_accounts_cas_requires_explicit_review(self):
        self.subject();create=self.system.create_account
        def drift(*args):
            create(*args);self.native_revision+=1
        with patch.object(self.system,'create_account',side_effect=drift):
            with self.assertRaisesRegex(ValueError,'review-setup-sha256'):i.setup_connection('first',**self.setup_args)
        self.assertEqual(json.loads(self.system.path(i.CONFIG/'accounts.json').read_bytes()),self.receipt)
        self.resume_reviewed_setup()

    def test_native_revision_drift_after_accounts_cas_requires_explicit_review(self):
        self.subject();replace=i.replace_managed_file
        def drift(path,*args,**kwargs):
            result=replace(path,*args,**kwargs)
            if path==self.system.path(i.CONFIG/'accounts.json'):self.native_revision+=1
            return result
        with patch.object(i,'replace_managed_file',side_effect=drift):
            with self.assertRaisesRegex(ValueError,'review-setup-sha256'):i.setup_connection('first',**self.setup_args)
        self.assertIn('first',json.loads(self.system.path(i.CONFIG/'accounts.json').read_bytes())['connections'])
        self.resume_reviewed_setup()

    def resume_reviewed_setup(self):
        identities=copy.deepcopy(self.system.users)
        path=self.system.path(i.CONFIG/'slot-transaction-first.json');state=json.loads(path.read_bytes())
        approval=i.digest(i.canonical(state['setup']['request']))
        with self.assertRaisesRegex(ValueError,approval):i.setup_connection('first',**self.setup_args)
        current=dict(self.setup_args,expected_native_revision=self.native_revision,
            expected_accounts=i.digest(self.system.path(i.CONFIG/'accounts.json').read_bytes()),review_setup_sha256=approval)
        with self.assertRaisesRegex(ValueError,'connection_setup_review_required'):
            i.setup_connection('first',**dict(current,review_setup_sha256='e'*64))
        for field,value in [('provider','openai_tunnel'),('application','another-app'),('application_generation',2),
                            ('admission','other-admission'),('project_id','other-project')]:
            with self.subTest(field=field):
                with self.assertRaisesRegex(ValueError,'connection_setup_identity_changed'):
                    i.setup_connection('first',**dict(current,**{field:value}))
        original=copy.deepcopy(self.target);self.target['broker_generation']='2'
        with self.assertRaisesRegex(ValueError,'connection_setup_identity_changed'):i.setup_connection('first',**current)
        self.target=original
        result=i.setup_connection('first',**current);self.assertEqual(i.setup_connection('first',**current),result)
        self.assertEqual(self.system.users,identities)
        saved=json.loads(path.read_bytes());self.assertEqual(saved['setup']['reviews'],[state['setup']['request']])
        self.assertEqual(saved['transaction'],state['transaction']);self.assertEqual(saved['setup']['target'],state['setup']['target'])
        self.assertEqual(self.system.path(i.CONFIG/'install-plan.json').read_bytes(),self.old_plan)

    def test_interrupted_owned_account_blocks_other_setup_before_receipt_preimage_changes(self):
        self.subject();create=self.system.create_account
        def cut(*args):create(*args);raise OSError('created before acknowledgement')
        with patch.object(self.system,'create_account',side_effect=cut):
            with self.assertRaises(OSError):i.setup_connection('first',**self.setup_args)
        identities=copy.deepcopy(self.system.users)
        with self.assertRaisesRegex(ValueError,'connection_setup_incomplete:slot-transaction-first.json'):
            i.setup_connection('second',**self.setup_args)
        self.assertEqual(self.system.users,identities)
        i.setup_connection('first',**self.setup_args)

    def test_second_setup_with_stale_accounts_approval_creates_no_account(self):
        self.subject();i.setup_connection('first',**self.setup_args);identities=copy.deepcopy(self.system.users)
        with self.assertRaisesRegex(ValueError,'connection_accounts_changed'):i.setup_connection('second',**self.setup_args)
        self.assertEqual(self.system.users,identities)
        self.assertFalse(self.system.path(i.CONFIG/'slot-transaction-second.json').exists())



class ExplicitReconfigureTests(unittest.TestCase):
    setUp=fixtures.InstallerTests.setUp
    write=ExplicitSetupTests.write
    event=ExplicitSetupTests.event
    native=ExplicitSetupTests.native
    switch=ExplicitSetupTests.switch
    assert_complete=ExplicitSetupTests.assert_complete
    service_subject=ExplicitSetupTests.service_subject
    subject=ExplicitSetupTests.subject

    def configured(self):
        self.subject();self.candidate_sha=self.new_sha;i.setup_connection('first',**self.setup_args)
        slot=json.loads(self.system.path(i.CONFIG/'connections/first.json').read_bytes());self.slot=slot
        self.row=dict(enabled=True,application=slot['native']['application'],
            instance={'generation':1,'lifecycle':{'drain_timeout_ms':30000},'secret_refs':{}},transport=slot['provider'],peer_uid=slot['backend']['uid'],configuration_ref=slot['configuration_ref'],
            settings=dict(native=slot['native'],boundary=dict(uid=slot['backend']['uid'],audit_path=slot['audit_path']),authentication={},
                connection=dict(endpoint='https://fixture.invalid/mcp',listen=dict(host='127.0.0.1',port=8400)),
                brokers={'host-a':dict(socket=slot['broker']['socket'],uid=slot['broker']['uid'],project_id='project-a',host_generation='1',
                    owner=dict(broker_ref='broker-a',broker_generation='1'))}))
        self.desired_revision=3
        self.report_revision=None
        self.authority_report=lambda:dict(control_revision=self.native_revision if self.report_revision is None else self.report_revision,
            configuration=dict(desired_revision=self.desired_revision,desired_sha256=i.digest(i.canonical(self.config))))
        old_query=self.system.authority_query
        self.system.authority_query=lambda release,locator,view,after=None:dict(revision=self.native_revision,
            configuration=dict(desired_revision=self.desired_revision,desired=self.config)) if view=='configuration' else old_query(release,locator,view,after)
        self.config['connections']={'first':self.row};self.native_revision=8
        self.write(self.system.path(self.locator['layout']['desired_view']),self.config)
        self.approval('configure-first')

    def approval(self,transaction):
        current=h.load(self.root_native/'installation.json')
        self.request.update(transaction_id=transaction,expected_binding=i.digest(i.canonical(current)),expected_activation=current['activation_digest'],
            current=current['release'],candidate=current['release'],fallback=None)
        self.write(self.request_path,self.request)

    def configure(self,primary='first',**kwargs):
        return i.reconfigure_services(self.request_path,desired_sha256=i.digest(i.canonical(self.config)),desired_revision=self.desired_revision,
            control_revision=self.native_revision,primary=primary,system=self.system,**kwargs)

    def test_empty_to_first_real_provider_uses_same_fence_and_current_image(self):
        self.configured();result=self.configure();self.assertTrue(result['configuration_published']);self.assertFalse(result['release_switched'])
        self.assertEqual(h.load(self.root_native/'installation.json')['release'],self.old_sha)
        from arch_gpt.configuration import decode,runtime_projection
        image=self.system.path(self.slot['configuration_ref'])
        self.assertEqual(decode(image.read_bytes()),runtime_projection(self.row))
        self.assertEqual(image.stat().st_mode & 0o777,0o640)
        self.assertTrue(any(r['kind']=='connection_projection' and r['path']==self.slot['configuration_ref']
            for r in i.recover_checkpoint(self.system.path(i.CONFIG/'install-transaction.json'),self.system)['resources']))
        self.assertTrue(self.system.path(i.UNIT_DIR/'climax-connections.service').exists())
        self.configure();self.configure()
        self.assertEqual(len(self.system.users),1)
        self.assertEqual(json.loads(self.system.path(i.CONFIG/'connections/first.json').read_bytes()),self.slot)

    def test_native_cas_race_fails_before_intent_or_any_root_publication(self):
        self.configured();self.report_revision=self.native_revision+1
        policy=self.system.path(i.CONFIG/'connection-launch-policy.json');before=policy.read_bytes()
        with self.assertRaisesRegex(ValueError,'activation_configuration_changed'):self.configure()
        self.assertFalse((self.root_native/'lifecycle/transition.json').exists());self.assertEqual(policy.read_bytes(),before)
        self.assertFalse(self.system.path(i.UNIT_DIR/'climax-connections.service').exists())
        self.assertTrue(i.abort_switch(self.system)['staging_aborted'])

    def test_first_unit_publish_ack_loss_recovers_twice(self):
        self.configured();original=i.atomic_new_file;failed=False
        def cut(path,*args,**kwargs):
            nonlocal failed
            result=original(path,*args,**kwargs)
            if path==self.system.path(i.UNIT_DIR/'climax-connections.service') and not failed:
                failed=True;raise OSError('first-unit-ack-lost')
            return result
        with patch.object(i,'atomic_new_file',side_effect=cut):
            with self.assertRaisesRegex(OSError,'first-unit-ack-lost'):self.configure()
        self.assertTrue((self.root_native/'lifecycle/transition.json').exists())
        self.configure();self.configure()
        self.assertFalse((self.root_native/'lifecycle/transition.json').exists())

    def test_remove_update_readd_preserves_original_account_slot_and_plan(self):
        self.configured();self.configure();slot_bytes=self.system.path(i.CONFIG/'connections/first.json').read_bytes()
        account_bytes=self.system.path(i.CONFIG/'accounts.json').read_bytes()
        self.config['connections']={};self.native_revision+=1;self.desired_revision+=1
        self.write(self.system.path(self.locator['layout']['desired_view']),self.config);self.approval('remove-first')
        self.system.calls.clear();self.configure(primary=None,start=True)
        self.assertEqual([name for action,name in self.system.calls if action=='start'],list(i.OWNED_UNITS[:2]))
        self.assertTrue(self.system.path(i.UNIT_DIR/'climax-connections.service').exists())
        current=h.load(self.root_native/'installation.json')
        self.request.update(transaction_id='update-while-removed',expected_binding=i.digest(i.canonical(current)),expected_activation=current['activation_digest'],
            current=self.candidate_sha,candidate=self.candidate_sha,fallback=self.old_sha)
        self.write(self.request_path,self.request);self.switch()
        self.assertEqual(self.system.path(i.CONFIG/'connections/first.json').read_bytes(),slot_bytes)
        self.assertEqual(self.system.path(i.CONFIG/'accounts.json').read_bytes(),account_bytes)
        # Re-publishing the original legitimate slot now selects current code without rewriting its provenance.
        args={k:self.setup_args[k] for k in ['application','application_generation','admission','project_id','host_ref','system']}
        i.publish_slot('first',**args)
        self.config['connections']={'first':self.row};self.native_revision+=1;self.desired_revision+=1
        self.write(self.system.path(self.locator['layout']['desired_view']),self.config);self.approval('readd-first');self.configure()
        self.assertEqual(self.system.path(i.CONFIG/'connections/first.json').read_bytes(),slot_bytes)
        self.assertEqual(self.system.path(i.CONFIG/'accounts.json').read_bytes(),account_bytes)
        self.assertEqual(self.system.path(i.CONFIG/'install-plan.json').read_bytes(),self.old_plan)

class VerifierProjectionTests(unittest.TestCase):
    write=ExplicitSetupTests.write
    event=ExplicitSetupTests.event
    native=ExplicitSetupTests.native
    switch=ExplicitSetupTests.switch
    assert_complete=ExplicitSetupTests.assert_complete
    service_subject=ExplicitSetupTests.service_subject
    subject=ExplicitSetupTests.subject
    approval=ExplicitReconfigureTests.approval
    configure=ExplicitReconfigureTests.configure
    def setUp(self):
        import os
        fixtures.InstallerTests.setUp(self)
        # Explicit custody adapter: the modeled API GID is the disposable file GID.
        self.plan['native_group']['gid']=os.getgid();self.system.groups['climax-api']['gid']=os.getgid()

    def configured(self):
        self.subject();self.setup_args['provider']='tailscale';i.setup_connection('first',**self.setup_args)
        self.slot=json.loads(self.system.path(i.CONFIG/'connections/first.json').read_bytes())
        self.desired_revision=3;self.report_revision=None
        self.authority_report=lambda:dict(control_revision=self.native_revision,configuration=dict(desired_revision=self.desired_revision,
            desired_sha256=i.digest(i.canonical(self.config))))
        self.verifier=dict(socket_path='/run/tailscale/tailscaled.sock',owner_uid=0,issuer='reviewed-issuer',client='reviewed-client',
            application=self.slot['native']['application'],max_session_ms=300000)
        self.verifier_path=self.system.path(Path(self.locator['layout']['authority_parent'])/'tailscale-verifiers.json')
        self.review_path=self.root/'verifier-review.json';self.approval('install-verifier')

    def review(self,instances):
        configuration=dict(schema='climax.tailscale-verifiers/1',instances=instances)
        review=dict(schema='climax.tailscale-verifier-review/1',connection='first',
            expected_previous_sha256=i.digest(self.verifier_path.read_bytes()) if self.verifier_path.exists() else None,
            configuration=configuration,configuration_sha256=i.digest(i.canonical(configuration)),control_revision=self.native_revision,
            desired_revision=self.desired_revision,desired_sha256=i.digest(i.canonical(self.config)))
        self.write(self.review_path,review)
        return dict(verifier_review=self.review_path,verifier_review_sha256=i.digest(i.canonical(review)))

    def test_review_can_enable_verifier_before_any_configured_provider_and_omission_preserves(self):
        self.configured();self.configure(primary=None,**self.review({'first':self.verifier}))
        self.assertEqual(self.config['connections'],{});self.assertFalse(self.system.path(i.UNIT_DIR/'climax-connections.service').exists())
        unit=self.system.path(i.UNIT_DIR/'climax-authority.service').read_text();self.assertIn('--tailscale-config ',unit)
        original=self.verifier_path.read_bytes();self.approval('omit-verifier');self.configure(primary=None)
        self.assertEqual(self.verifier_path.read_bytes(),original)
        self.assertIn('--tailscale-config ',self.system.path(i.UNIT_DIR/'climax-authority.service').read_text())
        self.approval('remove-verifier');self.configure(primary=None,**self.review({}))
        self.assertEqual(json.loads(self.verifier_path.read_bytes())['instances'],{})
        self.assertNotIn('--tailscale-config ',self.system.path(i.UNIT_DIR/'climax-authority.service').read_text())

    def test_verifier_first_write_ack_loss_recovers_twice_and_preserves_private_mode(self):
        self.configured();review=self.review({'first':self.verifier});original=i.atomic_new_file;failed=False
        def cut(path,*args,**kwargs):
            nonlocal failed
            result=original(path,*args,**kwargs)
            if path==self.verifier_path and not failed:failed=True;raise OSError('verifier-ack-lost')
            return result
        with patch.object(i,'atomic_new_file',side_effect=cut):
            with self.assertRaisesRegex(OSError,'verifier-ack-lost'):self.configure(primary=None,**review)
        self.assertTrue((self.root_native/'lifecycle/transition.json').exists())
        self.configure(primary=None,**review);self.configure(primary=None,**review)
        self.assertEqual(self.verifier_path.stat().st_mode&0o777,0o600)
        self.assertFalse((self.root_native/'lifecycle/transition.json').exists())

    def test_unknown_verifier_bytes_are_denied(self):
        self.configured();self.configure(primary=None,**self.review({'first':self.verifier}))
        self.approval('foreign-edit');before=self.verifier_path.read_bytes();self.verifier_path.write_bytes(before+b' ')
        with self.assertRaisesRegex(ValueError,'tailscale_verifiers_changed'):self.configure(primary=None)
        self.assertEqual(self.verifier_path.read_bytes(),before+b' ')

    def test_review_cannot_change_another_verifier_or_select_arbitrary_target(self):
        self.configured();self.configure(primary=None,**self.review({'first':self.verifier}))
        self.approval('cross-instance');review=self.review({'first':self.verifier,'other':dict(self.verifier,application='other-app')})
        with self.assertRaisesRegex(ValueError,'tailscale_verifier_scope'):self.configure(primary=None,**review)
        self.assertNotIn('other',json.loads(self.verifier_path.read_bytes())['instances'])
        i.abort_switch(self.system);self.approval('arbitrary-target');review=self.review({'first':self.verifier})
        value=json.loads(self.review_path.read_bytes());value['target']='/tmp/not-allowed';self.write(self.review_path,value)
        review['verifier_review_sha256']=i.digest(i.canonical(value))
        with self.assertRaisesRegex(ValueError,'tailscale_verifier_review_changed'):self.configure(primary=None,**review)


if __name__=='__main__':unittest.main()
