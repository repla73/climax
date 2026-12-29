"""Guided controller and first-cohort source tests. External effects are modeled.

Real checkpoint/file/rename barriers run in disposable directories. No account,
mount, native store, service, provider, credential or installed action is run.
"""
from contextlib import contextmanager, nullcontext
import copy
import importlib.util
import json
import os
from pathlib import Path
import sys
import types
import unittest
from unittest.mock import patch

sys.path.insert(0,str(Path(__file__).parent))
import install as i
import setup as s
import test_install as fixtures


def selected():
    value=s.defaults();value.update(schema='climax.setup-choices/2',operator='operator',display_name='Operator',purpose='qualification')
    return value


class GuidedControllerTests(unittest.TestCase):
    setUp=fixtures.InstallerTests.setUp

    def subject(self,local=True):
        fixtures.InstallerTests.apply(self)
        state=i.recover_checkpoint(self.system.path(i.CONFIG/'install-transaction.json'),self.system)
        choices=selected();choices['local_execution']=local
        intent=dict(schema=s.SCHEMA,artifact='/input/pkg',release_sha256=self.identity,platform='linux-x86_64-glibc',
            choices=choices,operator=self.roles['operator'],hostname=self.plan['hostname'],identity_seed='1'*32,
            created_ms=1000,certificate_expires_ms=9999999999999,qualification=None,qualification_sha256=None)
        state['plan']['purpose']='qualification';state['plan_sha256']=i.digest(i.canonical(state['plan']))
        state['setup']=dict(schema='climax.guided-setup/1',intent=intent,intent_sha256=i.digest(i.canonical(intent)),
            phase='resources',completed={},approvals={'installation':s.initial_review(intent)['approval_token']},requests={},waiting=None,last_error=None)
        s.checkpoint(state,self.system);self.events=[];self.sent=[];self.fail=None
        self.system.setup_authorize=self.authorize
        self.system.setup_readiness=lambda *a,**kw:{'management_available':True,'execution_ready':kw['execution']}
        self.system.setup_observation=lambda release,manifest,locator,step:self.owner(self.system,s.load_state(self.system),step,{})
        patch.object(i,'installed_inputs',return_value=(dict(self.plan,schema='climax.installation-locator/1'),{'release':self.identity},self.package,self.manifest)).start()
        patch.object(i,'installed_observation_scope',side_effect=lambda system:nullcontext(
            (dict(self.plan,schema='climax.installation-locator/1'),{'release':self.identity},self.package,self.manifest))).start()
        self.system.setup_owner=lambda release,manifest,locator,step,body:self.owner(self.system,s.load_state(self.system),step,body)
        patch.object(i,'setup_cohort',side_effect=self.cohort).start()
        patch.object(i,'start_setup_services',side_effect=lambda state,units,system:self.effect('start:'+','.join(units),{'services_start_requested':True})).start()
        patch('completion_storage.lifecycle_prepare_setup',side_effect=lambda system,state:self.effect('completion-prepare',{'fixture':'native funding modeled'})).start()
        patch.object(i,'publish_setup_profile',return_value=None).start()
        import material_volume
        patch.object(material_volume,'directories',return_value=[]).start()
        patch.object(material_volume,'plan',return_value={'fixture':'volume'}).start()
        patch.object(material_volume,'provision',side_effect=lambda state,checkpoint,**kwargs:self.effect('volume-provision',{'writable':True})).start()
        patch.object(material_volume,'seal',side_effect=lambda state,checkpoint,**kwargs:self.effect('volume-seal',{'readonly':True})).start()
        patch.object(material_volume,'restore_enrollment_mount',
            side_effect=lambda *a,**kw:self.effect('volume-restore',{'readonly':True})).start()
        return state

    def effect(self,name,result):
        self.events.append(name)
        if self.fail==name:self.fail=None;raise OSError('lost-'+name)
        return result

    def owner(self,system,state,step,body):
        durable=s.load_state(system)
        self.assertEqual(durable['setup']['phase'],state['setup']['phase'])
        self.sent.append((step,copy.deepcopy(body)))
        if step=='material-catalog':result={'catalog':{'plan':{'manifest':{'objects':{'shell':{'source_sha256':'a'*64}}},'sources':{'shell':'/usr/bin/bash'}},'catalog_sha256':'c'*64}}
        elif step=='bootstrap-plan':result={'plan_sha256':'d'*64}
        elif step=='host-review':result={'review':{'target':{'host_ref':'host-real'},'profiles':[{'explicit':'native bounds'}]},'review_sha256':'e'*64}
        elif step=='host-accept':result={'workload_plan':{'fixture':'native accepted plan'}}
        elif step=='profile-source':result={'source':{'fixture':'native measured source'}}
        elif step=='configuration-plan':result={'request':{'command':'manage','request_id':body['request_id'],'expected_revision':7,
            'mutation':{'operation':'configure','configuration':{'profiles':{'default':{'workspace':'/work','shell':'/materials/shell','timeout_ms':1000,'validity':{'kind':'until_revoked'},'bounds':{'limits':{'cpu_ms':1000},'native_privilege':'host_user','trust':'trusted_host','effects':['observe'],'filesystem':['w'],'network':[],'secrets':[],'required_evidence':['process_exit']}}}}}}}
        elif step=='configuration-commit':
            self.assertEqual(durable['setup']['requests']['initial-configuration'],body['request'])
            self.assertIn('configuration',durable['setup']['approvals'])
            result={'control_revision':8,'desired_revision':1,'desired_sha256':'f'*64}
        elif step=='access-local-plan':
            plan={'request_id':body['request_id'],'profile':'default','fixture':'actual native authority is modeled'}
            result={'plan':plan,'review':s.review('Review local permission',['Use the measured default profile.'],['Grant only native-reviewed rights.'],plan)}
        elif step=='access-local-apply':
            self.assertEqual(body['approval'],durable['setup']['approvals']['local_access'])
            return self.authorize(body['plan']['request_id'])
        elif step=='readiness':result={'management_available':True,'execution_ready':False,'readiness':'not_execution_ready'}
        else:result={'completed':step}
        return self.effect(step,result)

    def cohort(self,state,phase,system):
        self.assertEqual(s.load_state(system)['setup']['phase'],phase)
        if phase=='execution':self.assertIn('configuration_commit',state['setup']['completed'])
        return self.effect('cohort:'+phase,{'stage':phase})

    def authorize(self,*args,**kwargs):
        self.assertEqual(args[-1],s.load_state(self.system)['setup']['requests']['local-access'])
        return self.effect('authorize',{'request_id':args[-1],'authorized':True,'state':'committed'})

    def resume(self,answers=lambda _: 'yes'):
        return s.run_setup(self.system,input_fn=answers,output_fn=lambda _:None,interactive=True)

    def test_plan_leaves_a_valid_pending_checkpoint_unpublished(self):
        self.subject()
        journal = self.system.path(i.CONFIG / 'install-transaction.json')
        pending = journal.with_name(journal.name + '.pending')
        before = journal.read_bytes()
        proposed = json.loads(before)
        proposed['journal_revision'] += 1
        staged = i.canonical(proposed)
        pending.write_bytes(staged)
        pending.chmod(0o600)
        # Keep the real checkpoint reader and filesystem. Isolate plan rendering.
        with patch.object(i, 'System', return_value=self.system), \
                patch.object(self.system, 'lease', side_effect=nullcontext), \
                patch.object(s, 'make_plan', return_value={}), patch('builtins.print'):
            try:
                s._main(['plan', '--artifact', '/input/pkg', '--skip-setup', '--json'])
            except ValueError as error:
                self.assertEqual(str(error), 'installer_checkpoint_pending')
        self.assertTrue(journal.read_bytes() == before, 'plan published the pending checkpoint')
        self.assertTrue(pending.exists(), 'plan consumed the pending checkpoint')
        self.assertTrue(pending.read_bytes() == staged, 'plan changed the pending checkpoint')

    def test_expired_review_keeps_legacy_proof_and_renews_only_after_original_status(self):
        state=self.subject();saved=state['setup']
        saved['phase']='host_accept'
        saved['host_review_history']=[{'request':{'attempt':str(n)}} for n in range(32)]
        prior=copy.deepcopy(saved['host_review_history'])
        saved['requests']['host-review']=dict(attempt='1'*32,expires_ms=1)
        saved['host_review']=dict(review_sha256='f'*64)
        saved['approvals']['host']='d'*64
        s.checkpoint(state,self.system)
        with self.assertRaisesRegex(ValueError,'setup_review_changed'):
            s._expire_host_review(state,self.system,renewal={'renewable':False})
        self.assertEqual(s.load_state(self.system)['setup'],saved)
        s._expire_host_review(state,self.system,renewal={'renewable':True})
        renewed=s.load_state(self.system)['setup']
        self.assertEqual(renewed['host_review_history'][:-1],prior)
        self.assertEqual(renewed['host_review_history'][-1]['approval'],'d'*64)
        self.assertEqual(renewed['phase'],'host_review')
        self.assertNotIn('host-review',renewed['requests'])
        self.assertNotIn('host',renewed['approvals'])

    def test_review_accept_keeps_one_writer_and_rechecks_selection_before_accept(self):
        state=self.subject()
        state['setup']['phase']='host_review'
        state['setup']['bootstrap']={'plan_sha256':'d'*64}
        s.checkpoint(state,self.system)
        record=self.system.path(Path(self.plan['layout']['host_root'])/'installation.json')
        original=record.read_bytes()
        def change_selection(prompt):
            # The owner-writable selection changes during the human review.
            changed=json.loads(original);changed['release']='f'*64
            record.write_bytes(i.canonical(changed))
            return 'yes'
        with patch.object(i,'installed_code_scope',wraps=i.installed_code_scope) as admit:
            with self.assertRaisesRegex(ValueError,'installation_binding_changed'):
                self.resume(change_selection)
        self.assertEqual(admit.call_count,1)
        self.assertEqual([step for step,_ in self.sent],['host-review'])
        saved=s.load_state(self.system)['setup']
        self.assertEqual(saved['phase'],'host_accept')
        self.assertIn('host',saved['approvals'])
        self.assertTrue(saved['requests']['host-review']['attempt'])
        # A fresh process has no live writer scope. Its independent admission
        # must still match the original transaction before any owner dispatch.
        locator,binding,release,manifest=i.installed_inputs(self.system)
        with patch.object(i,'installed_inputs',return_value=(locator,dict(binding,release='f'*64),release,manifest)):
            with self.assertRaisesRegex(ValueError,'setup_repair_original_changed'):
                self.resume()
        self.assertEqual([step for step,_ in self.sent],['host-review'])

    def test_material_approval_does_not_authorize_a_changed_selection(self):
        self.subject()
        record=self.system.path(Path(self.plan['layout']['host_root'])/'installation.json')
        original=record.read_bytes()
        def rebind(_):
            record.write_bytes(i.canonical(dict(json.loads(original),release='f'*64)))
            return 'yes'
        with self.assertRaisesRegex(ValueError,'installation_binding_changed'):
            self.resume(rebind)
        self.assertNotIn('material-prepare',self.events)
        self.assertEqual(s.load_state(self.system)['setup']['phase'],'material_prepare')

    def test_group_change_during_review_prevents_configuration_commit(self):
        self.subject()
        def change_group(_):
            if self.sent[-1][0]=='configuration-plan':
                self.system.groups['climax-api']['members']=[]
            return 'yes'
        with self.assertRaisesRegex(ValueError,'installation_group_changed'):
            self.resume(change_group)
        self.assertEqual(self.sent[-1][0],'configuration-plan')
        self.assertEqual(s.load_state(self.system)['setup']['phase'],'configuration_commit')

    def test_resume_checks_mount_before_material_or_enrollment_dispatch(self):
        state=self.subject()
        for phase in ('material_catalog','material_prepare','host_accept'):
            with self.subTest(phase=phase):
                state['setup']['phase']=phase
                s.checkpoint(state,self.system)
                self.events.clear()
                self.fail='volume-restore'
                with self.assertRaisesRegex(OSError,'lost-volume-restore'):
                    s.resume(self.system,interactive=False)
                self.assertEqual(self.events,['volume-restore'])
                self.assertEqual(s.load_state(self.system)['setup']['phase'],phase)

    def test_reboot_after_volume_seal_before_setup_advances(self):
        self.subject()
        self.fail='volume-seal'
        with self.assertRaisesRegex(OSError,'lost-volume-seal'):
            self.resume()
        state=s.load_state(self.system)
        self.assertEqual(state['setup']['phase'],'material_seal')
        state['material_volume'].update(phase='sealed',pending=None)
        s.checkpoint(state,self.system)
        self.events.clear()
        import material_volume
        result=s.resume(self.system,interactive=False,output_fn=lambda _:None)
        self.assertEqual(self.events[:3],['volume-restore','volume-seal','material-activate'])
        self.assertTrue(material_volume.restore_enrollment_mount.call_args.kwargs['readonly'])
        self.assertEqual(result['waiting']['step'],'host')
        self.assertEqual(s.load_state(self.system)['setup']['approvals'],state['setup']['approvals'])

    def test_successor_repair_only_delegates_the_original_receipt_observation(self):
        state=self.subject()
        original=copy.deepcopy(state['setup']['intent'])
        candidate=self.system.path('/candidate')
        digest='a'*64
        reader=dict(self.manifest)
        locator,binding,release,manifest=i.installed_inputs(self.system)
        options=types.SimpleNamespace(plan=False,yes=True)
        checked=types.SimpleNamespace(check=lambda path,sha:reader if (path,sha)==(candidate,digest) else None)
        calls=[]
        def resume(system,**kwargs):
            for step in ['host-review-status','host-accept']:
                s.owner_call(system,state,step,{'original':'saved request'})
            return {'phase':'complete'}
        with patch.object(i,'installed_inputs_scope',return_value=nullcontext((locator,binding,release,manifest))), \
             patch.object(i,'installed_code_scope',side_effect=lambda *a:nullcontext(checked)), \
             patch.object(s,'resume',side_effect=resume),patch.object(self.system,'setup_owner',side_effect=lambda *a:calls.append(a)):
            result=s.repair_incomplete_setup(self.system,state,Path('/candidate'),digest,options,lambda _:None)
        self.assertEqual(result['phase'],'complete')
        self.assertEqual([(args[0],args[3]) for args in calls],[(candidate,'repair-host-review-status'),(release,'host-accept')])
        self.assertEqual(calls[0][-1],{'original':'saved request','reader_sha256':digest})
        self.assertEqual(calls[1][-1],{'original':'saved request'})
        self.assertEqual(s.load_state(self.system)['setup']['intent'],original)
        self.assertFalse(hasattr(self.system,'_setup_repair_observer'))

    def test_full_guided_order_is_management_first_and_no_readiness_claim(self):
        self.subject();result=self.resume()
        self.assertEqual(result['phase'],'complete');self.assertTrue(result['management_available']);self.assertFalse(result['execution_ready'])
        self.assertLess(self.events.index('cohort:management'),self.events.index('native-cutover'))
        self.assertLess(self.events.index('native-cutover'),self.events.index('profile-source'))
        self.assertLess(self.events.index('configuration-commit'),self.events.index('cohort:execution'))
        self.assertLess(self.events.index('policy-refresh'),self.events.index('cohort:execution'))
        self.assertLess(self.events.index('volume-seal'),self.events.index('material-activate'))
        self.assertLess(self.events.index('cohort:execution'),self.events.index('authorize'))
        before=list(self.events);self.resume();self.assertEqual([e for e in self.events[len(before):] if e!='readiness'],[])

    def test_explicit_setup_policy_survives_pending_and_exact_resume(self):
        import host
        state=self.subject();intent=state['setup']['intent']
        intent.update(schema=s.CURRENT_SCHEMA,startup_observation=i.startup_observation_policy(0))
        state['setup']['intent_sha256']=i.digest(i.canonical(intent))
        state['setup']['approvals']['installation']=s.initial_review(intent)['approval_token'];s.checkpoint(state,self.system)
        # Exercise the real observation loop; owner/service facts are fixture I/O.
        self.system.setup_readiness=lambda *args,**kwargs:i.System.setup_readiness(self.system,*args,**kwargs)
        from unittest.mock import Mock
        observed=Mock(return_value={'management_available':False,'execution_ready':False,'readiness':'cohort_unavailable'})
        native_step=self.system.setup_owner
        def dispatch(release,manifest,locator,step,body,**kwargs):
            if step=='readiness':return observed()
            return native_step(release,manifest,locator,step,body)
        with patch.object(self.system,'host_startup_pending'),patch.object(self.system,'setup_owner',side_effect=dispatch):
            with self.assertRaises(host.StartupFailure):self.resume()
            saved=s.load_state(self.system)['setup']
            self.assertEqual(saved['phase'],'management_start');self.assertIsNone(saved['last_error'])
            self.assertTrue(i.startup_pending(saved['last_observation']))
            self.assertNotIn('native-cutover',[step for step,_ in self.sent])
            self.system.startup_observation=i.startup_observation_policy(99)
            observed.return_value={'management_available':True,'execution_ready':True}
            self.resume()
        final=s.load_state(self.system)['setup']
        self.assertEqual(final['intent'],intent);self.assertEqual(final['phase'],'complete')
        self.assertNotIn('last_observation',final)
        self.assertEqual(self.system.startup_observation,intent['startup_observation'])

    def test_declining_material_review_preserves_waiting_without_prepare(self):
        self.subject();result=self.resume(lambda _: 'no')
        self.assertEqual(result['phase'],'material_catalog');self.assertEqual(result['waiting']['step'],'materials')
        self.assertNotIn('material-prepare',self.events);self.assertNotIn('owner-initialize',self.events)
        self.assertEqual(s.load_state(self.system)['setup']['approvals'].keys(),{'installation'})

    def test_lost_configure_response_replays_same_durable_id_revision_and_bytes(self):
        self.subject();self.fail='configuration-commit'
        with self.assertRaisesRegex(OSError,'lost-configuration-commit'):self.resume()
        first=[body for step,body in self.sent if step=='configuration-commit'][0]
        self.resume();sent=[body for step,body in self.sent if step=='configuration-commit']
        self.assertEqual(sent,[first,first]);self.assertEqual(len([1 for step,_ in self.sent if step=='configuration-plan']),1)

    def test_every_controller_effect_response_loss_resumes_original_intent(self):
        cuts=['volume-provision','material-prepare','volume-seal','material-activate','bootstrap-plan','owner-initialize',
              'host-review','host-accept','cohort:initializing','native-genesis','cohort:recovery_only','cohort:management',
              'native-cutover','profile-source','configuration-commit','policy-refresh','cohort:execution','authorize']
        for cut in cuts:
            with self.subTest(cut=cut):
                # Each cut uses a fresh source adapter and actual checkpoint files.
                self.setUp();self.subject();self.fail=cut
                with self.assertRaises(OSError):self.resume()
                before=s.load_state(self.system)['setup']['intent'];self.resume()
                self.assertEqual(s.load_state(self.system)['setup']['intent'],before)
                self.assertEqual(s.load_state(self.system)['setup']['phase'],'complete')
                patch.stopall()

    def test_management_choice_never_authorizes_or_starts_host(self):
        self.subject(local=False);result=self.resume()
        self.assertFalse(result['local_access_initially_authorized'])
        self.assertNotIn('authorize',self.events)
        self.assertNotIn('start:climax-authority.service,climax-host.service',self.events)

    def test_changed_intent_or_approval_fails_before_owner_dispatch(self):
        self.subject();state=s.load_state(self.system);state['setup']['intent']['choices']['pids']=99
        i.checkpoint(self.system.path(i.CONFIG/'install-transaction.json'),state,self.system)
        with self.assertRaisesRegex(ValueError,'setup_intent_changed'):self.resume()
        self.assertEqual(self.events,[])

    def test_public_progress_never_contains_private_custody(self):
        self.subject();self.resume();raw=self.system.path(i.CONFIG/'setup-status.json').read_bytes()
        self.assertEqual(self.system.path(i.CONFIG/'setup-status.json').stat().st_mode&0o777,0o644)
        for secret in [b'broker_recovery',b'private_key',b'certificates',b'custody']:self.assertNotIn(secret,raw)

    def test_public_progress_redacts_arbitrary_root_failure_text(self):
        self.subject();original=self.system.setup_owner
        def owner(release,manifest,locator,step,body):
            if step=='native-genesis':raise ValueError('PRIVATE_SENTINEL_DO_NOT_PUBLISH')
            return original(release,manifest,locator,step,body)
        with patch.object(self.system,'setup_owner',side_effect=owner),self.assertRaisesRegex(ValueError,'PRIVATE_SENTINEL'):
            self.resume()
        saved=s.load_state(self.system)['setup']
        self.assertEqual(saved['phase'],'native_genesis')
        self.assertEqual(saved['last_error']['code'],'validation_failed')
        self.assertNotIn('PRIVATE_SENTINEL',self.system.path(i.CONFIG/'setup-status.json').read_text())
        self.assertNotIn('PRIVATE_SENTINEL',json.dumps(saved['last_error']))

    def test_bootstrap_child_code_is_retained_without_advancing_or_rebinding(self):
        state=self.subject();intent=copy.deepcopy(state['setup']['intent']);original=self.owner
        def owner(system,state,step,body,*,checked_inputs=None):
            if step!='bootstrap-plan':return original(system,state,step,body)
            child=types.SimpleNamespace(returncode=1,stdout=b'',stderr=b'Climax setup paused: maximum_profile_invalid\n')
            with patch.object(i.subprocess,'run',return_value=child):
                return i.System.setup_owner(system,self.package,{'runtime_python':{'path':'runtime/python/bin/python3.13'}},
                    {'accounts':self.roles,'native_group':{'gid':2010}},step,body)
        with patch.object(s,'owner_call',side_effect=owner),self.assertRaisesRegex(ValueError,'maximum_profile_invalid'):
            self.resume()
        saved=s.load_state(self.system)['setup']
        self.assertEqual(saved['intent'],intent);self.assertEqual(saved['phase'],'bootstrap_plan')
        self.assertIn('material_activate',saved['completed']);self.assertNotIn('bootstrap_plan',saved['completed'])
        self.assertEqual(saved['last_error']['step'],'bootstrap_plan')
        self.assertIn('maximum_profile_invalid',saved['last_error']['code'])
        self.assertNotIn('owner-initialize',self.events)


class OwnerPlanDiagnosticTests(unittest.TestCase):
    def invoke(self,step='bootstrap-plan',*,code=1,stderr=b'',stdout=b''):
        self.body={'public':'reviewed input'}
        result=types.SimpleNamespace(returncode=code,stderr=stderr,stdout=stdout)
        self.runner=patch.object(i.subprocess,'run',return_value=result)
        system=i.System()
        # This fixture isolates owner-envelope parsing, not readiness scheduling.
        with patch.object(system,'readiness_observer_can_start',return_value=True),self.runner as run:
            try:
                return i.System.setup_owner(system,Path('/opt/climax/releases/verified'),
                    {'runtime_python':{'path':'runtime/python/bin/python3.13'}},
                    {'accounts':{'operator':{'uid':1000}},'native_group':{'gid':988}},step,self.body)
            finally:self.call=run.call_args

    def test_native_code_and_import_failure_survive_without_arbitrary_child_output(self):
        for stderr,wanted in [(b'Climax setup paused: maximum_profile_invalid\n','maximum_profile_invalid'),
            (b'ValueError: bootstrap_release\n','bootstrap_release'),
            (b"Traceback (most recent call last):\nModuleNotFoundError: No module named 'arch_gpt._climax_verity.runtime_host'\n",'child_failed'),
            (b'Climax setup paused: [Errno 13] Permission denied: /private/path\n','child_failed')]:
            with self.subTest(stderr=stderr),self.assertRaises(ValueError) as caught:self.invoke(stderr=stderr)
            prefix,raw=str(caught.exception).split(': ',1)
            self.assertEqual(prefix,'setup_native_bootstrap_plan_incomplete')
            detail=json.loads(raw);self.assertEqual(detail['code'],wanted);self.assertEqual(detail['context']['child_exit'],1)
            self.assertNotIn('/private/path',raw);self.assertNotIn('Traceback',raw)
        argv=self.call.args[0];options=self.call.kwargs
        self.assertEqual(argv,['/opt/climax/releases/verified/runtime/python/bin/python3.13','-I','-B',
            '/opt/climax/releases/verified/setup.py','--native-step','bootstrap-plan'])
        self.assertEqual((options['user'],options['group'],options['extra_groups']),(1000,988,[]))
        self.assertEqual(options['input'],i.canonical(self.body));self.assertEqual(options['timeout'],180)

    def test_unknown_binary_oversized_or_control_text_is_bounded_and_not_copied(self):
        secret=b'PRIVATE_SENTINEL_DO_NOT_PUBLISH'
        for stderr in [secret,b'PermissionError: '+secret,b'Climax setup paused: bad\x1b[31m'+secret,
                       b'\xff'*100000,b'x'*100000+b'\nClimax setup paused: bootstrap_release\n']:
            with self.subTest(size=len(stderr)),self.assertRaises(ValueError) as caught:self.invoke(stderr=stderr)
            raw=str(caught.exception);self.assertLess(len(raw),512)
            self.assertNotIn(secret.decode(),raw);self.assertNotIn('\x1b',raw);self.assertNotIn('\n',raw)

    def test_later_owner_or_credential_steps_keep_stderr_private(self):
        for step in sorted(s.OWNER_STEPS-{'bootstrap-plan'}):
            with self.subTest(step=step):
                with self.assertRaises(ValueError) as caught:
                    self.invoke(step,stderr=b'Climax setup paused: private_custody_sentinel\n')
                prefix,raw=str(caught.exception).split(': ',1)
                self.assertEqual(prefix,'setup_native_'+step.replace('-','_')+'_incomplete')
                detail=json.loads(raw);self.assertEqual(detail['code'],'child_failed');self.assertEqual(detail['context']['child_exit'],1)
                self.assertNotIn('private_custody_sentinel',raw)

    def test_success_and_stdout_bound_remain_exact(self):
        self.assertEqual(self.invoke(code=0,stdout=b'{"plan_sha256":"abc"}',stderr=b'unreturned diagnostic'),{'plan_sha256':'abc'})
        with self.assertRaisesRegex(ValueError,'setup_native_bootstrap_plan_incomplete'):
            self.invoke(code=0,stdout=b'x'*262145,stderr=b'Climax setup paused: ignored\n')

    def test_bootstrap_timeout_retains_only_fixed_public_diagnostic(self):
        error=i.subprocess.TimeoutExpired(['fixed-child'],180,output=b'private-output',stderr=b'private-stderr')
        with patch.object(i.subprocess,'run',side_effect=error),self.assertRaises(ValueError) as caught:
            i.System.setup_owner(i.System(),Path('/opt/climax/releases/verified'),
                {'runtime_python':{'path':'runtime/python/bin/python3.13'}},
                {'accounts':{'operator':{'uid':1000}},'native_group':{'gid':988}},'bootstrap-plan',{})
        detail=json.loads(str(caught.exception).split(': ',1)[1])
        self.assertEqual(detail['code'],'child_timeout');self.assertEqual(detail['context']['timeout_seconds'],180)
        self.assertNotIn('private-',str(caught.exception))


class StageMatrixTests(unittest.TestCase):
    def test_management_writes_cannot_enable_retry_or_execution(self):
        import host
        api=host.activation_api();value={'schema':'climax.deployment-cohort/1','stage':'management','units':['climax-authority.service'],'features':['core']}
        good={'authority':['control-authority/2','configuration/3'],'broker':['broker.native-policy/1'],'supervisor':[]}
        self.assertEqual(api.validate_deployment(value,'active',good),value)
        for domain,capability in [('broker','broker.history/1'),('broker','broker.policy-selection/1'),('supervisor','supervisor.physical-journal/1'),('supervisor','supervisor.native-execution/2')]:
            bad=copy.deepcopy(good);bad[domain].append(capability)
            with self.assertRaisesRegex(ValueError,'management_execution_denied'):api.validate_deployment(value,'active',bad)

    def test_fixed_boot_gates_and_native_units_have_no_arbitrary_commands(self):
        units=i.setup_material_units(Path('/opt/climax/releases')/('a'*64),{'runtime_python':{'path':'runtime/python/bin/python3.13'}})
        self.assertEqual(set(units),set(i.MATERIAL_UNITS))
        self.assertIn('loop,ro,noload,nosuid,nodev,noatime',units['var-lib-climax-materials.mount'])
        self.assertIn('material-source',units['climax-material-source.service'])
        self.assertIn('material-verify',units['climax-material-verified.service'])
        for text in units.values():self.assertNotIn('/bin/sh',text)
        new=i.setup_material_units(Path('/opt/climax/releases')/('a'*64),
            {'runtime_python':{'path':'runtime/python/bin/python3.13'},'files':[{'path':'product-version.json'}]})
        for name, old in units.items():
            self.assertIn('Climax',old)
            self.assertEqual(new[name],old.replace('Climax','CLImax'))


class MountUnitManager:
    """systemctl's unit-type properties are modeled; no service is executed."""
    def __init__(self,system,model):
        self.system,self.model=system,model;self.changes={};self.calls=[]
        self.code=0;self.extra='';self.omit=set();self.after_show=None
    def run(self,argv,**kwargs):
        assert argv[:2]==['/usr/bin/systemctl','show']
        name=argv[2];assert name in (*i.OWNED_UNITS,*i.MATERIAL_UNITS)
        self.calls.append((list(argv),dict(kwargs)))
        fields=dict(Id=name,LoadState='not-found',ActiveState='inactive',SubState='dead',
            ControlPID='0',ControlGroup='',InvocationID='',SourcePath='',FragmentPath='',DropInPaths='',Transient='no')
        if self.system.path(i.UNIT_DIR/name).is_file():
            fields.update(LoadState='loaded',FragmentPath=str(i.UNIT_DIR/name))
        if name!=i.MATERIAL_UNITS[1]:fields.update(MainPID='0',Delegate='no')
        elif self.model.mounted is not None:
            fields.update(LoadState='loaded',ActiveState='active',SubState='mounted',
                SourcePath='/proc/self/mountinfo',Where='/var/lib/climax/materials',Type='ext4')
        fields.update(self.changes.get(name,{}))
        properties=next(value.split('=',1)[1].split(',') for value in argv if value.startswith('--property='))
        raw=''.join(key+'='+fields[key]+'\n' for key in properties if key in fields and key not in self.omit)+self.extra
        if self.after_show is not None:self.after_show()
        return types.SimpleNamespace(returncode=self.code,stdout=raw,stderr='')


class MaterialMountPublicationTests(unittest.TestCase):
    setUp=fixtures.InstallerTests.setUp

    def load(self):
        return i.recover_checkpoint(self.system.path(i.CONFIG/'install-transaction.json'),self.system)

    def subject(self):
        import material_volume as volume,test_material_volume as v,host
        fixtures.InstallerTests.apply(self)
        state=self.load()
        clock=v.Clock();journal=v.Journal(clock);self.model=v.Model(clock,journal)
        journal.state['material_volume']=volume.plan(control_uid=self.roles['host']['uid'],control_gid=2010)
        volume.provision(journal.state,journal.save,self.model,quiescent=self.model.guard)
        volume.seal(journal.state,journal.save,self.model,quiescent=self.model.guard)
        state['material_volume']=copy.deepcopy(journal.state['material_volume'])
        patch.object(volume,'LinuxSystem',return_value=self.model).start()
        self.manager=MountUnitManager(self.system,self.model)
        patch.object(i.subprocess,'run',side_effect=self.manager.run).start()
        self.system.missing_unit=types.MethodType(i.System.missing_unit,self.system)
        self.system.inactive=types.MethodType(i.System.inactive,self.system)
        self.locator=json.loads(self.system.path(i.CONFIG/'installation.json').read_bytes())
        self.native_root=self.system.path(self.locator['layout']['host_root'])
        (self.native_root/'lifecycle').mkdir(mode=0o700)
        self.record=json.loads((self.native_root/'installation.json').read_bytes())
        enrollment={'identity':{'principal':'fixture-owned-principal'}}
        self.write(self.native_root/'config/enrollment.json',enrollment)
        patch.object(host,'upgrade_api',return_value=types.SimpleNamespace(effective_enrollment=lambda value:enrollment)).start()
        api=host.activation_api();api.verify_workload_projection=lambda *args:None
        patch.object(host,'activation_api',return_value=api).start()
        helper=b'explicit-test-helper-not-executed'
        (self.package/'bin').mkdir();self.write(self.package/'bin/climax-workload-launcher',helper,0o555)
        self.manifest['runtime_python']={'path':'runtime/python/bin/python3.13'}
        self.manifest['files'].append({'path':'bin/climax-workload-launcher','sha256':i.digest(helper),'mode':0o555,'bytes':len(helper)})
        workspace=self.system.path(self.locator['layout']['workload_root']);info=workspace.stat()
        root=Path(self.locator['layout']['host_root']);workload=self.roles['workload']
        policy={'targets':[dict(principal=enrollment['identity']['principal'],run_as={'ref':'uid-'+str(workload['uid']),'generation':'1'},
            uid=workload['uid'],gid=workload['gid'],groups=[],workspace={'path':self.locator['layout']['workload_root'],'device':info.st_dev,'inode':info.st_ino},
            control_roots=sorted([str(root/'workspace'),str(root),'/var/lib/climax/materials/store',
                '/var/lib/climax/authority-owner/material-control',self.locator['layout']['authority_parent']]))]}
        plan=dict(schema='climax.workload-installation-plan/1',release_sha256=self.identity,fresh_enrollment=enrollment,root_policy=policy,
            actions=[dict(action='install_verified_image',source=str(self.package/'bin/climax-workload-launcher'),destination=str(i.WORKLOAD_HELPER),
                sha256=i.digest(helper),uid=0,gid=0,mode=0o4755),dict(action='install_canonical_policy',destination=str(i.WORKLOAD_POLICY),
                sha256=i.digest(i.canonical(policy)),uid=0,gid=2010,mode=0o640)])
        state['setup']={'phase':'initializing','intent':{'release_sha256':self.identity,'choices':{'local_execution':True}},
            'accepted':{'workload_plan':{'plan':plan,'plan_sha256':i.digest(i.canonical(plan))}}}
        i.checkpoint(self.system.path(i.CONFIG/'install-transaction.json'),state,self.system)
        self.state=state;self.native_calls=0;self.cut=None
        patch.object(i,'installed_inputs',side_effect=lambda system:(self.locator,
            json.loads((self.native_root/'installation.json').read_bytes()),self.package,self.manifest)).start()
        request={'current':self.identity,'transaction_id':'setup-initializing-fixture',
            'qualification':{'path':'/var/lib/climax/authority-owner/setup/qualification-initializing.json','sha256':i.digest(b'{}')}}
        (self.system.path(Path(request['qualification']['path']).parent)).mkdir(mode=0o700)
        deployment={'stage':'initializing','units':[],'features':['core']}
        patch.object(i,'setup_activation_request',return_value=(request,deployment,{})).start()
        self.system.cohort_transition=self.native
        return state

    def write(self,path,value,mode=0o600):
        path.write_bytes(value if isinstance(value,bytes) else i.canonical(value));path.chmod(mode)

    def files(self):
        return i.setup_cohort_files(self.state,'initializing',self.system,self.locator,self.record,
            self.package,self.manifest,{'current':self.identity},None)[0]

    def native(self,release,manifest,locator,request,exchange):
        """Native intent/commit effects modeled; real root exchange writes run."""
        self.native_calls+=1;active={'current':self.identity,'epoch':1,'mode':'initializing'}
        identity=i.digest(i.canonical(active));path=self.native_root/'lifecycle/transition.json'
        current=json.loads((self.native_root/'installation.json').read_bytes())
        if current.get('activation_digest')==identity:
            exchange('verify',identity);return {'release':self.identity,'activation_digest':identity}
        new=dict(self.record,activation_digest=identity,activation_epoch=1)
        self.write(path,{'schema':'climax.activation-transition/1','request':request,'old':self.record,'new':new,'activation':active})
        if self.cut=='foreign-before-publish':
            self.manager.changes[i.MATERIAL_UNITS[1]]={'Transient':'yes'}
        exchange('publish',identity)
        self.write(self.native_root/'installation.json',new);self.write(self.native_root/'lifecycle/activation.json',active)
        self.write(self.native_root/'lifecycle/floor.json',{'schema':'climax.activation-floor/1','epoch':1,'activation_digest':identity})
        path.unlink()
        if self.cut=='ack':self.cut=None;raise OSError('modeled lost native acknowledgement')
        return {'release':self.identity,'activation_digest':identity}

    def test_first_projection_recognizes_owned_mount_without_claiming_missing(self):
        self.subject();before=i.canonical(self.state);effects=list(self.model.events)
        self.assertFalse(self.system.missing_unit(i.MATERIAL_UNITS[1]))
        rows=self.files();self.assertEqual({Path(row['path']).name for row in rows if row['kind']=='unit'},set(i.MATERIAL_UNITS))
        self.assertEqual(i.canonical(self.state),before);self.assertEqual(self.model.events,effects)
        self.assertFalse(self.system.path(i.UNIT_DIR/i.MATERIAL_UNITS[1]).exists())

    def test_foreign_or_ambiguous_systemd_view_is_never_adopted(self):
        self.subject();name=i.MATERIAL_UNITS[1]
        for key,value in [('Id','foreign.mount'),('LoadState','masked'),('ActiveState','inactive'),('SubState','mounting'),
            ('SourcePath','/etc/fstab'),('FragmentPath','/usr/lib/systemd/system/foreign.mount'),
            ('DropInPaths','/run/systemd/system/foreign.conf'),('Transient','yes'),
            ('Where','/foreign'),('Type','tmpfs'),('ControlPID','45')]:
            with self.subTest(property=key):
                self.manager.changes[name]={key:value}
                self.assertFalse(self.system.unpublished_material_mount(self.state))
        self.manager.changes.clear()
        for change in ['missing','duplicate','malformed','large','failed']:
            with self.subTest(output=change):
                self.manager.omit={'FragmentPath'} if change=='missing' else set()
                self.manager.extra={'duplicate':'Id='+name+'\n','malformed':'badline\n','large':'x'*17000}.get(change,'')
                self.manager.code=1 if change=='failed' else 0
                self.assertFalse(self.system.unpublished_material_mount(self.state))

    def test_real_material_verifier_refuses_changed_or_incomplete_custody(self):
        self.subject();name=i.MATERIAL_UNITS[1]
        for change in ['image','uuid','readonly','owner','mount','pending','phase']:
            with self.subTest(change=change):
                saved=copy.deepcopy((self.model.image,self.model.filesystem_uuid,self.model.mounted,self.model.owner,
                    self.model.mount_id,self.state['material_volume']))
                if change=='image':self.model.image['inode']+=1
                elif change=='uuid':self.model.filesystem_uuid='e'*32
                elif change=='readonly':self.model.mounted['readonly']=False
                elif change=='owner':self.model.owner=(0,0)
                elif change=='mount':self.model.mount_id+=1
                elif change=='pending':self.state['material_volume']['pending']='maintenance'
                elif change=='phase':self.state['material_volume']['phase']='writable'
                before=len(self.manager.calls)
                with self.assertRaises(ValueError):self.system.unpublished_material_mount(self.state)
                self.assertEqual(len(self.manager.calls),before)
                (self.model.image,self.model.filesystem_uuid,self.model.mounted,self.model.owner,
                    self.model.mount_id,self.state['material_volume'])=saved
        self.assertFalse(self.system.missing_unit(name))
        for state in [{},{'material_volume':{}},dict(self.state,material_volume=dict(self.state['material_volume'],observation={}))]:
            with self.subTest(malformed=state.get('material_volume')),self.assertRaises(ValueError):
                self.system.unpublished_material_mount(state)

    def test_current_mount_and_absent_file_are_rechecked_after_observation(self):
        self.subject()
        self.manager.after_show=lambda:setattr(self.model,'mount_id',self.model.mount_id+1)
        with self.assertRaisesRegex(ValueError,'mount_replaced_in_same_boot'):
            self.system.unpublished_material_mount(self.state)
        self.model.mount_id-=1;path=self.system.path(i.UNIT_DIR/i.MATERIAL_UNITS[1])
        self.manager.after_show=lambda:self.write(path,b'foreign',0o644)
        self.assertFalse(self.system.unpublished_material_mount(self.state));self.assertEqual(path.read_bytes(),b'foreign')
        self.manager.after_show=None;before=len(self.manager.calls)
        self.assertFalse(self.system.unpublished_material_mount(self.state));self.assertEqual(len(self.manager.calls),before)
        path.unlink();path.symlink_to('absent-foreign')
        self.assertFalse(self.system.unpublished_material_mount(self.state));self.assertTrue(path.is_symlink())

    def test_foreign_service_remains_refused_despite_owned_material(self):
        self.subject();self.manager.changes[i.MATERIAL_UNITS[0]]={'LoadState':'loaded'}
        with self.assertRaisesRegex(ValueError,'setup_foreign_unit'):self.files()
        self.assertEqual(self.native_calls,0);self.assertFalse(self.system.path(i.WORKLOAD_HELPER).exists())

    def test_real_first_cohort_publication_and_completion_retry(self):
        self.subject();result=i.setup_cohort(self.state,'initializing',self.system)
        self.assertEqual(result['stage'],'initializing');self.assertFalse(result['execution_ready'])
        path=self.system.path(i.UNIT_DIR/i.MATERIAL_UNITS[1]);before=(path.read_bytes(),path.stat().st_ino)
        for _ in range(2):i.setup_cohort(self.load(),'initializing',self.system)
        self.assertEqual((path.read_bytes(),path.stat().st_ino),before)
        self.assertEqual(self.native_calls,1);self.assertNotIn(('start',i.MATERIAL_UNITS[1]),self.system.calls)

    def test_planned_kernel_view_is_rechecked_at_native_publication_barrier(self):
        self.subject();self.cut='foreign-before-publish'
        with self.assertRaisesRegex(ValueError,'setup_foreign_unit'):i.setup_cohort(self.state,'initializing',self.system)
        self.assertFalse(self.system.path(i.WORKLOAD_HELPER).exists())
        self.assertFalse(any(self.system.path(i.UNIT_DIR/name).exists() for name in i.MATERIAL_UNITS))
        self.assertTrue((self.native_root/'lifecycle/transition.json').exists())

    def test_lost_mount_file_or_native_ack_resumes_original_publication(self):
        self.subject();atomic=i.atomic_new_file;failed=False
        def publish(path,*args,**kwargs):
            nonlocal failed
            result=atomic(path,*args,**kwargs)
            if Path(path).name==i.MATERIAL_UNITS[1] and not failed:
                failed=True;raise OSError('modeled mount file acknowledgement loss')
            return result
        with patch.object(i,'atomic_new_file',side_effect=publish),self.assertRaisesRegex(OSError,'mount file acknowledgement'):
            i.setup_cohort(self.state,'initializing',self.system)
        original=self.load()['cohort_switch'];path=self.system.path(i.UNIT_DIR/i.MATERIAL_UNITS[1]);inode=path.stat().st_ino
        self.cut='ack'
        with self.assertRaisesRegex(OSError,'native acknowledgement'):
            i.setup_cohort(self.load(),'initializing',self.system)
        for _ in range(2):i.setup_cohort(self.load(),'initializing',self.system)
        saved=self.load()['cohort_switch']
        self.assertEqual(saved['request'],original['request']);self.assertEqual(saved['phase'],'complete')
        self.assertEqual(path.stat().st_ino,inode);self.assertTrue(self.state['material_volume']['observation'])

    def test_mount_inactive_uses_only_its_actual_pid_property(self):
        self.subject();name=i.MATERIAL_UNITS[1]
        self.assertFalse(self.system.inactive(name,allow_missing=True))
        self.model.mounted=None
        self.assertTrue(self.system.missing_unit(name));self.assertFalse(self.system.inactive(name))
        self.assertTrue(self.system.inactive(name,allow_missing=True))
        self.manager.changes[name]={'LoadState':'loaded'}
        self.assertTrue(self.system.inactive(name))
        for key,value in [('ControlPID','17'),('ActiveState','deactivating'),('SubState','unmounting'),('ControlGroup','/../foreign')]:
            self.manager.changes[name]={'LoadState':'loaded',key:value}
            self.assertFalse(self.system.inactive(name))
        for argv,_ in self.manager.calls:
            if argv[2]==name:self.assertNotIn('MainPID',','.join(argv))
        self.manager.omit={'MainPID'}
        self.assertFalse(self.system.inactive(i.OWNED_UNITS[0],allow_missing=True))

    def test_inactive_requires_complete_stable_unit_properties(self):
        self.subject();self.model.mounted=None
        for name in [i.MATERIAL_UNITS[1],i.OWNED_UNITS[0]]:
            with self.subTest(unit=name):
                self.manager.changes={name:{'LoadState':'loaded'}}
                self.assertTrue(self.system.inactive(name))
                properties=['LoadState','ActiveState','SubState','ControlPID','ControlGroup','InvocationID']
                if name!=i.MATERIAL_UNITS[1]:properties+=['MainPID','Delegate']
                for key in properties:
                    with self.subTest(missing=key):
                        self.manager.omit={key};self.assertFalse(self.system.inactive(name))
                self.manager.omit=set()
                changes=[{'InvocationID':'invalid'},{'ControlPID':'17'},
                    {'ActiveState':'active','SubState':'running'}]
                if name!=i.MATERIAL_UNITS[1]:changes += [{'MainPID':'17'},{'Delegate':'yes'},{'Delegate':'invalid'}]
                for change in changes:
                    with self.subTest(change=change):
                        self.manager.changes[name]={'LoadState':'loaded',**change}
                        self.assertFalse(self.system.inactive(name))
                self.manager.changes[name]={'LoadState':'loaded','InvocationID':'a'*32}
                self.assertTrue(self.system.inactive(name))
                self.manager.after_show=lambda:self.manager.changes[name].update(InvocationID='b'*32)
                self.assertFalse(self.system.inactive(name))
                self.manager.after_show=None

    def test_loaded_dead_mount_still_requires_empty_control_cgroup(self):
        self.subject();name=i.MATERIAL_UNITS[1];self.model.mounted=None
        root=self.root/'test-cgroup';group=root/'climax-test';group.mkdir(parents=True,mode=0o700)
        procs=group/'cgroup.procs';procs.write_text('123\n')
        self.manager.changes[name]={'LoadState':'loaded','ControlGroup':'/climax-test'}
        # Model only root-UID observations inside this disposable cgroup tree.
        # Real bytes, modes, links, inode identities and descendant checks remain.
        original_lstat=Path.lstat;owners={}
        def observed(path,*args,**kwargs):
            meta=original_lstat(path,*args,**kwargs)
            if path==root or root in path.parents:
                values={key:getattr(meta,key) for key in dir(meta) if key.startswith('st_')}
                values['st_uid']=owners.get(path,0)
                return types.SimpleNamespace(**values)
            return meta
        with patch.object(Path,'lstat',observed),\
                patch.object(i,'Path',side_effect=lambda value:root if value=='/sys/fs/cgroup' else Path(value)):
            self.assertFalse(self.system.inactive(name))
            procs.write_text('');self.assertTrue(self.system.inactive(name))
            child=group/'nested';child.mkdir();(child/'cgroup.procs').write_text('456\n')
            self.assertFalse(self.system.inactive(name))
            (child/'cgroup.procs').write_text('');self.assertTrue(self.system.inactive(name))
            for target in [group,procs,child,child/'cgroup.procs']:
                with self.subTest(foreign_owner=target.relative_to(root)):
                    owners[target]=1001;self.assertFalse(self.system.inactive(name))
                    owners.clear();self.assertTrue(self.system.inactive(name))
            (child/'unexpected').symlink_to('/tmp')
            self.assertFalse(self.system.inactive(name))

    def test_pending_restore_proof_is_read_only_and_not_general_admission(self):
        import material_volume as volume
        self.subject();journal=self.model.journal;journal.state=self.state
        def save():
            journal.durable=copy.deepcopy(self.state)
            i.checkpoint(self.system.path(i.CONFIG/'install-transaction.json'),self.state,self.system)
        volume.retain(self.state,save,self.model,quiescent=self.model.guard)
        material=volume.retained_source(self.state,self.model)
        plan={'material':material};saved={'plan':plan,'approval':i.digest(i.canonical(plan)),'phase':'material'}
        self.state.update(phase='reactivating_retained',guided_reactivation=saved)
        resource=self.state['material_volume'];resource['pending']='reactivate';save()
        self.model.attach(resource,readonly=True);self.model.mount(resource,readonly=True)
        before=i.canonical(self.state);events=list(self.model.events)
        self.assertTrue(self.system.unpublished_material_mount(self.state,restoring=True))
        self.assertEqual(i.canonical(self.state),before);self.assertEqual(self.model.events,events)
        with self.assertRaisesRegex(ValueError,'incomplete_resource'):volume.verify(self.state,self.model)
        with self.assertRaisesRegex(ValueError,'incomplete_resource'):self.system.unpublished_material_mount(self.state)
        for mutation in ['approval','phase','plan','resource']:
            with self.subTest(mutation=mutation):
                original=copy.deepcopy(self.state)
                if mutation=='approval':saved['approval']='0'*64
                elif mutation=='phase':saved['phase']='reviewed'
                elif mutation=='plan':
                    saved['plan']['material'].pop('image');saved['approval']=i.digest(i.canonical(saved['plan']))
                else:resource['image_identity']['inode']+=1
                with self.assertRaises(ValueError):self.system.unpublished_material_mount(self.state,restoring=True)
                self.state=original;saved=self.state['guided_reactivation'];resource=self.state['material_volume']


class RetainedMountUnitPublicationTests(unittest.TestCase):
    def test_real_restore_path_reconciles_kernel_unit_after_mount_and_file_ack_loss(self):
        import material_volume as volume,test_material_volume as v,test_usable_installation as usable
        real_verify,real_reactivate,real_retained_source=volume.verify,volume.reactivate,volume.retained_source
        for cut in [None,'mount','unit']:
            with self.subTest(cut=cut):
                fixture=usable.RetainedReactivationTests();fixture.setUp()
                try:
                    fixture.retained()
                    clock=v.Clock();journal=v.Journal(clock);model=usable.ReadonlyRestoreModel(clock,journal)
                    volume.provision(journal.state,journal.save,model,quiescent=model.guard)
                    # fixture.retained() replaces public verify/reactivate/retain;
                    # prepare this kernel model using its exact typed adapter.
                    volume.seal(journal.state,journal.save,model,quiescent=model.guard)
                    r=journal.state['material_volume'];r['pending']='retain';journal.save()
                    model.retain(r);r.update(phase='retained',pending=None);journal.save()
                    state=s.load_state(fixture.system);state['material_volume']=copy.deepcopy(r)
                    i.checkpoint(fixture.system.path(i.CONFIG/'install-transaction.json'),state,fixture.system)
                    patch.object(volume,'LinuxSystem',return_value=model).start()
                    patch.object(volume,'verify',side_effect=lambda state,system=None,**kw:real_verify(state,model,**kw)).start()
                    patch.object(volume,'retained_source',side_effect=lambda state,system=None:real_retained_source(state,model)).start()
                    patch.object(volume,'reactivate',side_effect=lambda state,checkpoint,system=None,**kw:real_reactivate(state,checkpoint,model,**kw)).start()
                    manager=MountUnitManager(fixture.system,model)
                    fixture.system.missing_unit=types.MethodType(i.System.missing_unit,fixture.system)
                    fixture.system.inactive=types.MethodType(i.System.inactive,fixture.system)
                    patch.object(i.subprocess,'run',side_effect=manager.run).start()
                    planned=s.reactivation_plan(fixture.system);original=copy.deepcopy(planned['plan']);failed=[]
                    effect=model.effect
                    def kernel_effect(name,fn):
                        effect(name,fn)
                        if cut=='mount' and name=='mount' and not failed:
                            failed.append(name);raise OSError('modeled restore mount acknowledgement loss')
                    model.effect=kernel_effect
                    atomic=i.atomic_new_file
                    def publish(path,*args,**kwargs):
                        result=atomic(path,*args,**kwargs)
                        if cut=='unit' and Path(path).name==i.MATERIAL_UNITS[1] and not failed:
                            failed.append('unit');raise OSError('modeled restored unit acknowledgement loss')
                        return result
                    with patch.object(i,'atomic_new_file',side_effect=publish):
                        if cut:
                            with self.assertRaisesRegex(OSError,'acknowledgement loss'):
                                s.apply_reactivation(original,planned['review']['approval_token'],fixture.system,start=False)
                            self.assertTrue(failed)
                        for _ in range(2):
                            result=s.apply_reactivation(original,planned['review']['approval_token'],fixture.system,start=False)
                    self.assertTrue(result['reactivated']);self.assertEqual(s.load_state(fixture.system)['guided_reactivation']['plan'],original)
                    self.assertEqual(model.format_calls,1);self.assertTrue(real_verify(s.load_state(fixture.system),model)['readonly'])
                    self.assertEqual({p:p.read_bytes() for p in fixture.preserved},fixture.preserved)
                    self.assertFalse(any(action=='start' for action,_ in fixture.system.calls))
                finally:fixture.doCleanups()


class ImmutableCompatibilityTests(unittest.TestCase):
    """Real metadata files; root UID and external ancestors are observations only.

    Unprivileged CI cannot create root-owned files. shared_custody therefore
    models only UID observations on the fixture's code tree and UID/write bits
    on its external ancestors. No file bytes, file modes, sizes, inode identity,
    link counts, open/read operations or lifecycle records are mocked.
    """
    def setUp(self):
        import tempfile
        self.temp=tempfile.TemporaryDirectory();self.addCleanup(self.temp.cleanup)
        self.root=Path(self.temp.name);self.releases=self.root/'releases';self.releases.mkdir(mode=0o755)
        self.owner_overrides={}
        self.policy=dict(schema='climax.runtime-compatibility/3',runtime_abi='climax.production-runtime/2',
            version='1.0.0',durable_contract='climax.production-owner/1',reads=['climax.production-owner/1'],
            writes='climax.production-owner/1',domains={name:dict(store_format='climax.'+name+'-store/1',
                reads=['native/read/1'],writes=[],recovery=[],migration_id=None) for name in ['broker','supervisor']})

    def package(self,*,shared=True,raw=None,rows=None,manifest_raw=None):
        raw=i.canonical(self.policy) if raw is None else raw;mode=0o444 if shared else 0o400
        rows=rows if rows is not None else [dict(path='compatibility.json',sha256=i.digest(raw),bytes=len(raw),mode=mode)]
        manifest=dict(files=rows)
        if shared:manifest['code_layout']='root-owned-readable/1'
        data=i.canonical(manifest) if manifest_raw is None else manifest_raw
        package=self.releases/i.digest(data);package.mkdir(mode=0o755)
        for name,value in [('manifest.json',data),('compatibility.json',raw)]:
            path=package/name;path.write_bytes(value);path.chmod(mode)
        return package,manifest

    @contextmanager
    def shared_custody(self):
        original_lstat,original_fstat=Path.lstat,os.fstat
        ancestors={self.root,*self.root.parents}
        def adjusted(meta,path):
            values={key:getattr(meta,key) for key in dir(meta) if key.startswith('st_')}
            if path==self.releases or self.releases in path.parents:
                values['st_uid']=self.owner_overrides.get(path,0)
            elif path in ancestors:
                values['st_uid']=0;values['st_mode'] &= ~0o022
            return types.SimpleNamespace(**values)
        def observed(path,*args,**kwargs):return adjusted(original_lstat(path,*args,**kwargs),path)
        def opened(fd):
            meta=original_fstat(fd)
            try:path=Path(os.readlink('/proc/self/fd/'+str(fd)))
            except OSError:return meta
            return adjusted(meta,path)
        with patch.object(Path,'lstat',observed),patch.object(os,'fstat',opened):yield

    def rewrite(self,path,raw,mode=None):
        prior=path.stat().st_mode&0o777;path.chmod(0o600);path.write_bytes(raw);path.chmod(prior if mode is None else mode)

    def test_legacy_private_reader_rejects_real_shared_bytes_and_stays_private(self):
        import host
        package,_=self.package()
        with self.shared_custody():
            with self.assertRaisesRegex(ValueError,'private_owner_required'):host.load(package/'compatibility.json')
            self.assertEqual(host.upgrade_api().policy(package),self.policy)
        private=self.root/'private.json';private.write_bytes(i.canonical(self.policy));private.chmod(0o400)
        self.assertEqual(host.load(private),self.policy)
        private.chmod(0o444)
        with self.assertRaisesRegex(ValueError,'private_owner_required'):host.load(private)

    def test_private_0400_and_shared_0444_are_read_through_real_policy_consumer(self):
        import host
        private,_=self.package(shared=False)
        self.assertEqual(host.upgrade_api().policy(private),self.policy)
        shared,_=self.package()
        with self.shared_custody():self.assertEqual(host.upgrade_api().policy(shared),self.policy)
        self.assertEqual((private/'compatibility.json').stat().st_mode&0o777,0o400)
        self.assertEqual((shared/'compatibility.json').stat().st_mode&0o777,0o444)

    def test_changed_bytes_size_or_mode_and_unsafe_owner_fail_closed(self):
        import host
        package,_=self.package();path=package/'compatibility.json';raw=path.read_bytes()
        for change in ['hash','size','writable','private_mode','executable','owner','ancestor']:
            with self.subTest(change=change):
                if change=='hash':self.rewrite(path,raw.replace(b'1.0.0',b'1.0.1'))
                elif change=='size':self.rewrite(path,raw+b' ')
                elif change in ['writable','private_mode','executable']:path.chmod({'writable':0o644,'private_mode':0o400,'executable':0o555}[change])
                elif change=='owner':self.owner_overrides[path]=os.geteuid() or 1
                else:package.chmod(0o775)
                with self.shared_custody(),self.assertRaises(ValueError):host.compatibility_metadata(package)
                self.owner_overrides.clear();package.chmod(0o755);self.rewrite(path,raw,0o444)

    def test_manifest_content_address_canonical_bytes_and_row_binding_are_required(self):
        import host
        raw=i.canonical(self.policy);row=dict(path='compatibility.json',sha256=i.digest(raw),bytes=len(raw),mode=0o444)
        for change in ['missing','duplicate','wrong_path','wrong_hash','wrong_size','wrong_mode','manifest_canonical','policy_canonical']:
            with self.subTest(change=change):
                rows=[dict(row)];options={}
                if change=='missing':rows=[]
                elif change=='duplicate':rows=[dict(row),dict(row)]
                elif change=='wrong_path':rows[0]['path']='../compatibility.json'
                elif change=='wrong_hash':rows[0]['sha256']='0'*64
                elif change=='wrong_size':rows[0]['bytes']+=1
                elif change=='wrong_mode':rows[0]['mode']=0o400
                elif change=='manifest_canonical':options['manifest_raw']=json.dumps(dict(code_layout='root-owned-readable/1',files=rows),indent=2).encode()
                elif change=='policy_canonical':
                    options['raw']=json.dumps(self.policy,indent=2).encode()
                    rows[0].update(bytes=len(options['raw']),sha256=i.digest(options['raw']))
                package,_=self.package(rows=rows,**options)
                with self.shared_custody(),self.assertRaises(ValueError):host.compatibility_metadata(package)
        package,_=self.package();self.rewrite(package/'manifest.json',b'{}')
        with self.shared_custody(),self.assertRaisesRegex(ValueError,'manifest_identity'):host.compatibility_metadata(package)

    def test_noncontent_address_alias_links_and_nonregular_metadata_are_refused(self):
        import host
        package,_=self.package();path=package/'compatibility.json';raw=path.read_bytes()
        alias=self.root/'alias';alias.symlink_to(self.releases,target_is_directory=True)
        with self.shared_custody(),self.assertRaises(ValueError):host.compatibility_metadata(alias/package.name)
        with self.assertRaisesRegex(ValueError,'manifest_identity'):host.compatibility_metadata(self.releases/'unbound')
        for change in ['symlink','hardlink','fifo','directory']:
            with self.subTest(change=change):
                path.unlink()
                if change=='symlink':
                    target=package/'target';target.write_bytes(raw);target.chmod(0o444);path.symlink_to(target)
                elif change=='hardlink':
                    target=package/'target';target.write_bytes(raw);target.chmod(0o444);os.link(target,path)
                elif change=='fifo':os.mkfifo(path,0o444)
                else:path.mkdir(mode=0o444)
                with self.shared_custody(),self.assertRaises(ValueError):host.compatibility_metadata(package)
                if change=='directory':path.chmod(0o700);path.rmdir()
                else:path.unlink()
                target=package/'target'
                if target.exists():target.unlink()
                path.write_bytes(raw);path.chmod(0o444)

    def test_oversized_metadata_and_manifest_are_rejected_before_json(self):
        import host
        package,_=self.package()
        for name,limit in [('compatibility.json',host.MAX_FRAME),('manifest.json',16*host.MAX_FRAME)]:
            path=package/name;raw=path.read_bytes();path.chmod(0o600)
            with path.open('wb') as stream:stream.truncate(limit+1)
            path.chmod(0o444)
            with self.shared_custody(),self.assertRaisesRegex(ValueError,'package_file_identity'):host.compatibility_metadata(package)
            self.rewrite(path,raw)

    def test_read_replacement_and_manifest_replacement_are_rejected(self):
        import host
        package,_=self.package();original_open=os.open
        for boundary in ['compatibility_after_open','manifest_after_compatibility']:
            changed=[];originals={p:p.read_bytes() for p in package.iterdir()}
            def opened(path,*args,**kwargs):
                fd=original_open(path,*args,**kwargs)
                if Path(path).name=='compatibility.json' and not changed:
                    target=Path(path) if boundary=='compatibility_after_open' else package/'manifest.json'
                    replacement=package/'replacement';replacement.write_bytes(target.read_bytes());replacement.chmod(0o444)
                    os.replace(replacement,target);changed.append(target)
                return fd
            with self.subTest(boundary=boundary),self.shared_custody(),patch.object(os,'open',side_effect=opened),self.assertRaises(ValueError):
                host.compatibility_metadata(package)
            self.assertEqual(len(changed),1)
            for path,raw in originals.items():self.rewrite(path,raw)

    def test_in_place_metadata_change_and_open_symlink_race_are_rejected(self):
        import host
        package,_=self.package();path=package/'compatibility.json';raw=path.read_bytes()
        changed=[]
        with self.shared_custody():
            modeled_fstat=os.fstat
            def modeled(fd):
                value=modeled_fstat(fd)
                if Path(os.readlink('/proc/self/fd/'+str(fd)))==path and not changed:
                    self.rewrite(path,raw);changed.append('in-place')
                return value
            with patch.object(os,'fstat',side_effect=modeled),self.assertRaisesRegex(ValueError,'package_file_identity'):
                host.compatibility_metadata(package)
        self.assertEqual(changed,['in-place'])
        original_open=os.open;changed=[]
        def opened(candidate,*args,**kwargs):
            if Path(candidate)==path and not changed:
                target=package/'target';path.rename(target);path.symlink_to(target);changed.append('symlink')
            return original_open(candidate,*args,**kwargs)
        with self.shared_custody(),patch.object(os,'open',side_effect=opened),self.assertRaises((ValueError,OSError)):
            host.compatibility_metadata(package)
        self.assertEqual(changed,['symlink'])

    def test_root_manifest_and_in_tree_ancestor_ownership_are_required(self):
        import host
        package,_=self.package()
        for path in [package/'manifest.json',package,self.releases]:
            with self.subTest(path=path.name):
                self.owner_overrides[path]=os.geteuid() or 1
                with self.shared_custody(),self.assertRaisesRegex(ValueError,'package_owner'):
                    host.compatibility_metadata(package)
                self.owner_overrides.clear()
        package.chmod(0o777)
        with self.shared_custody(),self.assertRaisesRegex(ValueError,'package_writable_ancestor'):
            host.compatibility_metadata(package)

    def test_semantic_validation_still_runs_after_immutable_read(self):
        import host
        self.policy['schema']='climax.invalid/1';package,_=self.package()
        with self.shared_custody():
            self.assertEqual(host.compatibility_metadata(package),self.policy)
            with self.assertRaisesRegex(ValueError,'semantic_compatibility_required'):
                host.upgrade_api().policy(package)

    def activation_subject(self):
        import host
        package,manifest=self.package();identity=package.name
        (package/'bin').mkdir(mode=0o755)
        for name in ['climax-broker-service','climax-supervisor-service']:
            path=package/'bin'/name;path.write_bytes(('modeled native image '+name).encode());path.chmod(0o555)
        root=self.root/'owner';root.mkdir(mode=0o700)
        for name in ['run','lifecycle','state','config','workspace']:(root/name).mkdir(mode=0o700)
        old=dict(schema='climax.installation/2',hostname='fixture',release=identity,release_store=str(self.releases),
            durable_release=identity,durable_contract='climax.production-owner/1',revision=0,bootstrap_sha256=None,previous=None)
        enrollment=dict(schema='climax.packaged-native-host/1',workspace=str(root/'workspace'),execution_store=None,
            identity={'run_as':{'ref':'fixture-user'},'profile':{'policy_digest':'a'*64}},
            components={domain:dict(build_digest=host.sha(package/'bin'/name)) for domain,name in
                [('broker','climax-broker-service'),('supervisor','climax-supervisor-service')]})
        evidence=dict(schema='climax.single-release-qualification/1',current=identity,interrupted_transition='passed')
        for name,value in [('installation.json',old),('config/enrollment.json',enrollment),('qualification.json',evidence)]:
            path=root/name;path.write_bytes(i.canonical(value));path.chmod(0o600)
        request=dict(schema='climax.activation-request/1',transaction_id='immutable-policy-boundary',
            expected_binding=i.digest(i.canonical(old)),expected_activation=None,candidate=identity,fallback=None,current=identity,
            mode='initializing',retained=[],enabled_writes={},required_recovery={},authority=None,
            qualification={'path':str(root/'qualification.json'),'sha256':i.digest(i.canonical(evidence))},
            cohort={'schema':'climax.root-cohort/1','sha256':'c'*64})
        return package,manifest,root,old,request

    def test_actual_initializing_transition_reads_policy_before_first_root_publication(self):
        import host
        package,manifest,root,old,request=self.activation_subject();published=[];checks=[]
        def exchange(phase,intent):
            published.append(phase)
            self.assertEqual(phase,'publish');self.assertEqual(intent['request'],request)
            self.assertEqual(host.load(root/'lifecycle/transition.json'),intent)
            self.assertEqual(host.load(root/'installation.json'),old)
            self.assertFalse((root/'lifecycle/activation.json').exists())
            raise OSError('test stops at original root publication boundary')
        cohort=types.SimpleNamespace(sha256=request['cohort']['sha256'],exchange=exchange)
        with self.shared_custody(),patch.object(host,'verified_release_files',return_value=manifest),\
             patch.object(host,'installation_processes',return_value=[]):
            api=host.activation_api()
            closure=types.SimpleNamespace(module_scope=nullcontext,verified_catalogue=lambda *args:nullcontext(),verify_current=lambda *args:checks.append('package/native closure'))
            with patch.dict(api.transition.__globals__,closure_api=lambda:closure):
                with self.assertRaisesRegex(OSError,'original root publication boundary'):
                    api.transition(types.SimpleNamespace(root=root),request=request,cohort=cohort)
        self.assertEqual(published,['publish']);self.assertEqual(checks,['package/native closure'])
        self.assertEqual(json.loads((root/'installation.json').read_bytes()),old)
        self.assertTrue((root/'lifecycle/transition.json').is_file())
        self.assertEqual(list((root/'state').iterdir()),[])
        self.assertFalse((root/'lifecycle/floor.json').exists())
        self.assertFalse((root/'lifecycle/transactions').exists())

    def test_update_policy_uses_immutable_metadata_before_first_native_request(self):
        import host,io,struct
        package,manifest,root,old,request=self.activation_subject()
        enrollment=root/'config/enrollment.json';candidate=root/'config/candidate.json'
        current={'schema':'climax.host-enrollment/1','identity':{'policy_epoch':1}}
        proposed={'schema':'climax.host-enrollment/2','external_identity':{'policy_epoch':2}}
        self.rewrite(enrollment,i.canonical(current));candidate.write_bytes(i.canonical(proposed));candidate.chmod(0o600)
        args=types.SimpleNamespace(root=root,candidate=candidate,hostname=old['hostname'],manifest_sha=package.name,
            expected_policy_digest=i.digest(i.canonical(current)),expected_policy_epoch=1)
        preserved={path:path.read_bytes() for path in [root/'installation.json',enrollment,candidate]}
        frames=[]
        class StopAtRequest(io.BytesIO):
            def flush(stream):
                raw=stream.getvalue()
                self.assertEqual(struct.unpack('!I',raw[:4])[0],len(raw)-4)
                frames.append(json.loads(raw[4:]))
                raise OSError('test stops at first native policy request')
        def process(*args,**kwargs):
            return types.SimpleNamespace(stdin=StopAtRequest(),stdout=io.BytesIO(),stderr=None,wait=lambda **kwargs:0,poll=lambda:0)
        for tampered in [False,True]:
            with self.subTest(tampered=tampered):
                frames.clear()
                if tampered:
                    path=package/'compatibility.json';self.rewrite(path,path.read_bytes().replace(b'1.0.0',b'1.0.1'))
                with self.shared_custody(),patch.object(host,'verified',return_value=manifest),\
                     patch.object(host,'installation_processes',return_value=[]),\
                     patch.object(host.subprocess,'Popen',side_effect=process) as spawned:
                    expected=(ValueError,'package_file_identity') if tampered else (host.StartupFailure,'os_error')
                    with self.assertRaisesRegex(*expected):host.update_policy(args)
                self.assertEqual(spawned.call_args.args[0],[str(package/'bin/climax-broker-service'),'--select-policy'])
                if tampered:self.assertEqual(frames,[])
                else:self.assertEqual(frames,[dict(enrollment=str(enrollment),candidate=str(candidate),state=str(root/'state'),
                    image=host.sha(package/'bin/climax-broker-service'),compatibility=self.policy)])
                self.assertEqual({path:path.read_bytes() for path in preserved},preserved)

    def test_policy_tamper_stops_real_transition_before_intent_or_publication(self):
        import host
        package,manifest,root,old,request=self.activation_subject();path=package/'compatibility.json'
        self.rewrite(path,path.read_bytes().replace(b'1.0.0',b'1.0.1'))
        cohort=types.SimpleNamespace(sha256=request['cohort']['sha256'],exchange=lambda *args:self.fail('unexpected publication'))
        with self.shared_custody(),patch.object(host,'verified_release_files',return_value=manifest),\
             patch.object(host,'installation_processes',return_value=[]):
            api=host.activation_api()
            closure=types.SimpleNamespace(module_scope=nullcontext,verified_catalogue=lambda *args:nullcontext(),verify_current=lambda *args:self.fail('closure after tampered policy'))
            with patch.dict(api.transition.__globals__,closure_api=lambda:closure),self.assertRaisesRegex(ValueError,'package_file_identity'):
                api.transition(types.SimpleNamespace(root=root),request=request,cohort=cohort)
        self.assertFalse((root/'lifecycle/transition.json').exists());self.assertFalse((root/'lifecycle/activation.json').exists())
        self.assertEqual(json.loads((root/'installation.json').read_bytes()),old)


class CohortFailureDiagnosticTests(unittest.TestCase):
    """Real inherited socketpair and Python child; peer UID observation modeled.

    System.cohort_transition executes unchanged. The subprocess adapter replaces
    only the unavailable installed interpreter/UID switch with this interpreter.
    Child CohortChannel retains real parent PID, socket type and frame handling;
    only SO_PEERCRED UID is modeled as root. No native or privileged action runs.
    """
    CHILD = r'''
import os,sys,socket,struct
sys.path.insert(0,sys.argv[1])
import host
fd=int(sys.argv[2]);scenario=sys.argv[3]
original=socket.socket
class RootPeerSocket(original):
    def getsockopt(self,level,name,*args):
        value=super().getsockopt(level,name,*args)
        if (level,name)==(socket.SOL_SOCKET,socket.SO_PEERCRED):
            pid,uid,gid=struct.unpack('3i',value);return struct.pack('3i',pid,0,gid)
        return value
host.socket.socket=RootPeerSocket
if scenario in ['main-package','main-transition']:
    host.host=lambda expected:None
    def rejected(*args,**kwargs):raise ValueError('private_owner_required')
    host.verified=rejected if scenario=='main-package' else lambda *args,**kwargs:{}
    host.activation_api=lambda:type('API',(),{'transition':staticmethod(rejected)})()
    sys.argv=['host.py','activate-cohort','--hostname','fixture','--root','/unused',
              '--manifest-sha','a'*64,'--cohort-fd',str(fd)]
    host.main()
    raise AssertionError('main must re-raise the original exception')
channel=host.CohortChannel(fd)
if scenario=='eof':channel.close();sys.exit(9)
if scenario=='permission':error=PermissionError(13,'SECRET_SENTINEL','/private/credential/path')
elif scenario=='known':error=ValueError('private_owner_required')
else:error=ValueError('secret_looks_like_a_machine_error_94832')
if scenario in ['permission','known','unknown']:
    channel.failed('transition',error);channel.close();sys.exit(7)
frame=dict(schema='climax.cohort-handoff/1',phase='failed',transaction_id=channel.request['transaction_id'],
           cohort_sha256=channel.sha256,stage='transition',error={'exception':'ValueError','code':'private_owner_required'})
if scenario=='wrong-transaction':frame['transaction_id']='replacement'
elif scenario=='wrong-cohort':frame['cohort_sha256']='f'*64
elif scenario=='wrong-stage':frame['stage']='private-stage'
elif scenario=='extra-field':frame['path']='/private/credential/path'
elif scenario=='unknown-code':frame['error']['code']='secret_looks_like_a_machine_error_94832'
elif scenario=='extra-error':frame['error']['message']='SECRET_SENTINEL'
elif scenario=='invalid-errno':frame['error']={'exception':'OSError','code':'os_error','errno':True}
elif scenario=='publish-wrong-transaction':
    frame=dict(schema='climax.cohort-handoff/1',phase='publish',transaction_id='replacement',
               cohort_sha256=channel.sha256,activation_digest='d'*64)
elif scenario=='valid-publication':
    channel._exchange('publish','d'*64);channel.finish({'activation_digest':'d'*64});channel.close();sys.exit(0)
host.frame_write(channel.pipe,frame);channel.close();sys.exit(7)
'''

    def invoke(self,scenario):
        import subprocess
        original=subprocess.Popen;self.exchanges=[];self.commands=[]
        request={'current':'a'*64,'transaction_id':'original-transaction','cohort':{'sha256':'b'*64}}
        def spawn(argv,**kwargs):
            self.commands.append((list(argv),dict(kwargs)))
            fd=kwargs['pass_fds'][0]
            return original([sys.executable,'-I','-B','-c',self.CHILD,str(Path(__file__).parent),str(fd),scenario],
                pass_fds=(fd,),stdin=subprocess.DEVNULL,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,
                env={'PATH':'/usr/bin:/bin','LANG':'C','PYTHONDONTWRITEBYTECODE':'1'})
        with patch.object(i.subprocess,'Popen',side_effect=spawn):
            return i.System().cohort_transition(Path('/uninstalled/verified'),{'runtime_python':{'path':'runtime/python'}},
                {'accounts':{'host':{'uid':os.geteuid()}},'native_group':{'gid':os.getegid()},
                 'layout':{'host_root':'/unused'},'hostname':'fixture'},request,
                lambda phase,digest:self.exchanges.append((phase,digest)))

    def failure(self,scenario):
        with self.assertRaises(ValueError) as caught:self.invoke(scenario)
        text=str(caught.exception);prefix,raw=text.split(': ',1)
        self.assertEqual(prefix,'cohort_child_failed');self.assertEqual(self.exchanges,[])
        for secret in ['SECRET_SENTINEL','/private/credential/path','secret_looks_like_a_machine_error_94832','Traceback']:
            self.assertNotIn(secret,text)
        self.assertLess(len(text),256)
        return json.loads(raw)

    def test_real_child_failure_frames_retain_fixed_code_type_errno_and_exit(self):
        for scenario,expected in [('known',{'exception':'ValueError','code':'private_owner_required'}),
             ('unknown',{'exception':'ValueError','code':'validation_failed'}),
             ('permission',{'exception':'PermissionError','code':'os_error','errno':13})]:
            with self.subTest(scenario=scenario):
                self.assertEqual(self.failure(scenario),{'stage':'transition','child_exit':7,'error':expected})
        argv,options=self.commands[0]
        self.assertEqual(options['extra_groups'],[]);self.assertEqual(options['stdout'],i.subprocess.DEVNULL)
        self.assertEqual(options['stderr'],i.subprocess.DEVNULL)
        self.assertEqual(argv[:4],['/uninstalled/verified/runtime/python','-I','-B','/uninstalled/verified/host.py'])

    def test_main_reports_package_and_transition_failure_then_reraises(self):
        for scenario,stage in [('main-package','package'),('main-transition','transition')]:
            with self.subTest(stage=stage):
                self.assertEqual(self.failure(scenario),{'stage':stage,'child_exit':1,
                    'error':{'exception':'ValueError','code':'private_owner_required'}})

    def test_eof_without_frame_retains_only_exit_and_channel_fallback(self):
        self.assertEqual(self.failure('eof'),{'stage':'channel','child_exit':9,'error':{'code':'startup_eof'}})

    def test_malformed_or_rebound_failed_frames_never_publish(self):
        for scenario in ['wrong-transaction','wrong-cohort','wrong-stage','extra-field','unknown-code','extra-error','invalid-errno','publish-wrong-transaction']:
            with self.subTest(scenario=scenario),self.assertRaisesRegex(ValueError,'^cohort_frame$'):self.invoke(scenario)
            self.assertEqual(self.exchanges,[])

    def test_original_publication_acknowledgment_boundary_stays_exact(self):
        self.assertEqual(self.invoke('valid-publication'),{'activation_digest':'d'*64})
        self.assertEqual(self.exchanges,[('publish','d'*64)])

    def test_diagnostics_never_copy_arbitrary_machine_like_or_exception_text(self):
        import host
        for error in [ValueError('secret_looks_like_a_machine_error_94832'),KeyError('/private/path'),
                      RuntimeError('SECRET_SENTINEL'),ImportError('secret.module'),
                      i.subprocess.CalledProcessError(7,['secret-command'],stderr=b'SECRET_SENTINEL'),
                      i.subprocess.TimeoutExpired(['secret-command'],10,stderr=b'SECRET_SENTINEL')]:
            with self.subTest(kind=type(error).__name__):
                value=host.cohort_diagnostic(error);self.assertEqual(host.validate_cohort_diagnostic(value),value)
                raw=json.dumps(value)
                for secret in ['secret','SECRET','/private/path']:self.assertNotIn(secret,raw)
                self.assertLess(len(raw),128)
        for value in [None,{},[],{'exception':'ValueError','code':'unreviewed_code'},
                      {'exception':'UnknownException','code':'validation_failed'},
                      {'exception':[],'code':'validation_failed'},
                      {'exception':'ValueError','code':{}},
                      {'exception':'OSError','code':'os_error','errno':4096},
                      {'exception':'OSError','code':'os_error','errno':-1},
                      {'exception':'ValueError','code':'validation_failed','errno':13}]:
            with self.subTest(value=value),self.assertRaises(ValueError):host.validate_cohort_diagnostic(value)


class SelectedRecoveryPlanTests(unittest.TestCase):
    def setUp(self):
        import test_guided_lifecycle as lifecycle
        self.f=lifecycle.GuidedUpdateTests(methodName='test_generated_request_and_approval_bind_whole_successor')
        self.f.setUp();self.addCleanup(self.f.doCleanups);self.f.subject()
        self.set_retained([self.f.old_sha,'a'*64,'b'*64])

    def set_retained(self,values,**changes):
        f=self.f;f.active.update(retained=sorted(values),**changes)
        f.old['activation_digest']=i.digest(i.canonical(f.active))
        f.write(f.root_native/'installation.json',f.old);f.write(f.root_native/'lifecycle/activation.json',f.active)
        state=s.load_state(f.system);state['service_publication']['activation_digest']=f.old['activation_digest'];s.checkpoint(state,f.system)

    def plan(self,**kwargs):return s.update_plan(Path('/input/new'),self.f.system,**kwargs)

    def test_startup_wait_is_reviewed_persisted_and_reused_without_rebuild(self):
        original=self.plan()['plan'];self.assertEqual(original['startup_observation']['wait_ms'],7000)
        planned=self.plan(startup_wait_seconds=11);plan=planned['plan']
        self.assertEqual(plan['startup_observation'],i.startup_observation_policy(11))
        self.assertEqual(planned['review']['approval_token'],i.digest(i.canonical(plan)))
        s.apply_update(plan,planned['review']['approval_token'],self.f.system,start=False)
        self.assertEqual(s.resolve_startup_observation(self.f.system),plan['startup_observation'])
        self.assertEqual(s.resolve_startup_observation(self.f.system,0),i.startup_observation_policy(0))

    def test_missing_policy_uses_product_default_without_changing_saved_intent(self):
        state=s.load_state(self.f.system);intent=state['setup']['intent']
        intent['schema']=s.SCHEMA;intent.pop('startup_observation')
        state['setup']['intent_sha256']=i.digest(i.canonical(intent))
        state['setup']['approvals']['installation']=state['setup']['intent_sha256'];s.checkpoint(state,self.f.system)
        before=self.f.system.path(i.CONFIG/'install-transaction.json').read_bytes()
        planned=self.plan()
        self.assertEqual(planned['plan']['startup_observation'],i.startup_observation_policy(180))
        self.assertEqual(planned['review']['approval_token'],i.digest(i.canonical(planned['plan'])))
        self.assertEqual(self.f.system.path(i.CONFIG/'install-transaction.json').read_bytes(),before)
        self.assertEqual(self.f.system.calls,[])

    def test_policy_validation_and_approval_are_not_bypassed(self):
        for value in (-1,True,1.5,2**53):
            with self.subTest(value=value),self.assertRaises(ValueError):self.plan(startup_wait_seconds=value)
        planned=self.plan(startup_wait_seconds=11);plan=copy.deepcopy(planned['plan'])
        plan['startup_observation']['wait_ms']=12000
        with self.assertRaisesRegex(ValueError,'setup_approval_required'):
            s.apply_update(plan,planned['review']['approval_token'],self.f.system,start=False)

    def test_default_preserves_schema_and_inventory(self):
        plan=self.plan()['plan']
        self.assertEqual(plan['schema'],'climax.guided-update/9');self.assertNotIn('retention',plan)
        self.assertEqual(plan['request']['retained'],self.f.active['retained'])
        retained=s.retention_plan(self.f.system)['plan']
        self.assertNotIn('retention',retained);self.assertEqual(retained['request']['retained'],self.f.active['retained'])

    def test_singleton_review_names_exact_before_after_and_retired(self):
        result=self.plan(retention='selected-recovery');plan=result['plan'];s.validate_update_plan(plan)
        self.assertEqual(plan['retention'],{'mode':'selected-recovery','before':self.f.active['retained']})
        self.assertEqual(plan['request']['retained'],[self.f.new_sha])
        text=json.dumps(result['review'])
        for identity in self.f.active['retained']+[self.f.new_sha]:self.assertIn(identity,text)
        self.assertIn('physical release directories',text);self.assertIn('Logically retired identities',text)
        self.assertEqual(result['review']['approval_token'],i.digest(i.canonical(plan)))

    def test_same_release_retains_existing_qualified_pair(self):
        f=self.f;fallback='a'*64;self.set_retained(f.active['retained'],fallback=fallback)
        f.write(f.system.path(i.RELEASES/fallback)/'compatibility.json',f.package_payloads['compatibility.json'],0o444)
        with patch('host.verified_release_files',return_value=f.new_manifest),patch.object(i,'preflight_service_target'):
            result=s.update_plan(i.RELEASES/f.old_sha,f.system,retention='selected-recovery')
        self.assertEqual(result['plan']['request']['retained'],sorted([f.old_sha,fallback]))
        self.assertEqual(result['plan']['evidence'],f.active['qualification']['record'])

    def test_tampered_selection_or_approval_and_stale_before_reject(self):
        planned=self.plan(retention='selected-recovery');original=planned['plan']
        for change in [lambda p:p['request']['retained'].append('a'*64),
                       lambda p:p['retention'].update(extra=True),lambda p:p.update(extra=True)]:
            plan=copy.deepcopy(original);change(plan)
            with self.assertRaisesRegex(ValueError,'guided_update_'):s.apply_update(plan,i.digest(i.canonical(plan)),self.f.system,start=False)
        plan=copy.deepcopy(original);plan['retention']['before']=[]
        with self.assertRaisesRegex(ValueError,'setup_approval_required'):s.apply_update(plan,planned['review']['approval_token'],self.f.system,start=False)
        with self.assertRaisesRegex(ValueError,'activation_stale_epoch'):s.apply_update(plan,i.digest(i.canonical(plan)),self.f.system,start=False)

    def test_incomplete_cohort_and_configuration_block_new_narrowing(self):
        for key,value,code in [('cohort_switch',{'phase':'prepared'},'cohort_resume_required'),
            ('guided_configuration',{'phase':'resources'},'guided_retention_dependency_pending')]:
            state=s.load_state(self.f.system);before=copy.deepcopy(state);state[key]=value;s.checkpoint(state,self.f.system)
            with self.assertRaisesRegex(ValueError,code):self.plan(retention='selected-recovery')
            s.checkpoint(before,self.f.system)

    def test_pending_review_blocks_but_completed_older_review_does_not(self):
        state=s.load_state(self.f.system)
        request=self.plan()['plan']['request']
        state['guided_update']={'plan':{'request':request}}
        state['cohort_switch']={'phase':'complete','request':{'transaction_id':'prior'},
                               'activation_digest':request['expected_activation']}
        with self.assertRaisesRegex(ValueError,'guided_retention_dependency_pending'):
            s.retention_ready(state,self.f.system)
        state['cohort_switch']['activation_digest']='c'*64
        s.retention_ready(state,self.f.system)

    def test_explicit_choice_cannot_override_resume_or_frozen_plan(self):
        with patch.object(i,'System',return_value=self.f.system),patch.object(self.f.system,'lease',side_effect=nullcontext):
            for option in ['preserve','selected-recovery']:
                with self.assertRaisesRegex(ValueError,'guided_update_resume_original'):
                    s._update_main(['--resume','--retention',option])
                with self.assertRaisesRegex(ValueError,'guided_update_retention_frozen'):
                    s._update_main(['--plan-file','/unused','--retention',option])
            with self.assertRaisesRegex(ValueError,'guided_update_resume_original'):
                s._update_main(['--resume','--startup-wait-seconds','11'])
            with self.assertRaisesRegex(ValueError,'startup_observation_frozen'):
                s._update_main(['--plan-file','/unused','--startup-wait-seconds','11'])

    def test_successive_plans_stay_bounded_without_removing_files(self):
        original={p:p.read_bytes() for p in self.f.preserved}
        first=self.plan(retention='selected-recovery')['plan']
        self.assertEqual(len(first['request']['retained']),1)
        self.set_retained(first['request']['retained'])
        second=self.plan(retention='selected-recovery')['plan']
        self.assertEqual(second['request']['retained'],first['request']['retained'])
        self.assertEqual({p:p.read_bytes() for p in original},original)

if __name__=='__main__':unittest.main()
