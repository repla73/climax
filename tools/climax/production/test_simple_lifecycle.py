"""Public lifecycle decisions and immutable repair history; no installed effects.

Native execution and systemd are modeled where explicitly patched. Real SQLite
root versions, source compatibility validation and CLI argument routing run.
"""
from contextlib import nullcontext
import copy
import io
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

import facade
import install as i
import installer_state_adapter as adapter
import installer_storage as storage
import release_compatibility as compatibility
import setup as s


def plan():
    transaction='update-'+'1'*32
    evidence={'fixture':'native qualification is not claimed'}
    request={'schema':'climax.activation-request/1','transaction_id':transaction,
        'purpose':'qualification','expected_binding':'b'*64,'expected_activation':'a'*64,
        'candidate':'c'*64,'current':'c'*64,'fallback':None,'mode':'active','retained':[],
        'enabled_writes':{},'required_recovery':{},'authority':None,
        'qualification':{'path':str(s.PRIVATE/(transaction+'-qualification.json')),'sha256':i.digest(i.canonical(evidence))}}
    return {'schema':'climax.guided-update/7','package':'/verified/candidate','request':request,
        'evidence':evidence,'platform':'linux-aarch64-glibc','request_path':str(s.PRIVATE/(transaction+'.json')),
        'previous_release':'d'*64,'startup_observation':i.startup_observation_policy(180),
        'completion_preparation':{'schema':'climax.lifecycle-preparation/1','repair':None}}


def progress(*,local=True,onboarding='not_selected',phase='services_published'):
    update=plan()
    return {'phase':phase,'pending':None,'setup':{'phase':'complete','intent':{'release_sha256':'c'*64,
        'choices':{'purpose':'qualification'}},'completed':{'management':{}},
        'onboarding':{'status':onboarding}},'module_selection':{'local_execution':local},
        'service_publication':{'release_sha256':'c'*64,'activation_digest':'e'*64},
        'guided_update':{'plan':update,'approval':i.digest(i.canonical(update)),'services_start_complete':False},
        'cohort_switch':{'transaction':update['request']['transaction_id'],'request':update['request'],
            'operation':'code_update','reconfigure':None,'package':update['package'],'phase':'complete',
            'activation_digest':'e'*64}}


class PublicLifecycleTests(unittest.TestCase):
    def test_skip_setup_is_a_valid_explicit_unconfigured_install(self):
        choices=s.defaults();choices.update(operator='operator',display_name='Operator')
        original=copy.deepcopy(choices)
        selected=s.simple_choices(choices,skip_setup=True,input_fn=lambda text:self.fail('optional question'))
        self.assertFalse(selected['local_execution']);self.assertEqual(selected['idle_transport'],'v2')
        self.assertEqual(choices,original)
        state=progress(local=False,onboarding='skipped');state.pop('guided_update');state.pop('cohort_switch')
        value=s._setup_status_result(state,lambda state:dict(management_available=True,execution_ready=False))
        self.assertEqual(value['application_state'],'installed_unconfigured')
        self.assertTrue(value['core_installed']);self.assertFalse(value['execution_ready'])
        self.assertEqual(value['next_command'],'sudo climax configure')

    def test_disabled_local_submissions_are_distinct_from_service_health(self):
        state=progress(local=False)
        state['setup']['completed']['local_access']={'authorized':True}
        state['guided_update']['services_start_complete']=True
        state['cohort_switch'].update(operation='reconfigure', transaction='later', request={})
        ready=lambda _:dict(management_available=True,execution_ready=True)
        value=s._setup_status_result(state,ready)
        self.assertTrue(value['execution_ready'])
        self.assertFalse(value['local_enabled'])
        self.assertEqual(value['update']['publication'],'not_confirmed')
        with patch('sys.stdout',new_callable=io.StringIO) as output:
            s._render_result(value)
        self.assertIn('Execution service: ready.',output.getvalue())
        self.assertIn('Local submissions: disabled.',output.getvalue())
        self.assertIn('sudo climax configure local enable',output.getvalue())
        self.assertNotIn('not_confirmed',output.getvalue())
        state['guided_update']['services_start_complete']=False
        with patch('sys.stdout',new_callable=io.StringIO) as output:
            s._render_result(s._setup_status_result(state,ready))
        self.assertIn('sudo climax update --resume',output.getvalue())
        self.assertNotIn('configure local enable',output.getvalue())

    def test_local_status_displays_availability_without_claiming_permission(self):
        for enabled in (False,True):
            with self.subTest(enabled=enabled), patch.object(s,'_entry',return_value=nullcontext({})), \
                    patch.object(s,'local_selection',return_value=enabled), patch('sys.stdout',new_callable=io.StringIO) as output:
                self.assertEqual(s.local_main(['status'],_system=object()),0)
                self.assertIn('Local submissions: '+('enabled.' if enabled else 'disabled.'),output.getvalue())
                self.assertNotIn('authorized',output.getvalue())

    def test_new_caller_default_does_not_prompt_for_internal_wait_budget(self):
        with tempfile.TemporaryDirectory() as folder:
            system=type('Observed',(),{'path':lambda _,path:Path(folder)/'absent'})()
            self.assertEqual(s.resolve_startup_observation(system),i.startup_observation_policy(180))
            self.assertIsNone(s.startup_wait_choice(system,None,interactive=False))
            self.assertEqual(s.resolve_startup_observation(system,0),i.startup_observation_policy(0))

    def test_committed_failed_start_does_not_become_setup_success(self):
        state=progress();before=copy.deepcopy(state)
        value=s._setup_status_result(state,lambda state:dict(management_available=True,execution_ready=False))
        self.assertEqual(value['application_state'],'recovery_required')
        self.assertEqual(value['update'],{'publication':'committed','startup':'incomplete'})
        self.assertEqual(value['next_command'],'sudo climax repair')
        self.assertFalse(value['execution_ready']);self.assertEqual(state,before)

    def test_pre_switch_interruption_requires_original_resume(self):
        state=progress();state['cohort_switch']['phase']='prepared'
        value=s._setup_status_result(state,lambda state:dict(management_available=True,execution_ready=True))
        self.assertEqual(value['update']['publication'],'pending')
        self.assertEqual(value['next_command'],'sudo climax update --resume')

    def test_successful_start_marker_does_not_override_live_unavailability(self):
        state=progress();state['guided_update']['services_start_complete']=True
        value=s._setup_status_result(state,lambda state:dict(management_available=False,execution_ready=False,readiness='unavailable'))
        self.assertEqual(value['application_state'],'installed_not_ready')
        self.assertFalse(value['execution_ready'])

    def test_retained_uninstall_does_not_inspect_or_restart_native_services(self):
        state=progress(phase='uninstalled_retained')
        value=s._setup_status_result(state,lambda state:self.fail('retained install has no live services'))
        self.assertEqual(value['application_state'],'uninstalled_data_retained')
        self.assertFalse(value['installed']);self.assertTrue(value['data_retained'])
        self.assertFalse(value['management_available']);self.assertFalse(value['execution_ready'])

    def test_completed_linked_repair_keeps_failure_provenance_without_loop(self):
        state=progress();state['lifecycle_repair']={'phase':'complete'}
        state['guided_update']['services_start_complete']=True
        value=s._setup_status_result(state,lambda state:dict(management_available=True,execution_ready=True))
        self.assertEqual(value['application_state'],'ready')
        self.assertEqual(value['repair']['original_startup'],'incomplete')
        self.assertNotEqual(value.get('next_command'),'sudo climax repair')

    def test_linked_successor_repair_preserves_package_resume_guidance(self):
        state=progress();state['cohort_switch']['phase']='prepared'
        state['guided_update']['plan']['completion_preparation']['entry']='verified_package'
        state['lifecycle_repair']={'phase':'applying','plan':state['guided_update']['plan']}
        value=s._setup_status_result(state,lambda state:dict(management_available=False,execution_ready=False))
        self.assertEqual(value['next_command'],'Rerun the same verified downloaded package with --repair.')

    def test_package_failure_reports_exact_package_resume_without_claiming_success(self):
        output=io.StringIO()
        with patch('sys.stdout',output):
            result=s._update_failure(ValueError('completion_native_database_headroom'),json_output=True,
                                     original_resume=True,package_entry=True)
        value=json.loads(output.getvalue())
        self.assertEqual(result,1);self.assertEqual(value['status'],'blocked')
        self.assertIn('same verified downloaded package',value['guidance'])
        self.assertNotIn('sudo climax update --resume',value['guidance'])

    def test_supervisor_checkpoint_child_failure_keeps_its_bounded_diagnostic(self):
        import host
        failure=host.startup_failure(ValueError('child_failed'),'supervisor','completion-checkpoint','read',child_exit=1)
        self.assertEqual(host.cohort_diagnostic(failure)['context'],
            {'role':'supervisor','action':'completion-checkpoint','phase':'read','child_exit':1})

    def test_reconfigure_uses_same_configuration_entry(self):
        with patch.object(facade,'_readonly_current',return_value=None),patch.object(facade,'_policy_json_current',return_value=None), \
             patch.object(facade,'dispatch_current') as dispatch,patch('operator_service.configuration_main',return_value=73) as configure:
            self.assertEqual(facade.main(['reconfigure','status','--json']),73)
        configure.assert_called_once_with(['status','--json']);dispatch.assert_called_once()

    def test_explicit_package_repair_does_not_dispatch_to_older_selected_code(self):
        with patch.object(facade,'_readonly_current',return_value=None),patch.object(facade,'_policy_json_current',return_value=None), \
             patch.object(facade.os,'getuid',return_value=0),patch.object(facade.os,'geteuid',return_value=0), \
             patch.object(facade,'dispatch_current',side_effect=AssertionError('old code selected')),patch.object(s,'repair_main',return_value=29) as repair:
            self.assertEqual(facade.main(['repair','--artifact','/verified/candidate']),29)
        repair.assert_called_once_with(['--artifact','/verified/candidate'])

    def test_update_resume_never_acquires_or_rebuilds_a_release(self):
        system=type('Held',(),{'lease':lambda _:nullcontext(),'path':lambda _,path:Path(path)})()
        with patch.object(i,'System',return_value=system),patch.object(s,'load_state',return_value={'original':True}), \
             patch.object(s,'_resume_update',return_value={'resumed':True}) as resume, \
             patch('release_delivery.acquire',side_effect=AssertionError('download on resume')),patch('builtins.print'):
            self.assertEqual(s._update_main(['--resume','--json']),0)
        resume.assert_called_once_with({'original':True},system)

    def test_update_automatically_acquires_and_reviews_same_verified_package(self):
        system=type('Held',(),{'lease':lambda _:nullcontext(),'path':lambda _,path:Path(path)})()
        value=plan();planned={'plan':value,'review':s.update_review(value)}
        with patch.object(i,'System',return_value=system),patch.object(i,'installed_inputs_scope',return_value=nullcontext(({}, {'purpose':'production'},Path(i.__file__).parent,{'tunnel_clients':['openai']}))), \
             patch.object(s,'load_state',return_value={'setup':{'phase':'complete'}}),patch.object(s,'startup_wait_choice',return_value=None),patch.object(s,'update_plan',return_value=planned) as planner, \
             patch('release_delivery.acquire',return_value={'artifact':'/verified/candidate','manifest_sha256':'c'*64,'qualification_sha256':None}) as acquire, \
             patch.object(s,'apply_update',return_value={'complete':True}) as apply,patch('builtins.print'):
            self.assertEqual(s._update_main(['--yes','--archive-sha256','a'*64]),0)
        acquire.assert_called_once_with(Path('/var/cache/climax/packages'),release='latest',expected_sha256='a'*64,purpose='production',broker_format='climax.broker-store/1',clients=['openai'])
        self.assertEqual(planner.call_args.args[0],Path('/verified/candidate'))
        apply.assert_called_once_with(value,planned['review']['approval_token'],system)

    def test_digest_is_required_before_online_lifecycle_entry_and_cannot_rebind_resume(self):
        with patch.object(s,'_entry',side_effect=AssertionError('unexpected lifecycle effect')),patch.object(i,'System'):
            for args, error in ((['--yes'],'release_independent_digest_required'),
                                (['--resume','--archive-sha256','a'*64],'release_source_conflict')):
                with self.assertRaisesRegex(ValueError,error):
                    s._update_main(args)

    def test_external_package_cannot_select_itself_or_change_after_review(self):
        with patch.object(s,'_entry',side_effect=AssertionError('unexpected lifecycle effect')),patch.object(i,'System'):
            with patch.object(s,'lifecycle_lease',side_effect=AssertionError('unexpected setup lease')):
                for mode in (['--yes'],['plan','--save-plan','/unwritten']):
                    with self.assertRaisesRegex(ValueError,'release_manifest_digest_required'):
                        s._main(['--artifact','/candidate',*mode])
                with self.assertRaisesRegex(ValueError,'setup_choices_frozen'):
                    s._main(['resume','--artifact','/candidate'])
            for main in (s._update_main,s.reactivation_main):
                for mode in (['--yes'],['--plan','--save-plan','/unwritten']):
                    with self.assertRaisesRegex(ValueError,'release_manifest_digest_required'):
                        main(['--artifact','/candidate',*mode])
        with self.assertRaisesRegex(ValueError,'release_approval_mismatch'):
            s.reviewed_release(type('Options',(),{'manifest_sha256':'a'*64})(),
                {'plan':plan()},None,None,None,None)


class CapabilityTests(unittest.TestCase):
    def subject(self):
        policy=json.loads((Path(i.__file__).parent/'compatibility.json').read_bytes())
        requirements={'schema':'climax.recovery-requirements/1','domains':{name:{'store_format':row['store_format'],
            'history':[],'enabled_writes':[],'recovery':[]} for name,row in policy['domains'].items()}}
        requirements['domains']['broker']['enabled_writes']=['broker.history/1']
        return policy,requirements

    def test_only_required_capabilities_are_added_without_changing_history(self):
        policy,requirements=self.subject();before=copy.deepcopy(requirements)
        selected=compatibility.lifecycle_required_writes(policy,requirements)
        self.assertEqual(selected['broker'],['broker.completion-capacity/1','broker.history/1','broker.output-collection/1'])
        self.assertEqual(selected['supervisor'],['supervisor.completion-capacity/1'])
        self.assertEqual(selected['authority'],['authority.access-projection/2',
            'authority.funded-revocation/1','authority.management-archive/1'])
        self.assertEqual(requirements,before)

    def test_managed_files_require_a_paired_execution_writer(self):
        policy,requirements=self.subject()
        cap='managed-files/1'
        for domain in ('authority','broker'):
            self.assertNotIn(cap,compatibility.lifecycle_required_writes(policy,requirements)[domain])
        requirements['domains']['supervisor']['enabled_writes']=['supervisor.native-execution/2']
        selected=compatibility.lifecycle_required_writes(policy,requirements)
        legacy=copy.deepcopy(policy)
        for domain in ('authority','broker'):
            self.assertIn(cap,selected[domain])
            for field in ('reads','writes'):
                legacy['domains'][domain][field].remove(cap)
            if domain=='authority':
                with self.assertRaisesRegex(ValueError,'file_capability_pair'):
                    compatibility.lifecycle_required_writes(legacy,requirements)
        with self.assertRaisesRegex(ValueError,'unreadable_new_write'):
            compatibility.require_pair(policy,legacy,requirements)
        requirements['domains']['broker']['history']=[cap]
        with self.assertRaisesRegex(ValueError,'unreadable_history'):
            compatibility.require_current(legacy,requirements)

    def test_exclusion_requires_active_dispatch_and_matching_reader(self):
        for cap in ('supervisor.birth-exclusion/1', 'supervisor.principal-exclusion/1'):
            with self.subTest(capability=cap):
                self.check_exclusion(cap)

    def check_exclusion(self,cap):
        policy,requirements=self.subject()
        self.assertNotIn(cap,compatibility.lifecycle_required_writes(policy,requirements)['supervisor'])
        active=requirements['domains']['supervisor']
        active['enabled_writes']=['supervisor.native-execution/2']
        prior=copy.deepcopy(policy)
        for field in ('reads','writes'):
            prior['domains']['supervisor'][field].remove(cap)
        self.assertNotIn(cap,compatibility.lifecycle_required_writes(prior,requirements)['supervisor'])
        self.assertIn(cap,compatibility.lifecycle_required_writes(policy,requirements)['supervisor'])
        with self.assertRaisesRegex(ValueError,'unreadable_new_write:supervisor'):
            compatibility.require_pair(policy,prior,requirements)
        active['history']=[cap]
        with self.assertRaisesRegex(ValueError,'unreadable_history:supervisor'):
            compatibility.require_current(prior,requirements)

    def test_active_principal_exclusion_also_requires_fenced_retirement(self):
        policy,requirements=self.subject()
        supervisor=requirements['domains']['supervisor']
        supervisor['enabled_writes']=['supervisor.native-execution/2']
        selected=compatibility.lifecycle_required_writes(policy,requirements)['supervisor']
        self.assertIn('supervisor.principal-exclusion/1', selected)
        self.assertIn('supervisor.fenced-retirement/2', selected)
        policy['domains']['supervisor']['writes'].remove('supervisor.fenced-retirement/2')
        with self.assertRaisesRegex(ValueError,'lifecycle_capability_unavailable:supervisor'):
            compatibility.lifecycle_required_writes(policy,requirements)

    def test_missing_compiled_support_is_not_fabricated(self):
        policy,requirements=self.subject();policy['domains']['broker']['writes'].remove('broker.output-collection/1')
        with self.assertRaisesRegex(ValueError,'lifecycle_capability_unavailable:broker'):
            compatibility.lifecycle_required_writes(policy,requirements)

    def test_broker_format_two_also_requires_checkpoint(self):
        policy=json.loads((Path(i.__file__).parent/'compatibility-checkpoint.json').read_bytes())
        _,requirements=self.subject();requirements['domains']['broker']['store_format']='climax.broker-store/2'
        selected=compatibility.lifecycle_required_writes(policy,requirements)
        self.assertIn('broker.checkpoint/1',selected['broker'])


class RepairHistoryTests(unittest.TestCase):
    def setUp(self):
        import test_install
        self.temp=test_install.secure_temporary_directory();self.addCleanup(self.temp.cleanup)
        self.store=storage.Store.create(Path(self.temp.name)/'installer.sqlite3',lambda:None,owner_uid=os.getuid())
        self.addCleanup(self.store.close)
        original=progress();original['schema']='climax.install-transaction/1';original['journal_revision']=1
        raw=i.canonical(original);migration={'migration_id':'2'*32,'legacy_sha256':i.digest(raw)}
        with self.store.write(0) as writer:
            writer.bind_database_identity(**migration)
            adapter.import_legacy(writer,original,migration,raw)
        self.state=adapter.SelectedState(adapter.current_state(self.store),self.store,b'fixture selector',writable=True)

    def test_link_reuses_immutable_root_and_preserves_original_failure(self):
        origin=s.repair_origin(self.state)
        original=s._repair_original(self.state,origin)
        self.state['guided_update']={'plan':dict(plan(),previous_release='c'*64),'approval':'0'*64,'services_start_complete':True}
        self.state['lifecycle_repair']={'phase':'complete','origin':origin}
        adapter.checkpoint_selected(self.state)
        restored=s._repair_original(self.state,origin)
        self.assertEqual(restored['guided_update'],original['guided_update'])
        self.assertFalse(restored['guided_update']['services_start_complete'])
        self.assertEqual(restored['cohort_switch']['transaction'],origin['transaction'])
        self.assertEqual(self.store.root_at(origin['revision'])['revision'],1)

    def test_changed_database_transaction_activation_or_history_is_rejected(self):
        origin=s.repair_origin(self.state)
        for key,value in [('database_sha256','0'*64),('transaction','update-'+'3'*32),
                          ('activation_sha256','0'*64),('cohort_sha256','0'*64),('plan_sha256','0'*64)]:
            altered=dict(origin,**{key:value})
            with self.subTest(key=key),self.assertRaisesRegex(ValueError,'lifecycle_repair_original_changed'):
                s._repair_original(self.state,altered)

    def test_pre_switch_or_acknowledged_update_is_not_a_committed_repair_origin(self):
        for change in ('startup','publication'):
            state=copy.deepcopy(self.state)
            if change=='startup':state['guided_update']['services_start_complete']=True
            else:state['cohort_switch']['phase']='prepared'
            with self.subTest(change=change),self.assertRaises(ValueError):s.repair_origin(state)


if __name__=='__main__':unittest.main()
