"""Genuine zero-provider service plans and stopped-cohort source tests."""
import itertools
import json
from pathlib import Path
import shutil
import shlex
import unittest
from unittest.mock import patch
import install as i
import test_install as fixtures
import test_cohort_switch as cohort_fixtures

class NativeOnlyPlanningTests(unittest.TestCase):
    setUp=fixtures.InstallerTests.setUp
    service_subject=fixtures.ServicePlanningTests.service_subject

    def test_all_eight_subsets_keep_native_service_and_only_real_provider_identities(self):
        providers=['openai_tunnel','cloudflare_tunnel','tailscale']
        for mask in itertools.product([False,True],repeat=3):
            chosen=tuple(p for p,enabled in zip(providers,mask) if enabled)
            locator,config,slots,status=self.service_subject(chosen)
            shutil.copytree(Path(__file__).parent/'services',self.package/'services',dirs_exist_ok=True)
            plan=i.service_plan(self.package,self.manifest,locator,config,slots,status,'connection-0' if chosen else None)['plan']
            expected=set(i.OWNED_UNITS if chosen else i.OWNED_UNITS[:2])
            self.assertEqual(set(plan['units']),expected)
            self.assertEqual(set(plan['launch_policy']['instances']),set(slots))
            if not chosen:
                self.assertIsNone(plan['bindings']['APPLICATION']);self.assertIsNone(plan['bindings']['BACKEND_UID'])
                self.assertIsNone(plan['bindings']['APPLICATION_SOCKET'])
                command=next(line for line in plan['units']['climax-authority.service'].splitlines() if line.startswith('ExecStart='))
                self.assertIn(' serve '+locator['layout']['authority_root']+' '+locator['layout']['authority_parent']+'/operator.sock 0 --host-config ',command)
                self.assertNotIn('app-',command);self.assertNotIn('--application-listeners',command)

    def test_null_primary_is_exclusive_to_verified_empty_desired_set(self):
        locator,config,slots,status=self.service_subject(('cloudflare_tunnel',))
        with self.assertRaisesRegex(ValueError,'service_primary_slot'):
            i.service_plan(self.package,self.manifest,locator,config,slots,status,None)
        with self.assertRaisesRegex(ValueError,'service_primary_slot'):
            i.service_plan(self.package,self.manifest,locator,dict(config,connections={}),{},status,'invented')

    def test_native_optional_suffix_order_is_exact_for_both_forms(self):
        for providers in [(),('cloudflare_tunnel',)]:
            locator,config,slots,status=self.service_subject(providers)
            shutil.copytree(Path(__file__).parent/'services',self.package/'services',dirs_exist_ok=True)
            bindings=i.service_plan(self.package,self.manifest,locator,config,slots,status,'connection-0' if providers else None)['plan']['bindings']
            bindings.update(AUTHORITY_DATA='/data',TAILSCALE_CONFIG='/tailscale',APPLICATION_LISTENERS='/listeners')
            unit=i.render_services(self.package,bindings,native_only=not providers)['climax-authority.service']
            command=shlex.split(next(line.removeprefix('ExecStart=') for line in unit.decode().splitlines() if line.startswith('ExecStart=')))
            expected=[str(self.package/'bin/climax-authority'),'serve',bindings['AUTHORITY_ROOT'],bindings['OPERATOR_SOCKET']]
            if providers:expected += [bindings['APPLICATION_SOCKET'],str(bindings['BACKEND_UID']),bindings['APPLICATION']]
            expected += ['0','--data','/data','--host-config',bindings['HOST_CONFIG'],'--tailscale-config','/tailscale',
                '--application-listeners','/listeners','--activation',bindings['AUTHORITY_ACTIVATION']]
            self.assertEqual(command,expected)

class NativeOnlyPublicationTests(unittest.TestCase):
    setUp=fixtures.InstallerTests.setUp
    def service_subject(self,*args):return fixtures.ServicePlanningTests.service_subject(self,())
    def subject(self):
        return fixtures.ServicePublicationTests.publication_subject(self)

    def test_empty_first_publication_and_retry_only_start_native_units(self):
        _,unrelated,native=self.subject()
        result=i.publish_services(system=self.system,start=True)
        self.assertTrue(result['services_published']);self.assertEqual(result['providers'],[])
        self.assertEqual([name for action,name in self.system.calls if action=='start'],list(i.OWNED_UNITS[:2]))
        self.assertFalse(self.system.path(i.UNIT_DIR/'climax-connections.service').exists())
        self.assertEqual(unrelated.read_bytes(),b'keep unrelated');self.assertEqual(native.read_bytes(),b'keep native')
        with self.assertRaisesRegex(ValueError,'stopped_cohort_reconfiguration_required'):
            i.publish_services(system=self.system)

    def test_initial_publication_closes_policy_on_inventory_rejection(self):
        self.subject()
        import sys
        consumer=sys.modules['arch_gpt.connection_launch_policy']
        with patch.object(consumer,'verify_release_clients',side_effect=ValueError('candidate client mismatch')),patch.object(consumer.LaunchPolicy,'close') as close:
            with self.assertRaisesRegex(ValueError,'candidate client mismatch'):i.publish_services(system=self.system)
        close.assert_called_once()
        self.assertFalse(self.system.path(i.CONFIG/'connection-launch-policy.json').exists())
        self.assertFalse(self.system.path(i.UNIT_DIR/'climax-authority.service').exists())

class NativeOnlySwitchTests(unittest.TestCase):
    setUp=fixtures.InstallerTests.setUp
    write=cohort_fixtures.CohortSwitchTests.write
    event=cohort_fixtures.CohortSwitchTests.event
    native=cohort_fixtures.CohortSwitchTests.native
    switch=cohort_fixtures.CohortSwitchTests.switch
    assert_complete=cohort_fixtures.CohortSwitchTests.assert_complete
    def service_subject(self,*args):return fixtures.ServicePlanningTests.service_subject(self,())
    def subject(self):
        real=i.service_plan
        with patch.object(i,'service_plan',side_effect=lambda package,manifest,locator,config,slots,status,primary:real(package,manifest,locator,config,slots,status,None)):
            cohort_fixtures.CohortSwitchTests.subject(self)
        path=self.system.path(i.CONFIG/'install-transaction.json');state=i.recover_checkpoint(path,self.system)
        state['service_publication']['primary']=None;i.checkpoint(path,state,self.system)

    def test_local_only_ordinary_update_starts_only_native_units(self):
        self.subject();self.switch(start=True);self.assert_complete()
        started=[name for action,name in self.system.calls if action=='start']
        self.assertEqual(started,list(i.OWNED_UNITS[:2]))
        self.assertFalse(self.system.path(i.UNIT_DIR/'climax-connections.service').exists())
        self.assertEqual(json.loads(self.system.path(i.CONFIG/'connection-launch-policy.json').read_bytes())['instances'],{})
        self.assertEqual(self.slots,{})

    def test_local_only_ack_loss_recovers_same_two_unit_cohort(self):
        self.subject();self.cut='native.publish.ack'
        with self.assertRaises(OSError):self.switch()
        self.switch();self.switch();self.assert_complete()
        self.assertFalse(any(name=='climax-connections.service' for action,name in self.system.calls))

    def test_unowned_connection_unit_is_preserved_and_never_stopped(self):
        self.subject();path=self.system.path(i.UNIT_DIR/'climax-connections.service');self.write(path,b'foreign unit',0o644)
        with self.assertRaisesRegex(ValueError,'cohort_unowned_unit'):self.switch()
        self.assertEqual(path.read_bytes(),b'foreign unit')
        self.assertFalse(any(name=='climax-connections.service' for action,name in self.system.calls))

    def test_omitted_but_loaded_or_unknown_connection_unit_blocks_publication(self):
        self.subject()
        with patch.object(self.system,'missing_unit',return_value=False):
            with self.assertRaisesRegex(ValueError,'cohort_unowned_unit'):self.switch()
        self.assertFalse(any(name=='climax-connections.service' for action,name in self.system.calls))

if __name__=='__main__':unittest.main()
