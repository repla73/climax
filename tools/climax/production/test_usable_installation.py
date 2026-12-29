"""Bounded usable-installation source journeys. No host effects or native build.

Real private installer files, atomic publication and native tuple commit helpers
are exercised. Kernel/account/native-owner observations remain explicit models.
"""
from contextlib import contextmanager, nullcontext
import copy
import json
import os
import stat
import tempfile
from pathlib import Path
import sys
import types
import unittest
from unittest.mock import patch, Mock

sys.path.insert(0,str(Path(__file__).parent))
import install as i
import setup as s
import setup_questions as q
import material_volume as m
import operator_service as service
import test_guided_lifecycle as g
import test_material_volume as v
import test_setup as t
import runtime_host as runtime


class LifetimeTests(unittest.TestCase):
    def test_until_revoked_is_a_native_union_not_a_timestamp(self):
        choices=t.selected();self.assertEqual(q.profile_validity(choices,1234),{'kind':'until_revoked'})
        prompts=iter(['Online transport (v2/legacy)', 'Existing operator login', 'Your display name',
            'Installation purpose', 'Set up local command execution?', 'Sealed executable volume capacity',
            'Keep these executable files?', 'Shell interpreter name', 'Allow writes inside the workload workspace?',
            'Maximum elapsed execution time', 'Maximum CPU time', 'Maximum address space per process', 'Maximum tasks including threads',
            'Maximum open files per process', 'Maximum individual file size', 'Maximum output per stream', 'Authorization lifetime'])
        def answer(prompt):
            expected=next(prompts)
            self.assertTrue(prompt.startswith(expected),f'Unexpected prompt: {prompt}')
            return 'v2' if expected=='Online transport (v2/legacy)' else ''
        result=q.collect_setup(choices,input_fn=answer,output_fn=lambda _:None)
        self.assertEqual(list(prompts),[]);self.assertEqual(result['idle_transport'],'v2')
        self.assertEqual(result['authorization_lifetime'],{'kind':'until_revoked'})

    def test_finite_choice_and_legacy_meaning_are_exact(self):
        choices=t.selected();choices['authorization_lifetime']={'kind':'duration','duration_ms':60000}
        self.assertEqual(q.profile_validity(choices,5000),{'kind':'expires_at','expires_ms':65000})
        legacy=dict(choices,schema=q.SCHEMA,authorization_duration_ms=60000);del legacy['authorization_lifetime']
        q.validate_choices(legacy)
        self.assertEqual(q.profile_validity(legacy,5000),q.profile_validity(choices,5000))
        for invalid in [True,0,-1,2**53,1.5]:
            choices['authorization_lifetime']={'kind':'duration','duration_ms':invalid}
            with self.assertRaises(ValueError):q.validate_choices(choices)

    def test_unknown_or_mixed_lifetime_rejected(self):
        choices=t.selected();choices['authorization_duration_ms']=86400000
        with self.assertRaises(ValueError):q.validate_choices(choices)
        del choices['authorization_duration_ms'];choices['authorization_lifetime']={'kind':'forever'}
        with self.assertRaises(ValueError):q.validate_choices(choices)


class FixedProfileIntentTests(t.GuidedControllerTests):
    def test_finite_profile_expiry_does_not_move_after_delayed_resume(self):
        state=self.subject();intent=state['setup']['intent']
        intent['choices']['authorization_lifetime']={'kind':'duration','duration_ms':60000}
        intent['profile_validity']=q.profile_validity(intent['choices'],intent['created_ms'])
        state['setup']['intent_sha256']=i.digest(i.canonical(intent));s.checkpoint(state,self.system)
        self.fail='profile-source'
        with patch.object(s.time,'time',return_value=10):
            with self.assertRaisesRegex(OSError,'lost-profile-source'):self.resume()
        original=s.load_state(self.system)['setup']['requests']['profile-parameters']
        with patch.object(s.time,'time',return_value=999999):self.resume()
        self.assertEqual(original['validity'],{'kind':'expires_at','expires_ms':61000})
        self.assertEqual(original,s.load_state(self.system)['setup']['requests']['profile-parameters'])

    def test_ordinary_setup_requires_five_explicit_reviews_total(self):
        state=self.subject()
        prompts=[]
        answer=lambda prompt:prompts.append(prompt) or 'yes'
        selected=s.simple_choices(t.selected(),input_fn=answer)
        self.assertTrue(selected['local_execution'])
        presentation=s.initial_review(state['setup']['intent'])
        q.confirm_review(presentation,input_fn=answer,output_fn=lambda text:None)
        result=self.resume(answer)
        self.assertEqual(len(prompts),5)
        self.assertTrue(result['local_access_initially_authorized'])
        self.assertEqual(self.events.count('authorize'),1)

    def test_prompt_free_local_review_waits_and_explicit_decline_keeps_management(self):
        self.subject()
        def answer(prompt):
            return 'no' if s.load_state(self.system)['setup']['phase']=='local_access' else 'yes'
        result=self.resume(answer)
        self.assertEqual(result['phase'],'complete');self.assertFalse(result['local_access_initially_authorized'])
        self.assertNotIn('authorize',self.events);self.assertTrue(result['management_available'])

    def test_prompt_free_service_requires_exact_each_review_without_reading_stdin(self):
        self.subject()
        @contextmanager
        def lease():yield
        self.system.lease=lease
        with patch('builtins.input',side_effect=AssertionError('unexpected prompt')):
            result=service.installation_resume(self.system)
            reviews=[]
            while result.get('waiting',{}):
                pending=result['waiting'];self.assertEqual(pending['kind'],'approval')
                reviews.append(pending['step'])
                result=service.installation_approve(pending['review']['approval_token'],self.system)
            self.assertEqual(result['phase'],'complete')
        self.assertEqual(reviews,['materials','host','configuration','local_access'])
        self.assertEqual(self.events.count('authorize'),1)

    def test_stale_initial_access_uses_typed_no_effect_proof_and_new_review(self):
        self.subject();self.fail='authorize'
        with self.assertRaises(OSError):self.resume()
        state=s.load_state(self.system)
        old={'request_id':state['setup']['requests']['local-access'], 'requests':[{'expected_revision':7}],
             'actor':{'principal':'owner'},'authority':{'socket':'fixed'}}
        state['setup']['requests']['local-access-plan']['plan']=old
        s.checkpoint(state,self.system)
        dispatch=self.owner
        def owner(system,state,step,body):
            if step=='access-local-replan-proof':
                self.assertEqual(body,{'plan':old})
                return dict(schema='climax.local-access-replan-proof/1',state='superseded_before_commit',
                    safe_to_replan=True,plan_sha256=i.digest(i.canonical(old)),request_id=old['request_id'],
                    expected_revision=7,observed_revision=8,actor=old['actor'],authority=old['authority'],
                    committed_steps=0,receipts_absent=True)
            return dispatch(system,state,step,body)
        with patch.object(s,'owner_call',side_effect=owner):result=s.replan_setup_access(self.system)
        after=s.load_state(self.system)
        self.assertEqual(result['waiting']['step'],'local_access')
        self.assertNotEqual(after['setup']['requests']['local-access'],old['request_id'])
        self.assertEqual(after['setup']['previous_access_review']['plan'],old)
        self.assertNotIn('local_access',after['setup']['approvals'])
        self.assertEqual(self.events.count('authorize'),1)
        self.resume();self.assertEqual(self.events.count('authorize'),2)


class ReadonlyRestoreModel(v.Model):
    def restore_readonly(self,r,quiescent):
        self.boot_source(r)
        m._need(self.clean,'dirty_filesystem')
        if self.mounted is None:
            quiescent();self.attach(r,readonly=True);quiescent()
            self.mount(r,readonly=True);quiescent()
        self.observe(r,readonly=True)


class VolumeReactivationTests(unittest.TestCase):
    def test_preparation_resume_restores_only_the_original_writable_volume(self):
        clock=v.Clock();journal=v.Journal(clock);model=ReadonlyRestoreModel(clock,journal)
        m.provision(journal.state,journal.save,model,quiescent=model.guard)
        record=journal.state['material_volume']
        original=copy.deepcopy(record['image_identity'])
        def resume():
            return m.restore_enrollment_mount(journal.state,journal.save,model.boot,model,
                quiescent=model.guard,readonly=False)
        model.reboot()
        model.guard_ok=False
        with self.assertRaises(m.VolumeError):
            resume()
        self.assertIsNone(model.mounted)
        model.guard_ok=True
        self.assertFalse(resume()['readonly'])
        self.assertEqual(record['image_identity'],original)
        self.assertEqual(model.format_calls,1)
        self.assertEqual(record['observation']['boot_id'],model.boot)
        model.mount_id+=1
        with self.assertRaisesRegex(m.VolumeError,'mount_replaced_in_same_boot'):
            resume()
        model.mount_id-=1
        m.seal(journal.state,journal.save,model,quiescent=model.guard)
        with self.assertRaises(m.VolumeError):
            resume()
        self.assertTrue(model.mounted['readonly'])

    def test_paused_enrollment_restores_only_original_sealed_volume_after_reboot(self):
        clock=v.Clock();journal=v.Journal(clock);model=ReadonlyRestoreModel(clock,journal)
        m.provision(journal.state,journal.save,model,quiescent=model.guard)
        m.seal(journal.state,journal.save,model,quiescent=model.guard)
        record=journal.state['material_volume']
        original=copy.deepcopy(record['image_identity'])
        model.reboot()
        result=m.restore_enrollment_mount(journal.state,journal.save,model.boot,model,quiescent=model.guard)
        self.assertTrue(result['readonly'])
        self.assertTrue(m.seal(journal.state,journal.save,model,quiescent=model.guard)['readonly'])
        self.assertEqual(model.format_calls,1)
        self.assertTrue(model.mounted['readonly'])
        self.assertEqual(record['image_identity'],original)
        self.assertEqual(record['observation']['boot_id'],model.boot)
        model.mounted=None
        with self.assertRaises(m.VolumeError):
            m.restore_enrollment_mount(journal.state,journal.save,model.boot,model,quiescent=model.guard)
        self.assertIsNone(model.mounted)

    def retained(self):
        clock=v.Clock();journal=v.Journal(clock);model=ReadonlyRestoreModel(clock,journal)
        m.provision(journal.state,journal.save,model,quiescent=model.guard)
        m.seal(journal.state,journal.save,model,quiescent=model.guard)
        m.retain(journal.state,journal.save,model,quiescent=model.guard)
        clock.seen.clear();model.events=[]
        return clock,journal,model

    def test_every_checkpoint_attach_mount_boundary_resumes_twice_readonly(self):
        clock,journal,model=self.retained()
        m.reactivate(journal.state,journal.save,model,quiescent=model.guard);cuts=list(clock.seen)
        self.assertGreater(len(cuts),7)
        for cut in range(1,len(cuts)+1):
            with self.subTest(cut=cut,name=cuts[cut-1]):
                clock,journal,model=self.retained();original=copy.deepcopy(journal.state)
                clock.fail=cut
                with self.assertRaises(v.Crash):m.reactivate(journal.state,journal.save,model,quiescent=model.guard)
                journal.restart();clock.fail=None
                for _ in range(2):self.assertTrue(m.reactivate(journal.state,journal.save,model,quiescent=model.guard)['readonly'])
                for key in ['filesystem_uuid','image_identity','capacity_bytes','store','control','checkpoint']:
                    self.assertEqual(journal.state['material_volume'][key],original['material_volume'][key])
                self.assertEqual(model.format_calls,1)
                self.assertEqual(journal.state['untouched_native_identity'],original['untouched_native_identity'])
                self.assertNotIn('format',model.events)

    def test_foreign_image_uuid_rw_association_dirty_and_busy_reject(self):
        for mutation in ['image','uuid','rw','dirty','busy']:
            with self.subTest(mutation=mutation):
                _,journal,model=self.retained()
                if mutation=='image':model.image=dict(model.image,inode=model.image['inode']+1)
                if mutation=='uuid':model.filesystem_uuid='f'*32
                if mutation=='rw':model.link={'number':8,'image':copy.deepcopy(model.image),'readonly':False}
                if mutation=='dirty':model.clean=False
                if mutation=='busy':model.guard_ok=False
                with self.assertRaises(ValueError):m.reactivate(journal.state,journal.save,model,quiescent=model.guard)
                self.assertEqual(model.format_calls,1);self.assertIsNone(model.mounted)

    def test_retain_reactivate_retain_reactivate_preserves_same_boot_identity(self):
        _,journal,model=self.retained();before=copy.deepcopy(journal.state['material_volume'])
        m.reactivate(journal.state,journal.save,model,quiescent=model.guard)
        self.assertNotEqual(before['observation']['mount_id'],journal.state['material_volume']['observation']['mount_id'])
        m.retain(journal.state,journal.save,model,quiescent=model.guard)
        model.reboot();m.reactivate(journal.state,journal.save,model,quiescent=model.guard)
        m.verify(journal.state,model);self.assertEqual(model.format_calls,1)


class RetainedReactivationTests(g.GuidedRetentionTests):
    def retained(self):
        self.subject()
        atomic=self.api.atomic
        def native_intent(path,value,*args,**kwargs):
            if isinstance(value,dict) and value.get('schema')=='climax.activation-transition/1':
                request=value['request'];active=value['activation']
                active.update(candidate=request['candidate'],fallback=request['fallback'],retained=request['retained'],
                    requirements={'domains':{name:{'enabled_writes':writes,'recovery':request['required_recovery'][name]}
                        for name,writes in request['enabled_writes'].items()}},
                    qualification={'sha256':request['qualification']['sha256'],
                        'record':json.loads(self.system.path(request['qualification']['path']).read_bytes())},
                    domains={'authority':{'owner':{'fixture':'native authority'}}})
                if request.get('cohort',{}).get('deployment') is not None:active['deployment']=request['cohort']['deployment']
                value['new']['activation_digest']=i.digest(i.canonical(active))
            return atomic(path,value,*args,**kwargs)
        patch.object(self.api,'atomic',side_effect=native_intent).start()
        state=s.load_state(self.system);state['material_volume']={'fixture':'retained-image','phase':'sealed'}
        for name,text in i.setup_material_units(self.system.path(i.RELEASES/self.old_sha),self.manifest).items():
            path=i.UNIT_DIR/name;self.write(self.system.path(path),text.encode(),0o644)
            state['resources'].append({'kind':'unit','path':str(path),'sha256':i.digest(text.encode())})
        i.checkpoint(self.system.path(i.CONFIG/'install-transaction.json'),state,self.system)
        def retain(state,checkpoint,**kwargs):
            kwargs['quiescent']();state['material_volume']['phase']='retained';checkpoint();return {'retained':True}
        patch.object(m,'retain',side_effect=retain).start()
        planned=s.retention_plan(self.system);s.apply_retention(planned['plan'],planned['review']['approval_token'],self.system)
        state=s.load_state(self.system)
        # The actual material adapter is covered above. This models its fixed
        # kernel effects while the real root/native publication helpers run.
        state['material_volume']={'fixture':'retained-image','phase':'retained'}
        i.checkpoint(self.system.path(i.CONFIG/'install-transaction.json'),state,self.system)
        source={'image_identity':{'device':7,'inode':99},'filesystem_uuid':'1'*32}
        patch.object(m,'retained_source',return_value=source).start()
        def restore(state,checkpoint,**kwargs):
            kwargs['quiescent']();self.event('material.restore.before')
            state['material_volume']['phase']='sealed';checkpoint();self.event('material.restore.after')
            return {'readonly':True}
        patch.object(m,'reactivate',side_effect=restore).start();patch.object(m,'verify',return_value={'readonly':True}).start()
        return state

    def test_retained_restore_publishes_active_epoch_and_preserves_all_native_bytes(self):
        self.retained();before=json.loads((self.root_native/'installation.json').read_bytes())
        planned=s.reactivation_plan(self.system)
        self.assertFalse(any(action=='start' for action,_ in self.system.calls))
        result=s.apply_reactivation(planned['plan'],planned['review']['approval_token'],self.system,start=False)
        after=json.loads((self.root_native/'installation.json').read_bytes())
        self.assertTrue(result['reactivated']);self.assertGreater(after['activation_epoch'],before['activation_epoch'])
        self.assertEqual(after['release'],before['release'])
        self.assertEqual(json.loads((self.root_native/'lifecycle/activation.json').read_bytes())['mode'],'active')
        self.assertEqual({p:p.read_bytes() for p in self.preserved},self.preserved)
        self.assertEqual(s.load_state(self.system)['removed_units'],[])
        s.apply_reactivation(planned['plan'],planned['review']['approval_token'],self.system,start=False)

    def test_restore_lost_material_unit_and_native_ack_replays_original(self):
        for cut in ['material.restore.before','material.restore.after','native.publish.before','native.publish.ack','activation.written','receipt.written']:
            with self.subTest(cut=cut):
                fixture=RetainedReactivationTests();fixture.setUp()
                try:
                    fixture.retained();planned=s.reactivation_plan(fixture.system);fixture.cut=cut
                    try:s.apply_reactivation(planned['plan'],planned['review']['approval_token'],fixture.system,start=False)
                    except OSError:pass
                    self.assertIsNone(fixture.cut,'boundary must be reached')
                    original=s.load_state(fixture.system)['guided_reactivation']
                    with patch.object(s,'reactivation_plan',side_effect=AssertionError('new intent')):
                        for _ in range(2):s.apply_reactivation(original['plan'],original['approval'],fixture.system,start=False)
                    self.assertEqual(s.load_state(fixture.system)['guided_reactivation']['phase'],'complete')
                finally:fixture.doCleanups()

    def test_foreign_unit_changed_account_and_changed_root_projection_block_before_mount(self):
        for change in ['unit','account','helper']:
            with self.subTest(change=change):
                fixture=RetainedReactivationTests();fixture.setUp()
                try:
                    fixture.retained();planned=s.reactivation_plan(fixture.system)
                    if change=='unit':fixture.write(fixture.system.path(i.UNIT_DIR/'climax-host.service'),b'foreign',0o644)
                    elif change=='account':
                        lookup=i.account
                        patch.object(i,'account',side_effect=lambda name:dict(lookup(name),uid=9999)).start()
                    else:fixture.write(fixture.system.path(i.WORKLOAD_HELPER),b'foreign',0o4755)
                    before=list(fixture.events)
                    with self.assertRaises(ValueError):s.apply_reactivation(planned['plan'],planned['review']['approval_token'],fixture.system,start=False)
                    self.assertNotIn('material.restore.before',fixture.events[len(before):])
                finally:fixture.doCleanups()

    def test_unit_publication_and_parent_fsync_loss_reconciles_exact_owned_bytes(self):
        for cut in ['before','after','parent-fsync']:
            with self.subTest(cut=cut):
                fixture=RetainedReactivationTests();fixture.setUp()
                try:
                    fixture.retained();planned=s.reactivation_plan(fixture.system)
                    original=i.atomic_new_file;sync=i.os.fsync;failed=False;target=fixture.system.path(i.UNIT_DIR/'climax-authority.service')
                    def publish(path,*args,**kwargs):
                        nonlocal failed
                        if path==target and cut=='before' and not failed:
                            failed=True;raise OSError('restore-unit-before')
                        result=original(path,*args,**kwargs)
                        if path==target and cut=='after' and not failed:
                            failed=True;raise OSError('restore-unit-after')
                        return result
                    def barrier(fd):
                        nonlocal failed
                        if cut=='parent-fsync' and not failed and target.exists() and Path(os.readlink('/proc/self/fd/'+str(fd)))==target.parent:
                            failed=True;raise OSError('restore-unit-parent-fsync')
                        return sync(fd)
                    with patch.object(i,'atomic_new_file',side_effect=publish),patch.object(i.os,'fsync',side_effect=barrier):
                        with self.assertRaisesRegex(OSError,'restore-unit'):s.apply_reactivation(planned['plan'],planned['review']['approval_token'],fixture.system,start=False)
                    self.assertTrue(failed)
                    for _ in range(2):s.apply_reactivation(planned['plan'],planned['review']['approval_token'],fixture.system,start=False)
                    state=s.load_state(fixture.system);self.assertEqual(state['guided_reactivation']['phase'],'complete')
                    self.assertEqual({p:p.read_bytes() for p in fixture.preserved},fixture.preserved)
                finally:fixture.doCleanups()

    def test_every_new_restore_checkpoint_before_and_after_resumes(self):
        # Native/root cohort barriers are separately exercised by the inherited
        # cohort suite. This exhausts the new retained-to-cohort adapter seam.
        probe=RetainedReactivationTests();probe.setUp();stages=[]
        try:
            probe.retained();planned=s.reactivation_plan(probe.system);normal=i.checkpoint
            def record(path,state,system):
                saved=state.get('guided_reactivation')
                if saved and saved['phase'] in ['reviewed','material','units']:
                    stages.append((saved['phase'],len(saved.get('restored_units',[])),state['material_volume']['phase']))
                return normal(path,state,system)
            with patch.object(i,'checkpoint',side_effect=record):s.apply_reactivation(planned['plan'],planned['review']['approval_token'],probe.system,start=False)
        finally:probe.doCleanups()
        self.assertGreaterEqual(len(stages),8)
        for index in range(len(stages)):
            for when in ['before','after']:
                fixture=RetainedReactivationTests();fixture.setUp()
                try:
                    fixture.retained();planned=s.reactivation_plan(fixture.system);normal=i.checkpoint;count=0;failed=False
                    def checkpoint(path,state,system):
                        nonlocal count,failed
                        saved=state.get('guided_reactivation');chosen=False
                        if saved and saved['phase'] in ['reviewed','material','units']:
                            chosen=count==index;count+=1
                        if chosen and when=='before':failed=True;raise OSError('restore-checkpoint-before')
                        result=normal(path,state,system)
                        if chosen and when=='after':failed=True;raise OSError('restore-checkpoint-after')
                        return result
                    with self.subTest(index=index,stage=stages[index],when=when),patch.object(i,'checkpoint',side_effect=checkpoint):
                        with self.assertRaisesRegex(OSError,'restore-checkpoint'):s.apply_reactivation(planned['plan'],planned['review']['approval_token'],fixture.system,start=False)
                    self.assertTrue(failed)
                    for _ in range(2):s.apply_reactivation(planned['plan'],planned['review']['approval_token'],fixture.system,start=False)
                    self.assertEqual(s.load_state(fixture.system)['guided_reactivation']['phase'],'complete')
                finally:fixture.doCleanups()
        print('new retained restore checkpoint cuts:',2*len(stages))

    def test_repeat_retain_reactivate_and_forward_artifact_keep_identity(self):
        self.retained();original={p:p.read_bytes() for p in self.preserved}
        for artifact in [None,Path('/input/new')]:
            planned=s.reactivation_plan(self.system,artifact)
            s.apply_reactivation(planned['plan'],planned['review']['approval_token'],self.system,start=False)
            self.assertEqual({p:p.read_bytes() for p in original},original)
            self.assertEqual(s.status(self.system)['release_sha256'],planned['plan']['request']['current'])
            retained=s.retention_plan(self.system)
            s.apply_retention(retained['plan'],retained['review']['approval_token'],self.system)
            self.assertEqual(s.load_state(self.system)['phase'],'uninstalled_retained')

    def test_changed_native_fence_and_missing_owned_inventory_refuse_before_mount(self):
        for mutation in ['floor','receipt','units']:
            fixture=RetainedReactivationTests();fixture.setUp()
            try:
                fixture.retained();planned=s.reactivation_plan(fixture.system);state=s.load_state(fixture.system)
                if mutation=='floor':fixture.write(fixture.root_native/'lifecycle/floor.json',{'foreign':True})
                elif mutation=='receipt':
                    receipt=fixture.root_native/'lifecycle/transactions'/(state['cohort_switch']['transaction']+'.json')
                    value=json.loads(receipt.read_bytes());value['result']['activation_digest']='f'*64;fixture.write(receipt,value)
                else:
                    state['resources']=[row for row in state['resources'] if row['kind']!='unit'];s.checkpoint(state,fixture.system)
                before=list(fixture.events)
                with self.subTest(mutation=mutation),self.assertRaises(ValueError):
                    s.apply_reactivation(planned['plan'],planned['review']['approval_token'],fixture.system,start=False)
                self.assertNotIn('material.restore.before',fixture.events[len(before):])
            finally:fixture.doCleanups()


class PackagingSeamTests(unittest.TestCase):
    def test_every_maintained_packager_and_installer_requires_shared_modules(self):
        import ast
        import runtime_contract
        root=Path(__file__).parent
        names={'operator_service.py','provider_enrollment.py','guided_access.py'}
        self.assertTrue({name[:-3] for name in names} <= set(runtime_contract.CURRENT_RELEASE_MODULES))
        for filename in ['release_builder.py','private-release.py','install.py']:
            tree=ast.parse((root/filename).read_text())
            arrays=[{item.value for item in row.elts if isinstance(item,ast.Constant) and isinstance(item.value,str)}
                    for row in ast.walk(tree) if isinstance(row,ast.List)]
            self.assertTrue(any(names <= row for row in arrays),filename)
        source=(root/'build.mjs').read_text()
        for name in names:self.assertIn("'"+name+"'",source)
        self.assertTrue({'connections-provider-plan','connections-provider-commit','access-local-plan',
            'access-local-apply','access-local-replan-proof'} <= s.OWNER_STEPS)


class PrerequisiteTests(unittest.TestCase):
    """Real regular files, directories and aliases; no executable is run.

    Root UID observations, permission bits of ancestors outside the fixture,
    the loop device type and the two mount-namespace inode observations are
    modeled because these tests run unprivileged. The production namespace
    comparison still runs, including mismatched-namespace rejection.
    In-fixture modes, types and symlink traversal are actual private filesystem
    observations. protected_ancestor is never mocked.
    """
    TOOLS=('/bin/sh','/usr/sbin/nologin','/usr/bin/systemctl','/usr/sbin/groupadd','/usr/sbin/useradd',
           '/usr/sbin/usermod','/usr/sbin/mke2fs','/usr/sbin/mkfs.ext4','/usr/sbin/e2fsck')

    def checks(self,mutation=None,*,description=None):
        from platform_contract import require_host
        manifest = {'platform': require_host()}
        with tempfile.TemporaryDirectory() as directory:
            root=Path(directory);nodes={};owners={}
            for name in [*self.TOOLS,'/etc/os-release','/proc/1/comm',
                         '/run/systemd/system','/dev/loop-control','/sys/fs/ext4/features/verity']:
                path=root/name.lstrip('/');path.parent.mkdir(parents=True,exist_ok=True)
                if name=='/run/systemd/system':path.mkdir()
                else:path.write_text('#!/bin/sh\nexit 0\n' if name in self.TOOLS else '')
                if name in self.TOOLS:path.chmod(0o755)
                nodes[name]=path
            nodes['/etc/os-release'].write_text('ID=ubuntu\nVERSION_ID="24.04"\n')
            if description is not None:nodes['/etc/os-release'].write_text(description)
            nodes['/proc/1/comm'].write_text('systemd\n')
            tool=nodes['/usr/sbin/usermod'];selected=t.selected()
            if mutation=='os':nodes['/etc/os-release'].write_text('ID=debian\nVERSION_ID="12"\n')
            if mutation=='pid1':nodes['/proc/1/comm'].write_text('bash\n')
            if mutation=='tool':nodes['/usr/sbin/mke2fs'].unlink()
            if mutation=='mkfs-entry':nodes['/usr/sbin/mkfs.ext4'].unlink()
            if mutation=='fsck-entry':nodes['/usr/sbin/e2fsck'].unlink()
            if mutation=='file-owner':owners[tool]=1000
            if mutation=='file-group-write':tool.chmod(0o775)
            if mutation=='file-other-write':tool.chmod(0o757)
            if mutation=='not-executable':tool.chmod(0o644)
            if mutation=='parent-owner':owners[tool.parent]=1000
            if mutation=='parent-group-write':tool.parent.chmod(0o775)
            if mutation=='ancestor-other-write':tool.parent.parent.chmod(0o757)
            if mutation in ('directory','fifo'):
                tool.unlink()
                if mutation=='directory':tool.mkdir()
                else:os.mkfifo(tool)
            if mutation in ('original-parent-alias','original-parent-alias-owner'):
                original=tool.parent;target=root/'libexec/sbin';target.parent.mkdir()
                original.rename(target);original.symlink_to('../libexec/sbin',target_is_directory=True)
                if mutation=='original-parent-alias-owner':owners[original]=1000
            if mutation in ('alias','alias-missing','alias-owner','alias-target-owner','alias-target-write',
                            'alias-parent-owner','alias-parent-write','alias-parent-alias',
                            'alias-parent-dotdot','alias-target-directory','alias-target-trailing-slash'):
                target=root/'libexec/tools/usermod';target.parent.mkdir(parents=True)
                tool.rename(target);tool.symlink_to('../../libexec/tools/usermod')
                if mutation=='alias-missing':target.unlink()
                if mutation=='alias-owner':owners[tool]=1000
                if mutation=='alias-target-owner':owners[target]=1000
                if mutation=='alias-target-write':target.chmod(0o777)
                if mutation=='alias-parent-owner':owners[target.parent]=1000
                if mutation=='alias-parent-write':target.parent.chmod(0o777)
                if mutation=='alias-parent-alias':
                    alias=root/'libexec/alias';alias.symlink_to('tools',target_is_directory=True)
                    tool.unlink();tool.symlink_to(alias/'usermod')
                if mutation=='alias-parent-dotdot':
                    intermediate=root/'libexec/untrusted';intermediate.mkdir();owners[intermediate]=1000
                    tool.unlink();tool.symlink_to('../../libexec/untrusted/../tools/usermod')
                if mutation=='alias-target-directory':target.unlink();target.mkdir()
                if mutation=='alias-target-trailing-slash':tool.unlink();tool.symlink_to(str(target)+'/')
            if mutation in ('alias-loop','alias-limit','alias-boundary'):
                tool.unlink()
                if mutation=='alias-loop':tool.symlink_to('usermod')
                else:
                    tool.symlink_to('link0')
                    count=39 if mutation=='alias-boundary' else 40
                    for n in range(count):(tool.parent/('link'+str(n))).symlink_to('useradd' if n==count-1 else 'link'+str(n+1))
            if mutation=='verity':nodes['/sys/fs/ext4/features/verity'].unlink()
            if mutation=='capacity':selected['material_capacity_bytes']=127*1024**2
            real_lstat=os.lstat;real_stat=Path.stat;real_fstat=os.fstat;real_os_stat=os.stat
            def observed_lstat(path,*args,**kwargs):
                result=list(real_lstat(path,*args,**kwargs));result[4]=owners.get(Path(path),0)
                # A normal host /tmp is sticky/world-writable. Its unrelated
                # ancestry is a protected-root model, not part of this fixture.
                if Path(path) in root.parents:result[0]=stat.S_IFMT(result[0])|0o755
                return os.stat_result(result)
            def observed_stat(path,*args,**kwargs):
                if path==nodes['/dev/loop-control']:
                    mode=stat.S_IFREG if mutation=='loop' else stat.S_IFCHR
                    return types.SimpleNamespace(st_uid=0,st_mode=mode|0o600,st_rdev=os.makedev(10,237))
                return real_stat(path,*args,**kwargs)
            def metadata(info,path):
                values={key:getattr(info,key) for key in dir(info) if key.startswith('st_')}
                values['st_uid']=owners.get(Path(path),0)
                if Path(path) in root.parents:values['st_mode']=stat.S_IFMT(info.st_mode)|0o755
                return types.SimpleNamespace(**values)
            def observed_fstat(fd):return metadata(real_fstat(fd),os.readlink(f'/proc/self/fd/{fd}'))
            def observed_os_stat(path,*args,dir_fd=None,**kwargs):
                namespaces={'/proc/self/ns/mnt':101,'/proc/1/ns/mnt':102 if mutation=='namespace-mismatch' else 101}
                if dir_fd is None and path in namespaces:
                    return types.SimpleNamespace(st_ino=namespaces[path])
                actual=Path(path) if dir_fd is None else Path(os.readlink(f'/proc/self/fd/{dir_fd}'))/path
                return metadata(real_os_stat(path,*args,dir_fd=dir_fd,**kwargs),actual)
            def path(value):return nodes.get(value,Path(value)) if isinstance(value,str) else Path(value)
            before=sorted(str(p.relative_to(root)) for p in root.rglob('*'))
            try:
                with patch.object(i,'Path',side_effect=path),patch.object(i.os,'lstat',side_effect=observed_lstat),\
                     patch.object(Path,'stat',observed_stat),\
                     patch.object(os,'fstat',side_effect=observed_fstat),patch.object(os,'stat',side_effect=observed_os_stat),\
                     patch.object(i.os,'getuid',return_value=0),patch.object(i.os,'geteuid',return_value=0),\
                     patch.object(m,'kernel_prerequisites',return_value={'modeled_required_kernel_capabilities':True}),\
                     patch.object(m,'filesystem_tool',side_effect=lambda name:nullcontext(0)),\
                     patch.object(runtime,'preflight',return_value={'compatible':True,'admission':'requires_stopped_cohort_remeasurement'}),\
                     patch.object(i.subprocess,'run',side_effect=AssertionError('preflight external effect')):
                    return i.System().setup_prerequisites(manifest,selected,package=root/'package')
            finally:self.assertEqual(before,sorted(str(p.relative_to(root)) for p in root.rglob('*')))

    def test_actual_regular_executables_pass_read_only_preflight(self):
        result=self.checks();self.assertTrue(result['supported_host'])
        self.assertEqual(result['mount_and_native_admission'],'verified_during_apply')

    def test_namespace_evidence_avoids_host_pid1_access_and_mismatch_fails_closed(self):
        real_stat=os.stat;blocked=[]
        namespaces=['/proc/self/ns/mnt','/proc/1/ns/mnt']
        def denied(path,*args,**kwargs):
            if path in namespaces:
                blocked.append(path);raise PermissionError(13,'fixture namespace access denied',path)
            return real_stat(path,*args,**kwargs)
        with patch.object(os,'stat',side_effect=denied):
            for path in namespaces:
                with self.assertRaises(PermissionError):os.stat(path)
            self.assertTrue(self.checks()['supported_host'])
            with self.assertRaisesRegex(ValueError,'initial_mount_namespace_required'):
                self.checks('namespace-mismatch')
        self.assertEqual(blocked,namespaces,'preflight must use only fixture namespace inode evidence')

    def test_sticky_temporary_parent_does_not_change_fixture_contract(self):
        real_lstat=os.lstat;temporary_parent=Path(tempfile.gettempdir())
        def sticky(path,*args,**kwargs):
            result=list(real_lstat(path,*args,**kwargs))
            if Path(path)==temporary_parent:result[0]=stat.S_IFDIR|0o1777
            return os.stat_result(result)
        with patch.object(os,'lstat',side_effect=sticky):
            self.assertTrue(self.checks()['supported_host'])

    def test_root_owned_relative_and_absolute_os_aliases_pass(self):
        for mutation in ('alias','alias-parent-alias','original-parent-alias','alias-boundary'):
            with self.subTest(mutation=mutation):self.assertTrue(self.checks(mutation)['supported_host'])

    def test_missing_support_explains_exact_prerequisite_without_effects(self):
        for mutation in ('pid1','tool','mkfs-entry','fsck-entry','alias-missing','loop','verity','capacity'):
            with self.subTest(mutation=mutation),self.assertRaisesRegex(ValueError,'setup_'):self.checks(mutation)

    def test_distribution_name_and_version_are_informational(self):
        for description in ('ID=debian\nVERSION_ID="12"\n','ID=ubuntu\nVERSION_ID="22.04"\n',
                            'ID=custom\nVERSION_ID=rolling\n',''):
            with self.subTest(description=description):
                result=self.checks(description=description)
                self.assertTrue(result['supported_host']);self.assertTrue(result['runtime_abi']['compatible'])
                self.assertEqual(result['runtime_abi']['admission'],'requires_stopped_cohort_remeasurement')

    def test_unsafe_executable_or_ancestry_is_rejected(self):
        for mutation in ('file-owner','file-group-write','file-other-write','not-executable',
                         'parent-owner','parent-group-write','ancestor-other-write','directory','fifo'):
            with self.subTest(mutation=mutation),self.assertRaisesRegex(ValueError,'setup_prerequisite_custody'):
                self.checks(mutation)

    def test_symlink_does_not_erase_unsafe_intermediate_custody(self):
        for mutation in ('alias-owner','alias-target-owner','alias-target-write','alias-parent-owner',
                         'alias-parent-write','alias-parent-dotdot','alias-target-directory',
                         'alias-target-trailing-slash','alias-loop','alias-limit','original-parent-alias-owner'):
            with self.subTest(mutation=mutation),self.assertRaisesRegex(ValueError,'setup_prerequisite_custody'):
                self.checks(mutation)


for _class in (FixedProfileIntentTests,RetainedReactivationTests):
    for _parent in _class.__mro__[1:]:
        for _name in _parent.__dict__:
            if _name.startswith('test_') and _name not in _class.__dict__:setattr(_class,_name,None)
del _class,_parent,_name


if __name__=='__main__':unittest.main()
