"""Real SQLite/process interruption checks; no native or host service effects."""
import copy
from contextlib import contextmanager
import errno
import json
import os
from pathlib import Path
import unittest
from unittest.mock import patch

import install as i
import installer_checkpoint as checkpoint
import installer_capacity as capacity
import installer_state_adapter as adapter
import installer_storage as engine
import installer_storage_migration as migration
from test_install import FixtureSystem, secure_temporary_directory


class CheckpointTests(unittest.TestCase):
    def setUp(self):
        self.temporary = secure_temporary_directory(); self.addCleanup(self.temporary.cleanup)
        self.directory = Path(self.temporary.name); self.system = FixtureSystem(self.directory)
        self.path = self.system.path(i.CONFIG / 'install-transaction.json')
        self.path.parent.mkdir(parents=True, mode=0o700)
        initial = dict(schema='climax.install-transaction/1', phase='preparing', resources=[],
                       pending=None, services_activated=False, journal_revision=1,
                       plan={'installation_id':'retained-owner'}, transaction='original-install')
        raw = i.canonical(initial); identity = dict(migration_id='8' * 32, legacy_sha256=i.digest(raw))
        with engine.Store.create(self.database, self.system.installer_lease_check, owner_uid=os.getuid()) as store:
            with store.write(0) as writer:
                writer.bind_database_identity(**identity); adapter.import_legacy(writer, initial, identity, raw)
        self.path.write_bytes(migration.selector_bytes(identity, 1)); self.path.chmod(0o600)
        self.addCleanup(i.close_root_storage, self.system)
        self.before = self.database.read_bytes()

    @property
    def database(self): return self.path.with_name(migration.DATABASE)

    @property
    def pending(self): return self.path.with_name(self.path.name + '.pending')

    @property
    def journal(self): return self.path.with_name(migration.DATABASE + '-journal')

    def state(self): return i.recover_checkpoint(self.path, self.system)

    def fork(self, action, expected=73):
        i.close_root_storage(self.system)
        pid = os.fork()
        if pid == 0:
            try: action()
            except BaseException:
                import traceback
                traceback.print_exc(); os._exit(125)
            os._exit(0)
        _, status = os.waitpid(pid, 0)
        self.assertEqual(os.waitstatus_to_exitcode(status), expected)

    def crash(self, where='hot'):
        def action():
            state = self.state(); state['phase'] = 'directories'; state['sized_current'] = 'x' * 600000
            state.store._db.execute('PRAGMA cache_size=1')  # force real dirty-page spill in this disposable fixture
            if where == 'hot':
                original = engine.Writer._root
                def interrupted(writer): original(writer); os._exit(73)
                engine.Writer._root = interrupted
            elif where == 'committed':
                checkpoint.finish = lambda *args: os._exit(73)
            elif where == 'intent':
                original = capacity.admit_capacity
                def interrupted(*args, **kwargs): original(*args, **kwargs); os._exit(73)
                capacity.admit_capacity = interrupted
            i.checkpoint(self.path, state, self.system)
        self.fork(action)
        self.assertTrue(self.pending.exists())

    def assert_clean(self):
        self.assertFalse(self.pending.exists()); self.assertFalse(self.journal.exists())
        self.assertFalse(list(self.path.parent.glob('.climax-checkpoint-*')))
        self.assertFalse(list(self.path.parent.glob('.climax-capacity-*')))

    def test_linked_corrective_reserve_survives_cuts_without_borrowing_original(self):
        import host, guided_connections, setup
        state=self.state();release='b'*64
        original_request=dict(transaction_id='update-original',expected_binding='c'*64,
                              expected_activation='d'*64,current=release)
        row=dict(kind='launch_policy',path='/etc/climax/launch.json',mode=0o644,uid=0,gid=0,
                 before_hex='00',after_hex='01',before_sha256=i.digest(b'\x00'),after_sha256=i.digest(b'\x01'))
        original=dict(transaction='update-original',request=original_request,operation='configuration',
                      phase='publishing',files=[row],completed=[row['path']],cohort_sha256='a'*64,
                      locator={'layout':{'host_root':'/var/lib/climax/host'}},activation_digest='e'*64)
        old_binding=adapter._completion_binding(original)
        old_plan=dict(schema=capacity.SCHEMA,transaction=original['transaction'],binding_sha256=old_binding,
                      filesystems=[dict(key='db',directory=str(self.path.parent),device=self.path.stat().st_dev,
                        steps=[dict(name='original-file',bytes=65536,inodes=1,derivation_sha256='a'*64)])])
        old_entry=dict(transaction=original['transaction'],binding_sha256=old_binding,plan=old_plan)
        capacity.admit_capacity(old_plan,self.system.installer_lease_check,owner_uid=os.getuid())
        capacity.consume_capacity(old_plan,'db','original-file',self.system.installer_lease_check,owner_uid=os.getuid())
        bundle=self.path.parent/('.climax-capacity-'+capacity.validate_plan(old_plan))
        before={f.name:(f.stat().st_ino,f.read_bytes()) for f in bundle.iterdir()}
        state['plan']['transaction']='fixture-install'
        state.update(cohort_switch=original,storage_completion=old_entry,
            setup={'phase':'complete','completed':{},'intent':{'release_sha256':release,'choices':{'purpose':'production'}}},
            guided_configuration={'phase':'publication','completed':{},'identity':'1'*32},
            completion_lifecycle={'phase':'prepared','owner_transaction':original['transaction']})
        i.checkpoint(self.path,state,self.system)
        current=state.store.root()
        ref=dict(revision=state.engine_revision,snapshot_id=current['refs']['cohort_switch'],
                 transaction='update-original',sha256=adapter.logical_identity(original)[0])
        request=dict(original_request,transaction_id='update-corrective')
        corrective=dict(original,transaction=request['transaction_id'],request=request,activation_digest=None,
                        phase='prepared',completed=[],publication={},corrects=original['transaction'])
        link={'transaction':corrective['transaction'],'original':ref,
              'plan':{'reader_sha256':'a'*64,'guided':'1'*32}}
        intent={'request':original_request}
        state['corrective_transaction']=link
        def prepare(selected):
            return adapter.prepare_corrective_completion(self.system,selected,original,corrective,
                host.activation_api().publication_capacity_bound(),old_intent=intent,coupled=request)
        # Cut after the new cohort/old snapshot first become durable. Only the
        # generic SQLite checkpoint's scratch was funded/retired at this cut.
        checkpoint_fn=i.checkpoint
        def cut(*args,**kwargs):checkpoint_fn(*args,**kwargs);raise OSError('durable linked root')
        with patch.object(i,'checkpoint',side_effect=cut),self.assertRaisesRegex(OSError,'durable linked root'):
            prepare(state)
        self.assertEqual(self.state()['cohort_switch']['request'],request)
        self.assertNotIn('storage_completion',self.state())
        self.assertEqual(before,{f.name:(f.stat().st_ino,f.read_bytes()) for f in bundle.iterdir()})
        # Actual allocation refusal after the new, independently bound intent
        # is durable. Reopen that exact plan on the next invocation.
        real_admit=capacity.admit_capacity
        def full(plan,*args,**kwargs):
            if plan['transaction']==request['transaction_id']:
                real=os.statvfs(self.path.parent)
                class V:
                    f_bavail=0;f_frsize=real.f_frsize;f_favail=real.f_favail
                with patch.object(os,'fstatvfs',return_value=V()):return real_admit(plan,*args,**kwargs)
            return real_admit(plan,*args,**kwargs)
        with patch.object(capacity,'admit_capacity',side_effect=full),self.assertRaisesRegex(ValueError,'capacity_bytes_unavailable'):
            prepare(self.state())
        selected=self.state();planned=copy.deepcopy(selected['storage_completion']['plan'])
        self.assertNotEqual(planned['binding_sha256'],old_binding)
        self.assertEqual(planned['transaction'],request['transaction_id'])
        self.assertEqual(prepare(selected)['plan'],planned)
        new_bundle=Path(planned['filesystems'][0]['directory'])/('.climax-capacity-'+capacity.validate_plan(planned))
        self.assertTrue((new_bundle/'admitted.json').is_file())
        adapter.consume_corrective_handoff(self.system,selected)
        step=lambda key: next(s for f in planned['filesystems'] for s in f['steps'] if s['name']==key)
        self.assertEqual((new_bundle/(capacity._step_name(step('native-interrupted-intent'))+'.reserve')).stat().st_size,0)
        self.assertGreater((new_bundle/(capacity._step_name(step('native-receipt'))+'.reserve')).stat().st_size,0)
        selected=self.state();prepare(selected)
        self.assertEqual(before,{f.name:(f.stat().st_ino,f.read_bytes()) for f in bundle.iterdir()})
        with self.assertRaisesRegex(ValueError,'capacity_terminal_changed'):
            adapter.finish_corrective_original(self.system,selected,corrective)
        self.assertTrue(bundle.exists())
        # Synthetic owner/receipt fields model the caller's separately checked
        # native result; all SQLite and reservation operations are real here.
        saved=selected['cohort_switch'];saved.update(phase='complete',activation_digest='f'*64)
        guided_connections.advance_record(selected['guided_configuration'],'complete',setup.corrective_result(link,release))
        i.checkpoint(self.path,selected,self.system)
        # Cold entry after the two owners are durable. The existing corrective
        # reserve funds the distinct Provision checkpoint before its retirement.
        selected=self.state();saved=selected['cohort_switch']
        adapter.admit_completion(self.system,selected,saved,None)
        selected['phase']='services_published'
        selected['completion_lifecycle']['phase']='complete'
        selected.capacity_step='provision-complete';i.checkpoint(self.path,selected,self.system)
        publish=setup.publish_setup_status
        def lost_reply(*args):publish(*args);raise OSError('lost status barrier')
        with patch.object(setup,'publish_setup_status',side_effect=lost_reply),self.assertRaises(OSError):
            adapter.publish_corrective_status(self.system,selected,saved)
        status=self.system.path(i.CONFIG/'setup-status.json')
        self.assertEqual(json.loads(status.read_bytes())['prerequisites']['completion_storage'],'complete')
        selected=self.state();saved=selected['cohort_switch']
        inode=status.stat().st_ino;adapter.publish_corrective_status(self.system,selected,saved)
        self.assertEqual(status.stat().st_ino,inode)
        adapter.finish_completion(self.system,selected,saved)
        self.assertTrue(bundle.exists());self.assertFalse(new_bundle.exists())
        first=adapter.finish_corrective_original(self.system,selected,saved)
        self.assertFalse(bundle.exists())
        self.assertEqual(adapter.finish_corrective_original(self.system,self.state(),saved),first)
        self.assertEqual(adapter.cohort_view(selected.store,ref['snapshot_id'])['phase'],'publishing')

    def test_normal_checkpoint_preserves_original_and_retires_only_scratch(self):
        state = self.state(); identity = copy.deepcopy(state.store.database_identity())
        original = state.store.root_at(1); state['phase'] = 'directories'
        i.checkpoint(self.path, state, self.system)
        self.assertEqual(state.engine_revision, 2)
        self.assertEqual(state.store.database_identity(), identity)
        self.assertEqual(state.store.root_at(1), original)
        self.assert_clean(); self.assertEqual(self.system.calls, [])

    def test_exact_writer_identity_and_unknown_reader_refuses_before_hot_replay(self):
        self.crash()
        original = self.pending.read_bytes()
        actual = engine.capacity_runtime()
        self.assertEqual(json.loads(original)['scope']['source']['contract']['sqlite_source_id'],actual[1])
        journal, database = self.journal.read_bytes(), self.database.read_bytes()
        with patch.dict(engine.CAPACITY_SQLITE_SOURCES, {actual[0]: 'different-source'}):
            with self.assertRaisesRegex(ValueError, 'installer_checkpoint_reader_required'):
                self.state()
        self.assertEqual((self.pending.read_bytes(),self.journal.read_bytes(),self.database.read_bytes()),
                         (original,journal,database))
        self.assertEqual(self.state()['transaction'],'original-install')
        self.assertEqual(self.database.read_bytes(),self.before)
        self.assert_clean()

    def test_mismatched_checkpoint_writer_refuses_before_pending_or_allocation(self):
        state=self.state()
        state['phase']='directories'
        state.store._db.create_function('sqlite_source_id',0,lambda:'wrong-source')
        with patch.object(capacity,'admit_capacity') as admit:
            with self.assertRaisesRegex(ValueError,'storage_allocation_profile_unsupported'):
                i.checkpoint(self.path,state,self.system)
        admit.assert_not_called()
        self.assertEqual(self.database.read_bytes(),self.before)
        self.assert_clean()

    def test_admission_failure_precedes_sqlite_write_and_resumes_unchanged(self):
        state = self.state(); state['phase'] = 'directories'
        with patch.object(capacity, 'admit_capacity', side_effect=engine.StorageError('capacity_bytes_unavailable')):
            with self.assertRaisesRegex(ValueError, 'capacity_bytes_unavailable'):
                i.checkpoint(self.path, state, self.system)
        self.assertEqual(self.database.read_bytes(), self.before); self.assertFalse(self.journal.exists())
        restored = self.state()
        self.assertEqual(restored.engine_revision, 1); self.assertEqual(restored['phase'], 'preparing')
        self.assert_clean()

    def partial_admission(self, cut):
        def interrupt(plan, lease, **kwargs):
            key = capacity.validate_plan(plan); fs = plan['filesystems'][0]
            fd = capacity._open_bundle(fs, key, os.getuid(), True)
            try:
                raw = i.canonical(plan)
                if cut == 'intent_empty': raw = b''
                elif cut == 'intent_prefix': raw = raw[:31]
                elif cut == 'foreign_prefix': raw = b'{"foreign":'
                capacity._write_new(fd, 'intent.json', raw, os.getuid())
                if cut not in ('intent_empty', 'intent_prefix', 'foreign_prefix'):
                    reserve = capacity._file(fd, capacity._step_name(fs['steps'][0]) + '.reserve', os.getuid(), create=True)
                    try: os.posix_fallocate(reserve, 0, 4096); os.fsync(reserve)
                    finally: os.close(reserve)
                if cut in ('admission_prefix', 'admitted_partial'):
                    raw = i.canonical({'plan_sha256':key})
                    if cut == 'admission_prefix': raw = raw[:23]
                    capacity._write_new(fd, 'admitted.json', raw, os.getuid())
                if cut == 'foreign_file': capacity._write_new(fd, 'foreign', b'preserve', os.getuid())
            finally: os.close(fd)
            raise engine.StorageError('capacity_allocation_failed')
        state = self.state(); state['phase'] = 'directories'
        with patch.object(capacity, 'admit_capacity', side_effect=interrupt):
            with self.assertRaisesRegex(ValueError, 'capacity_allocation_failed'):
                i.checkpoint(self.path, state, self.system)

    def test_proved_unwritten_checkpoint_retires_partial_initial_admission_without_allocating(self):
        for cut in ('intent_empty', 'intent_prefix', 'reserve_partial', 'admission_prefix'):
            with self.subTest(cut=cut):
                self.partial_admission(cut)
                self.assertEqual(self.database.read_bytes(), self.before)
                self.assertFalse(self.journal.exists())
                with patch.object(os, 'posix_fallocate', side_effect=AssertionError('allocation during proved retirement')):
                    state = self.state()
                self.assertEqual(state.engine_revision, 1); self.assert_clean()

    def test_partial_admission_never_retires_foreign_or_impossible_admitted_state(self):
        for cut in ('foreign_prefix', 'foreign_file', 'admitted_partial'):
            with self.subTest(cut=cut):
                other = CheckpointTests(); other.setUp(); self.addCleanup(other.doCleanups)
                other.partial_admission(cut)
                before = {path: path.read_bytes() for path in other.path.parent.rglob('*') if path.is_file()}
                with self.assertRaises(ValueError): other.state()
                self.assertEqual({path: path.read_bytes() for path in before}, before)

    def test_process_exit_after_admission_has_no_effect_to_reissue(self):
        self.crash('intent'); state = self.state()
        self.assertEqual(state.engine_revision, 1); self.assertEqual(self.database.read_bytes(), self.before)
        self.assert_clean(); self.assertEqual(self.system.calls, [])

    def test_named_owner_admission_precedes_original_hot_recovery(self):
        self.crash();database=self.database.read_bytes();journal=self.journal.read_bytes();seen=[]
        def refuse(state):
            seen.append(state['plan']['installation_id'])
            raise ValueError('original_change_required')
        with self.assertRaisesRegex(ValueError,'original_change_required'):
            i.recover_checkpoint(self.path,self.system,admit_replayed_state=refuse)
        self.assertEqual(seen,['retained-owner'])
        self.assertEqual(self.database.read_bytes(),database);self.assertEqual(self.journal.read_bytes(),journal)
        self.assertTrue(self.pending.exists())
        def admit(state):self.assertEqual(state['plan']['installation_id'],'retained-owner')
        state=i.recover_checkpoint(self.path,self.system,admit_replayed_state=admit)
        self.assertEqual(state.engine_revision,1);self.assertEqual(self.database.read_bytes(),self.before)
        self.assert_clean()

    def test_named_owner_admission_precedes_clean_pending_ack_retirement(self):
        self.crash('committed');database=self.database.read_bytes();pending=self.pending.read_bytes()
        def refuse(state):
            self.assertEqual(state['phase'],'directories')
            raise ValueError('original_change_required')
        with self.assertRaisesRegex(ValueError,'original_change_required'):
            i.recover_checkpoint(self.path,self.system,admit_replayed_state=refuse)
        self.assertEqual(self.database.read_bytes(),database);self.assertEqual(self.pending.read_bytes(),pending)
        state=i.recover_checkpoint(self.path,self.system,admit_replayed_state=lambda state:None)
        self.assertEqual(state.engine_revision,2);self.assert_clean()

    def test_guard_retired_owner_admission_precedes_pending_recovery(self):
        import completion_storage as completion
        for cut in ('hot', 'committed', 'intent'):
            with self.subTest(cut=cut):
                fixture = CheckpointTests(); fixture.setUp(); self.addCleanup(fixture.doCleanups)
                fixture.crash(cut)
                paths = [fixture.path, fixture.database, fixture.pending]
                if fixture.journal.exists(): paths.append(fixture.journal)
                before = {path: path.read_bytes() for path in paths}
                held = False; seen = []
                @contextmanager
                def lease(**options):
                    nonlocal held
                    self.assertEqual(options, {}); held = True
                    try: yield
                    finally: held = False
                fixture.system.lease = lease
                def refuse(state):
                    self.assertTrue(held); seen.append(state['plan']['installation_id'])
                    raise ValueError('original_change_required')
                with self.assertRaisesRegex(ValueError, '^original_change_required$'):
                    with completion.lifecycle_lease(fixture.system, admit_replayed_state=refuse):
                        # The caller's load must not recover before admission.
                        refuse(fixture.state())
                self.assertEqual(seen, ['retained-owner'])
                self.assertEqual({path: path.read_bytes() if path.exists() else None for path in paths}, before)
                self.assertIsNone(fixture.system.completion_transaction)
                seen.clear()
                def admit(state):
                    self.assertTrue(held); seen.append(state['plan']['installation_id'])
                with completion.lifecycle_lease(fixture.system, admit_replayed_state=admit):
                    state = fixture.state()
                    self.assertEqual(state.engine_revision, 2 if cut == 'committed' else 1)
                self.assertEqual(seen, ['retained-owner']); fixture.assert_clean()
                self.assertEqual(fixture.system.calls, [])

    def test_guard_retired_named_pending_requires_selected_sqlite(self):
        import completion_storage as completion
        state = {'schema':'climax.install-transaction/1', 'journal_revision':1}
        self.path.write_bytes(i.canonical(state))
        self.pending.write_bytes(i.canonical(dict(state, journal_revision=2)))
        self.pending.chmod(0o600)
        before = {path: path.read_bytes() for path in (self.path, self.pending, self.database)}
        @contextmanager
        def lease(**options): yield
        self.system.lease = lease
        with self.assertRaisesRegex(ValueError, '^completion_original_lifecycle_required$'):
            with completion.lifecycle_lease(self.system, admit_replayed_state=lambda state: None):
                self.state()
        self.assertEqual({path: path.read_bytes() for path in before}, before)

    def test_hot_rollback_replays_private_copy_and_restores_exact_preimage(self):
        self.crash(); self.assertTrue(self.journal.exists())
        self.assertNotEqual(self.database.read_bytes(), self.before)
        state = self.state()
        self.assertEqual(state.engine_revision, 1); self.assertEqual(self.database.read_bytes(), self.before)
        self.assertEqual(state['phase'], 'preparing'); self.assert_clean()
        state['phase'] = 'directories'; i.checkpoint(self.path, state, self.system)
        self.assertEqual(state.engine_revision, 2); self.assert_clean()
        self.assertEqual(self.system.calls, [])

    def test_committed_checkpoint_is_recognized_without_reapplying_write(self):
        self.crash('committed'); self.assertFalse(self.journal.exists())
        expected = self.database.read_bytes(); state = self.state()
        self.assertEqual(state.engine_revision, 2); self.assertEqual(state['phase'], 'directories')
        self.assertEqual(self.database.read_bytes(), expected); self.assert_clean()

    def test_recovery_allocation_failure_preserves_original_bytes_and_journal(self):
        self.crash(); database, journal = self.database.read_bytes(), self.journal.read_bytes()
        with patch.object(checkpoint, '_copy', side_effect=OSError(errno.ENOSPC, 'fixture full')):
            with self.assertRaises(OSError): self.state()
        self.assertEqual(self.database.read_bytes(), database); self.assertEqual(self.journal.read_bytes(), journal)
        self.assertTrue(self.pending.exists()); self.state(); self.assert_clean()

    def test_recovery_process_interruption_repeats_same_proved_original(self):
        self.crash(); database, journal = self.database.read_bytes(), self.journal.read_bytes()
        def action():
            original = checkpoint._settled
            def interrupted(store, *args):
                result = original(store, *args)
                if store._custody.path.name == 'database': os._exit(73)
                return result
            checkpoint._settled = interrupted; self.state()
        self.fork(action)
        self.assertEqual(self.database.read_bytes(), database); self.assertEqual(self.journal.read_bytes(), journal)
        self.state(); self.assertEqual(self.database.read_bytes(), self.before); self.assert_clean()

    def test_changed_preimage_contract_fails_without_original_replay(self):
        self.crash(); database, journal = self.database.read_bytes(), self.journal.read_bytes()
        value = json.loads(self.pending.read_bytes()); value['scope']['before']['sha256'] = '0' * 64
        self.pending.write_bytes(i.canonical(value))
        with self.assertRaisesRegex(ValueError, 'installer_checkpoint_intent_changed'): self.state()
        self.assertEqual(self.database.read_bytes(), database); self.assertEqual(self.journal.read_bytes(), journal)

    def test_foreign_valid_journal_is_rejected_by_complete_preimage_proof(self):
        other = CheckpointTests(); other.setUp(); self.addCleanup(other.doCleanups)
        state = other.state(); state['plan']['installation_id'] = 'different-retained-owner'
        i.checkpoint(other.path, state, other.system); other.crash()
        self.crash(); self.journal.write_bytes(other.journal.read_bytes())
        database, journal = self.database.read_bytes(), self.journal.read_bytes()
        with self.assertRaisesRegex(ValueError, 'installer_checkpoint_preimage_changed'): self.state()
        self.assertEqual(self.database.read_bytes(), database); self.assertEqual(self.journal.read_bytes(), journal)
        self.assertTrue(self.pending.exists())

    def test_recovery_exit_after_original_replay_finishes_without_replay_again(self):
        self.crash()
        def action():
            checkpoint.finish = lambda *args: os._exit(73)
            self.state()
        self.fork(action)
        self.assertFalse(self.journal.exists()); self.assertEqual(self.database.read_bytes(), self.before)
        self.assertTrue(self.pending.exists()); state = self.state()
        self.assertEqual(state.engine_revision, 1); self.assert_clean()

    def test_replaced_database_inode_cannot_inherit_original_recovery_authority(self):
        self.crash(); replacement = self.database.with_name('replacement')
        replacement.write_bytes(self.database.read_bytes()); replacement.chmod(0o600)
        os.replace(replacement, self.database)
        database, journal = self.database.read_bytes(), self.journal.read_bytes()
        with self.assertRaisesRegex(ValueError, 'installer_checkpoint_database_changed'): self.state()
        self.assertEqual(self.database.read_bytes(), database); self.assertEqual(self.journal.read_bytes(), journal)

    def test_capacity_measurement_probe_has_the_same_recovery_binding(self):
        state = self.state(); observed = state.store.allocation_profile()
        self.assertEqual(observed['revision'], 1); self.assertEqual(self.database.read_bytes(), self.before)
        self.assert_clean()
        def action():
            state = self.state()
            def trace(sql):
                if sql.strip().upper() == 'ROLLBACK': os._exit(73)
            state.store._db.set_trace_callback(trace)
            state.store.allocation_profile()
        self.fork(action)
        self.assertTrue(self.pending.exists()); self.assertTrue(self.journal.exists())
        self.state(); self.assertEqual(self.database.read_bytes(), self.before); self.assert_clean()

    def test_compatible_successor_reader_preserves_writer_provenance(self):
        self.crash(); original = json.loads(self.pending.read_bytes())['scope']['source']
        current = copy.deepcopy(original); current['modules']['install.py'] = 'f' * 64
        with patch.object(checkpoint, '_source', return_value=current):
            state = self.state()
        self.assertEqual(state.engine_revision, 1); self.assertEqual(self.database.read_bytes(), self.before)
        self.assert_clean()

    def test_unsupported_contract_and_changed_bound_refuse_before_replay(self):
        self.crash(); original = self.pending.read_bytes()
        database, journal = self.database.read_bytes(), self.journal.read_bytes()
        for target in ('contract', 'bound', 'plan'):
            value = json.loads(original)
            if target == 'contract': value['scope']['source']['contract']['schema'] = 'climax.installer-checkpoint-recovery/99'
            elif target == 'bound':
                value['scope']['derivation']['bound']['database_growth_bytes'] += 4096
                binding = i.digest(i.canonical(value['scope']))
                value['plan']['binding_sha256'] = binding
                value['plan']['transaction'] = 'checkpoint-' + binding[:48]
            else: value['plan']['filesystems'][0]['steps'][1]['bytes'] -= 4096
            self.pending.write_bytes(i.canonical(value))
            expected = 'installer_checkpoint_reader_required' if target == 'contract' else 'installer_checkpoint_bound_changed'
            with self.subTest(target=target), self.assertRaisesRegex(ValueError, expected): self.state()
            self.assertEqual(self.database.read_bytes(), database); self.assertEqual(self.journal.read_bytes(), journal)

    def test_unbound_old_journal_and_unknown_wal_are_preserved(self):
        self.crash(); pending = self.pending.read_bytes(); self.pending.unlink()
        database, journal = self.database.read_bytes(), self.journal.read_bytes()
        with self.assertRaisesRegex(ValueError, 'storage_recovery_required'): self.state()
        self.assertEqual(self.database.read_bytes(), database); self.assertEqual(self.journal.read_bytes(), journal)
        self.pending.write_bytes(pending); self.pending.chmod(0o600)
        wal = self.path.with_name(migration.DATABASE + '-wal'); wal.write_bytes(b'foreign'); wal.chmod(0o600)
        with self.assertRaisesRegex(ValueError, 'storage_format'): self.state()
        self.assertEqual(wal.read_bytes(), b'foreign'); self.assertEqual(self.database.read_bytes(), database)


if __name__ == '__main__': unittest.main()
