"""Disposable installer adapter tests; no accounts, systemd or privileged writes."""
from contextlib import contextmanager, nullcontext
import importlib.util
import json
import os
from pathlib import Path
import shutil
import socket
import stat
import tempfile
import unittest
from unittest.mock import patch
import sys
sys.path.insert(0,str(Path(__file__).parent))
import install as i


def secure_temporary_directory(*, parent=None):
    """Private fixture under owned, real, non-writable-by-others ancestors.

    Ambient /tmp can legitimately be sticky/world-writable. Tests exercising
    real installer/bootstrap custody use the checkout instead; never repair a
    shared directory or mock the production ancestry checks to accommodate it.
    """
    parent = Path(parent) if parent is not None else Path(os.environ.get('CLIMAX_TEST_TMPDIR',Path(__file__).absolute().parents[3]))
    if not parent.is_absolute():
        raise ValueError('test_fixture_ancestry: absolute parent required')
    for path in (parent, *parent.parents):
        info = path.lstat()
        if (not stat.S_ISDIR(info.st_mode) or info.st_mode & 0o022
                or info.st_uid not in (0, os.geteuid())
                or path == parent and info.st_uid != os.geteuid()):
            raise ValueError(f'test_fixture_ancestry: {path}: mode={oct(info.st_mode)} uid={info.st_uid}')
    return tempfile.TemporaryDirectory(prefix='climax-installer-test-', dir=parent)


class FixtureSystem(i.System):
    def __init__(self,root):self.root=root;self.anchor=root;self.allowed_owners={os.getuid()};self.journal_uid=os.getuid();self.root_uid=os.getuid();self.owners=[];self.calls=[];self.users={};self.groups={}
    installer_lease_check=staticmethod(lambda:None)  # explicit already-serialized source adapter
    def publish_anonymous_checkpoint(self, fd, parent, name):
        # Model ONLY AT_EMPTY_PATH's CAP_DAC_READ_SEARCH requirement, as in
        # test_material_uuid. The real held anonymous inode is still linked
        # atomically/no-replace into the real held parent, with no copied bytes.
        # This fixture adapter is never constructed by the production CLI.
        info=os.fstat(fd)
        assert stat.S_ISREG(info.st_mode) and info.st_nlink==0
        assert info.st_uid==os.geteuid() and stat.S_IMODE(info.st_mode)==0o600
        assert name==Path(name).name and name.endswith('.pending')
        link=i.ctypes.CDLL(None,use_errno=True).linkat
        link.argtypes=[i.ctypes.c_int,i.ctypes.c_char_p,i.ctypes.c_int,i.ctypes.c_char_p,i.ctypes.c_int];link.restype=i.ctypes.c_int
        if link(-100,os.fsencode(f'/proc/self/fd/{fd}'),parent,os.fsencode(name),0x400)!=0:  # AT_SYMLINK_FOLLOW
            code=i.ctypes.get_errno();raise OSError(code,os.strerror(code))
    def path(self,value):return self.root/str(value).lstrip('/')
    def privileged(self,manifest,*,purpose='production'):
        if manifest['qualification']!='fixture-only':raise AssertionError('fixture adapter cannot install real artifacts')
    def candidate_service_plan(self,release,manifest,value,*,with_projections=False):
        # Fake private Python in lifecycle fixtures. Actual isolated import and
        # protocol rejection are exercised in test_candidate_service_plan.
        plan=i.service_plan(release,manifest,value['locator'],value['configuration'],value['slots'],value['status'],value['primary'],
            retain_connections=value['retain_connections'],tailscale_enabled=value['tailscale_enabled'])['plan']
        result=dict(schema='climax.candidate-service-plan-result/1',request_sha256=i.digest(i.canonical(value)),
            plan=plan,plan_sha256=i.digest(i.canonical(plan)))
        if with_projections:
            from arch_gpt.configuration import runtime_projection
            result['connection_projections']={name:runtime_projection(row) for name,row in value['configuration']['connections'].items()}
        return i.validate_candidate_service_plan(result,release,manifest,value,with_projections=with_projections)
    def validate_connection_projection(self,release,manifest,row,path):
        # Logical UID/GID transitions are modeled only by this filesystem adapter.
        # Real generation, held-parent publication and strict JSON equality run.
        from arch_gpt.configuration import decode,runtime_projection
        if decode(path.read_bytes())!=runtime_projection(row):raise ValueError('connection_projection_consumer_rejected')
        if path.stat().st_mode & 0o777 != 0o640:raise ValueError('connection_projection_consumer_rejected')
    @contextmanager
    def desired_configuration_pin(self,locator,raw):
        # Ownership/chown are modeled by this disposable filesystem adapter.
        path=self.path(locator['layout']['desired_view']);before=path.stat()
        def check():
            after=path.stat()
            if (before.st_dev,before.st_ino,before.st_mode,before.st_mtime_ns,before.st_ctime_ns)!=(after.st_dev,after.st_ino,after.st_mode,after.st_mtime_ns,after.st_ctime_ns) or path.read_bytes()!=raw:
                raise ValueError('cohort_desired_custody')
        check();yield check;check()
    def setup_prerequisites(self,manifest,choices,*,package,observe_only=False):return {'source_fixture':True}
    def owner(self,path,uid,gid):self.owners.append((str(path),uid,gid))
    def owner_fd(self,fd,uid,gid):self.owners.append((os.readlink(f"/proc/self/fd/{fd}"),uid,gid))
    def assert_owner(self,info,uid,gid):pass
    def assert_uid(self,info,uid):pass
    def service(self,action,name):self.calls.append((action,name))
    def disabled(self,name):return True
    def require_workload_drained(self):return None  # No processes in disposable file fixtures.
    def inactive(self,name,*,allow_missing=False):return True
    def missing_unit(self,name):return True
    def loaded_host(self,locator,expected_argv,unit_raw):raise ValueError('cohort_native_busy')  # explicit live-native adapter
    def find_account(self,name):return self.users.get(name)
    def create_account(self,name,marker):
        value={'name':name,'uid':3000+len(self.users),'gid':3000+len(self.users)}
        self.users[name]={'account':value,'marker':marker,'home':'/nonexistent','shell':'/usr/sbin/nologin'}
        return value
    def find_group(self,name):return self.groups.get(name)
    def add_group_member(self,group,name):self.groups[group]['members'].append(name)
    def create_group(self,name):
        value={'name':name,'gid':3100,'members':[]};self.groups[name]=value;return value

class InstallerTests(unittest.TestCase):
    def setUp(self):
        self.temp=secure_temporary_directory();self.addCleanup(self.temp.cleanup);self.root=Path(self.temp.name)
        self.system=FixtureSystem(self.root)
        for path in ['etc','opt','var/lib','etc/systemd/system','input/pkg']:(self.root/path).mkdir(parents=True,exist_ok=True,mode=0o700)
        self.roles={key:{'name':name,'uid':uid,'gid':uid} for key,name,uid in [('operator','operator',2001),('host','operator',2001),('workload','climax-workload',2003)]}
        self.package=self.root/'input/pkg';asset=self.package/'content';asset.write_bytes(b'fixture');asset.chmod(0o444)
        self.manifest={'schema':'climax.linux-release/1','platform':'linux-x86_64-glibc','qualification':'fixture-only','profile':'fixture-only',
            'code_layout':i.ROOT_READABLE,'files':[{'path':'content','bytes':7,'mode':0o444,'sha256':i.digest(b'fixture')}]}
        raw=i.canonical(self.manifest);(self.package/'manifest.json').write_bytes(raw);(self.package/'manifest.json').chmod(0o444)
        self.identity=i.digest(raw)
        self.system.groups['climax-api']={'name':'climax-api','gid':2010,'members':['operator']}
        self.plan={'schema':'climax.system-install-plan/1','transaction':'12345678-1234-4234-8234-123456789abc','package':'/input/pkg',
            'release_sha256':self.identity,'release':str(i.RELEASES/self.identity),'hostname':socket.gethostname(),'accounts':self.roles,'native_group':{'name':'climax-api','gid':2010,'members':['operator']},
            'layout':{'configuration':str(i.CONFIG),'release_store':str(i.RELEASES),'host_root':'/var/lib/climax/host',
                'authority_parent':'/var/lib/climax/authority-owner','authority_root':'/var/lib/climax/authority-owner/native',
                'workload_root':'/var/lib/climax/workloads/default','desired_view':'/var/lib/climax/authority-owner/desired-connections.json',
                'launch_policy':'/etc/climax/connection-launch-policy.json'},'qualification':'fixture-only','profile':'fixture-only',
            'native_enrollment':'required_before_service_activation','services_activated':False}
        def account(name):return next(value for value in self.roles.values() if value['name']==name)
        def ancestor(path):
            self.assertTrue(path.is_relative_to(self.root))
            for parent in [path,*path.parents]:
                if parent==self.root.parent:break
                if parent.exists():
                    self.assertFalse(parent.is_symlink());self.assertEqual(parent.stat().st_mode&0o022,0)
        self.addCleanup(patch.stopall)
        patch.object(i,'account',side_effect=account).start()
        patch.object(i,'protected_ancestor',side_effect=ancestor).start()
        patch.object(i,'validate_package',return_value=self.manifest).start()
        # This filesystem adapter has always modeled package/privilege admission.
        # Keep that boundary explicit after the installed one-pass refactor;
        # test_startup_verification exercises real hashes and scoped race checks.
        patch.object(i,'installed_code_verification',side_effect=lambda p,d:nullcontext(i.validate_package(p,d))).start()
        @contextmanager
        def modeled_code_scope(package,identity):
            manifest=i.validate_package(package,identity)
            class Scope:
                def check(_,path=None,expected=None):
                    if (path is not None and path!=package) or (expected is not None and expected!=identity):
                        raise AssertionError('fixture scope binding changed')
                    return manifest
            yield Scope()
        patch.object(i,'installed_code_scope',side_effect=modeled_code_scope).start()
        patch.object(i,'_validate_package',side_effect=lambda p,d,m,**kw:m).start()

    def apply(self):return i.install(self.plan,i.digest(i.canonical(self.plan)),self.system)

    def test_install_only_publishes_management_and_defers_execution_directories(self):
        self.plan['defer_execution']=True
        self.apply()
        journal=self.system.path(i.CONFIG/'install-transaction.json')
        state=i.recover_checkpoint(journal,self.system)
        self.assertTrue(self.system.path(i.PUBLIC_COMMAND).is_file())
        self.assertTrue(self.system.path(i.CONFIG/'installation.json').is_file())
        for name in ['workloads','authority-owner','materials','host/state']:
            self.assertFalse(self.system.path('/var/lib/climax/'+name).exists(),name)
        i.execution_directories(state,journal,self.system)
        rows=list(state['resources'])
        i.execution_directories(state,journal,self.system)
        self.assertEqual(rows,state['resources'])
        self.assertTrue(self.system.path(self.plan['layout']['workload_root']).is_dir())
        self.assertFalse(self.system.calls)

    def test_staging_publishes_only_new_staged_binding_and_retains_native_absence(self):
        result=self.apply();self.assertTrue(result['installed']);self.assertFalse(result['services_activated'])
        state=json.loads((self.root/'etc/climax/install-transaction.json').read_text())
        self.assertEqual(state['phase'],'awaiting_native_enrollment');self.assertIsNone(state['pending'])
        staged=json.loads((self.root/'var/lib/climax/host/installation.json').read_text())
        self.assertEqual(staged['schema'],'climax.installation-staged/1');self.assertEqual(staged['release_store'],str(i.RELEASES))
        self.assertEqual(list((self.root/'var/lib/climax/host/state').iterdir()),[])
        self.assertFalse((self.root/'var/lib/climax/authority-owner/native').exists())
        self.assertEqual(self.system.calls,[])
        with self.assertRaisesRegex(ValueError,'installation_exists'):self.apply()

    def test_wrong_plan_or_host_does_not_create_installation(self):
        with self.assertRaisesRegex(ValueError,'installation_plan_identity'):i.install(self.plan,'a'*64,self.system)
        self.assertFalse((self.root/'etc/climax').exists())
        self.plan['hostname']='another-host'
        with self.assertRaisesRegex(ValueError,'wrong_host'):self.apply()
        self.assertFalse((self.root/'etc/climax').exists())

    def test_existing_native_resource_is_not_adopted_or_deleted(self):
        existing=self.root/'var/lib/climax/host';existing.mkdir(parents=True,mode=0o700)
        (existing/'history').write_bytes(b'original fixture history')
        with self.assertRaisesRegex(ValueError,'installation_resource_exists'):self.apply()
        self.assertEqual((existing/'history').read_bytes(),b'original fixture history')

    def test_copy_failure_retains_intent_and_never_rolls_back_native_history(self):
        with patch.object(i,'stage_release',side_effect=OSError('fixture interruption')):
            with self.assertRaises(OSError):self.apply()
        state=json.loads((self.root/'etc/climax/install-transaction.json').read_text())
        self.assertEqual(state['pending']['operation'],'copy_release')
        self.assertEqual(state['phase'],'preparing')
        self.assertFalse((self.root/'etc/climax/installation.json').exists())

    def test_uninstall_retains_all_code_data_accounts_and_provider_resources(self):
        self.apply();package=self.system.path(self.plan['release']);before=(package/'manifest.json').read_bytes()
        result=i.uninstall_retain(self.system)
        self.assertTrue(result['data_retained'] and result['recovery_code_retained'] and result['accounts_retained'])
        self.assertEqual((package/'manifest.json').read_bytes(),before)
        self.assertTrue((self.root/'var/lib/climax/host/state').exists())
        self.assertEqual(self.system.calls,[])

    def active_uninstall_subject(self):
        self.apply();config=self.system.path(i.CONFIG);path=self.system.path(i.UNIT_DIR/'climax-host.service')
        path.write_bytes(b'owned fixture unit');path.chmod(0o644)
        state=json.loads((config/'install-transaction.json').read_bytes())
        state['resources'].append({'kind':'unit','path':str(i.UNIT_DIR/path.name),'sha256':i.digest(path.read_bytes())})
        i.checkpoint(config/'install-transaction.json',state,self.system)
        binding=self.system.path(Path(self.plan['layout']['host_root'])/'installation.json')
        active=dict(mode='recovery_only',current=self.identity,epoch=1)
        record={'schema':'climax.installation/3','release':self.identity,'activation_epoch':1,'activation_digest':i.digest(i.canonical(active))}
        binding.write_bytes(i.canonical(record));binding.chmod(0o600)
        (binding.parent/'lifecycle').mkdir(mode=0o700)
        for name,value in [('activation.json',active),('floor.json',dict(schema='climax.activation-floor/1',epoch=1,activation_digest=record['activation_digest']))]:
            target=binding.parent/'lifecycle'/name;target.write_bytes(i.canonical(value));target.chmod(0o600)
        state['cohort_switch']=dict(phase='complete',activation_digest=record['activation_digest'],
            request=dict(mode='recovery_only',current=self.identity))
        i.checkpoint(config/'install-transaction.json',state,self.system)
        locator={'accounts':self.roles};release=self.system.path(self.plan['release'])
        patch.object(i,'installed_inputs',return_value=(locator,record,release,self.manifest)).start()
        status=patch.object(self.system,'control_command',return_value={'mode':'recovery_only','launch_ready':False}).start()
        return path,status

    def test_initialized_uninstall_requires_native_recovery_fence(self):
        path,status=self.active_uninstall_subject();status.return_value={'mode':'active','launch_ready':True}
        active=self.system.path(Path(self.plan['layout']['host_root'])/'lifecycle/activation.json')
        value=json.loads(active.read_bytes());value['mode']='active';active.write_bytes(i.canonical(value))
        with self.assertRaisesRegex(ValueError,'uninstall_recovery_fence_required'):i.uninstall_retain(self.system)
        self.assertEqual(path.read_bytes(),b'owned fixture unit')
        self.assertEqual(self.system.calls,[])

    def test_uninstall_clears_stopped_host_failure_before_unit_removal(self):
        path,_=self.active_uninstall_subject()
        name=path.name
        def inactive(unit,*,allow_missing=False):
            if unit==name and not path.exists():
                return allow_missing and ('reset-failed',name) in self.system.calls
            return True
        with patch.object(self.system,'inactive',side_effect=inactive):
            self.assertTrue(i.uninstall_retain(self.system)['uninstalled'])
            self.assertTrue(i.uninstall_retain(self.system)['uninstalled'])
        self.assertEqual(self.system.calls,[('stop',name),('reset-failed',name),
                                           ('disable',name),('daemon-reload',None)])

    def test_uninstall_missing_exact_pending_unit_reconciles_without_stop_or_disable(self):
        path,status=self.active_uninstall_subject();original=i.checkpoint;failed=False
        def checkpoint(destination,state,system):
            nonlocal failed
            if not path.exists() and state.get('pending') is None and not failed:
                failed=True;raise OSError('removed before completion checkpoint')
            return original(destination,state,system)
        with patch.object(i,'checkpoint',side_effect=checkpoint):
            with self.assertRaisesRegex(OSError,'removed before completion checkpoint'):i.uninstall_retain(self.system)
        self.assertFalse(path.exists());self.system.calls.clear()
        self.assertTrue(i.uninstall_retain(self.system)['data_retained'])
        self.assertEqual(self.system.calls,[('daemon-reload',None)])
        self.assertTrue(self.system.path(self.plan['release']).exists())

    def test_uninstall_repeats_failed_removal_parent_barrier_before_ack(self):
        path,_=self.active_uninstall_subject();real=i.os.fsync;failed=False
        def fail(fd):
            nonlocal failed
            if Path(os.readlink(f'/proc/self/fd/{fd}'))==path.parent and not path.exists() and not failed:
                failed=True;raise OSError('unlink parent barrier')
            return real(fd)
        with patch.object(i.os,'fsync',side_effect=fail):
            with self.assertRaisesRegex(OSError,'unlink parent barrier'):i.uninstall_retain(self.system)
        synced=[];checkpoint=i.checkpoint
        def sync(fd):
            result=real(fd);synced.append(Path(os.readlink(f'/proc/self/fd/{fd}')));return result
        def ack(destination,state,system):
            if str(i.UNIT_DIR/path.name) in state.get('removed_units',[]):self.assertIn(path.parent,synced)
            return checkpoint(destination,state,system)
        with patch.object(i.os,'fsync',side_effect=sync),patch.object(i,'checkpoint',side_effect=ack):self.assertTrue(i.uninstall_retain(self.system)['uninstalled'])

    def test_uninstall_missing_pending_unit_with_unknown_or_live_state_fails_closed(self):
        path,_=self.active_uninstall_subject();state=json.loads(self.system.path(i.CONFIG/'install-transaction.json').read_bytes())
        state['pending']={'operation':'remove_unit','path':str(i.UNIT_DIR/path.name),'sha256':i.digest(path.read_bytes())}
        i.checkpoint(self.system.path(i.CONFIG/'install-transaction.json'),state,self.system);path.unlink()
        with patch.object(self.system,'inactive',return_value=False):
            with self.assertRaisesRegex(ValueError,'service_stop_inconclusive'):i.uninstall_retain(self.system)
        self.assertEqual(self.system.calls,[])
        self.assertEqual(json.loads(self.system.path(i.CONFIG/'install-transaction.json').read_bytes())['pending'],state['pending'])

    def test_resume_exact_interrupted_release_copy(self):
        with patch.object(i,'stage_release',side_effect=OSError('fixture interruption')):
            with self.assertRaises(OSError):self.apply()
        result=i.recover_install(self.system)
        self.assertTrue(result['recovered']);self.assertTrue((self.root/'etc/climax/installation.json').exists())
        self.assertTrue(i.recover_install(self.system)['recovered'])

    def test_resume_after_directory_creation_before_owner_publication(self):
        real=self.system.owner_fd;failed=False
        def owner(fd,uid,gid):
            nonlocal failed
            if uid==2001 and not failed:failed=True;raise OSError('fixture owner boundary')
            return real(fd,uid,gid)
        with patch.object(self.system,'owner_fd',side_effect=owner):
            with self.assertRaises(OSError):self.apply()
        self.assertTrue(i.recover_install(self.system)['recovered'])

    def test_changed_recorded_directory_is_not_adopted(self):
        with patch.object(i,'stage_release',side_effect=OSError('fixture interruption')):
            with self.assertRaises(OSError):self.apply()
        old=self.root/'var/lib/climax/host/workspace';old.rename(old.with_name('foreign-old'))
        old.mkdir(mode=0o700)
        with self.assertRaisesRegex(ValueError,'installation_resource_changed'):i.recover_install(self.system)
        self.assertTrue(old.with_name('foreign-old').exists())

    def test_complete_pending_checkpoint_is_replayed(self):
        folder=self.root/'etc/climax';folder.mkdir(mode=0o755);path=folder/'fixture.json'
        value={'schema':'fixture/1','transaction':'a','phase':'before'};i.checkpoint(path,value,self.system)
        after=dict(value,phase='after',journal_revision=2)
        i.new_file(path.with_name(path.name+'.pending'),i.canonical(after),0o600,self.system)
        self.assertEqual(i.recover_checkpoint(path,self.system),after)

    def test_partial_checkpoint_preserved_and_prior_remains_authoritative(self):
        folder=self.root/'etc/climax';folder.mkdir(mode=0o755);path=folder/'fixture.json'
        value={'schema':'fixture/1','transaction':'a','phase':'before'};i.checkpoint(path,value,self.system)
        i.new_file(path.with_name(path.name+'.pending'),b'{"schema":',0o600,self.system)
        self.assertEqual(i.recover_checkpoint(path,self.system),value)
        self.assertEqual(len(list(folder.glob('*.incomplete.*'))),1)

    def test_unpublished_partial_release_file_is_repaired_only_within_manifest(self):
        parent=self.root/'opt/staging';parent.mkdir(mode=0o755)
        destination=parent/'release';stage=parent/'.staging-test';stage.mkdir(mode=0o700)
        (stage/'content').write_bytes(b'part');(stage/'content').chmod(0o600)
        i.stage_release(self.package,destination,self.identity,self.manifest,self.system,staging=stage,resume=True)
        self.assertEqual((destination/'content').read_bytes(),b'fixture');self.assertFalse(stage.exists())

    def test_foreign_staging_file_is_never_deleted(self):
        parent=self.root/'opt/staging';parent.mkdir(mode=0o755)
        stage=parent/'.staging-test';stage.mkdir(mode=0o700);(stage/'foreign').write_bytes(b'user bytes')
        with self.assertRaisesRegex(ValueError,'release_staging_foreign_file'):
            i.stage_release(self.package,parent/'release',self.identity,self.manifest,self.system,staging=stage,resume=True)
        self.assertEqual((stage/'foreign').read_bytes(),b'user bytes')

    def test_fifo_or_symlink_destination_is_rejected_without_blocking(self):
        p=self.root/'etc/fifo';os.mkfifo(p,0o600)
        with self.assertRaisesRegex(ValueError,'installer_file_custody'):i.file_bytes(p,self.system,uid=os.getuid())
        target=self.root/'etc/outside';target.write_bytes(b'untouched');link=self.root/'etc/link';link.symlink_to(target)
        with self.assertRaises(FileExistsError):i.new_file(link,b'changed',0o600,self.system)
        self.assertEqual(target.read_bytes(),b'untouched')

    def test_account_resume_requires_exact_transaction_marker(self):
        self.system.groups.clear()
        real=self.system.create_account;failed=False
        def create(name,marker):
            nonlocal failed
            result=real(name,marker)
            if not failed:failed=True;raise OSError('lost account reply')
            return result
        with patch.object(self.system,'create_account',side_effect=create):
            with self.assertRaises(OSError):i.provision_accounts('/input/pkg',self.identity,'operator',connections=[('cf','cloudflare_tunnel')],system=self.system)
        result=i.provision_accounts('/input/pkg',self.identity,'operator',system=self.system,resume=True)
        self.assertTrue(result['recovered']);self.assertEqual(len(self.system.users),2)
        self.assertEqual(len(self.system.groups),1)
        self.assertTrue(i.provision_accounts('/input/pkg',self.identity,'operator',system=self.system,resume=True)['recovered'])

    def test_account_resume_never_adopts_foreign_same_name(self):
        self.system.groups.clear()
        real=self.system.create_account
        def create(name,marker):real(name,marker);raise OSError('lost reply')
        with patch.object(self.system,'create_account',side_effect=create):
            with self.assertRaises(OSError):i.provision_accounts('/input/pkg',self.identity,'operator',system=self.system)
        self.system.users['climax-workload']['marker']='foreign'
        with self.assertRaisesRegex(ValueError,'installation_account_custody'):
            i.provision_accounts('/input/pkg',self.identity,'operator',system=self.system,resume=True)

    def test_atomic_publication_recovers_created_and_partial_temporaries(self):
        for fragment in [b'',b'par']:
            path=self.root/'etc/systemd/system'/('owned-'+str(len(fragment))+'.service')
            unrelated=self.root/'etc/systemd/system/foreign.service';unrelated.write_bytes(b'unrelated')
            original=i.new_file
            def interrupted(target,raw,mode,system,uid=0,gid=0):
                with system.directory(target.parent) as parent:
                    fd=os.open(target.name,os.O_CREAT|os.O_EXCL|os.O_WRONLY|os.O_NOFOLLOW,0o600,dir_fd=parent)
                    os.write(fd,fragment);os.fsync(fd);os.close(fd)
                raise OSError('writer boundary interruption')
            with patch.object(i,'new_file',side_effect=interrupted):
                with self.assertRaises(OSError):i.atomic_new_file(path,b'complete service',0o644,self.system,token='bounded-test')
            self.assertFalse(path.exists())
            i.atomic_new_file(path,b'complete service',0o644,self.system,token='bounded-test')
            before=path.stat().st_ino
            i.atomic_new_file(path,b'complete service',0o644,self.system,token='bounded-test')
            self.assertEqual(path.stat().st_ino,before);self.assertEqual(path.read_bytes(),b'complete service')
            self.assertEqual(unrelated.read_bytes(),b'unrelated');self.assertFalse(list(path.parent.glob('.climax-publish-*')))

    def test_atomic_publication_never_replaces_changed_final_file(self):
        path=self.root/'etc/owned';path.write_bytes(b'foreign bytes');path.chmod(0o644)
        with self.assertRaisesRegex(ValueError,'installer_file_custody|installation_file_changed'):
            i.atomic_new_file(path,b'new bytes',0o644,self.system,token='bounded-test')
        self.assertEqual(path.read_bytes(),b'foreign bytes')

    def test_install_recovers_after_locator_publication_before_checkpoint(self):
        original=i.checkpoint;failed=False
        def checkpoint(path,state,system):
            nonlocal failed
            locator=self.root/'etc/climax/installation.json'
            if locator.exists() and state.get('pending') is None and not failed:
                failed=True;raise OSError('published before acknowledgement')
            return original(path,state,system)
        with patch.object(i,'checkpoint',side_effect=checkpoint):
            with self.assertRaises(OSError):self.apply()
        before=(self.root/'etc/climax/installation.json').stat().st_ino
        self.assertTrue(i.recover_install(self.system)['recovered'])
        self.assertEqual((self.root/'etc/climax/installation.json').stat().st_ino,before)
        self.assertEqual(list((self.root/'var/lib/climax/host/state').iterdir()),[])

    def test_renamed_staged_binding_repeats_failed_destination_barrier_before_ack(self):
        destination=self.root/'var/lib/climax/host/installation.json';original_sync=i.os.fsync;failed=False
        def fail_once(fd):
            nonlocal failed
            if Path(os.readlink(f'/proc/self/fd/{fd}'))==destination.parent and destination.exists() and not failed:
                failed=True;raise OSError('destination fsync interruption')
            return original_sync(fd)
        with patch.object(i.os,'fsync',side_effect=fail_once):
            with self.assertRaisesRegex(OSError,'destination fsync interruption'):self.apply()
        self.assertTrue(destination.exists());inode=destination.stat().st_ino;synced=[];original_checkpoint=i.checkpoint
        def record_sync(fd):
            result=original_sync(fd);synced.append(Path(os.readlink(f'/proc/self/fd/{fd}')));return result
        def acknowledged(path,state,system):
            if any(row['path']=='/var/lib/climax/host/installation.json' for row in state['resources']) and state['pending'] is None:
                self.assertIn(destination.parent,synced)
            return original_checkpoint(path,state,system)
        with patch.object(i.os,'fsync',side_effect=record_sync),patch.object(i,'checkpoint',side_effect=acknowledged):
            self.assertTrue(i.recover_install(self.system)['recovered'])
        self.assertEqual(destination.stat().st_ino,inode)

    def test_control_membership_replays_lost_usermod_reply_once(self):
        self.system.groups.clear();real=self.system.add_group_member;calls=[]
        def add(group,name):calls.append((group,name));real(group,name);raise OSError('lost membership reply')
        with patch.object(self.system,'add_group_member',side_effect=add):
            with self.assertRaises(OSError):i.provision_accounts('/input/pkg',self.identity,'operator',system=self.system)
        i.provision_accounts('/input/pkg',self.identity,'operator',system=self.system,resume=True)
        self.assertEqual(calls,[('climax-api','operator')]);self.assertEqual(self.system.groups['climax-api']['members'],['operator'])

    def test_real_adapter_rejects_unprivileged_development_install(self):
        with patch.object(i.os,'getuid',return_value=1000),patch.object(i.os,'geteuid',return_value=1000):
            with self.assertRaisesRegex(ValueError,'privileged_install_required'):i.System().privileged(self.manifest)
        with (patch.object(i.os,'getuid',return_value=0),patch.object(i.os,'geteuid',return_value=0),
              patch('platform.system',return_value='Linux'),patch('platform.libc_ver',return_value=('glibc','2.39'))):
            for machine,error in (('aarch64','release_host_target_mismatch'),
                                  ('x86_64','qualified_separated_package_required')):
                with self.subTest(machine=machine),patch('platform.machine',return_value=machine):
                    with self.assertRaisesRegex(ValueError,error):
                        i.System().privileged(self.manifest)

class ServiceTemplateTests(unittest.TestCase):
    def test_fixed_units_have_complete_group_teardown_and_no_secret_values(self):
        root=Path(__file__).parent
        keys=set()
        for file in (root/'services').glob('*.in'):keys.update(i.re.findall(r'@([A-Z_]+)@',file.read_text()))
        keys.discard('AUTHORITY_OPTIONALS');keys.discard('PRIMARY_APPLICATION');keys.update(['HOST_CONFIG','AUTHORITY_ACTIVATION','APPLICATION_SOCKET','BACKEND_UID','APPLICATION'])
        values={key:('2001' if key.endswith(('UID','GID')) or key=='CLOCK_UNCERTAINTY' else '/fixture/value') for key in keys}
        units=i.render_services(root,values)
        self.assertEqual(set(units),set(i.OWNED_UNITS))
        for raw in units.values():self.assertIn(b'KillMode=control-group',raw);self.assertIn(b'Restart=no',raw)
        values['PYTHON']='/python\nExecStart=/foreign'
        with self.assertRaisesRegex(ValueError,'service_binding_syntax'):i.render_services(root,values)

class ServicePlanningTests(unittest.TestCase):
    setUp=InstallerTests.setUp
    def service_subject(self, providers=('openai_tunnel','cloudflare_tunnel','tailscale')):
        self.manifest['runtime_python']={'path':'runtime/python/bin/python3.13','sha256':'7'*64}
        for name in ['runtime/cloudflared','runtime/openai/tunnel-client-runtime']:
            self.manifest['files'].append({'path':name,'sha256':'8'*64,'mode':0o555,'bytes':1})
        raw=i.canonical(self.manifest);(self.package/'manifest.json').chmod(0o600);(self.package/'manifest.json').write_bytes(raw)
        self.plan['release_sha256']=i.digest(raw);self.plan['release']=str(i.RELEASES/i.digest(raw))
        self.identity=i.digest(raw)
        receipt={'schema':'climax.installer-accounts/1','release_sha256':self.identity,'operator':self.roles['operator'],
            'native_group':self.plan['native_group'],'accounts':{'host':self.roles['operator'],'workload':self.roles['workload']},'connections':{}}
        slots={};rows={};users={v['name']:v for v in self.roles.values()}
        target={'host_ref':'host-a','host_generation':'1','broker_ref':'broker-a','broker_generation':'1'}
        for index,provider in enumerate(providers):
            name='connection-'+str(index);role='connection-'+name
            user={'name':'climax-c-'+str(index),'uid':2200+index,'gid':2200+index};users[user['name']]=user
            receipt['accounts'][role]=user;receipt['connections'][name]={'provider':provider,'role':role}
            slot=i.installed_connection_slot(receipt,self.plan,name,application='app-'+str(index),application_generation=2,
                admission='proposed-'+str(index),project_id='project-a',target=target);slots[name]=slot
            boundary={'uid':user['uid'],'audit_path':slot['audit_path']};auth={}
            connection={}
            if provider=='openai_tunnel':
                auth={'carriers':{'chatgpt':{'tunnel':'fixture-routing-id'}}}
            else:
                connection={'endpoint':'https://fixture.example.invalid/mcp','listen':{'host':'127.0.0.1','port':8400+index}}
                if provider=='tailscale':auth={'local_api':{'socket_path':'/run/tailscale/tailscaled.sock','owner_uid':0}}
            parent=self.system.path(slot['configuration_ref']).parent
            parent.mkdir(parents=True,exist_ok=True,mode=0o750);parent.chmod(0o750)
            rows[name]={'enabled':True,'application':slot['native']['application'],
                'instance':{'generation':1,'lifecycle':{'drain_timeout_ms':30000},'secret_refs':{}},'transport':provider,'peer_uid':user['uid'],'configuration_ref':slot['configuration_ref'],
                'settings':{'native':dict(slot['native']),'boundary':boundary,'authentication':auth,'connection':connection,
                    'brokers':{'host-a':{'socket':slot['broker']['socket'],'uid':slot['broker']['uid'],'project_id':'project-a',
                        'host_generation':'1','owner':{'broker_ref':'broker-a','broker_generation':'1'}}}}}
        patch.object(i,'account',side_effect=lambda name:users[name]).start()
        locator={'accounts':self.roles,'native_group':self.plan['native_group'],'layout':self.plan['layout'],'hostname':self.plan['hostname']}
        status={'schema':'climax.activation-status/1','activation_digest':'9'*64,'current':self.identity,'mode':'active','launch_ready':True,
            'authority':{'root':self.plan['layout']['authority_root'],'data':self.plan['layout']['authority_root']+'/data','restore_from':None},
            'domains':{'authority':{'owner':{'authority_id':'real-inspection-fixture'}}}}
        configuration={'schema':'climax.configuration/3','connections':rows}
        return locator,configuration,slots,status

    def test_each_provider_and_all_together_generate_the_same_bounded_service_model(self):
        # Copy once: sealed source modes are intentionally read-only, so a
        # repeated copy must not try to overwrite those identical fixture files.
        shutil.copytree(Path(__file__).parent/'services',self.package/'services')
        for providers in [('openai_tunnel',),('cloudflare_tunnel',),('tailscale',),('openai_tunnel','cloudflare_tunnel','tailscale')]:
            locator,config,slots,status=self.service_subject(providers)
            result=i.service_plan(self.package,self.manifest,locator,config,slots,status,'connection-0')['plan']
            self.assertEqual(set(result['units']),set(i.OWNED_UNITS));self.assertEqual(len(result['launch_policy']['instances']),len(providers))
            self.assertIn('Group=2010',result['units']['climax-authority.service'])
            host=result['units']['climax-host.service']
            self.assertIn('User=0\nGroup=0\nDelegate=pids\nDelegateSubgroup=manager\n',host)
            self.assertEqual([line for line in host.splitlines() if line.startswith('ExecStart=')][0].split()[:4],
                             ['ExecStart=/usr/bin/setpriv','--reuid=2001','--regid=2010','--init-groups'])
            self.assertNotEqual(locator['accounts']['operator']['gid'],locator['native_group']['gid'])
            self.assertEqual(result['launch_policy']['configuration'],{
                'path':locator['layout']['desired_view'],'uid':locator['accounts']['operator']['uid'],
                'gid':locator['native_group']['gid']})
            self.assertEqual('--tailscale-config' in result['units']['climax-authority.service'],'tailscale' in providers)
            self.assertNotIn('--application-listeners',result['units']['climax-authority.service'])
            for row in result['launch_policy']['instances'].values():self.assertEqual(row['groups'],[2010])

    def test_unready_gate_or_missing_original_authority_cannot_publish_services(self):
        locator,config,slots,status=self.service_subject();status['launch_ready']=False
        with self.assertRaisesRegex(ValueError,'native_setup_not_ready'):i.service_plan(self.package,self.manifest,locator,config,slots,status,'connection-0')
        status['launch_ready']=True;status['domains']['authority']['owner']=None
        with self.assertRaisesRegex(ValueError,'native_setup_not_ready'):i.service_plan(self.package,self.manifest,locator,config,slots,status,'connection-0')

    def test_slot_cannot_replace_native_group_or_provider_client(self):
        locator,config,slots,status=self.service_subject(('cloudflare_tunnel',))
        config['connections']['connection-0']['settings']['native']['gid']=2001
        with self.assertRaisesRegex(ValueError,'service_slot_changed'):i.service_plan(self.package,self.manifest,locator,config,slots,status,'connection-0')
        config['connections']['connection-0']['settings']['native']['gid']=2010
        config['connections']['connection-0']['settings']['boundary']['client']='/operator/foreign-binary'
        with self.assertRaisesRegex(ValueError,'desired_executable_override'):i.service_plan(self.package,self.manifest,locator,config,slots,status,'connection-0')

class ServicePublicationTests(unittest.TestCase):
    """Real disposable publication; native status/policy custody is an explicit adapter."""
    setUp=InstallerTests.setUp
    service_subject=ServicePlanningTests.service_subject

    def publication_subject(self):
        import types
        locator,configuration,slots,status=self.service_subject(('cloudflare_tunnel',))
        shutil.copytree(Path(__file__).parent/'services',self.package/'services')
        publication=i.service_plan(self.package,self.manifest,locator,configuration,slots,status,'connection-0' if slots else None)
        selected=self.system.path(i.RELEASES/self.identity)
        selected.parent.mkdir(parents=True,exist_ok=True,mode=0o755)
        shutil.copytree(self.package,selected)
        config=self.system.path(i.CONFIG);config.mkdir(mode=0o755)
        def write(path,value,mode=0o600):
            path.parent.mkdir(parents=True,exist_ok=True,mode=0o700)
            path.write_bytes(i.canonical(value));path.chmod(mode)
        state={'schema':'climax.install-transaction/1','transaction':self.plan['transaction'],
            'plan':self.plan,'plan_sha256':i.digest(i.canonical(self.plan)),
            'resources':[],'pending':None,'phase':'awaiting_native_enrollment'}
        i.checkpoint(config/'install-transaction.json',state,self.system)
        write(config/'installation.json',locator,0o644)
        write(self.system.path(Path(locator['layout']['host_root'])/'installation.json'),
              {'schema':'climax.installation/3','release':self.identity,'release_store':str(i.RELEASES)})
        write(self.system.path(locator['layout']['desired_view']),configuration)
        for name,slot in slots.items():
            write(config/'connections'/(name+'.json'),slot,0o644)
            state['resources'].append(dict(kind='installed_slot',path=str(i.CONFIG/'connections'/(name+'.json')),sha256=i.digest(i.canonical(slot))))
        i.checkpoint(config/'install-transaction.json',state,self.system)
        patch.object(self.system,'validate_slot',return_value=None).start()
        for field in ['HOST_CONFIG','TAILSCALE_CONFIG']:
            name=publication['plan']['bindings'][field]
            if name is not None:write(self.system.path(name),{'fixture':'explicit native setup boundary'})
        patch.object(i,'verify_installed_code',return_value=self.manifest).start()
        patch.object(self.system,'control_command',return_value=status).start()
        patch.object(i,'service_plan',return_value=publication).start()
        class FixturePolicy:
            def __init__(self,path,root,sha):self.value=json.loads(path.read_text())
            def verify(self,name,row):return None
            def close(self):return None
        patch.dict(sys.modules,{'arch_gpt.connection_launch_policy':types.SimpleNamespace(LaunchPolicy=FixturePolicy,
            verify_release_clients=lambda value,root,release,manifest:None)}).start()
        unrelated=self.root/'etc/systemd/system/unrelated.service';unrelated.write_bytes(b'keep unrelated')
        native=self.system.path(Path(locator['layout']['host_root'])/'native-history');native.write_bytes(b'keep native')
        return publication,unrelated,native

    def test_partial_unit_writer_recovers_through_full_publication(self):
        publication,unrelated,native=self.publication_subject();original=i.new_file;failed=False
        def write(path,raw,mode,system,uid=0,gid=0):
            nonlocal failed
            if b'Description=CLImax native host owners' in raw and path.parent.name.startswith('.climax-publish-') and not failed:
                failed=True
                with system.directory(path.parent) as parent:
                    fd=os.open(path.name,os.O_CREAT|os.O_EXCL|os.O_WRONLY|os.O_NOFOLLOW,0o600,dir_fd=parent)
                    os.write(fd,b'[Uni');os.fsync(fd);os.close(fd)
                raise OSError('unit writer boundary')
            return original(path,raw,mode,system,uid,gid)
        with patch.object(i,'new_file',side_effect=write):
            with self.assertRaisesRegex(OSError,'unit writer boundary'):i.publish_services('connection-0',self.system)
        self.assertFalse(self.system.path(i.UNIT_DIR/'climax-host.service').exists())
        self.assertTrue(i.publish_services('connection-0',self.system)['services_published'])
        inodes={name:self.system.path(i.UNIT_DIR/name).stat().st_ino for name in i.OWNED_UNITS}
        self.assertTrue(i.publish_services('connection-0',self.system)['services_published'])
        self.assertEqual(inodes,{name:self.system.path(i.UNIT_DIR/name).stat().st_ino for name in i.OWNED_UNITS})
        self.assertEqual(unrelated.read_bytes(),b'keep unrelated');self.assertEqual(native.read_bytes(),b'keep native')
        state=json.loads(self.system.path(i.CONFIG/'install-transaction.json').read_text())
        self.assertIsNone(state['pending']);self.assertEqual(len([r for r in state['resources'] if r['kind']=='unit']),3)
        self.assertFalse(any(action in ['enable','start'] for action,_ in self.system.calls))

    def test_last_unit_rename_before_checkpoint_retains_pending_intent(self):
        _,unrelated,native=self.publication_subject();original=i.checkpoint;failed=False
        def checkpoint(path,state,system):
            nonlocal failed
            if self.system.path(i.UNIT_DIR/'climax-connections.service').exists() and state.get('pending') is None and not failed:
                failed=True;raise OSError('unit publication acknowledgement')
            return original(path,state,system)
        with patch.object(i,'checkpoint',side_effect=checkpoint):
            with self.assertRaisesRegex(OSError,'unit publication acknowledgement'):i.publish_services('connection-0',self.system)
        path=self.system.path(i.UNIT_DIR/'climax-connections.service');inode=path.stat().st_ino
        self.assertTrue(i.publish_services('connection-0',self.system)['services_published'])
        self.assertEqual(path.stat().st_ino,inode);self.assertEqual(unrelated.read_bytes(),b'keep unrelated');self.assertEqual(native.read_bytes(),b'keep native')

    def test_partial_policy_staging_writer_recovers_without_final_policy(self):
        _,unrelated,native=self.publication_subject();original=i.new_file;failed=False
        def write(path,raw,mode,system,uid=0,gid=0):
            nonlocal failed
            if b'climax.connection-launch-policy/1' in raw and path.parent.name.startswith('.climax-publish-') and not failed:
                failed=True
                with system.directory(path.parent) as parent:
                    fd=os.open(path.name,os.O_CREAT|os.O_EXCL|os.O_WRONLY|os.O_NOFOLLOW,0o600,dir_fd=parent)
                    os.fsync(fd);os.close(fd)
                raise OSError('policy writer boundary')
            return original(path,raw,mode,system,uid,gid)
        with patch.object(i,'new_file',side_effect=write):
            with self.assertRaisesRegex(OSError,'policy writer boundary'):i.publish_services('connection-0',self.system)
        self.assertFalse(self.system.path(Path(self.plan['layout']['launch_policy'])).exists())
        self.assertTrue(i.publish_services('connection-0',self.system)['services_published'])
        self.assertEqual(unrelated.read_bytes(),b'keep unrelated');self.assertEqual(native.read_bytes(),b'keep native')


class ServiceStateTests(unittest.TestCase):
    def test_absent_unit_acceptance_is_explicit_bounded_and_never_live_or_unknown(self):
        from types import SimpleNamespace
        fields={'LoadState':'not-found','ActiveState':'inactive','SubState':'dead','MainPID':'0','ControlPID':'0','ControlGroup':'','InvocationID':'','Delegate':''}
        def response(change=None,code=1):return SimpleNamespace(returncode=code,stdout=''.join(k+'='+v+'\n' for k,v in (fields|dict(change or {})).items()))
        with patch.object(i.subprocess,'run',return_value=response()):
            self.assertFalse(i.System().inactive('climax-host.service'))
            self.assertTrue(i.System().inactive('climax-host.service',allow_missing=True))
        for change,code in [({'MainPID':'123'},1),({'ActiveState':'active','SubState':'running'},1),({},2),({'LoadState':'error'},0)]:
            with self.subTest(change=change,code=code),patch.object(i.subprocess,'run',return_value=response(change,code)):
                self.assertFalse(i.System().inactive('climax-host.service',allow_missing=True))
        with patch.object(i.subprocess,'run',return_value=SimpleNamespace(returncode=1,stdout='')):
            self.assertFalse(i.System().inactive('climax-host.service',allow_missing=True))


class MaterialsDispatchTests(unittest.TestCase):
    def inputs(self):
        role={'name':'selected','uid':2001,'gid':2001}
        locator={'accounts':{'operator':role,'host':dict(role)},'native_group':{'name':'climax-api','gid':2010,'members':['selected']}}
        return Path('/opt/climax/releases')/('a'*64),{'runtime_python':{'path':'runtime/python/bin/python3.13','sha256':'b'*64}},locator

    def test_fixed_material_module_uses_installed_uid_api_effective_gid_and_no_shell(self):
        from types import SimpleNamespace
        release,manifest,locator=self.inputs()
        with patch.object(i.subprocess,'run',return_value=SimpleNamespace(returncode=0)) as run:
            result=i.System().materials(release,manifest,locator,['inspect','--checkpoint','/private/material.json'])
        argv=run.call_args.args[0];kwargs=run.call_args.kwargs
        self.assertEqual(argv,[str(release/'runtime/python/bin/python3.13'),'-I','-B','-m','arch_gpt.configuration_cli','materials','--checkpoint','/private/material.json','inspect'])
        self.assertEqual((kwargs['user'],kwargs['group'],kwargs['extra_groups']),(2001,2010,[]));self.assertNotIn('shell',kwargs)
        self.assertTrue(result['completed']);self.assertFalse(result['services_activated'])
        self.assertEqual(i.material_arguments(['workload-plan','--enrollment','/private/enrollment']),['workload-plan','--installed','--enrollment','/private/enrollment'])

    def test_foreign_installation_or_arbitrary_command_cannot_dispatch(self):
        release,manifest,locator=self.inputs()
        for arguments in [['/bin/sh'],['-c','code'],['arch_gpt.foreign'],['inspect'],['inspect','--checkpoint','relative'],['workload-plan','--installed']]:
            with self.subTest(arguments=arguments),patch.object(i,'installed_inputs') as installed,patch.object(i.subprocess,'run') as run:
                with self.assertRaises(ValueError):i.materials(arguments)
                installed.assert_not_called();run.assert_not_called()
        locator['accounts']['host']['uid']=2002
        with patch.object(i.subprocess,'run') as run:
            with self.assertRaisesRegex(ValueError,'installation_material_identity'):i.System().materials(release,manifest,locator,['inspect','--checkpoint','/private/material.json'])
            run.assert_not_called()
        with patch.object(i,'installed_inputs',side_effect=ValueError('installation_binding')),patch.object(i.subprocess,'run') as run:
            with self.assertRaisesRegex(ValueError,'installation_binding'):i.materials(['inspect','--checkpoint','/private/material.json'])
            run.assert_not_called()


if __name__=='__main__':unittest.main()
