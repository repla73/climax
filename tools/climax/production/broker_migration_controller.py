"""M0–M6 within the existing stopped-cohort installer transaction.

The reviewed plan supplies measured envelopes, never an allocation receipt.
Native owners authenticate history and original completion obligations. Root
retains the original leases, seals their reports and publishes only forward.
This module does not start services or dispose of the old store or archive.
"""
from contextlib import ExitStack, contextmanager
import copy
import fcntl
import hashlib
import json
import os
from pathlib import Path
import stat
import subprocess

from broker_migration_activation import (RootRecord, ROOT_GUARD, INSTALLER_LOCK,
    LEASE_ENV, absolute, canonical, identity, need, directory_stamp)
import broker_migration_publication as publication

PLAN='climax.broker-storage-migration-plan/1'
PHASES=('M0','M1','M2','M3','M4','M5','M6')
RUNTIME=Path('/etc/climax/completion-runtime.json')
ROOT_METADATA_LIMIT=32*1024*1024
RECORD_LIMIT=1024*1024


def sha(value):return hashlib.sha256(canonical(value)).hexdigest()
def short(reference):return {key:reference[key] for key in ('path','sha256')}
def pin(path):return publication._directory_pin(path.lstat())


def migration_allocation_owner(name, data_identity, uid, gid):
    """Charge directory-only inspection to its pinned directory quota owner."""
    need(name in ('candidate','archive','inspection') and data_identity['uid']==uid,
         'migration_capacity_data_owner')
    need(name=='inspection' or data_identity['gid']==gid,'migration_capacity_data_owner')
    return {key:data_identity[key] for key in ('uid','gid')}


def selected_runtime(runtime,bridge):
    """Bind broker replay to the selected inode and bounded migration marker."""
    result=copy.deepcopy(runtime)
    scratch=result['stores']['broker'].get('scratch')
    if scratch is not None:
        source=bridge['source'];target=bridge['target']
        old_pin={key:source['root'][key] for key in ('dev','ino','uid','gid','mode')}
        need(scratch['source']=={'path':source['path'],'identity':old_pin},
             'migration_snapshot_original_source')
        need(target['path']==source['path'] and target['format']=='climax.broker-store/2',
             'migration_snapshot_selected_source')
        scratch['source']={'path':target['path'],'identity':copy.deepcopy(target['root'])}
        # Native Selection::open caps the canonical marker at 16 KiB. It is
        # hashed, not copied; retain the admitted total and DB/WAL copy peaks.
        need('MIGRATION' not in scratch['source_files']
             and 'MIGRATION.pending' not in scratch['source_files'],
             'migration_snapshot_original_files')
        scratch['source_files']['MIGRATION']=16384
    return result


def original_usage(value,book,transaction):
    need(type(value) is dict and set(value)=={'schema','transaction_id','original_book','usage'}
         and value['schema']=='climax.broker-migration-usage/1'
         and value['transaction_id']==transaction and value['original_book']==book,
         'migration_original_usage_changed')
    need(type(value['usage']) is dict and 'broker' in value['usage'],'migration_original_usage_missing')
    return copy.deepcopy(value['usage'])


def selection_phase(intent, bridge, floor, marker, pending=False):
    """Pure restart decision. Any possible /2 selection forbids M4/rollback."""
    old=intent['source']['floor']
    if bridge is None:
        need(floor==old and marker is None and not pending,'migration_unbridged_selection')
        return 'preselection'
    selected=dict(bridge['target']['floor'],schema='climax.broker-floor/2',
                  format='climax.broker-store/2',migration=bridge['reference'])
    expected_marker={'schema':'climax.broker-migration-selection/1','bridge':bridge['reference']}
    need(marker is None or marker==expected_marker,'migration_selection_conflict')
    need(floor in (old,selected),'migration_selected_floor_changed')
    return 'forward' if pending or marker is not None or floor==selected else 'preselection'


def directories(value,native):
    """The closed directory set also feeds installer checkpoint admission."""
    archive=absolute(value['archive_parent'])
    return [str(archive),str(native/('.broker-migration-'+value['transaction_id'])),
            str(archive/'archive'),str(archive/'archive/original'),
            *[s['directory'] for s in value['stores']],
            str(publication.mediation_helper_path(value['transaction_id']).parent.parent),
            str(publication.mediation_helper_path(value['transaction_id']).parent)]


def validate_plan(value):
    need(type(value) is dict and set(value)=={'schema','transaction_id','expected','eligibility',
        'qualification','migration_profile','stores','archive_parent','installer_capacity','runtime'},
        'migration_plan_shape')
    need(value['schema']==PLAN,'migration_plan_shape')
    import re
    need(type(value['transaction_id']) is str and re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9_-]{0,63}',value['transaction_id']),
         'migration_transaction')
    expected=value['expected']
    need(type(expected) is dict and set(expected)=={'binding_sha256','activation_sha256','source_floor_sha256','book'},
         'migration_plan_expected')
    need(set(expected['book'])=={'path','sha256'},'migration_plan_expected');absolute(expected['book']['path'])
    for digest in [expected[k] for k in ('binding_sha256','activation_sha256','source_floor_sha256')]+[expected['book']['sha256']]:
        need(type(digest) is str and re.fullmatch('[0-9a-f]{64}',digest),'migration_plan_digest')
    need(set(value['qualification'])=={'source_sha256','release_sha256','measurement_sha256'}
         and all(type(d) is str and re.fullmatch('[0-9a-f]{64}',d) for d in value['qualification'].values()),
         'migration_measured_qualification')
    need(value['eligibility'].get('schema')=='climax.broker-migration-qualification/1'
         and value['eligibility'].get('measurement_sha256')==value['qualification']['measurement_sha256'],
         'migration_measured_qualification')
    need(type(value['stores']) is list and len(value['stores'])==3
         and {s.get('name') for s in value['stores']}=={'candidate','archive','inspection'},'migration_plan_stores')
    for store in value['stores']:
        need(set(store)=={'name','directory','mount','limits','protected'},'migration_plan_stores')
        absolute(store['directory'])
    absolute(value['archive_parent'])
    profile=value['migration_profile']
    need(type(profile) is dict and profile.get('route')=='migration' and len(profile.get('parts',[]))==4
         and {p.get('store') for p in profile.get('parts',[])}=={'broker','candidate','archive','inspection'},
         'migration_plan_profile')
    from installer_capacity import validate_plan as capacity_plan
    capacity_plan(value['installer_capacity'])
    need(value['installer_capacity']['transaction']==value['transaction_id'], 'migration_capacity_original')
    # The preparatory installer allocation is separate from native candidate,
    # archive and inspection reservations. Every real mount must be covered.
    for filesystem in value['installer_capacity']['filesystems']:
        steps=filesystem['steps']
        need({s['name'] for s in steps}=={'migration-root','migration-finish'} and len(steps)==2,
             'migration_installer_capacity')
        need(all(s['bytes']>=ROOT_METADATA_LIMIT and s['inodes']>=128 for s in steps),
             'migration_installer_capacity')
    need(len(canonical(value))<=262144,'migration_plan_bounds')
    return value


def load_plan(path,digest,stack):
    record=RootRecord(absolute(str(path)),PLAN,stack)
    need(record.digest==digest,'migration_plan_changed');validate_plan(record.value)
    return record


class Controller:
    def __init__(self,system,state,saved,journal,plan,installer_fd):
        self.system,self.state,self.saved,self.journal=system,state,saved,journal
        self.plan=plan;self.value=validate_plan(plan.value);self.fd=installer_fd
        self.tx=self.value['transaction_id'];self.root=absolute(saved['locator']['layout']['host_root'])
        self.native=self.root/'state';self.intent_path=Path('/etc/climax')/('broker-migration-'+self.tx+'.json')
        self.token='migration-'+sha(self.tx)[:32];self.stack=ExitStack();self.leases={LEASE_ENV[0]:installer_fd}
        self.checks=[];self.lease_checks={};self.request=None;self.intent=None;self.bridge=None;self.runtime=None
        from installer_state_adapter import SelectedState
        need(type(state) is SelectedState,'migration_selected_installer_required')
        need(saved['transaction']==self.tx and saved['request']['fallback'] is None
             and saved['request']['current']==self.value['qualification']['release_sha256']
             and sha(saved['old'])==self.value['expected']['binding_sha256']
             and saved['status']['activation_digest']==self.value['expected']['activation_sha256'],
             'migration_original_cohort')
        old=saved.get('broker_migration')
        if old is None:
            self.progress={'plan':plan.reference,'phase':'M0','inventory':None,'runtime_before':None,
                           'runtime_after':None,'completion':None}
        else:
            need(old['plan']==plan.reference,'migration_plan_changed')
            self.progress=old

    def bind_progress(self):
        # Staging verifies the selected cohort against its durable checkpoint.
        # Publish migration fields only after the staging reserve is settled.
        self.check()
        self.saved['broker_migration']=self.progress
        self.saved['migration_directories']=directories(self.value,self.native)
        self.saved['migration_helper']=str(publication.mediation_helper_path(self.tx))

    def save(self,phase):
        need(phase in PHASES and PHASES.index(phase)>=PHASES.index(self.progress['phase']),
             'migration_phase_regressed')
        self.progress['phase']=phase
        self.state.capacity_step='migration-'+phase
        import install as i
        i.checkpoint(self.journal,self.state,self.system)

    def record(self,suffix,value):
        import install as i
        path=self.intent_path.with_suffix(suffix)
        raw=canonical(value)
        need(0<len(raw)<=RECORD_LIMIT,'migration_record_bounds')
        self.check();i.atomic_new_file(path,raw,0o444,self.system,token=self.token)
        record=RootRecord(path,value['schema'],self.stack)
        need(record.value==value,'migration_record_changed');self.check();return record

    def check(self):
        self.plan.check();self.system.installer_lease_check()
        if hasattr(self,'stopped'):self.stopped()
        if hasattr(self,'code'):
            need(self.code.check(self.release,self.request['current'])==self.manifest,'migration_reader_image')
        for check in self.checks:check()

    def lease(self,name,locations,uid,gid,expected=None):
        matches=[]
        for path in locations:
            try:m=path.lstat()
            except FileNotFoundError:continue
            if expected is None or all(identity(m)[k]==v for k,v in expected.items()):matches.append(path)
        need(len(matches)==1,'migration_original_lease_missing')
        path=matches[0]
        parent=self.stack.enter_context(self.system.directory(path.parent));parent_pin=directory_stamp(path.parent)
        fd=os.open(path.name,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK|os.O_CLOEXEC,dir_fd=parent)
        self.stack.callback(os.close,fd);before=identity(os.fstat(fd))
        need(before['uid']==uid and before['gid']==gid and before['mode']==stat.S_IFREG|0o600
             and before['links']==1 and before['bytes']==0,'migration_lease_custody')
        fcntl.flock(fd,fcntl.LOCK_EX|fcntl.LOCK_NB)
        def check():
            need(identity(os.fstat(fd))==before,'migration_lease_changed')
            selected=[]
            for p in locations:
                try:current=identity(p.lstat())
                except FileNotFoundError:continue
                if current==before:selected.append(p)
            need(len(selected)==1,'migration_lease_changed')
            # Parent may be renamed as a whole in M4; the held directory inode
            # and exact named writer remain the original description.
            need(publication._directory_pin(os.fstat(parent))==dict(zip(('dev','ino','uid','gid','mode'),parent_pin)),
                 'migration_lease_parent_changed')
        self.leases[name]=fd;self.lease_checks[name]=check;self.checks.append(check);check();return before

    def inventory(self):
        """Hash the stopped original and independent floor before M1 fencing."""
        path=self.native/'broker';info=path.lstat();uid=self.saved['locator']['accounts']['host']['uid']
        need(stat.S_ISDIR(info.st_mode) and path.resolve(strict=True)==path and info.st_uid==uid
             and stat.S_IMODE(info.st_mode)==0o700,'migration_source_custody')
        names=set(os.listdir(path));allowed={'FORMAT','writer.lock','broker.sqlite3','broker.sqlite3-wal',
            'broker.sqlite3-shm','broker.sqlite3-journal','offline-lease.json','offline-lease.pending'}
        need({'FORMAT','writer.lock','broker.sqlite3'}<=names<=allowed,'migration_source_files')
        total=0;files={}
        for name in sorted(names):
            with self.system.directory(path) as parent:
                fd=os.open(name,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK|os.O_CLOEXEC,dir_fd=parent)
                try:
                    m=os.fstat(fd);total+=m.st_size
                    need(stat.S_ISREG(m.st_mode) and m.st_nlink==1 and m.st_uid==uid and not m.st_mode&0o022
                         and total<=self.value['eligibility']['max_source_bytes'],'migration_source_bounds')
                    files[name]={'identity':identity(m),'sha256':publication._digest_fd(fd,m.st_size)}
                finally:os.close(fd)
        import install as i
        raw=i.file_bytes(self.native/'broker-floor.json',self.system,uid=uid,mode=0o600,limit=16384)
        floor=json.loads(raw)
        need(canonical(floor)==raw and hashlib.sha256(raw).hexdigest()==self.value['expected']['source_floor_sha256']
             and (path/'FORMAT').read_bytes()==b'climax.broker-store/1\n','migration_original_floor_changed')
        self.check()
        return {'path':str(path),'root':identity(info),'files':files,'floor':floor,
                'floor_file':{'identity':identity((self.native/'broker-floor.json').lstat()),'sha256':hashlib.sha256(raw).hexdigest()}}

    def native_capacity(self,action,book=None,proof=None,runtime=None,provision=None):
        """Real-root finite bookkeeping in the source-qualified existing helper."""
        request={'schema':'climax.completion-installer/1','transaction_id':self.tx,
            'lease':{'path':str(INSTALLER_LOCK),'identity':identity(os.fstat(self.fd))},
            'book':book,'runtime':runtime,'proof':proof,'provision':provision}
        record=self.record('.capacity-'+action+'-'+sha(request)[:16]+'.json',request)
        self.check()
        result=subprocess.run([str(self.release/'bin/climax-workload-launcher'),'--completion-installer'],
            input=canonical({'record':short(record.reference),'action':action}),
            stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,timeout=180,
            user=0,group=0,extra_groups=[],pass_fds=(self.fd,),
            env={'PATH':'/usr/bin:/bin','LANG':'C','LC_ALL':'C',LEASE_ENV[0]:str(self.fd)})
        self.check();need(result.returncode==0 and len(result.stdout)<=1048576,'migration_capacity_incomplete')
        value=json.loads(result.stdout);need(canonical(value)==result.stdout,'migration_capacity_response');return value

    def prepare_mediation_helper(self):
        """Journal an exact candidate helper without replacing the active helper.

        Retained with the original migration for guarded recovery/inspection;
        M6 alone is not authority to destroy a recovery dependency.
        """
        import install as i
        from installer_capacity import consume_capacity
        self.check()
        path=publication.mediation_helper_path(self.tx)
        raw=i.file_bytes(self.release/'bin/climax-workload-launcher',self.system,mode=0o555)
        rows=[r['sha256'] for r in self.manifest['files'] if r['path']=='bin/climax-workload-launcher']
        need(rows==[hashlib.sha256(raw).hexdigest()],'migration_mediation_images')
        # Keep the full metadata allowance; fund both final and staging bytes.
        with self.system.directory(path.parent.parent.parent) as fd:
            device=os.fstat(fd).st_dev
        funds=[f for f in self.value['installer_capacity']['filesystems'] if f['device']==device]
        need(len(funds)==1,'migration_unfunded_mount')
        steps=[x for x in funds[0]['steps'] if x['name']=='migration-root']
        need(len(steps)==1 and steps[0]['bytes']>=ROOT_METADATA_LIMIT+2*((len(raw)+4095)//4096)*4096+16384,
             'migration_helper_capacity')
        consume_capacity(self.value['installer_capacity'],funds[0]['key'],'migration-root',self.check,owner_uid=0)
        for directory in (path.parent.parent,path.parent):
            row=i.resource_at_path(self.state,str(directory))
            if directory==path.parent.parent and row is None and directory.exists():
                with self.system.directory(directory) as fd:
                    m=os.fstat(fd);self.system.assert_owner(m,0,0)
                    need(stat.S_IMODE(m.st_mode)==0o755,'migration_helper_custody')
            else:
                i.resource_directory(self.state,self.journal,self.system,directory,0,0,0o755,
                    capacity_phase='migration-directory-'+hashlib.sha256(str(directory).encode()).hexdigest())
        row=i.resource_at_path(self.state,str(path))
        pending={'operation':'write_file','path':str(path),'sha256':hashlib.sha256(raw).hexdigest()}
        if row is None:
            if self.state['pending'] is None:
                need(not path.exists() and not path.is_symlink(),'migration_helper_unowned')
                self.state['pending']=pending
                self.state.capacity_step='migration-helper-pending';i.checkpoint(self.journal,self.state,self.system)
            need(self.state['pending']==pending,'installation_pending_mismatch')
        else:
            need(row['kind']=='file' and row['sha256']==pending['sha256'] and row['uid']==row['gid']==0
                 and row['mode']==0o4755,'migration_helper_changed')
            need(path.exists(),'installation_resource_missing')
        self.check()
        i.atomic_new_file(path,raw,0o4755,self.system,token=self.token)
        observed=i.sync_verified_file(path,raw,0o4755,self.system)
        if row is None:
            self.state['resources'].append(dict(kind='file',path=str(path),sha256=pending['sha256'],
                uid=0,gid=0,mode=0o4755,device=observed['device'],inode=observed['inode']))
            self.state['pending']=None
            self.state.capacity_step='migration-helper-complete';i.checkpoint(self.journal,self.state,self.system)
        else:
            need((row['device'],row['inode'])==(observed['device'],observed['inode']),'migration_helper_changed')
        self.check()

    def prepare(self):
        import install as i
        from installer_capacity import admit_capacity,consume_capacity
        plan=self.value['installer_capacity']
        # Original root capacity is durably allocated before guard, directory,
        # archive custody or selected-path changes. Counts are not df estimates.
        admit_capacity(plan,self.check,owner_uid=0)
        locations=[self.intent_path.parent,self.native,absolute(self.value['archive_parent']).parent]
        locations += [absolute(s['directory']).parent for s in self.value['stores']]
        devices={p.stat().st_dev for p in locations}
        need(devices<={s['device'] for s in plan['filesystems']},'migration_unfunded_mount')
        for filesystem in plan['filesystems']:
            consume_capacity(plan,filesystem['key'],'migration-root',self.check,owner_uid=0)
        prior=self.progress['inventory']
        inventory=self.inventory()
        need(prior is None or prior==inventory,'migration_source_changed')
        if prior is None:
            self.progress['inventory']=inventory
            self.progress['runtime_before']=i.file_bytes(RUNTIME,self.system,mode=0o444,limit=1048576).hex()
            self.save('M0')
        guard={'schema':'climax.broker-migration-guard/1','transaction_id':self.tx,'state':str(self.native),
               'intent':str(self.intent_path),'installer_lease':identity(os.fstat(self.fd))}
        i.atomic_new_file(ROOT_GUARD,canonical(guard),0o444,self.system,token=self.token)
        self.guard=RootRecord(ROOT_GUARD,guard['schema'],self.stack);self.checks.append(self.guard.check)
        fence={'schema':'climax.broker-migration-fence/1','transaction_id':self.tx,
               'intent':str(self.intent_path),'guard_sha256':self.guard.digest}
        uid=self.saved['locator']['accounts']['host']['uid'];gid=self.saved['locator']['native_group']['gid']
        i.atomic_new_file(self.root/'lifecycle/transition.json',canonical(fence),0o600,self.system,uid,gid,token=self.token)
        candidate=self.native/('.broker-migration-'+self.tx);archive_parent=absolute(self.value['archive_parent'])
        archive=archive_parent/'archive'
        directories=[(archive_parent,0,0),(candidate,uid,gid),(archive,uid,gid),(archive/'original',uid,gid)]
        directories += [(absolute(s['directory']),0,0) for s in self.value['stores']]
        for directory,owner,group in directories:
            resource=i.resource_at_path(self.state,str(directory))
            if directory==archive_parent and resource is not None:
                # It may already carry the exact ACL after an interrupted seal.
                continue
            i.resource_directory(self.state,self.journal,self.system,directory,owner,group,0o700,
                capacity_phase='migration-directory-'+hashlib.sha256(str(directory).encode()).hexdigest())
        parent_record=i.resource_at_path(self.state,str(archive_parent))
        need(parent_record is not None,'migration_archive_parent_intent')
        original_parent=dict(dev=parent_record['device'],ino=parent_record['inode'],uid=0,gid=0,mode=stat.S_IFDIR|0o700)
        publication.protect_archive_parent(self.system,archive_parent,uid,original_parent)
        for name in ('FORMAT','writer.lock','broker.sqlite3'):
            i.atomic_new_file(candidate/name,b'climax.broker-store/2\n' if name=='FORMAT' else b'',
                             0o600,self.system,uid,gid,token=self.token)
        for name in ('FORMAT','writer.lock','broker.sqlite3','broker.sqlite3-journal'):
            i.atomic_new_file(archive/name,b'climax.broker-history-archive/1\n' if name=='FORMAT' else b'',
                             0o600,self.system,uid,gid,token=self.token)
        for name in inventory['files']:
            i.atomic_new_file(archive/'original'/name,b'',0o600,self.system,uid,gid,token=self.token)
        self.lease(LEASE_ENV[4],[candidate/'writer.lock',self.native/'broker/writer.lock'],uid,gid,
                   identity((candidate/'writer.lock').lstat()))
        oldbook=RootRecord(absolute(self.value['expected']['book']['path']),'climax.completion-capacity/1',self.stack)
        need(short(oldbook.reference)==self.value['expected']['book'],'migration_capacity_changed')
        status=self.native_capacity('status',book=short(oldbook.reference))
        need(status['usage']['broker']['floor_sha256']==inventory['floor_file']['sha256'],'migration_capacity_floor_changed')
        # The preflight can reach disk before the installer's M1 checkpoint.
        # Preserve this original cache independently before publishing preflight;
        # recovery must never infer a new baseline from a possibly selected /2.
        self.record('.usage-before.json',{'schema':'climax.broker-migration-usage/1',
            'transaction_id':self.tx,'original_book':short(oldbook.reference),'usage':status['usage']})
        book=copy.deepcopy(oldbook.value)
        need(len(book['stores'])+3<=7 and not any(s['name'] in ('candidate','archive','inspection') for s in book['stores']),
             'migration_capacity_layout')
        broker=next(s for s in book['stores'] if s['name']=='broker')
        need(broker['data']==str(self.native/'broker') and broker['data_identity']==pin(self.native/'broker'),
             'migration_capacity_source')
        retained=self.native/('.broker-retained-'+self.tx)
        need(not retained.exists() and not retained.is_symlink(),'migration_retention_conflict')
        need(not broker.get('data_alternatives'),'migration_capacity_layout')
        broker['data_alternatives']=[{'path':str(retained),'identity':broker['data_identity']}]
        need('publication_gap' not in broker,'migration_capacity_layout')
        need({str(self.native/name) for name in ('broker-floor.json','broker-floor.pending')}
             <= {row['path'] for row in broker.get('auxiliary_files',[])},'migration_floor_capacity_required')
        paths={'candidate':candidate,'archive':archive,'inspection':self.native}
        mounts=self.native_capacity('allocators',provision={'paths':sorted({str(p) for p in paths.values()}|
            {s['directory'] for s in self.value['stores']})})
        for spec in self.value['stores']:
            name=spec['name'];data=paths[name];directory=absolute(spec['directory'])
            need(mounts[str(data)]==mounts[str(directory)]==spec['mount'],'migration_capacity_mount_changed')
            files=({'candidate':['FORMAT','writer.lock','broker.sqlite3','broker.sqlite3-wal','broker.sqlite3-shm',
                                  'broker.sqlite3-journal','MIGRATION','MIGRATION.pending'],
                    'archive':['FORMAT','writer.lock','broker.sqlite3','broker.sqlite3-journal']+
                               ['original/'+n for n in sorted(inventory['files'])],
                    'inspection':[]}[name])
            data_identity=pin(data)
            store=dict(spec,identity=pin(directory),data=str(data),data_identity=data_identity,files=files,
                       allocation_owner=migration_allocation_owner(name,data_identity,uid,gid))
            if name=='candidate':store['data_alternatives']=[{'path':str(self.native/'broker'),'identity':pin(candidate)}]
            if name=='inspection':store['directory_only']=True
            if name=='archive':store['data_alternatives']=[{'path':str(archive),'identity':dict(pin(archive),uid=0,gid=0,mode=stat.S_IFDIR|0o755)}]
            book['stores'].append(store)
        book['profiles'].append(self.value['migration_profile']);book['qualification']=self.value['qualification']
        prepare={'schema':'climax.completion-contract-transition/1','kind':'prepare_migration','transaction_id':self.tx,
                 'intent_path':str(self.intent_path),'contract_sha256':sha(book),'bridge':None}
        transition=self.record('.contract-prepare.json',prepare)
        book['predecessor']={'policy':oldbook.reference,'transition':transition.reference}
        prepared_book=self.record('.book-prepare.json',book)
        reader={'release_sha256':self.request['current'],
            'broker_image_sha256':next(r['sha256'] for r in self.manifest['files'] if r['path']=='bin/climax-broker-service'),
            'capabilities':['broker.checkpoint/1','broker.migrated-history/1']}
        owner=book['broker'];original={'host':book['host'],'broker':owner,'operation_id':self.tx,
            'request_digest':sha({'transaction_id':self.tx,'source':inventory,'reader':reader,'conversion':1}),
            'retry_digest':sha({'transaction_id':self.tx,'plan':self.plan.reference}),
            'route':'migration','generation':1,'native_owner':owner}
        prepared_files={n:pin(archive/n) for n in ('FORMAT','writer.lock','broker.sqlite3','broker.sqlite3-journal')}
        prepared_files.update({'original/'+n:pin(archive/'original'/n) for n in inventory['files']})
        preflight={'schema':'climax.broker-migration-preflight/1','transaction_id':self.tx,
            'hostname':self.saved['locator']['hostname'],'state':str(self.native),'owner':owner,'source':inventory,
            'archive':{'path':str(archive),'root':dict(pin(archive),uid=0,gid=0,mode=stat.S_IFDIR|0o755),
                'preparation_root':pin(archive),'original_root':dict(pin(archive/'original'),uid=0,gid=0,mode=stat.S_IFDIR|0o755),
                'original_preparation_root':pin(archive/'original'),'prepared_files':prepared_files,
                'manifest_path':str(self.intent_path.with_suffix('.archive.json'))},
            'candidate':{'path':str(candidate),'root':identity(candidate.lstat()),
                         'files':{n:identity((candidate/n).lstat()) for n in ('FORMAT','writer.lock','broker.sqlite3')}},
            'retained_source':str(retained),'reader':reader,
            'eligibility':self.value['eligibility'],'capacity':{'policy':prepared_book.reference,'original':original,
                'profile':self.value['migration_profile']['name']},'guard_sha256':self.guard.digest,
            'installer_lease':guard['installer_lease'],'lifecycle':{'writer':identity(os.fstat(self.leases[LEASE_ENV[2]])),
                'parents':[list(directory_stamp(p)) for p in (self.root,self.root/'lifecycle')],'fence_sha256':sha(fence)},'conversion':1}
        self.prepare_mediation_helper()
        record=self.record('.preflight.json',preflight)
        publication.seal_mediation(self.system,record,self.release,self.manifest,self.code,self.check,self.saved.get('runtime_host'))
        self.save('M1');return record

    def call(self,action,reference=None,*,record=None):
        leases=dict(self.leases)
        if action!='archive':leases.pop('CLIMAX_MIGRATION_ARCHIVE_FD',None)
        return publication.native_call(self.system,self.release,self.manifest,self.saved['locator'],
            record or self.intent,leases,self.check,self.code,action,short(reference) if reference else None)

    def release_sealed_archive_writer(self,archive):
        # Custody publication must finish before readers may acquire their own
        # shared archive description. Keep the FD open for ExitStack cleanup.
        archive.check();self.check()
        fd=self.leases.get('CLIMAX_MIGRATION_ARCHIVE_FD')
        if fd is not None:
            fcntl.flock(fd,fcntl.LOCK_UN)
            del self.leases['CLIMAX_MIGRATION_ARCHIVE_FD']

    def resume(self):
        uid=self.saved['locator']['accounts']['host']['uid'];gid=self.saved['locator']['native_group']['gid']
        preflight_path=self.intent_path.with_suffix('.preflight.json')
        try:preflight=RootRecord(preflight_path,'climax.broker-migration-preflight/1',self.stack)
        except FileNotFoundError:preflight=self.prepare()
        self.prepare_mediation_helper()
        v=preflight.value
        if LEASE_ENV[4] not in self.leases:
            self.lease(LEASE_ENV[4],[absolute(v['candidate']['path'])/'writer.lock',self.native/'broker/writer.lock'],
                       uid,gid,v['candidate']['files']['writer.lock'])
        if not hasattr(self,'guard'):
            self.guard=RootRecord(ROOT_GUARD,'climax.broker-migration-guard/1',self.stack);self.checks.append(self.guard.check)
        try:self.intent=RootRecord(self.intent_path,'climax.broker-migration-intent/1',self.stack)
        except FileNotFoundError:
            publication.seal_mediation(self.system,preflight,self.release,self.manifest,self.code,self.check,self.saved.get('runtime_host'))
            report=self.call('source',record=preflight)
            need(report['safe_to_convert'] is True and report['activation_quiescent'] is True,'migration_original_recovery_required')
            report=self.call('allocate',record=preflight)
            publication.seal_admission(self.system,preflight,report,self.check)
            self.intent=RootRecord(self.intent_path,'climax.broker-migration-intent/1',self.stack)
        v=self.intent.value;self.checks.append(self.intent.check)
        completion_path=self.intent_path.with_suffix('.completion.json')
        if completion_path.exists() or completion_path.is_symlink():
            # M6 may be durable while its final guard removal/ack is not. No
            # M4/M5 action or original-cache remapping is permitted here.
            completion=RootRecord(completion_path,'climax.broker-storage-migration-result/1',self.stack)
            need(completion.value['intent']==self.intent.reference and completion.value['plan']==self.plan.reference,
                 'migration_completion_changed')
            self.bridge=RootRecord(completion.value['bridge']['path'],'climax.broker-store-migration-bridge/1',self.stack)
            self.selected_book=RootRecord(completion.value['book']['path'],'climax.completion-capacity/1',self.stack)
            need(self.bridge.reference==completion.value['bridge'] and self.selected_book.reference==completion.value['book']
                 and self.progress['runtime_after'] is not None,'migration_completion_changed')
            self.runtime=json.loads(bytes.fromhex(self.progress['runtime_after']))
            self.checks.extend([completion.check,self.bridge.check,self.selected_book.check])
            self.call('inspect',self.bridge.reference)
            return
        try:archive=RootRecord(absolute(v['archive']['manifest_path']),publication.ARCHIVE_SCHEMA,self.stack)
        except FileNotFoundError:
            draft=publication.archive_prepared(self.intent)
            if draft is None:
                self.lease('CLIMAX_MIGRATION_ARCHIVE_FD',[absolute(v['archive']['path'])/'writer.lock'],uid,gid,
                           v['archive']['prepared_files']['writer.lock'])
                draft=self.call('archive')
            # Retain the original open-description lock while seal_archive
            # validates and changes the exact archive files' custody. Its
            # closed prepared/sealed transition replaces the pre-seal check.
            archive_check=self.lease_checks.pop('CLIMAX_MIGRATION_ARCHIVE_FD',None)
            if archive_check is not None:
                archive_check();self.checks.remove(archive_check)
            publication.seal_archive(self.system,self.intent,draft,self.check)
            archive=RootRecord(absolute(v['archive']['manifest_path']),publication.ARCHIVE_SCHEMA,self.stack)
        self.release_sealed_archive_writer(archive)
        if PHASES.index(self.progress['phase'])<2:self.save('M2')
        try:self.bridge=RootRecord(self.intent_path.with_suffix('.bridge.json'),'climax.broker-store-migration-bridge/1',self.stack)
        except FileNotFoundError:
            report=self.call('import',archive.reference)
            publication.seal_bridge(self.system,self.intent,report,self.check)
            self.bridge=RootRecord(self.intent_path.with_suffix('.bridge.json'),'climax.broker-store-migration-bridge/1',self.stack)
        self.checks.append(self.bridge.check)
        if PHASES.index(self.progress['phase'])<3:self.save('M3')
        import install as i
        floor=json.loads(i.file_bytes(self.native/'broker-floor.json',self.system,uid=uid,mode=0o600,limit=16384))
        marker_path=self.native/'broker/MIGRATION'
        marker=json.loads(i.file_bytes(marker_path,self.system,uid=uid,mode=0o600,limit=16384)) if marker_path.exists() or marker_path.is_symlink() else None
        activation_path=self.intent_path.with_suffix('.activation.json')
        if not activation_path.exists() and not activation_path.is_symlink():
            pending=any(p.exists() or p.is_symlink() for p in
                (self.native/'broker/MIGRATION.pending',self.native/'broker-floor.pending'))
            phase=selection_phase(v,dict(self.bridge.value,reference=self.bridge.reference),floor,marker,pending)
            if phase=='preselection':
                self.call('verify',archive.reference);self.call('paths',self.bridge.reference)
                if PHASES.index(self.progress['phase'])<4:self.save('M4')
            self.call('select',self.bridge.reference)
            if PHASES.index(self.progress['phase'])<5:self.save('M5')
        # Once the sealed activation handoff exists the lifecycle fence may
        # already be the genuine activation journal or completion receipt.
        # Only its native inspection/activation recovery may interpret it.
        report=self.call('inspect',self.bridge.reference)
        need(report['proof']['quiescent'] is True and report['outcome']=='compatible','migration_original_recovery_required')
        self.select_capacity(report)
        if activation_path.exists() or activation_path.is_symlink():
            original=RootRecord(activation_path,'climax.broker-migration-activation/1',self.stack)
            need(original.value['intent']==self.intent.reference and original.value['bridge']==self.bridge.reference
                 and original.value['request']==self.request,'migration_activation_original_request')
        else:
            self.record('.activation.json',{'schema':'climax.broker-migration-activation/1',
                'intent':self.intent.reference,'bridge':self.bridge.reference,
                'original_fence':{'identity':identity((self.root/'lifecycle/transition.json').lstat()),
                    'sha256':v['lifecycle']['fence_sha256']},'request':self.request})

    def select_capacity(self,report):
        v=self.intent.value;prepared=RootRecord(absolute(v['capacity']['policy']['path']),'climax.completion-capacity/1',self.stack)
        need(prepared.reference==v['capacity']['policy'],'migration_capacity_changed')
        book=copy.deepcopy(prepared.value);book.pop('predecessor');book.pop('legacy',None)
        broker=next(s for s in book['stores'] if s['name']=='broker');target=self.bridge.value['target']
        broker['data_identity']=target['root'];broker.pop('data_alternatives',None);broker.pop('publication_gap',None)
        broker['files']=list(dict.fromkeys([*broker['files'],'MIGRATION','MIGRATION.pending']))
        broker['database']={'file':'broker.sqlite3','identity':target['files']['broker.sqlite3'],'page_size':4096,
            'max_bytes':64*1024*1024,'write_bytes':0,'allocation_model':'broker-migrated-preallocated/1'}
        transition=self.record('.contract-select.json',{'schema':'climax.completion-contract-transition/1',
            'kind':'select_migration','transaction_id':self.tx,'intent_path':str(self.intent_path),
            'contract_sha256':sha(book),'bridge':self.bridge.reference})
        book['predecessor']={'policy':prepared.reference,'transition':transition.reference}
        selected=self.record('.book-select.json',book);self.selected_book=selected
        before=RootRecord(self.intent_path.with_suffix('.usage-before.json'),
                          'climax.broker-migration-usage/1',self.stack)
        usage=original_usage(before.value,self.value['expected']['book'],self.tx)
        before.check();self.checks.append(before.check)
        usage['broker']['floor_sha256']=sha(report['floor'])
        need(report['floor']['migration']==self.bridge.reference,'migration_capacity_floor_changed')
        proof=self.record('.usage-proof.json',{'schema':'climax.completion-native-proof/1','transaction_id':self.tx,
            'book':short(selected.reference),'producer':{'release_sha256':self.request['current'],
                'image_sha256':self.intent.value['reader']['broker_image_sha256']},
            'value':{'transaction_id':self.tx,'bridge':self.bridge.reference,'usage':usage}})
        self.native_capacity('migration_usage',book=short(selected.reference),proof=short(proof.reference))
        self.bridge.check()
        self.runtime=selected_runtime(self.value['runtime'],self.bridge.value)
        self.runtime['book']=short(selected.reference)
        from completion_storage import runtime_dependencies
        expected_runtime=runtime_dependencies({'runtime_host':self.saved.get('runtime_host')},self.manifest,self.request['current'])
        need(self.runtime['host']==book['host'] and self.runtime['broker']==book['broker']
             and self.runtime['release']=={'manifest_path':str(self.release/'manifest.json'),'sha256':self.request['current']}
             and self.runtime['host_runtime']==expected_runtime, 'migration_runtime_binding')
        assets={r['path']:r['sha256'] for r in self.manifest['files']}
        need(self.runtime['launcher_sha256']==assets['bin/climax-workload-launcher']
            and all(s['peer']['image_sha256']==assets[s['peer']['asset']] for s in self.runtime['stores'].values()),
             'migration_runtime_image')
        runtime=self.record('.runtime-template.json',self.runtime)
        self.native_capacity('verify_runtime',book=short(selected.reference),runtime=short(runtime.reference))

    @contextmanager
    def stopped_scope(self,release,manifest,request,stopped,code):
        self.release,self.manifest,self.request,self.stopped,self.code=release,manifest,request,stopped,code
        uid=self.saved['locator']['accounts']['host']['uid'];gid=self.saved['locator']['native_group']['gid']
        try:
            self.check()
            self.lease(LEASE_ENV[1],[self.root/'run/launcher.lock'],uid,gid)
            self.lease(LEASE_ENV[2],[self.root/'lifecycle/writer.lock'],uid,gid)
            previous=self.progress['inventory']
            self.lease(LEASE_ENV[3],[self.native/'broker/writer.lock',self.native/('.broker-retained-'+self.tx)/'writer.lock'],
                       uid,gid,previous['files']['writer.lock']['identity'] if previous else None)
            self.resume();yield self;self.check()
        finally:self.stack.close()

    def handoff(self):
        self.check();return {'intent':str(self.intent_path),'env':{k:str(self.leases[k]) for k in LEASE_ENV},
                            'fds':tuple(self.leases[k] for k in LEASE_ENV)}

    def exchange(self,base):
        def exchange(phase,activation_digest):
            # The native activation intent binds this digest before root starts
            # its ordinary publication. Runtime code remains fenced throughout.
            base(phase,activation_digest);self.check()
            import install as i
            expected=dict(self.runtime['activation'],sha256=activation_digest)
            need(expected['path']==str(self.root/'lifecycle/activation.json')
                 and expected['uid']==self.saved['locator']['accounts']['host']['uid'],'migration_runtime_binding')
            after=dict(self.runtime,activation=expected);raw=canonical(after)
            need(self.progress['runtime_before'] is not None,'migration_original_runtime_missing')
            if self.progress['runtime_after'] is None:
                self.progress['runtime_after']=raw.hex();self.save('M5')
            need(self.progress['runtime_after']==raw.hex(),'migration_runtime_changed')
            i.replace_managed_file(RUNTIME,bytes.fromhex(self.progress['runtime_before']),raw,self.system,
                token=self.token,check=self.check,mode=0o444,uid=0,gid=0)
            i.sync_verified_file(RUNTIME,raw,0o444,self.system)
            self.runtime=after
        return exchange

    def finish(self,result):
        """Remove the root guard LAST, after real M6 and root checkpoint proof."""
        import install as i
        from installer_capacity import consume_capacity
        self.check();need(self.saved['phase']=='complete' and result['release']==self.request['current']
            and result['activation_digest']==self.saved['activation_digest'],'migration_activation_incomplete')
        uid=self.saved['locator']['accounts']['host']['uid']
        active=json.loads(i.file_bytes(self.root/'lifecycle/activation.json',self.system,uid=uid,mode=0o600))
        installed=json.loads(i.file_bytes(self.root/'installation.json',self.system,uid=uid,mode=0o600))
        floor=json.loads(i.file_bytes(self.root/'lifecycle/floor.json',self.system,uid=uid,mode=0o600))
        need(sha(active)==result['activation_digest']==installed['activation_digest']
             and installed['release']==active['current']==self.request['current']
             and floor=={'schema':'climax.activation-floor/1','epoch':active['epoch'],'activation_digest':sha(active)}
             and i.file_bytes(RUNTIME,self.system,mode=0o444,limit=1048576)==bytes.fromhex(self.progress['runtime_after']),
             'migration_activation_incomplete')
        need(not (self.root/'lifecycle/transition.json').exists(),'migration_activation_incomplete')
        self.call('inspect',self.bridge.reference)
        receipt=json.loads(i.file_bytes(self.root/'lifecycle/transactions'/(self.tx+'.json'),self.system,uid=uid,mode=0o600))
        need(receipt=={'request':self.request,'result':result},'migration_original_receipt_required')
        value={'schema':'climax.broker-storage-migration-result/1',
            'transaction_id':self.tx,'plan':self.plan.reference,'intent':self.intent.reference,'bridge':self.bridge.reference,
            'book':self.selected_book.reference,'activation_sha256':sha(active),
            'installation_sha256':sha(installed),'result':result,
            'native_receipt_sha256':sha(receipt),
            'runtime_sha256':sha(self.runtime),'phase':'M6','old_history_retained':True}
        try:completion=RootRecord(self.intent_path.with_suffix('.completion.json'),value['schema'],self.stack)
        except FileNotFoundError:
            for filesystem in self.value['installer_capacity']['filesystems']:
                consume_capacity(self.value['installer_capacity'],filesystem['key'],'migration-finish',self.check,owner_uid=0)
            completion=self.record('.completion.json',value)
        need(completion.value==value,'migration_completion_changed')
        if self.progress['completion']!=completion.reference or self.progress['phase']!='M6':
            need(self.progress['completion'] in (None,completion.reference),'migration_completion_changed')
            self.progress['completion']=completion.reference;self.save('M6')
        self.check()
        self.native_capacity('retire_migration',book=short(self.selected_book.reference),proof=short(completion.reference))
        from installer_capacity import release_capacity
        def terminal():
            self.check();completion.check()
            need(self.progress['completion']==completion.reference and self.progress['phase']=='M6',
                 'migration_completion_changed')
            return {'transaction':self.tx,'binding_sha256':self.value['installer_capacity']['binding_sha256'],
                    'terminal_sha256':completion.digest,'reservation_retired':True}
        release_capacity(self.value['installer_capacity'],self.check,terminal,owner_uid=0)
        # Presence fences every native reader, including a partial guard. A
        # mismatched/dangling guard is never treated as our completed operation.
        with self.system.directory(ROOT_GUARD.parent) as parent:
            self.guard.check();os.unlink(ROOT_GUARD.name,dir_fd=parent);os.fsync(parent)
        self.checks.remove(self.guard.check)
        self.system.installer_lease_check()


def completed(system,plan):
    """Historical same-original receipt; never a live readiness assertion.

    After the guard is removed /2 may have advanced. Do not reopen the old
    conversion, restore its floor, require its initial DB bytes, or stop owners.
    """
    path=Path('/etc/climax')/('broker-migration-'+plan.value['transaction_id']+'.completion.json')
    with ExitStack() as stack:
        try:record=RootRecord(path,'climax.broker-storage-migration-result/1',stack)
        except FileNotFoundError:return None
        record.check();plan.check()
        need(record.value['plan']==plan.reference and record.value['phase']=='M6'
             and record.value['transaction_id']==plan.value['transaction_id'],'migration_completion_changed')
        # Visible absence after an interrupted unlink is not a durable receipt.
        # The original installer lease excludes another installer publication.
        with system.directory(ROOT_GUARD.parent) as parent:
            def guard_absent():
                try:os.stat(ROOT_GUARD.name,dir_fd=parent,follow_symlinks=False)
                except FileNotFoundError:return True
                return False
            if not guard_absent():return None
            os.fsync(parent)
            if not guard_absent():return None
        import install as i
        journal=system.path(i.CONFIG/'install-transaction.json')
        # Inspect first. A later cohort's pending transaction is not ours to
        # reconcile merely because an old client asks for its lost reply.
        with i.checkpoint_observation(journal,system) as observed:
            saved=observed.get('cohort_switch',{})
            current=saved.get('transaction')==plan.value['transaction_id']
            if current:
                need(saved.get('phase')=='complete'
                    and saved.get('broker_migration',{}).get('completion')==record.reference,
                    'migration_original_completion_required')
        if current:
            state=i.recover_checkpoint(journal,system);saved=state.get('cohort_switch',{})
            need(saved.get('transaction')==plan.value['transaction_id'] and saved.get('phase')=='complete'
                and saved.get('broker_migration',{}).get('completion')==record.reference,
                'migration_original_completion_required')
            from installer_state_adapter import finish_completion
            finish_completion(system,state,saved)
        record.check();plan.check()
        return {'migration':record.value,'receipt':record.reference,'historical':True,'readiness':'not_observed'}


def main(arguments=None):
    import argparse
    import install as i
    parser=argparse.ArgumentParser(prog='climax storage migration')
    parser.add_argument('action',choices=('status','apply','resume'))
    parser.add_argument('--plan-file',required=True,type=Path)
    parser.add_argument('--approve',required=True)
    parser.add_argument('--package',type=Path)
    parser.add_argument('--activation-request',type=Path)
    args=parser.parse_args(arguments)
    need(os.getuid()==os.geteuid()==0,'privileged_install_required')
    system=i.System()
    with ExitStack() as stack:
        plan=load_plan(args.plan_file,args.approve,stack)
        if args.action=='status':
            # No native dispatch, checkpoint recovery, allocation or lock
            # creation is needed to describe the root-owned saved phase.
            journal=system.path(i.CONFIG/'install-transaction.json')
            with i.checkpoint_observation(journal,system) as state:
                saved=state.get('cohort_switch',{});progress=saved.get('broker_migration')
                need(progress is None or progress['plan']==plan.reference,'migration_original_plan_required')
                plan.check()
                result={'transaction_id':plan.value['transaction_id'],'saved':progress,'readiness':'not_observed'}
        else:
            need(args.package is not None and args.activation_request is not None,'migration_activation_request_required')
            fd,check=stack.enter_context(system.broker_migration_lease(plan.value['transaction_id']))
            check();result=completed(system,plan)
            if result is None:
                result=i._switch_release(args.package,args.activation_request,system,
                    storage={'plan':plan,'fd':fd})
            check()
        print(canonical(result).decode());return 0
