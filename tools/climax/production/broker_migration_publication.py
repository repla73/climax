"""Root publication steps inside the original stopped-cohort migration.

The native producer owns SQLite validation. Root independently pins and hashes
every returned archive file before changing custody; a sealed draft lets the
same transaction resume a partially completed chown/chmod/fsync sequence.
No path, allocation, grant or terminal outcome is selected by this report.
"""
from contextlib import ExitStack
import hashlib
import os
from pathlib import Path
import stat

from broker_migration_activation import RootRecord, absolute, canonical, identity, need

ARCHIVE_SCHEMA='climax.broker-store-history-manifest/1'


def mediation_helper_path(transaction):
    import re
    need(type(transaction) is str and re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9_-]{0,63}',transaction),
         'migration_transaction')
    return Path('/usr/libexec/climax/migration')/transaction/'climax-workload-launcher'



def _directory_pin(info):
    return {key:value for key,value in identity(info).items() if key in ('dev','ino','uid','gid','mode')}


def _digest_fd(fd, size):
    before=os.fstat(fd);os.lseek(fd,0,os.SEEK_SET);digest=hashlib.sha256();remaining=size
    while remaining:
        raw=os.read(fd,min(1024*1024,remaining))
        need(bool(raw),'migration_archive_changed');digest.update(raw);remaining-=len(raw)
    need(os.read(fd,1)==b'' and identity(os.fstat(fd))==identity(before)
         and (os.fstat(fd).st_mtime_ns,os.fstat(fd).st_ctime_ns)==(before.st_mtime_ns,before.st_ctime_ns),
         'migration_archive_changed')
    return digest.hexdigest()


def _allowed_custody(info, prepared, sealed):
    observed=_directory_pin(info)
    # chown precedes chmod. A crash can leave either old custody, root custody
    # with the old mode, or the final sealed mode. No other combination is ours.
    return observed in (prepared,dict(prepared,uid=0,gid=0),sealed)


def _archive_shape(intent, report):
    v=intent.value;a=v['archive'];source=v['source']
    need(set(report)=={'schema','transaction_id','owner','source','history','root','files'}
         and report['schema']==ARCHIVE_SCHEMA and report['transaction_id']==v['transaction_id']
         and report['owner']==v['owner'] and report['source']==source
         and report['root']==dict(path=a['path'],dev=a['root']['dev'],ino=a['root']['ino']),
         'migration_archive_report')
    need(all(isinstance(n,str) and n not in ('','.','..') and '/' not in n and chr(0) not in n for n in source['files']),
         'migration_source_files')
    proof=report['history']
    need(set(proof)=={'schema','owner','old_independent_floor','history','logical_head','sqlite','retrieval'}
         and proof['schema']=='climax.broker-history-archive/1' and proof['owner']==v['owner']
         and proof['old_independent_floor']==source['floor']
         and proof['retrieval']=='climax.broker-history-query/1'
         and proof['history']['row_count']==source['floor']['revision']+1,
         'migration_archive_history')
    expected={'FORMAT','writer.lock','broker.sqlite3','broker.sqlite3-journal'}
    expected.update('original/'+name for name in source['files'])
    need(set(a['prepared_files'])==set(report['files'])==expected,'migration_archive_files')
    for name,row in report['files'].items():
        need(set(row)=={'identity','sha256'} and set(row['identity'])=={'dev','ino','uid','gid','mode','links','bytes'},
             'migration_archive_report')
        pin=a['prepared_files'][name];final=row['identity']
        need(final['dev']==pin['dev'] and final['ino']==pin['ino']
             and final['uid']==final['gid']==0 and final['mode']==stat.S_IFREG|0o444
             and final['links']==1 and type(final['bytes']) is int and final['bytes']>=0
             and isinstance(row['sha256'],str) and len(row['sha256'])==64
             and all(c in '0123456789abcdef' for c in row['sha256']),'migration_archive_report')
        if name.startswith('original/'):
            original=source['files'][name.removeprefix('original/')]
            need(row['sha256']==original['sha256'] and final['bytes']==original['identity']['bytes'],
                 'migration_original_bytes')
    need(report['files']['writer.lock']['identity']['bytes']==0,'migration_archive_report')




def _archive_acl(uid):
    """Linux access ACL: root and exactly the original native UID can traverse."""
    import struct
    need(type(uid) is int and 0<uid<0xffffffff,'migration_archive_native_uid')
    return struct.pack('<I',2)+b''.join(struct.pack('<HHI',tag,permissions,identifier) for tag,permissions,identifier in (
        (1,7,0xffffffff),(2,5,uid),(4,0,0xffffffff),(16,5,0xffffffff),(32,0,0xffffffff)))


def _acl(fd, name):
    import errno
    try:return os.getxattr(fd,name)
    except OSError as error:
        if error.errno==errno.ENODATA:return None
        raise


def protect_archive_parent(system, path, uid, original):
    """Provision one journal-owned root directory during M1, before copying data.

    An unsupported ACL filesystem refuses. It never falls back to a public
    archive or adds the API/operator group to the original host's private data.
    The caller has already journaled this exact newly created directory inode.
    """
    need(os.getuid()==os.geteuid()==0 and system.root_uid==0,'privileged_install_required')
    path=absolute(str(path));acl=_archive_acl(uid)
    need(set(original)=={'dev','ino','uid','gid','mode'} and original['uid']==original['gid']==0
         and original['mode']==stat.S_IFDIR|0o700,'migration_archive_parent_intent')
    final=dict(original,mode=stat.S_IFDIR|0o750)
    with system.directory(path.parent) as parent,system.directory(path) as fd:
        def check():
            observed=_directory_pin(os.fstat(fd))
            need(observed==_directory_pin(os.stat(path.name,dir_fd=parent,follow_symlinks=False))
                 and observed in (original,final) and _acl(fd,'system.posix_acl_default') is None,
                 'migration_archive_access_changed')
            raw=_acl(fd,'system.posix_acl_access')
            need((observed==original and raw is None) or (observed==final and raw==acl),
                 'migration_archive_access_changed')
        check()
        if _directory_pin(os.fstat(fd))==original:os.setxattr(fd,'system.posix_acl_access',acl)
        check();os.fsync(fd);os.fsync(parent);check()
        need(_directory_pin(os.fstat(fd))==final and _acl(fd,'system.posix_acl_access')==acl,
             'migration_archive_access_unavailable')
        return dict(path=str(path),identity=final,native_uid=uid,acl_sha256=hashlib.sha256(acl).hexdigest())


def _private_archive_parent(system, path, uid, stack):
    """Hold the original read-access boundary while archive files are sealed."""
    fd=stack.enter_context(system.directory(path));pin=_directory_pin(os.fstat(fd));acl=_archive_acl(uid)
    need(pin['uid']==pin['gid']==0 and pin['mode']==stat.S_IFDIR|0o750,'migration_archive_private_parent')
    def check():
        need(_directory_pin(os.fstat(fd))==_directory_pin(path.lstat())==pin
             and _acl(fd,'system.posix_acl_access')==acl and _acl(fd,'system.posix_acl_default') is None,
             'migration_archive_access_changed')
    check();return check


def _original_floor(system, intent, stack):
    """Pin the separately protected old floor across all root custody changes."""
    v=intent.value;path=absolute(v['state'])/'broker-floor.json'
    expected=v['source']['floor_file']
    need(set(expected)=={'identity','sha256'} and 0<expected['identity']['bytes']<=16384,
         'migration_independent_floor')
    parent=stack.enter_context(system.directory(path.parent))
    fd=os.open(path.name,os.O_RDONLY|os.O_NOFOLLOW|os.O_CLOEXEC|os.O_NONBLOCK,dir_fd=parent)
    stack.callback(os.close,fd);before=os.fstat(fd)
    need(stat.S_ISREG(before.st_mode) and before.st_nlink==1
         and stat.S_IMODE(before.st_mode)==0o600 and before.st_uid==v['source']['root']['uid']
         and identity(before)==expected['identity'],'migration_independent_floor_changed')
    raw=b''
    while len(raw)<=16384:
        chunk=os.read(fd,16385-len(raw))
        if not chunk:break
        raw+=chunk
    need(raw==canonical(v['source']['floor']) and hashlib.sha256(raw).hexdigest()==expected['sha256'],
         'migration_independent_floor_changed')
    pinned=(identity(before),before.st_mtime_ns,before.st_ctime_ns)
    parent_pin=_directory_pin(os.fstat(parent))
    def check():
        held=os.fstat(fd);named=os.stat(path.name,dir_fd=parent,follow_symlinks=False)
        need((identity(held),held.st_mtime_ns,held.st_ctime_ns)==pinned
             and (identity(named),named.st_mtime_ns,named.st_ctime_ns)==pinned
             and _directory_pin(path.parent.lstat())==_directory_pin(os.fstat(parent))==parent_pin,
             'migration_independent_floor_changed')
    check();return check


def seal_archive(system, intent, report, check):
    """Seal only the exact native-prepared archive, with interruption recovery.

    The caller retains all five original leases and verifies the stopped cohort
    and source-qualified native producer before passing its report. The fixed
    root draft is durably published before any custody change. On restart it is
    loaded instead of rerunning the now partially sealed native preparation.
    """
    import install as installer
    need(os.getuid()==os.geteuid()==0 and system.root_uid==0,'privileged_install_required')
    check();intent.check();_archive_shape(intent,report)
    v=intent.value;a=v['archive'];archive=absolute(a['path'])
    manifest=absolute(a['manifest_path'])
    draft=intent.path.with_suffix('.archive-prepared.json')
    token='migration-'+hashlib.sha256(canonical(v['transaction_id'])).hexdigest()[:32]
    # Published through the existing installer's no-replace primitive and its
    # root-private staging directory; no second journal or replace-on-error path.
    with ExitStack() as stack:
        check_access=_private_archive_parent(system,archive.parent,v['source']['root']['uid'],stack)
        check_floor=_original_floor(system,intent,stack)
        check_floor();check()
        installer.atomic_new_file(draft,canonical(report),0o444,system,token=token)
        saved=RootRecord(draft,ARCHIVE_SCHEMA,stack)
        need(saved.value==report,'migration_archive_report_changed')
        def guard():
            check();intent.check();saved.check();check_floor();check_access()
        guard()
        root_fd=stack.enter_context(system.directory(archive))
        original_fd=stack.enter_context(system.directory(archive/'original'))
        directories=[(archive,root_fd,a['preparation_root'],a['root']),
                     (archive/'original',original_fd,a['original_preparation_root'],a['original_root'])]
        def layout():
            guard()
            for path,fd,prepared,sealed in directories:
                held=os.fstat(fd);named=path.lstat()
                need(stat.S_ISDIR(held.st_mode) and _allowed_custody(held,prepared,sealed)
                     and _directory_pin(held)==_directory_pin(named),'migration_archive_custody_changed')
            need(set(os.listdir(root_fd))=={'FORMAT','writer.lock','broker.sqlite3','broker.sqlite3-journal','original'}
                 and set(os.listdir(original_fd))==set(v['source']['files']),'migration_archive_files')
        layout()
        held_files=[]
        # Hold and validate the ENTIRE set before mutating the first file.
        for name,row in sorted(report['files'].items()):
            parent=original_fd if name.startswith('original/') else root_fd
            leaf=name.split('/')[-1]
            fd=os.open(leaf,os.O_RDONLY|os.O_NOFOLLOW|os.O_CLOEXEC|os.O_NONBLOCK,dir_fd=parent)
            stack.callback(os.close,fd)
            before=os.fstat(fd);pin=a['prepared_files'][name];sealed={k:row['identity'][k] for k in pin}
            need(stat.S_ISREG(before.st_mode) and before.st_nlink==1
                 and before.st_size==row['identity']['bytes'] and _allowed_custody(before,pin,sealed)
                 and identity(before)==identity(os.stat(leaf,dir_fd=parent,follow_symlinks=False)),
                 'migration_archive_file_changed')
            need(_digest_fd(fd,before.st_size)==row['sha256'],'migration_archive_digest')
            held_files.append((name,parent,leaf,fd,row))
        layout()
        for name,parent,leaf,fd,row in held_files:
            layout()
            before=os.fstat(fd)
            need(identity(before)==identity(os.stat(leaf,dir_fd=parent,follow_symlinks=False))
                 and _digest_fd(fd,before.st_size)==row['sha256'],'migration_archive_file_changed')
            if (before.st_uid,before.st_gid)!=(0,0):os.fchown(fd,0,0)
            if stat.S_IMODE(os.fstat(fd).st_mode)!=0o444:os.fchmod(fd,0o444)
            os.fsync(fd);os.fsync(parent)
            need(identity(os.fstat(fd))==row['identity']
                 and identity(os.stat(leaf,dir_fd=parent,follow_symlinks=False))==row['identity'],
                 'migration_archive_file_changed')
        # Inner directory first; original prepared inode identities never change.
        for path,fd,prepared,sealed in reversed(directories):
            layout();before=os.fstat(fd)
            if (before.st_uid,before.st_gid)!=(0,0):os.fchown(fd,0,0)
            if stat.S_IMODE(os.fstat(fd).st_mode)!=0o755:os.fchmod(fd,0o755)
            os.fsync(fd)
            need(_directory_pin(os.fstat(fd))==sealed,'migration_archive_custody_changed')
        with system.directory(archive.parent) as parent:os.fsync(parent)
        layout()
        for name,parent,leaf,fd,row in held_files:
            need(identity(os.fstat(fd))==identity(os.stat(leaf,dir_fd=parent,follow_symlinks=False))==row['identity']
                 and _digest_fd(fd,row['identity']['bytes'])==row['sha256'],'migration_archive_file_changed')
        installer.atomic_new_file(manifest,canonical(report),0o444,system,token=token)
        sealed=RootRecord(manifest,ARCHIVE_SCHEMA,stack)
        need(sealed.value==report,'migration_archive_report_changed')
        layout();sealed.check()
        return sealed.reference


def archive_prepared(intent):
    """Read the original root-sealed draft after a custody interruption."""
    with ExitStack() as stack:
        intent.check()
        path=intent.path.with_suffix('.archive-prepared.json')
        try:record=RootRecord(path,ARCHIVE_SCHEMA,stack)
        except FileNotFoundError:return None
        _archive_shape(intent,record.value);record.check();intent.check()
        return record.value


def mediation_dependencies(release,manifest,receipt,release_sha256):
    if receipt is None:return manifest['host_dependencies']
    from runtime_host import validate
    from completion_storage import runtime_dependencies
    validate(release,manifest,receipt,features=receipt['features'])
    return runtime_dependencies({'runtime_host':receipt},manifest,release_sha256)


def seal_mediation(system, preflight, release, manifest, code, check, runtime_receipt=None):
    """Pin the existing helper's finite migration entrance to the staged release.

    The original stopped-cohort installer owns all publication authority.
    This record grants only bookkeeping access to the original root Book;
    it cannot admit a workload, remove a guard, or select a release.
    """
    import install as installer
    from broker_migration_activation import ROOT_GUARD
    need(os.getuid()==os.geteuid()==0 and system.root_uid==0,'privileged_install_required')
    v=preflight.value
    need(v['schema']=='climax.broker-migration-preflight/1','migration_preflight_required')
    release=absolute(str(release))
    with ExitStack() as stack:
        guard=RootRecord(ROOT_GUARD,'climax.broker-migration-guard/1',stack)
        target=absolute(guard.value['intent'])
        need(preflight.path==target.with_suffix('.preflight.json')
             and guard.value['transaction_id']==v['transaction_id']
             and guard.value['state']==v['state'] and guard.value['installer_lease']==v['installer_lease']
             and guard.digest==v['guard_sha256'],'migration_original_intent_required')
        launcher=None
        helper_identity=None
        def pinned():
            check();guard.check();preflight.check()
            if launcher is not None:
                current=launcher.lstat()
                need(identity(current)==helper_identity,'migration_mediation_helper_changed')
                need(hashlib.sha256(installer.file_bytes(launcher,system,mode=0o4755)).hexdigest()
                     ==assets['bin/climax-workload-launcher'][0],'migration_mediation_images')
            need(code.check(release,v['reader']['release_sha256'])==manifest,'migration_reader_image')
            mediation_dependencies(release,manifest,runtime_receipt,v['reader']['release_sha256'])
        pinned()
        assets={name:[r['sha256'] for r in manifest['files'] if r['path']==name]
                for name in ['bin/climax-broker-service','bin/climax-workload-launcher']}
        need(assets['bin/climax-broker-service']==[v['reader']['broker_image_sha256']]
             and len(assets['bin/climax-workload-launcher'])==1,'migration_mediation_images')
        launcher=mediation_helper_path(v['transaction_id'])
        info=launcher.lstat()
        need(stat.S_ISREG(info.st_mode) and info.st_uid==info.st_gid==0 and info.st_nlink==1
             and stat.S_IMODE(info.st_mode)==0o4755,'migration_mediation_helper')
        need(hashlib.sha256(installer.file_bytes(launcher,system,mode=0o4755)).hexdigest()
             ==assets['bin/climax-workload-launcher'][0],'migration_mediation_images')
        helper_identity=identity(info)
        pinned()
        value={'schema':'climax.broker-migration-mediation/1',
               'transaction_id':v['transaction_id'],'guard_sha256':guard.digest,
               'intent':str(target),'reader':v['reader'],
               'release_manifest':{'path':str(release/'manifest.json'),'sha256':v['reader']['release_sha256']},
               'launcher':{'path':str(launcher),'sha256':assets['bin/climax-workload-launcher'][0]},
               'host_runtime':manifest['host_dependencies']}
        if runtime_receipt is not None:
            value['host_runtime']=mediation_dependencies(release,manifest,runtime_receipt,v['reader']['release_sha256'])
            value['runtime_receipt']=runtime_receipt
        need(isinstance(value['host_runtime'],list) and 0<len(value['host_runtime'])<=128,
             'migration_mediation_dependencies')
        destination=target.with_suffix('.capacity.json')
        token='migration-'+hashlib.sha256(canonical(v['transaction_id'])).hexdigest()[:32]
        pinned();installer.atomic_new_file(destination,canonical(value),0o444,system,token=token)
        result=RootRecord(destination,value['schema'],stack)
        need(result.value==value,'migration_mediation_changed')
        pinned();result.check();return result.reference


def admission_part_matches(part, bound):
    """Match the native receipt's closed per-profile database-credit shape."""
    fields={'store','bytes','slots','inodes','extent_identity','inode_identities'}
    compared=['store','bytes','slots','inodes']
    if 'database_growth_bytes' in bound:
        fields.add('database_growth_bytes');compared.append('database_growth_bytes')
    return (type(part) is dict and set(part)==fields
            and all(part[key]==bound[key] for key in compared))


def admission_native_binding(store, limits, proof):
    """Mirror the native allocation's broker versus new-store usage bindings."""
    if store=='broker':
        floor=proof['old_independent_floor']
        return dict(used=dict(events=floor['revision'],attempts=floor['attempts'],exchanges=floor['claims']),
                    limits=limits,floor_sha256=hashlib.sha256(canonical(floor)).hexdigest(),
                    head_bytes=proof['logical_head']['encoded_bytes'])
    return dict(used=dict(events=0,attempts=0,exchanges=0),limits=limits,
                floor_sha256=hashlib.sha256(canonical(proof)).hexdigest())


def seal_admission(system, preflight, report, check):
    """Publish the final M1 intent from the actual original allocation receipt."""
    import copy
    import install as installer
    from broker_migration_activation import ROOT_GUARD
    need(os.getuid()==os.geteuid()==0 and system.root_uid==0,'privileged_install_required')
    v=preflight.value
    need(v['schema']=='climax.broker-migration-preflight/1','migration_preflight_required')
    with ExitStack() as stack:
        guard=RootRecord(ROOT_GUARD,'climax.broker-migration-guard/1',stack)
        target=absolute(guard.value['intent'])
        need(preflight.path==target.with_suffix('.preflight.json')
             and guard.value['transaction_id']==v['transaction_id']
             and guard.value['state']==v['state'] and guard.value['installer_lease']==v['installer_lease']
             and guard.digest==v['guard_sha256'],'migration_original_intent_required')
        capacity=v['capacity']
        policy=RootRecord(absolute(capacity['policy']['path']),'climax.completion-capacity/1',stack)
        need(policy.reference==capacity['policy'],'migration_capacity_policy_changed')
        check_floor=_original_floor(system,preflight,stack)
        def pinned():
            check();preflight.check();guard.check();policy.check();check_floor()
        pinned()
        need(set(report)=={'schema','transaction_id','source_history','policy','original','admission','admission_sha256'}
             and report['schema']=='climax.broker-migration-allocation/1'
             and report['transaction_id']==v['transaction_id'] and report['policy']==capacity['policy']
             and report['original']==capacity['original'],'migration_allocation_report')
        proof=report['source_history'];receipt=report['admission']
        need(proof['schema']=='climax.broker-history-archive/1' and proof['owner']==v['owner']
             and proof['old_independent_floor']==v['source']['floor']
             and proof['history']['row_count']==v['source']['floor']['revision']+1,
             'migration_archive_history')
        need(set(receipt)=={'schema','key','original','policy_sha256','profile','native_binding','parts'}
             and receipt['schema']=='climax.completion-admission/1'
             and receipt['original']==capacity['original'] and receipt['policy_sha256']==policy.digest
             and receipt['profile']==capacity['profile']
             and hashlib.sha256(canonical(receipt)).hexdigest()==report['admission_sha256'],
             'migration_allocation_receipt')
        original=capacity['original']
        need(receipt['key']==hashlib.sha256(canonical([original['host'],original['broker'],original['operation_id']])).hexdigest(),
             'migration_allocation_receipt')
        profiles=[p for p in policy.value['profiles'] if p['name']==capacity['profile']]
        need(len(profiles)==1 and profiles[0]['route']=='migration','migration_capacity_profile')
        parts=profiles[0]['parts']
        need(len(receipt['parts'])==len(parts)
             and set(receipt['native_binding'])=={p['store'] for p in parts},
             'migration_allocation_receipt')
        stores={s['name']:s for s in policy.value['stores']}
        for part,bound in zip(receipt['parts'],parts):
            need(admission_part_matches(part,bound)
                 and len(part['inode_identities'])==part['inodes']
                 and receipt['native_binding'][part['store']]==admission_native_binding(
                    part['store'],stores[part['store']]['limits'],proof),
                 'migration_allocation_receipt')
        final=copy.deepcopy(v);final['schema']='climax.broker-migration-intent/1'
        final['capacity'].pop('profile');final['capacity']['admission_sha256']=report['admission_sha256']
        token='migration-'+hashlib.sha256(canonical(v['transaction_id'])).hexdigest()[:32]
        pinned()
        installer.atomic_new_file(target.with_suffix('.allocation.json'),canonical(report),0o444,system,token=token)
        pinned()
        installer.atomic_new_file(target,canonical(final),0o444,system,token=token)
        sealed=RootRecord(target,'climax.broker-migration-intent/1',stack)
        need(sealed.value==final,'migration_original_intent_required')
        pinned();sealed.check()
        return sealed.reference

def seal_bridge(system, intent, report, check):
    """Bind the qualified native M3 equivalence proof to the exact prepared DB."""
    import install as installer
    need(os.getuid()==os.geteuid()==0 and system.root_uid==0,'privileged_install_required')
    v=intent.value
    need(v['schema']=='climax.broker-migration-intent/1'
         and set(report)=={'schema','transaction_id','owner','source','archive_manifest','old_floor','target','reader','conversion','phase'}
         and report['schema']=='climax.broker-store-migration-bridge/1'
         and all(report[key]==v[key] for key in ('transaction_id','owner','source','reader','conversion'))
         and report['old_floor']==v['source']['floor'] and report['phase']=='M3',
         'migration_bridge_report')
    target=report['target'];candidate=absolute(v['candidate']['path'])
    need(set(target)=={'path','root','files','format','sqlite','floor','logical_head'}
         and target['path']==v['source']['path'] and target['format']=='climax.broker-store/2'
         and set(target['floor'])=={'revision','sequence','claims','attempts','digest'}
         and all(target['floor'][key]==v['source']['floor'][key] for key in ('revision','sequence','claims','attempts'))
         and set(target['files'])=={'FORMAT','writer.lock','broker.sqlite3'}
         and set(target['sqlite'])=={'application_id','user_version','source_id','schema_sha256'}
         and target['sqlite']['application_id']==1129073972 and target['sqlite']['user_version']==3
         and target['root']=={k:v['candidate']['root'][k] for k in ('dev','ino','uid','gid','mode')},
         'migration_bridge_target')
    digest=target['floor']['digest']
    need(isinstance(digest,str) and len(digest)==64 and all(c in '0123456789abcdef' for c in digest),
         'migration_bridge_floor')
    with ExitStack() as stack:
        check_floor=_original_floor(system,intent,stack)
        archive=RootRecord(absolute(v['archive']['manifest_path']),ARCHIVE_SCHEMA,stack)
        need(report['archive_manifest']=={k:archive.reference[k] for k in ('path','sha256')}
             and archive.value['source']==v['source'] and archive.value['owner']==v['owner']
             and archive.value['transaction_id']==v['transaction_id']
             and target['logical_head']==archive.value['history']['logical_head']
             and target['sqlite']['source_id']==archive.value['history']['sqlite']['source_id'],
             'migration_bridge_history')
        check_access=_private_archive_parent(system,absolute(v['archive']['path']).parent,v['source']['root']['uid'],stack)
        directory=stack.enter_context(system.directory(candidate))
        need(_directory_pin(os.fstat(directory))==target['root'],'migration_bridge_target')
        files=[]
        for name in ('FORMAT','writer.lock','broker.sqlite3'):
            fd=os.open(name,os.O_RDONLY|os.O_NOFOLLOW|os.O_CLOEXEC|os.O_NONBLOCK,dir_fd=directory)
            stack.callback(os.close,fd)
            info=os.fstat(fd)
            need(stat.S_ISREG(info.st_mode) and info.st_nlink==1 and stat.S_IMODE(info.st_mode)==0o600
                 and _directory_pin(info)==target['files'][name]
                 and all(target['files'][name][k]==v['candidate']['files'][name][k] for k in ('dev','ino','uid','gid','mode')),
                 'migration_bridge_file_changed')
            if name=='FORMAT':need(os.read(fd,64)==b'climax.broker-store/2\n','migration_bridge_target')
            if name=='writer.lock':need(info.st_size==0,'migration_bridge_target')
            files.append((name,fd,(identity(info),info.st_mtime_ns,info.st_ctime_ns)))
        def pinned():
            check();intent.check();archive.check();check_floor();check_access()
            need(_directory_pin(os.fstat(directory))==_directory_pin(candidate.lstat())==target['root'],
                 'migration_bridge_target')
            for name,fd,pin in files:
                held=os.fstat(fd);named=os.stat(name,dir_fd=directory,follow_symlinks=False)
                need((identity(held),held.st_mtime_ns,held.st_ctime_ns)==pin
                     and (identity(named),named.st_mtime_ns,named.st_ctime_ns)==pin,
                     'migration_bridge_file_changed')
        pinned()
        for _,fd,_ in files:os.fsync(fd)
        os.fsync(directory)
        with system.directory(candidate.parent) as parent:os.fsync(parent)
        pinned()
        path=intent.path.with_suffix('.bridge.json')
        token='migration-'+hashlib.sha256(canonical(v['transaction_id'])).hexdigest()[:32]
        installer.atomic_new_file(path,canonical(report),0o444,system,token=token)
        sealed=RootRecord(path,'climax.broker-store-migration-bridge/1',stack)
        need(sealed.value==report,'migration_bridge_report_changed')
        pinned();sealed.check()
        return sealed.reference


# Fixed native actions within the existing stopped-cohort installer. Neither
# request data nor child reports select an executable, UID, argument or path.
_NATIVE_ACTIONS={
    'source':('--inspect-migration-source','climax.broker-migration-source-inspection/1',None),
    'allocate':('--reserve-migration-capacity','climax.broker-migration-allocation/1',None),
    'archive':('--prepare-migration-archive',ARCHIVE_SCHEMA,None),
    'import':('--import-migration-candidate','climax.broker-store-migration-bridge/1','archive_manifest'),
    'verify':('--verify-migration-candidate','climax.broker-store-migration-bridge/1','archive_manifest'),
    'paths':('--publish-migration-paths','climax.broker-migration-paths/1','bridge'),
    'select':('--select-migration-candidate','climax.broker-migration-selected/1','bridge'),
    'inspect':('--inspect-migration-selected','climax.store-inspection/1','bridge'),
}
_ARCHIVE_LEASE_ENV='CLIMAX_MIGRATION_ARCHIVE_FD'


def native_call(system, release, manifest, locator, intent, leases, stopped, code, action, reference=None):
    """One source-qualified native child under all original stopped-owner OFDs.

    The caller owns the existing installer gate, stopped-cohort check and live
    installed_code_scope through this entire call. Only the native UID receives
    the five already bound cohort descriptions, plus the original archive
    writer description for M2 only. No arbitrary child bootstrap, shell,
    inherited environment, grant or workload is accepted by this interface.
    A lost reply leaves the original native reservation/guard for reconciliation.
    """
    import fcntl
    import subprocess
    import time
    import host
    from broker_migration_activation import ROOT_GUARD, INSTALLER_LOCK, LEASE_ENV
    need(os.getuid()==os.geteuid()==0 and system.root_uid==0,'privileged_install_required')
    need(action in _NATIVE_ACTIONS,'migration_native_action')
    need(callable(getattr(system,'installer_lease_check',None)) and callable(stopped),
         'installer_serialization_required')
    v=intent.value;root=absolute(locator['layout']['host_root'])
    uid=locator['accounts']['host']['uid'];gid=locator['native_group']['gid']
    need(type(uid) is int and uid>0 and type(gid) is int and gid>0
         and v['source']['root']['uid']==uid and v['source']['root']['gid']==gid
         and v['state']==str(root/'state') and v['hostname']==locator['hostname'],
         'migration_native_owner_required')
    lease_names=(*LEASE_ENV,_ARCHIVE_LEASE_ENV) if action=='archive' else LEASE_ENV
    need(set(leases)==set(lease_names) and len(set(leases.values()))==len(lease_names)
         and all(type(fd) is int and fd>=3 for fd in leases.values()),'migration_inherited_lease_required')
    allocation=action in ('source','allocate')
    need(v['schema']==('climax.broker-migration-preflight/1' if allocation else 'climax.broker-migration-intent/1'),
         'migration_native_intent_stage')
    release=absolute(str(release));reader=v['reader']
    image='bin/climax-broker-service'
    need(code.check(release,reader['release_sha256'])==manifest
         and [row['sha256'] for row in manifest['files'] if row['path']==image]==[reader['broker_image_sha256']],
         'migration_reader_image')
    argument,schema,field=_NATIVE_ACTIONS[action]
    with ExitStack() as stack:
        guard=RootRecord(ROOT_GUARD,'climax.broker-migration-guard/1',stack)
        g=guard.value
        target=intent.path.with_suffix('.json') if not allocation else Path(str(intent.path).removesuffix('.preflight.json')+'.json')
        need(set(g)=={'schema','transaction_id','state','intent','installer_lease'}
             and g['intent']==str(target) and g['transaction_id']==v['transaction_id']
             and g['state']==v['state'] and g['installer_lease']==v['installer_lease']
             and guard.digest==v['guard_sha256'],'migration_original_intent_required')
        request={'intent':str(target),'owner':v['owner']}
        dependency=None
        if field is None:need(reference is None,'migration_native_reference')
        else:
            need(isinstance(reference,dict) and set(reference)=={'path','sha256'},'migration_native_reference')
            path=absolute(reference['path'])
            need(path==(absolute(v['archive']['manifest_path']) if field=='archive_manifest' else target.with_suffix('.bridge.json')),
                 'migration_native_reference')
            dependency=RootRecord(path,ARCHIVE_SCHEMA if field=='archive_manifest' else 'climax.broker-store-migration-bridge/1',stack)
            need(dependency.digest==reference['sha256'] and dependency.value['transaction_id']==v['transaction_id']
                 and dependency.value['owner']==v['owner'],'migration_native_reference')
            request[field]=reference
        if action=='inspect':
            import json
            request.update(enrollment=str(root/'config/enrollment.json'),
                           compatibility=json.loads((release/'compatibility.json').read_bytes()))
        paths=[
            [INSTALLER_LOCK],
            [root/'run/launcher.lock'],
            [root/'lifecycle/writer.lock'],
            [absolute(v['source']['path'])/'writer.lock',absolute(v['retained_source'])/'writer.lock'],
            [absolute(v['candidate']['path'])/'writer.lock',absolute(v['source']['path'])/'writer.lock'],
        ]
        expected=[v['installer_lease'],None,v['lifecycle']['writer'],
                  v['source']['files']['writer.lock']['identity'],v['candidate']['files']['writer.lock']]
        if action=='archive':
            # Native archive preparation requires this exact precreated inode
            # and held OFD. Never reopen it here or inherit an ambient FD: an
            # independent open cannot prove the original controller's lease.
            paths.append([absolute(v['archive']['path'])/'writer.lock'])
            expected.append(v['archive']['prepared_files']['writer.lock'])
        pins=[]
        for index,name in enumerate(lease_names):
            fd=leases[name];m=os.fstat(fd);pin=identity(m)
            need(stat.S_ISREG(m.st_mode) and m.st_nlink==1 and m.st_size==0
                 and stat.S_IMODE(m.st_mode)==0o600 and m.st_uid==(0 if index==0 else uid)
                 and (expected[index] is None or all(pin[k]==value for k,value in expected[index].items())),
                 'migration_writer_changed')
            access=fcntl.fcntl(fd,fcntl.F_GETFL)&os.O_ACCMODE
            need(access in ((os.O_RDONLY,os.O_RDWR) if index==1 else (os.O_RDONLY,)),'migration_writer_changed')
            # Acquiring the already-held description is idempotent. A foreign
            # open description cannot pass while the original holder is live.
            fcntl.flock(fd,fcntl.LOCK_EX|fcntl.LOCK_NB)
            pins.append(pin)
        def check():
            system.installer_lease_check();stopped();intent.check();guard.check()
            need(code.check(release,reader['release_sha256'])==manifest,'migration_reader_image')
            if dependency is not None:dependency.check()
            if allocation:
                try:target.lstat()
                except FileNotFoundError:pass
                else:raise ValueError('migration_final_intent_already_published')
            for name,locations,pin in zip(lease_names,paths,pins):
                need(identity(os.fstat(leases[name]))==pin,'migration_writer_changed')
                observed=[]
                for path in locations:
                    try:m=path.lstat()
                    except FileNotFoundError:continue
                    if identity(m)==pin:observed.append(path)
                need(len(observed)==1,'migration_writer_changed')
        check()
        child=None
        deadline=time.monotonic()+180
        try:
            child=subprocess.Popen([str(release/image),argument],
                user=uid,group=gid,extra_groups=[],cwd=root,
                pass_fds=tuple(leases[name] for name in lease_names),
                stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.PIPE,
                env={'PATH':'/usr/bin:/bin','LANG':'C','LC_ALL':'C',
                     **{name:str(leases[name]) for name in lease_names}})
            with host.child_diagnostics(child,'broker','migrate-store') as phase:
                try:
                    check()
                    host.inspection_frame_write(child.stdin,request,deadline=min(deadline,time.monotonic()+20))
                    phase.value='read'
                    report=host.frame_read(child.stdout,seconds=max(0,deadline-time.monotonic()))
                    phase.value='check';check()
                    transaction=(report.get('migration',{}).get('transaction_id') if action=='inspect'
                                 else report.get('transaction_id')) if isinstance(report,dict) else None
                    need(isinstance(report,dict) and report.get('schema')==schema
                         and transaction==v['transaction_id'],'migration_native_report')
                    if 'owner' in report:need(report['owner']==v['owner'],'migration_native_report')
                finally:
                    phase.value='exit'
                    host.finish_child(child,max(0.001,min(10,deadline-time.monotonic())))
            check();return report
        except OSError as error:
            raise host.startup_failure(error,'broker','migrate-store','spawn' if child is None else 'operation') from error
