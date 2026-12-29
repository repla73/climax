"""Finite original-transaction completion reservations; not authorization.

Owned reserve extents are consumed, never historical evidence. POSIX allocation
is required; free-space observations alone are not admission. This cannot defeat
unrelated writers, quotas, filesystem failure or power loss. Callers must retain
native request identities/receipts and reconcile an uncertain checkpoint.
"""
import os
from pathlib import Path
import stat
from installer_storage import StorageError, need, canonical, digest, identity, sha, MAX_METADATA, SCHEMA_SHA

SCHEMA='climax.installer-capacity/1'
BOUND_SCHEMA_SHA='fc54e037ecbf79b6cb3375a2e494782ebc3d250abd29b95bbab41abb159f02ca'

def integer(value):
    need(type(value) is int and 0<=value<2**63,'capacity_integer')
    return value

# Each tuple is (insert tree count, maximum inserted index bytes/row,
# index entries/row). Key bounds follow the exact admitted engine schema.
_ROW_LAYOUT={
    'snapshots':(1,0,0), 'snapshot_files':(3,4140+52,2),
    'snapshot_links':(2,244,1), 'root_versions':(1,0,0),
    'root_refs':(2,244,1), 'transactions':(2,227,1),
    'current':(1,0,0), 'resources_current':(5,4332+35+244+4140,4),
    'resource_versions':(4,4349+4349+52,3), 'resource_order':(1,0,0),
    'history':(2,436,1), 'database_identity':(2,227,1),
}

def sqlite_growth_bound(*,payload_bytes,payload_count,metadata_bytes,metadata_count,
                        descriptor_bytes,descriptor_rows,page_size,current_pages,sector_size,
                        descriptor_operations):
    """Qualified-source conservative allocation model, not a global quota.

    Exact schema fanout; immutable inserts traverse once per tree. Mutable
    updates charge delete+insert table traversals. resources_current UPSERT
    sets ordinal, so conservatively charges its three ordinal indexes too.

    SQLite balance_nonroot emits <=5 pages and nonroot parent supplies
    >=2 siblings (including BULKLOAD): <=3 NEW pages/ordinary level.
    One root-adjacent singleton exception adds1 and rootdeepening adds1,
    hence <=3H+2 pages/traversal. Nonroot interior
    pages have >=2 keys/3 children; root may have1key, hence maximum levels
    H(N)=1+floor(log3(N)). Descending from proven33-level upper bound solves
    N=current+base+tree_operations*(3H+2) without circular underestimation.
    Includes whole-record/overflow rounding and exact maximum index-key bytes.

    DELETE rollback contains ORIGINAL pages only, at most once; segment header
    and padding bounded by actual measured VFS sector. No ATTACH/savepoints,
    auto_vacuumNONE; only the source-pinned allocation_profile is supported.
    """
    need(SCHEMA_SHA==BOUND_SCHEMA_SHA,'capacity_schema_unsupported')
    for x in (payload_bytes,payload_count,metadata_bytes,metadata_count,descriptor_bytes,descriptor_rows,current_pages):integer(x)
    need(type(page_size) is int and page_size in (512,1024,2048,4096,8192,16384,32768,65536),'capacity_page_size')
    need(type(sector_size) is int and 512<=sector_size<=65536 and sector_size&(sector_size-1)==0,'capacity_sector_size')
    need((payload_count>0 or payload_bytes==0) and (metadata_count>0 or metadata_bytes==0)
        and (descriptor_rows>0 or descriptor_bytes==0),'capacity_row_accounting')
    need(type(descriptor_operations) is dict and set(descriptor_operations)<=set(_ROW_LAYOUT),'capacity_row_contract')
    operations=0;tree_ops=2*(payload_count+metadata_count)
    inserted_rows=payload_count+metadata_count;index_entries=payload_count+metadata_count
    index_bytes=91*(payload_count+metadata_count)
    for table,counts in descriptor_operations.items():
        need(type(counts) is dict and set(counts)<= {'insert','update','delete'},'capacity_row_contract')
        for value in counts.values():integer(value)
        ins,upd,delete=(counts.get(name,0) for name in ('insert','update','delete'))
        need(not upd or table in ('transactions','current','resources_current'),'capacity_row_contract')
        need(not delete or table=='resources_current','capacity_row_contract')
        trees,key_bytes,keys=_ROW_LAYOUT[table]
        operations+=ins+upd+delete;inserted_rows+=ins+upd
        tree_ops+=ins*trees+delete*trees+upd*(8 if table=='resources_current' else 2)
        index_entries+=ins*keys;index_bytes+=ins*key_bytes
        if table=='resources_current':index_entries+=3*upd;index_bytes+=(35+244+4140)*upd
    need(operations==descriptor_rows,'capacity_row_accounting')
    rows=payload_count+metadata_count+descriptor_rows;usable=page_size-259
    table_bytes=payload_bytes+metadata_bytes+descriptor_bytes+171*inserted_rows
    # One leaf plus one overflow-rounding page per new/rewritten record/index.
    base=1+2*(inserted_rows+index_entries)+(table_bytes+usable-1)//usable+(index_bytes+usable-1)//usable
    height=33
    while True:
        pages=base+tree_ops*(3*height+2)
        need(current_pages+pages<=2**32-2,'capacity_sqlite_size_unsupported')
        count=max(1,current_pages+pages);derived=1
        while count>=3:count//=3;derived+=1
        need(derived<=height,'capacity_height_contract')
        if derived==height:break
        height=derived
    growth=pages*page_size
    journal=sector_size+current_pages*(page_size+8+2*sector_size)
    return dict(database_growth_bytes=growth,rollback_bytes=journal,rows=rows,
                bound_pages=pages,page_size=page_size,sector_size=sector_size,
                tree_operations=tree_ops,height_bound=height,base_pages=base,
                source='engine-typed-tree-fixedpoint-original-journal-v3')

def sqlite_completion_bound(phase_inputs):
    """One common height includes ALL remaining retained checkpoint growth.

    No history clone/scan. Each phase conservatively includes one potential
    SQLite pending-byte-lock skipped page; only one can occur globally, so
    this intentionally over-reserves at most (phasecount-1)*page_size bytes.
    """
    need(type(phase_inputs) is list and phase_inputs,'capacity_phase_contract')
    bounds=[sqlite_growth_bound(**item) for item in phase_inputs]
    first=phase_inputs[0];initial=first['current_pages'];page=first['page_size'];sector=first['sector_size']
    need(all(item['current_pages']==initial and item['page_size']==page and item['sector_size']==sector
        for item in phase_inputs),'capacity_profile_changed')
    height=33
    while True:
        pages=sum(x['base_pages']+x['tree_operations']*(3*height+2) for x in bounds)
        need(initial+pages<=2**32-2,'capacity_sqlite_size_unsupported')
        count=max(1,initial+pages);derived=1
        while count>=3:count//=3;derived+=1
        need(derived<=height,'capacity_height_contract')
        if derived==height:break
        height=derived
    maximum=initial+pages
    journal=sector+maximum*(page+8+2*sector)
    for value in bounds:
        value['height_bound']=height
        value['bound_pages']=value['base_pages']+value['tree_operations']*(3*height+2)
        value['database_growth_bytes']=value['bound_pages']*page
    return dict(phases=bounds,height_bound=height,max_pages=maximum,
        database_growth_bytes=pages*page,rollback_bytes=journal,page_size=page,sector_size=sector,
        source='engine-shared-height-completion-v1')

def validate_plan(plan):
    need(type(plan) is dict and set(plan)=={'schema','transaction','binding_sha256','filesystems'} and plan['schema']==SCHEMA,'capacity_plan')
    identity(plan['transaction']);sha(plan['binding_sha256'])
    need(type(plan['filesystems']) is list and plan['filesystems'],'capacity_plan')
    need(len(canonical(plan))<=MAX_METADATA,'capacity_plan_limit')
    keys=set();devices=set()
    for fs in plan['filesystems']:
        need(type(fs) is dict and set(fs)=={'key','directory','device','steps'},'capacity_plan')
        identity(fs['key']);integer(fs['device'])
        need(fs['key'] not in keys and fs['device'] not in devices,'capacity_duplicate_filesystem');keys.add(fs['key']);devices.add(fs['device'])
        need(type(fs['directory']) is str,'capacity_path');path=Path(fs['directory']);need(path.is_absolute() and '..' not in path.parts,'capacity_path')
        need(type(fs['steps']) is list and fs['steps'],'capacity_plan')
        names=set()
        for step in fs['steps']:
            need(type(step) is dict and set(step)=={'name','bytes','inodes','derivation_sha256'},'capacity_plan')
            identity(step['name']);integer(step['bytes']);need(step['bytes']>0,'capacity_empty_extent');integer(step['inodes']);sha(step['derivation_sha256'])
            need(step['name'] not in names,'capacity_duplicate_step');names.add(step['name'])
    return digest(canonical(plan))

def _directory(path,uid):
    fd=os.open('/',os.O_RDONLY|os.O_DIRECTORY|os.O_CLOEXEC)
    try:
        for part in Path(path).parts[1:]:
            nextfd=os.open(part,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW|os.O_CLOEXEC,dir_fd=fd);os.close(fd);fd=nextfd
            info=os.fstat(fd);need(info.st_uid in (0,uid) and not info.st_mode&0o022,'capacity_directory_custody')
        final=os.fstat(fd);need(final.st_uid==uid and not final.st_mode&0o022,'capacity_directory_custody')
        return fd
    except BaseException:os.close(fd);raise

def _file(parent,name,uid,*,create=False):
    fd=os.open(name,os.O_RDWR|os.O_NOFOLLOW|os.O_CLOEXEC|(os.O_CREAT|os.O_EXCL if create else 0),0o600,dir_fd=parent)
    info=os.fstat(fd)
    if not(stat.S_ISREG(info.st_mode) and info.st_uid==uid and stat.S_IMODE(info.st_mode)==0o600 and info.st_nlink==1):
        os.close(fd);raise StorageError('capacity_file_custody')
    return fd

def _read(parent,name,uid):
    fd=_file(parent,name,uid)
    try:
        need(os.fstat(fd).st_size<=MAX_METADATA,'capacity_plan_limit')
        chunks=[];size=0
        while True:
            raw=os.read(fd,min(65536,MAX_METADATA+1-size))
            if not raw:break
            chunks.append(raw);size+=len(raw);need(size<=MAX_METADATA,'capacity_plan_limit')
        return b''.join(chunks)
    finally:os.close(fd)

def _write_new(parent,name,raw,uid):
    fd=_file(parent,name,uid,create=True)
    try:
        offset=0
        while offset<len(raw):
            written=os.write(fd,raw[offset:]);need(written>0,'capacity_write_failed');offset+=written
        os.fsync(fd)
    finally:os.close(fd)
    os.fsync(parent)

def _open_bundle(fs,planhash,uid,create):
    parent=_directory(fs['directory'],uid)
    try:
        need(os.fstat(parent).st_dev==fs['device'],'capacity_filesystem_changed')
        name='.climax-capacity-'+planhash
        if create:
            try:os.mkdir(name,0o700,dir_fd=parent);os.fsync(parent)
            except FileExistsError:pass
        fd=os.open(name,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW|os.O_CLOEXEC,dir_fd=parent)
        info=os.fstat(fd)
        if not(info.st_uid==uid and stat.S_IMODE(info.st_mode)==0o700 and info.st_dev==fs['device']):
            os.close(fd);raise StorageError('capacity_directory_custody')
        return fd
    finally:os.close(parent)

def _step_name(step):return digest(step['name'].encode())

def _rearm_names(step):
    stem=_step_name(step)
    return stem+'.rearm.json',stem+'.rearm.pending'

def _has_rearm(parent,step):
    for name in _rearm_names(step):
        try:os.stat(name,dir_fd=parent,follow_symlinks=False)
        except FileNotFoundError:continue
        return True
    return False

def _rearm_record(key,filesystem,step,proof):
    return dict(schema='climax.capacity-rearm/1',plan_sha256=key,filesystem=filesystem,step=step['name'],proof=proof)

def _publish_rearm(parent,step,record,uid):
    """Publish complete durable intent BEFORE changing an admitted allocation.

    A torn pending file can only be extended when its bytes are an exact prefix
    of the freshly revalidated original intent. Unknown bytes remain untouched.
    """
    final,pending=_rearm_names(step);raw=canonical(record)
    try:existing=_read(parent,final,uid)
    except FileNotFoundError:existing=None
    if existing is not None:
        need(existing==raw,'capacity_rearm_proof_changed')
        try:os.stat(pending,dir_fd=parent,follow_symlinks=False)
        except FileNotFoundError:pass
        else:raise StorageError('capacity_rearm_marker_conflict')
        os.fsync(parent);return
    _publish_pending(parent,final,pending,raw,uid,'capacity_rearm_marker_changed','capacity_rearm_proof_changed')


def _publish_pending(parent,final,pending,raw,uid,size_error,content_error):
    try:fd=_file(parent,pending,uid)
    except FileNotFoundError:fd=_file(parent,pending,uid,create=True)
    try:
        size=os.fstat(fd).st_size;need(size<=len(raw),size_error)
        old=os.pread(fd,len(raw)+1,0);need(len(old)==size and raw.startswith(old),content_error)
        os.lseek(fd,len(old),os.SEEK_SET);offset=len(old)
        while offset<len(raw):
            count=os.write(fd,raw[offset:]);need(count>0,'capacity_write_failed');offset+=count
        os.fsync(fd)
    finally:os.close(fd)
    os.rename(pending,final,src_dir_fd=parent,dst_dir_fd=parent);os.fsync(parent)
def _write_resumable(parent,name,raw,uid):
    # The caller reopens the exact plan from its prior SQLite checkpoint and
    # holds the installer lease. No final marker exists until the entire
    # original record and file barrier have completed.
    _publish_pending(parent,name,name+'.pending',raw,uid,'capacity_plan_changed','capacity_plan_changed')



def _valid_retired_rearm(raw,key,filesystem,step,plan,*,pending):
    proof=dict(transaction=plan['transaction'],binding_sha256=plan['binding_sha256'],checkpoint_sha256='0'*64)
    template=canonical(_rearm_record(key,filesystem,step,proof))
    start=template.index(b'"checkpoint_sha256":"')+len(b'"checkpoint_sha256":"')
    return (len(raw)<=len(template) if pending else len(raw)==len(template)) and all((byte in b'0123456789abcdef') if start<=n<start+64
        else byte==template[n] for n,byte in enumerate(raw))


def _rearm_state(parent,step,uid):
    """Inspect only exact admitted operational allocations, not native evidence."""
    extent=_file(parent,_step_name(step)+'.reserve',uid)
    try:
        info=os.fstat(extent)
        need(0<=info.st_size<=step['bytes'],'capacity_reserve_changed')
        consumed=info.st_size==0
        partial=not consumed and (info.st_size!=step['bytes'] or info.st_blocks*512<step['bytes'])
    finally:os.close(extent)
    for n in range(step['inodes']):
        try:holder=_file(parent,_step_name(step)+f'.inode-{n}',uid)
        except FileNotFoundError:
            if not consumed:partial=True
            continue
        try:need(os.fstat(holder).st_size==0,'capacity_inode_reserve_changed')
        finally:os.close(holder)
    return partial


def admit_capacity(plan,lease_check,*,owner_uid=0,settled_check=None,require_existing=False,resumable_markers=False):
    """Call before effects. Partial failed admission may resume this exact plan.

    No service/native action and no automatic cleanup. Returns only after every
    filesystem bundle has a durable exact admission marker. Callers persist the
    same plan/binding in their original transaction before consuming any step.
    Partial re-arm of an already admitted original requires a fresh durable
    settled_check; no consumed-zero step is automatically re-armed.
    """
    key=validate_plan(plan);need(callable(lease_check),'installer_lease_required');lease_check()
    need(hasattr(os,'posix_fallocate'),'capacity_allocation_unsupported')
    observations=[]
    write_marker=_write_resumable if resumable_markers else _write_new
    try:
        for fs in plan['filesystems']:
            lease_check();fd=_open_bundle(fs,key,owner_uid,not require_existing)
            try:
                raw=canonical(plan)
                try:need(_read(fd,'intent.json',owner_uid)==raw,'capacity_plan_changed')
                except FileNotFoundError:
                    need(not require_existing,'capacity_not_admitted');write_marker(fd,'intent.json',raw,owner_uid)
                try:
                    need(_read(fd,'admitted.json',owner_uid)==canonical({'plan_sha256':key}),'capacity_admission_changed')
                    admitted=True
                except FileNotFoundError:
                    need(not require_existing,'capacity_not_admitted');admitted=False
                try:_read(fd,'released.json',owner_uid)
                except FileNotFoundError:pass
                else:raise StorageError('capacity_released')
                v=os.fstatvfs(fd);needed=sum(x['bytes'] for x in fs['steps']);inodes=sum(x['inodes']+1 for x in fs['steps'])+1
                if not admitted:
                    allocated=0
                    for step in fs['steps']:
                        try:allocated+=os.stat(_step_name(step)+'.reserve',dir_fd=fd,follow_symlinks=False).st_blocks*512
                        except FileNotFoundError:pass
                    need(v.f_bavail*v.f_frsize>=max(0,needed-allocated)+inodes*v.f_frsize,'capacity_bytes_unavailable')
                    need(v.f_favail>=inodes,'capacity_inodes_unavailable')
                reconciled=[]
                if admitted:
                    marked=[]
                    for step in fs['steps']:
                        partial=_rearm_state(fd,step,owner_uid);marker=_has_rearm(fd,step)
                        need(not partial or marker,'capacity_rearm_unproven')
                        if marker:marked.append(step)
                    if marked:
                        need(callable(settled_check),'capacity_rearm_recovery_required')
                        for step in marked:
                            replenish_capacity(plan,fs['key'],step['name'],lease_check,settled_check,owner_uid=owner_uid)
                            need(not _rearm_state(fd,step,owner_uid),'capacity_rearm_incomplete')
                            reconciled.append(step['name'])
                remaining=0
                for step in fs['steps']:
                    name=_step_name(step)+'.reserve'
                    try:extent=_file(fd,name,owner_uid)
                    except FileNotFoundError:
                        need(not admitted,'capacity_reserve_missing');extent=_file(fd,name,owner_uid,create=True)
                    try:
                        info=os.fstat(extent)
                        if admitted:
                            need(info.st_size in (0,step['bytes']),'capacity_reserve_changed')
                            if info.st_size:need(info.st_blocks*512>=step['bytes'],'capacity_allocation_unsupported')
                        else:
                            need(info.st_size<=step['bytes'],'capacity_reserve_changed')
                            if step['bytes']:os.posix_fallocate(extent,0,step['bytes'])
                            os.ftruncate(extent,step['bytes']);os.fsync(extent)
                            need(os.fstat(extent).st_blocks*512>=step['bytes'],'capacity_allocation_unsupported')
                        remaining+=os.fstat(extent).st_size
                        consumed=admitted and os.fstat(extent).st_size==0
                    finally:os.close(extent)
                    for n in range(step['inodes']):
                        name=_step_name(step)+f'.inode-{n}'
                        try:holder=_file(fd,name,owner_uid)
                        except FileNotFoundError:
                            if admitted:
                                need(consumed,'capacity_inode_reserve_missing');continue
                            holder=_file(fd,name,owner_uid,create=True)
                        need(os.fstat(holder).st_size==0,'capacity_inode_reserve_changed');os.close(holder)
                os.fsync(fd);lease_check()
                if not admitted:write_marker(fd,'admitted.json',canonical({'plan_sha256':key}),owner_uid)
                observations.append(dict(key=fs['key'],device=fs['device'],planned_bytes=needed,reserved_bytes=remaining,planned_inodes=inodes,already_admitted=admitted,reconciled_steps=reconciled,
                    available_bytes=v.f_bavail*v.f_frsize,available_inodes=v.f_favail))
            finally:os.close(fd)
        return dict(plan_sha256=key,filesystems=observations)
    except OSError as error:raise StorageError('capacity_allocation_failed') from error

def consume_capacity(plan,filesystem_key,step_name,lease_check,*,owner_uid=0):
    """Release only this original finite phase immediately before its write.

    Extent size0 is the persistent idempotent consumed state. All other phase
    extents remain allocated. A separate recovery phase must remain until the
    original authoritative native receipt is reconciled and local commit proven.
    """
    key=validate_plan(plan);lease_check()
    matches=[x for x in plan['filesystems'] if x['key']==filesystem_key];need(len(matches)==1,'capacity_filesystem')
    fs=matches[0];steps=[x for x in fs['steps'] if x['name']==step_name];need(len(steps)==1,'capacity_step');step=steps[0]
    for member in plan['filesystems']:
        checkfd=_open_bundle(member,key,owner_uid,False)
        try:
            need(_read(checkfd,'intent.json',owner_uid)==canonical(plan),'capacity_plan_changed')
            need(_read(checkfd,'admitted.json',owner_uid)==canonical({'plan_sha256':key}),'capacity_not_admitted')
        finally:os.close(checkfd)
    fd=_open_bundle(fs,key,owner_uid,False)
    try:
        need(_read(fd,'intent.json',owner_uid)==canonical(plan),'capacity_plan_changed')
        need(_read(fd,'admitted.json',owner_uid)==canonical({'plan_sha256':key}),'capacity_not_admitted')
        try:_read(fd,'released.json',owner_uid)
        except FileNotFoundError:pass
        else:raise StorageError('capacity_released')
        need(not _has_rearm(fd,step),'capacity_rearm_recovery_required')
        extent=_file(fd,_step_name(step)+'.reserve',owner_uid)
        try:
            info=os.fstat(extent);need(info.st_size in (0,step['bytes']),'capacity_reserve_changed')
            if info.st_size:need(info.st_blocks*512>=step['bytes'],'capacity_allocation_unsupported')
            already_consumed=info.st_size==0
            if not already_consumed:
                for n in range(step['inodes']):
                    holder=_file(fd,_step_name(step)+f'.inode-{n}',owner_uid)
                    try:need(os.fstat(holder).st_size==0,'capacity_inode_reserve_changed')
                    finally:os.close(holder)
            lease_check();os.ftruncate(extent,0);os.fsync(extent)
        finally:os.close(extent)
        for n in range(step['inodes']):
            name=_step_name(step)+f'.inode-{n}'
            try:holder=_file(fd,name,owner_uid)
            except FileNotFoundError:continue
            os.close(holder);os.unlink(name,dir_fd=fd)
        os.fsync(fd)
        return dict(plan_sha256=key,filesystem=filesystem_key,step=step_name,released_bytes=0 if already_consumed else step['bytes'],already_consumed=already_consumed)
    finally:os.close(fd)


def release_capacity(plan,lease_check,terminal_check,*,owner_uid=0,checkpoint_preimage=None):
    """Clean transient reserve files only after DB-authoritative retirement.

    The caller first commits exact plan/binding/released=True and original
    terminal proof in SQLite. This proof permits crash-resumable cleanup even
    if the bundle/intent is already gone. Original history/receipts are never
    deleted. Caller must finish cleanup before dropping its retired plan link.
    """
    key=validate_plan(plan);lease_check();need(callable(terminal_check),'capacity_terminal_required')
    proof=terminal_check()
    need(type(proof) is dict and set(proof)=={'transaction','binding_sha256','terminal_sha256','reservation_retired'}
        and proof['transaction']==plan['transaction'] and proof['binding_sha256']==plan['binding_sha256']
        and proof['reservation_retired'] is True,'capacity_terminal_changed')
    sha(proof['terminal_sha256'])
    if checkpoint_preimage is not None:
        # Only the existing checkpoint boundary supplies this proof after a
        # complete byte-for-byte DB preimage check under the installer lease.
        # It is not a user-selected exemption for arbitrary capacity plans.
        need(type(checkpoint_preimage) is dict and set(checkpoint_preimage)=={
            'schema','database_bytes','database_sha256','root_revision','root_sha256','scope_sha256'}
            and checkpoint_preimage['schema']=='climax.installer-checkpoint-preimage/1'
            and plan['transaction']=='checkpoint-'+plan['binding_sha256'][:48]
            and checkpoint_preimage['scope_sha256']==plan['binding_sha256']
            and checkpoint_preimage['root_sha256']==proof['terminal_sha256']
            and len(plan['filesystems'])==1
            and [step['name'] for step in plan['filesystems'][0]['steps']]==['checkpoint-write','checkpoint-recovery'],
            'capacity_checkpoint_preimage_required')
        sha(checkpoint_preimage['database_sha256']);integer(checkpoint_preimage['database_bytes'])
        integer(checkpoint_preimage['root_revision'])
    _cleanup_capacity(plan,key,lease_check,proof,owner_uid,initial_checkpoint=checkpoint_preimage is not None)
    return dict(plan_sha256=key,terminal_sha256=proof['terminal_sha256'],released=True,cleanup_complete=True)


def _cleanup_capacity(plan,key,lease_check,proof,owner_uid,*,initial_checkpoint=False):
    # Caller has established either original terminal retirement OR an exact
    # durable same-original replacement. Neither proof is inferred from files.
    opened=[]
    try:
        # Validate every existing bundle before deleting any transient file.
        for fs in plan['filesystems']:
            parent=_directory(fs['directory'],owner_uid)
            need(os.fstat(parent).st_dev==fs['device'],'capacity_filesystem_changed')
            name='.climax-capacity-'+key
            try:fd=os.open(name,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW|os.O_CLOEXEC,dir_fd=parent)
            except FileNotFoundError:os.close(parent);continue
            except BaseException:os.close(parent);raise
            info=os.fstat(fd);opened.append((parent,name,fd,(info.st_dev,info.st_ino)))
            need(info.st_uid==owner_uid and stat.S_IMODE(info.st_mode)==0o700 and info.st_dev==fs['device'],'capacity_directory_custody')
            expected={'intent.json','admitted.json','released.json'};sizes={};markers={};reserves={}
            for step in fs['steps']:
                reserve=_step_name(step)+'.reserve';expected.add(reserve);sizes[reserve]=(0,step['bytes']);reserves[reserve]=step
                for marker in _rearm_names(step):expected.add(marker);markers[marker]=step
                for n in range(step['inodes']):
                    holder=_step_name(step)+f'.inode-{n}';expected.add(holder);sizes[holder]=(0,)
            names=set(os.listdir(fd));need(names<=expected,'capacity_unknown_residue')
            plan_raw=canonical(plan);admitted_raw=canonical({'plan_sha256':key})
            intent=_read(fd,'intent.json',owner_uid) if 'intent.json' in names else None
            admission=_read(fd,'admitted.json',owner_uid) if 'admitted.json' in names else None
            admitted=admission==admitted_raw
            initial_partial=initial_checkpoint and not admitted
            if intent is not None:
                need(plan_raw.startswith(intent) if initial_partial else intent==plan_raw,'capacity_plan_changed')
            if admission is not None:
                need(admitted_raw.startswith(admission) if initial_partial else admitted,'capacity_not_admitted')
            if initial_checkpoint:
                need(not (names & set(markers)),'capacity_checkpoint_rearm_unexpected')
            # A completed rearm intent precedes allocation. A partial pending
            # intent does not prove that any allocation was authorized yet.
            for marker in names & set(markers):
                need(_valid_retired_rearm(_read(fd,marker,owner_uid),key,fs['key'],markers[marker],plan,pending=marker.endswith('.pending')),'capacity_rearm_marker_changed')
            for child in names:
                held=_file(fd,child,owner_uid)
                try:
                    if child in sizes:
                        size=os.fstat(held).st_size
                        marked=child in reserves and _rearm_names(reserves[child])[0] in names
                        partial=child in reserves and initial_partial and 0<=size<=reserves[child]['bytes']
                        need(size in sizes[child] or partial or (marked and 0<=size<=reserves[child]['bytes']),'capacity_reserve_changed')
                finally:os.close(held)
            if 'released.json' in names:need(_read(fd,'released.json',owner_uid)==canonical(proof),'capacity_terminal_changed')
        lease_check()
        for parent,name,fd,original in opened:
            # Keep rearm provenance until removal of all allocation artifacts
            # is durable. A crash must never strand a partial extent unmarked.
            names=os.listdir(fd)
            markers={marker for fs in plan['filesystems'] for step in fs['steps'] for marker in _rearm_names(step)}
            for child in names:
                if child not in markers:os.unlink(child,dir_fd=fd)
            os.fsync(fd)
            for child in names:
                if child in markers:os.unlink(child,dir_fd=fd)
            os.fsync(fd)
            info=os.stat(name,dir_fd=parent,follow_symlinks=False)
            need((info.st_dev,info.st_ino)==original,'capacity_directory_changed')
            os.rmdir(name,dir_fd=parent);os.fsync(parent)
    finally:
        for parent,_,fd,_ in opened:os.close(fd);os.close(parent)


def replace_capacity(old_plan,new_plan,lease_check,replacement_check,*,owner_uid=0):
    """Retire only old operational allocations after durable same-original replacement.

    New admission and the atomic DB binding precede this call. The original
    native operation need not be terminal. No allocation, DB write or native
    action occurs here; old history remains in the caller's immutable roots.
    """
    old_key=validate_plan(old_plan);new_key=validate_plan(new_plan);lease_check()
    need(old_key!=new_key and old_plan['transaction']==new_plan['transaction']
         and old_plan['binding_sha256']==new_plan['binding_sha256'],'capacity_replacement_plan')
    need(callable(replacement_check),'capacity_replacement_required')
    def checked_proof():
        value=replacement_check()
        need(type(value) is dict and set(value)=={'transaction','binding_sha256','old_plan_sha256','new_plan_sha256','checkpoint_sha256','replacement_bound'}
             and value['transaction']==old_plan['transaction'] and value['binding_sha256']==old_plan['binding_sha256']
             and value['old_plan_sha256']==old_key and value['new_plan_sha256']==new_key
             and value['replacement_bound'] is True,'capacity_replacement_changed')
        sha(value['checkpoint_sha256']);return value
    proof=checked_proof()
    def validate_new():
        for fs in new_plan['filesystems']:
            fd=_open_bundle(fs,new_key,owner_uid,False)
            try:
                need(_read(fd,'intent.json',owner_uid)==canonical(new_plan),'capacity_plan_changed')
                need(_read(fd,'admitted.json',owner_uid)==canonical({'plan_sha256':new_key}),'capacity_not_admitted')
                expected={'intent.json','admitted.json'}
                for step in fs['steps']:
                    need(not _has_rearm(fd,step),'capacity_rearm_recovery_required')
                    need(not _rearm_state(fd,step,owner_uid),'capacity_rearm_incomplete')
                    expected.add(_step_name(step)+'.reserve')
                    expected.update(_step_name(step)+f'.inode-{n}' for n in range(step['inodes']))
                need(set(os.listdir(fd))<=expected,'capacity_unknown_residue')
            finally:os.close(fd)
    def guard():
        lease_check();need(checked_proof()==proof,'capacity_replacement_changed');validate_new()
    guard()
    _cleanup_capacity(old_plan,old_key,guard,proof,owner_uid)
    return dict(old_plan_sha256=old_key,new_plan_sha256=new_key,
                checkpoint_sha256=proof['checkpoint_sha256'],replacement_retired=True,cleanup_complete=True)


def replenish_capacity(plan,filesystem_key,step_name,lease_check,settled_check,*,owner_uid=0):
    """Re-arm exact original finite phase only after verified DB settlement.

    Caller checks committed/rolled-back original checkpoint and absence of a
    hot journal under the same lease. Failure blocks further effects; it does
    not undo or replay the already committed native/database operation.
    """
    key=validate_plan(plan);lease_check();need(callable(settled_check),'capacity_settlement_required')
    proof=settled_check()
    need(type(proof) is dict and set(proof)=={'transaction','binding_sha256','checkpoint_sha256'}
        and proof['transaction']==plan['transaction'] and proof['binding_sha256']==plan['binding_sha256'],'capacity_settlement_changed')
    sha(proof['checkpoint_sha256'])
    fs=[x for x in plan['filesystems'] if x['key']==filesystem_key];need(len(fs)==1,'capacity_filesystem');fs=fs[0]
    steps=[x for x in fs['steps'] if x['name']==step_name];need(len(steps)==1,'capacity_step');step=steps[0]
    fd=_open_bundle(fs,key,owner_uid,False)
    try:
        need(_read(fd,'intent.json',owner_uid)==canonical(plan),'capacity_plan_changed')
        need(_read(fd,'admitted.json',owner_uid)==canonical({'plan_sha256':key}),'capacity_not_admitted')
        try:_read(fd,'released.json',owner_uid)
        except FileNotFoundError:pass
        else:raise StorageError('capacity_released')
        marked=_has_rearm(fd,step)
        need(marked or not _rearm_state(fd,step,owner_uid),'capacity_rearm_unproven')
        _publish_rearm(fd,step,_rearm_record(key,filesystem_key,step,proof),owner_uid)
        extent=_file(fd,_step_name(step)+'.reserve',owner_uid)
        try:
            need(0<=os.fstat(extent).st_size<=step['bytes'],'capacity_reserve_changed')
            lease_check();os.posix_fallocate(extent,0,step['bytes']);os.fsync(extent)
            need(os.fstat(extent).st_size==step['bytes'] and os.fstat(extent).st_blocks*512>=step['bytes'],'capacity_allocation_unsupported')
        finally:os.close(extent)
        for n in range(step['inodes']):
            name=_step_name(step)+f'.inode-{n}'
            try:holder=_file(fd,name,owner_uid)
            except FileNotFoundError:holder=_file(fd,name,owner_uid,create=True)
            try:need(os.fstat(holder).st_size==0,'capacity_inode_reserve_changed');os.fsync(holder)
            finally:os.close(holder)
        os.fsync(fd);lease_check()
        os.unlink(_rearm_names(step)[0],dir_fd=fd);os.fsync(fd)
        return dict(plan_sha256=key,filesystem=filesystem_key,step=step_name,reserved_bytes=step['bytes'])
    except OSError as error:raise StorageError('capacity_replenishment_failed') from error
    finally:os.close(fd)
