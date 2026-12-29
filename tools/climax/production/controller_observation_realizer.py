"""Test-only realization of one predeclared cut on an authenticated original.
No CLI. Call only under the serialized controller fixture and original leases.
This module neither starts/replays a native owner nor changes an existing record.
"""
import contextlib
import json
import os
from pathlib import Path
import stat
import controller_native_observation as native

need=native.need

def identity(m):return {k:getattr(m,'st_'+k) for k in ('dev','ino','uid','gid','mode')}
def stamp(m):return (identity(m),m.st_size,m.st_nlink,m.st_mtime_ns,m.st_ctime_ns)

@contextlib.contextmanager
def directory_chain(path,boundary,uid,expected_boundary):
    path=Path(path);boundary=Path(boundary)
    need(path.is_absolute() and path==Path(str(path)) and '..' not in path.parts
         and path.is_relative_to(boundary),'observation_realizer_scope')
    held=[];fd=os.open('/',os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW|os.O_CLOEXEC)
    held.append((Path('/'),fd,identity(os.fstat(fd))))
    try:
        at=Path('/')
        for name in path.parts[1:]:
            at/=name
            child=os.open(name,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW|os.O_CLOEXEC,dir_fd=fd)
            held.append((at,child,identity(os.fstat(child))));fd=child
        def check():
            for at,handle,pin in held:
                need(identity(os.fstat(handle))==pin and identity(at.lstat())==pin,'observation_realizer_directory_changed')
                inside=at.is_relative_to(boundary)
                ordinary=pin['mode']&0o022==0 and pin['uid'] in ((0,uid) if inside else (0,))
                sticky=not inside and at==Path('/tmp') and pin['uid']==pin['gid']==0 and stat.S_IMODE(pin['mode'])==0o1777
                need(ordinary or sticky,'observation_realizer_directory_custody')
                if at==boundary:
                    need(pin==expected_boundary and pin['uid']==pin['gid']==0 and stat.S_IMODE(pin['mode']) in (0o700,0o755),
                         'observation_realizer_boundary')
        check();yield fd,identity(os.fstat(fd)),check;check()
    finally:
        for _,handle,_ in reversed(held):os.close(handle)

def read_record(parent,name,owner,mode,limit):
    fd=os.open(name,os.O_RDONLY|os.O_NONBLOCK|os.O_NOFOLLOW|os.O_CLOEXEC,dir_fd=parent)
    try:
        before=os.fstat(fd)
        need(stat.S_ISREG(before.st_mode) and before.st_uid==owner and stat.S_IMODE(before.st_mode)==mode
             and before.st_nlink==1 and 0<before.st_size<=limit,'observation_realizer_record')
        raw=os.pread(fd,limit+1,0)
        need(len(raw)==before.st_size and stamp(os.fstat(fd))==stamp(before)
             and stamp(os.stat(name,dir_fd=parent,follow_symlinks=False))==stamp(before),'observation_realizer_record_changed')
        value=json.loads(raw,object_pairs_hook=native.no_duplicates)
        need(native.canonical(value)==raw,'observation_realizer_canonical')
        return value,raw
    finally:os.close(fd)

def observed(parent,name):
    try:m=os.stat(name,dir_fd=parent,follow_symlinks=False)
    except FileNotFoundError:return None
    need(stat.S_ISREG(m.st_mode) or stat.S_ISDIR(m.st_mode),'observation_realizer_target_kind')
    return identity(m)

def create_directory(parent,name,uid,gid):
    os.mkdir(name,0o700,dir_fd=parent)
    fd=os.open(name,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW|os.O_CLOEXEC,dir_fd=parent)
    try:
        os.fchown(fd,uid,gid);os.fchmod(fd,0o700);os.fsync(fd);os.fsync(parent)
        pin=identity(os.fstat(fd))
        need(pin==identity(os.stat(name,dir_fd=parent,follow_symlinks=False)),'observation_realizer_new_directory')
        return pin
    finally:os.close(fd)

def verify_predecessor(plan,campaign,request,hit,current_intent,target_identity,target_path,target_parent):
    """Pure linkage after real child quiescence and held-record reads by caller."""
    prior=plan['predecessor_attempt']
    need(prior in campaign and campaign[prior]['attempt']==prior,'observation_prior_plan')
    native.validate_request(request)
    need(request['attempt']==prior and request['provenance']['plan_sha256']==native.digest(native.canonical(campaign[prior]))
         and request['provenance']['composition_sha256']==plan['composition_sha256'], 'observation_prior_request')
    for key in ('attempt','action','site','timing','context','source','reader_sha256'):
        need(request[key]==campaign[prior][key],'observation_prior_selection')
    need(request['target']['parent_identity']==target_parent,'observation_prior_parent')
    need(hit.get('schema')=='climax.controller-native-observation-hit/1' and hit.get('request')==request
         and hit.get('request_sha256')==native.digest(native.canonical(request))
         and hit.get('timing')==request['timing'] and hit.get('kernel_fault_injected') is False,
         'observation_prior_hit')
    need(request['transaction_id']==current_intent['transaction_id']
         and request['intent']['sha256']==native.digest(native.canonical(current_intent))
         and request['source']==plan['source'] and request['reader_sha256']==plan['reader_sha256'],
         'observation_prior_original')
    # Later pending operations depend only on a successful real creation of this
    # exact retained inode. Do not reuse an arbitrary earlier syscall receipt.
    need(request['site'].endswith('_pending_create') and request['timing']=='after'
         and hit.get('call_returned_success') is True
         and hit.get('observed_path')==str(target_path)
         and hit.get('observed_identity')==target_identity,'observation_prior_inode')
    return {'attempt':prior,'request_sha256':native.digest(native.canonical(request)),
            'hit_sha256':native.digest(native.canonical(hit))}

@contextlib.contextmanager
def realize_request(plan,campaign,intent,fixture_boundary,state_boundary,quiescent_check):
    """Create one EXCL request, yield held FD, retain it and evidence on all exits.
    campaign and boundary must come from the authenticated fixture descriptor.
    quiescent_check must inspect real prior child lifecycle, not a JSON claim.
    """
    need(os.getuid()==os.geteuid()==0,'observation_realizer_root')
    native.validate_plan(plan)
    need(campaign.get(plan['attempt'])==plan and callable(quiescent_check),'observation_realizer_campaign')
    quiescent_check();intent.check();v=intent.value
    need(v['schema']=='climax.broker-migration-intent/1' and v['reader']['broker_image_sha256']==plan['reader_sha256'],
         'observation_realizer_intent')
    need(type(fixture_boundary) is dict and set(fixture_boundary)=={'path','identity'},'observation_boundary_binding')
    boundary=Path(fixture_boundary['path']);boundary_pin=native.exact_identity(fixture_boundary['identity'],directory=True)
    need(identity(boundary.lstat())==boundary_pin,'observation_boundary_changed')
    need(type(state_boundary) is dict and set(state_boundary)=={'path','identity'} and
         state_boundary['path']=='/var/lib/climax','observation_state_boundary_binding')
    state_root=Path(state_boundary['path']);state_pin=native.exact_identity(state_boundary['identity'],directory=True)
    need(identity(state_root.lstat())==state_pin,'observation_state_boundary_changed')
    state=Path(v['state']);host=state.parent
    need(host.is_relative_to(state_root) and all(Path(v[k]['path']).is_relative_to(state_root) for k in ('source','candidate')),
         'observation_realizer_original_scope')
    uid=v['source']['root']['uid'];gid=v['source']['root']['gid']
    target,identity_source=native.target_for_plan(plan,v)
    requests=boundary/'observation-requests';evidence_parent=host/'controller-observation'
    # Both fixed parents are staged before the campaign. Never repair/recreate
    # them here or accept a plan-provided locator.
    with directory_chain(requests,boundary,uid,boundary_pin) as (rfd,rpin,rcheck), directory_chain(evidence_parent,state_root,uid,state_pin) as (efd,epin,echeck), directory_chain(identity_source.parent,state_root,uid,state_pin) as (sfd,_,scheck), directory_chain(target.parent,state_root,uid,state_pin) as (tfd,tpin,tcheck):
        need(rpin['uid']==rpin['gid']==0 and stat.S_IMODE(rpin['mode'])==0o700,'observation_request_parent')
        need(epin['uid']==uid and epin['gid']==gid and stat.S_IMODE(epin['mode'])==0o700,'observation_evidence_parent')
        before=observed(sfd,identity_source.name)
        create=plan['site'].endswith('_pending_create')
        need((before is None) if create else (before is not None),'observation_realizer_target_state')
        prior=None
        if 'predecessor_attempt' in plan:
            prior_id=plan['predecessor_attempt']
            old,old_raw=read_record(rfd,prior_id+'.json',0,0o444,native.MAX_REQUEST)
            with directory_chain(evidence_parent/prior_id,state_root,uid,state_pin) as (pfd,_,pcheck):
                hit,hit_raw=read_record(pfd,'hit.json',uid,0o600,native.MAX_RECEIPT)
                prior=verify_predecessor(plan,campaign,old,hit,v,before,identity_source,identity(os.fstat(sfd)));pcheck()
        elif identity_source.name.endswith('.pending') and not create:
            raise ValueError('observation_realizer_predecessor_required')
        if identity_source!=target:
            need(prior is not None and plan['context']=='selected_fresh','observation_realizer_future_inode')
        evidence=evidence_parent/plan['attempt'];ep=create_directory(efd,plan['attempt'],uid,gid)
        request=native.bind_plan_request(plan,{'schema':native.SCHEMA,'attempt':plan['attempt'],
            'transaction_id':v['transaction_id'],'action':plan['action'],
            'intent':{'path':str(intent.path),'sha256':native.digest(native.canonical(v))},
            'reader_sha256':plan['reader_sha256'],'site':plan['site'],'timing':plan['timing'],
            'errno':'EIO','context':plan['context'],
            'target':{'path':str(target),'parent_identity':tpin,'before_identity':before},
            'evidence':{'path':str(evidence),'identity':ep,
                'custody_root':{'path':str(state_root),'identity':state_pin}},
            'source':plan['source'],'feature':native.FEATURE})
        if prior is not None:request['provenance']['predecessor']=prior
        native.validate_request(request);raw=native.canonical(request);need(len(raw)<=native.MAX_REQUEST,'observation_request_bound')
        name=plan['attempt']+'.json';fd=os.open(name,os.O_RDWR|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW|os.O_CLOEXEC,0o600,dir_fd=rfd)
        try:
            offset=0
            while offset<len(raw):offset+=os.write(fd,raw[offset:])
            os.fchmod(fd,0o444);os.fsync(fd);os.fsync(rfd)
            intent.check();quiescent_check();rcheck();echeck();scheck();tcheck()
            need(observed(sfd,identity_source.name)==before,'observation_realizer_target_changed')
            readfd=os.open(name,os.O_RDONLY|os.O_NOFOLLOW|os.O_CLOEXEC,dir_fd=rfd)
            try:
                need(stamp(os.fstat(readfd))==stamp(os.fstat(fd)),'observation_request_reopen')
                yield readfd,request
            finally:os.close(readfd)
        finally:os.close(fd)
