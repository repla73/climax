"""Test-only authenticated controller/native observation transport.
Never imported by normal installation or package build entrypoints.
"""
import contextlib
import hashlib
import inspect
import json
import os
from pathlib import Path
import stat
import subprocess
import threading

FEATURE = 'migration-fault-observation'
FD_ENV = 'CLIMAX_CONTROLLER_OBSERVATION_FD'
SCHEMA = 'climax.controller-native-observation/1'
MAX_REQUEST = 16384
MAX_RECEIPT = 16384
_TRANSPORT_LOCK = threading.Lock()
SITES = {
 'paths_retention_rename': ('paths', 'rename'),
 'paths_retention_sync': ('paths', 'fsync'),
 'paths_retention_resync': ('paths', 'fsync'),
 'paths_candidate_rename': ('paths', 'rename'),
 'paths_candidate_sync': ('paths', 'fsync'),
 **{f'selection_{kind}_{site}': ('select', operation)
    for kind in ('marker', 'floor')
    for site, operation in (
      ('pending_create','open_create'),('pending_reopen','open_existing'),
      ('pending_read','read'),('pending_seek','seek'),
      ('prefix_write','write'),('remainder_write','write'),
      ('file_sync','fsync'),('rename','rename'),('directory_sync','fsync'),
      ('selected_file_sync','fsync'),('selected_directory_sync','fsync'))},
}
def need(value, code):
    if not value: raise ValueError(code)
def canonical(value):
    return json.dumps(value,sort_keys=True,separators=(',',':'),ensure_ascii=False,allow_nan=False).encode()
def digest(raw): return hashlib.sha256(raw).hexdigest()
def pin(info):
    return {k:getattr(info, 'st_'+k) for k in ('dev','ino','uid','gid','mode','nlink','size')}
def no_duplicates(rows):
    out={}
    for key,value in rows:
        need(key not in out,'observation_duplicate_key');out[key]=value
    return out
def read_request(fd, *, owner=(0,0)):
    need(type(fd) is int and fd>=3,'observation_descriptor')
    before=os.fstat(fd)
    need(stat.S_ISREG(before.st_mode) and (before.st_uid,before.st_gid)==owner
         and stat.S_IMODE(before.st_mode)==0o444 and before.st_nlink==1
         and 0<before.st_size<=MAX_REQUEST,'observation_request_custody')
    raw=os.pread(fd,MAX_REQUEST+1,0)
    need(len(raw)==before.st_size and pin(os.fstat(fd))==pin(before),'observation_request_changed')
    value=json.loads(raw,object_pairs_hook=no_duplicates,
                     parse_constant=lambda _: (_ for _ in ()).throw(ValueError('observation_number')))
    need(canonical(value)==raw,'observation_request_canonical')
    validate_request(value)
    return value,pin(before),digest(raw)
def exact_identity(value, *, directory=False):
    need(type(value) is dict and set(value)=={'dev','ino','uid','gid','mode'},
         'observation_identity_fields')
    need(all(type(n) is int and 0<=n<2**64 for n in value.values()),
         'observation_identity_number')
    need(value['ino']>0 and value['uid']<2**32 and value['gid']<2**32
         and value['mode']<2**32,'observation_identity_range')
    need(stat.S_ISDIR(value['mode']) if directory else
         (stat.S_ISDIR(value['mode']) or stat.S_ISREG(value['mode'])),
         'observation_identity_type')
    return value

def validate_request(v):
    need(type(v) is dict and set(v)=={
      'schema','attempt','transaction_id','action','intent','reader_sha256',
      'site','timing','errno','target','evidence','source','feature','context','provenance'},'observation_request_fields')
    need(v['schema']==SCHEMA and v['feature']==FEATURE,'observation_request_version')
    need(type(v['attempt']) is str and len(v['attempt'])==32 and
         all(c in '0123456789abcdef' for c in v['attempt']),'observation_attempt')
    need(v['site'] in SITES and v['action']==SITES[v['site']][0],'observation_site')
    need(v['timing'] in ('before','after') and v['errno']=='EIO','observation_cut')
    selected=v['site'].endswith(('_selected_file_sync','_selected_directory_sync'))
    need(v['context'] in ('selected_fresh','selected_recovered') if selected else
         v['context']=='operation','observation_context')
    need(type(v['transaction_id']) is str and 0<len(v['transaction_id'])<=128,'observation_transaction')
    for name in ('intent','target','evidence','source'):
        need(type(v[name]) is dict,'observation_binding')
    need(set(v['intent'])=={'path','sha256'},'observation_intent')
    need(set(v['target'])=={'path','parent_identity','before_identity'},'observation_target')
    need(set(v['evidence'])=={'path','identity','custody_root'},'observation_evidence')
    need(set(v['source'])=={'head','tree'},'observation_source')
    provenance=v['provenance'];base={'plan_sha256','composition_sha256'}
    need(type(provenance) is dict and set(provenance) in (base,base|{'predecessor'}),'observation_provenance')
    if 'predecessor' in provenance:
        prior=provenance['predecessor']
        need(type(prior) is dict and set(prior)=={'attempt','request_sha256','hit_sha256'},'observation_predecessor')
        for key,n in (('attempt',32),('request_sha256',64),('hit_sha256',64)):
            x=prior[key];need(type(x) is str and len(x)==n and all(c in '0123456789abcdef' for c in x),
                             'observation_predecessor_digest')
        need(prior['attempt']!=v['attempt'],'observation_predecessor_self')
    for value,n in ((v['provenance']['plan_sha256'],64),(v['provenance']['composition_sha256'],64),
                    (v['reader_sha256'],64),(v['intent']['sha256'],64),
                    (v['source']['head'],40),(v['source']['tree'],40)):
        need(type(value) is str and len(value)==n and
             all(c in '0123456789abcdef' for c in value) and (n!=40 or value!='0'*40),'observation_digest')
    for value in (v['intent']['path'],v['target']['path'],v['evidence']['path']):
        p=Path(value);need(type(value) is str and p.is_absolute() and str(p)==value
                          and '..' not in p.parts,'observation_path')
    need(Path(v['evidence']['path']).name==v['attempt'] and
         Path(v['evidence']['path']).parent.name=='controller-observation',
         'observation_evidence_attempt')
    exact_identity(v['target']['parent_identity'],directory=True)
    if v['target']['before_identity'] is None:
        need(v['site'].endswith('_pending_create'),'observation_absence_site')
    else: exact_identity(v['target']['before_identity'])
    evidence=exact_identity(v['evidence']['identity'],directory=True)
    need(evidence['uid']>0 and stat.S_IMODE(evidence['mode'])==0o700,
         'observation_evidence_mode')
    boundary=v['evidence']['custody_root']
    need(type(boundary) is dict and set(boundary)=={'path','identity'},'observation_custody_root')
    root=Path(boundary['path'])
    need(root.is_absolute() and str(root)==boundary['path'] and '..' not in root.parts
         and Path(v['evidence']['path']).is_relative_to(root),'observation_custody_scope')
    root_identity=exact_identity(boundary['identity'],directory=True)
    need(root_identity['uid']==root_identity['gid']==0 and
         stat.S_IMODE(root_identity['mode']) in (0o700,0o755),'observation_custody_identity')
    return v

PLAN_SCHEMA = 'climax.controller-native-cut-plan/1'
def validate_plan(plan):
    """Content contract only; the root descriptor must independently authenticate it.
    No future intent, pending inode or synthesized durable state is accepted here.
    """
    fields={'schema','attempt','action','site','timing','context','source','reader_sha256','composition_sha256'}
    need(type(plan) is dict and set(plan) in (fields,fields|{'predecessor_attempt'}),'observation_plan_fields')
    if 'predecessor_attempt' in plan:
        prior=plan['predecessor_attempt']
        need(type(prior) is str and len(prior)==32 and prior!=plan['attempt'] and
             all(c in '0123456789abcdef' for c in prior),'observation_plan_predecessor')
    need(plan['schema']==PLAN_SCHEMA,'observation_plan_schema')
    need(type(plan['attempt']) is str and len(plan['attempt'])==32 and
         all(c in '0123456789abcdef' for c in plan['attempt']),'observation_plan_attempt')
    need(plan['site'] in SITES and plan['action']==SITES[plan['site']][0] and
         plan['timing'] in ('before','after'),'observation_plan_selection')
    selected=plan['site'].endswith(('_selected_file_sync','_selected_directory_sync'))
    need(plan['context'] in ('selected_fresh','selected_recovered') if selected else
         plan['context']=='operation','observation_plan_context')
    need(type(plan['source']) is dict and set(plan['source'])=={'head','tree'},'observation_plan_source')
    for value,n in ((plan['source']['head'],40),(plan['source']['tree'],40),
                    (plan['reader_sha256'],64),(plan['composition_sha256'],64)):
        need(type(value) is str and len(value)==n and value!='0'*n and
             all(c in '0123456789abcdef' for c in value),'observation_plan_digest')
    return plan

def bind_plan_request(plan,realized):
    """Bind already observed intent/target to a previously authenticated cut plan.
    Does not create a request, change files, or authorize caller-supplied plans.
    """
    validate_plan(plan)
    need(type(realized) is dict and 'provenance' not in realized,'observation_plan_already_bound')
    for key in ('attempt','action','site','timing','context','source','reader_sha256'):
        need(realized.get(key)==plan[key],'observation_plan_changed')
    result=dict(realized,provenance={'plan_sha256':digest(canonical(plan)),
                'composition_sha256':plan['composition_sha256']})
    validate_request(result)
    return result

class NativeTransport:
    """Augment exactly one verified native_call spawn; never rewrite its reader.
    expected_args/kwargs must be independently derived from the real action,
    locator, original lease tuple and release, not captured from an arbitrary spawn.
    """
    def __init__(self, real_popen, expected_args, expected_kwargs, request_fd, request, caller_code=None):
        self.real=real_popen;self.args=expected_args;self.kwargs=expected_kwargs
        self.fd=request_fd;self.request=request;self.active=False;self.used=False
        self.caller_code=caller_code
    def __call__(self,*args,**kwargs):
        if not self.active or (self.caller_code is not None and
                inspect.currentframe().f_back.f_code is not self.caller_code):
            return self.real(*args,**kwargs)
        need(not self.used and args==self.args and kwargs==self.kwargs,'observation_native_spawn_changed')
        need(set(kwargs)=={'user','group','extra_groups','cwd','pass_fds','stdin','stdout','stderr','env'},
             'observation_native_kwargs')
        need(kwargs['user']>0 and kwargs['group']>0 and kwargs['extra_groups']==[],
             'observation_native_identity')
        leases=kwargs['pass_fds']
        need(type(leases) is tuple and len(set(leases))==len(leases) and
             self.fd not in leases and self.fd not in (0,1,2),'observation_descriptor_overlap')
        need(all(kwargs[k] is subprocess.PIPE for k in ('stdin','stdout','stderr')),
             'observation_native_stdio')
        need(FD_ENV not in kwargs['env'],'observation_duplicate_request')
        observed,identity,sha=read_request(self.fd)
        need(observed==self.request,'observation_request_replaced')
        new=dict(kwargs);new['env']={**kwargs['env'],FD_ENV:str(self.fd)}
        new['pass_fds']=(*leases,self.fd)
        self.used=True
        result=self.real(*args,**new)
        try:
            current,after,after_sha=read_request(self.fd)
            need(current==observed and after==identity and after_sha==sha,'observation_request_changed')
        except BaseException:
            # Until this wrapper returns, native_call has not acquired child.
            # Own cleanup here; never leave an untracked spawned native writer.
            try:
                result.terminate()
                try: result.wait(timeout=1)
                except subprocess.TimeoutExpired:
                    result.kill();result.wait(timeout=1)
            except BaseException as cleanup:
                raise RuntimeError('observation_child_cleanup_incomplete') from cleanup
            raise
        return result
    @contextlib.contextmanager
    def scoped(self):
        need(not self.active,'observation_nested_transport')
        self.active=True
        try:yield self
        finally:self.active=False

def verify_release_binding(*,source,base_receipt,observer_receipt,manifest,manifest_raw,reader_raw):
    """Pure contract; assembly/build is a separate managed operation.
    Both receipts must already have been authenticated against their original
    managed build inputs; this does not turn caller-supplied JSON into authority.
    """
    need(canonical(manifest)==manifest_raw,'observation_manifest_canonical')
    need(base_receipt['source']==source==observer_receipt['source'],'observation_mixed_source')
    need(observer_receipt['features']==[FEATURE],'observation_features')
    need(observer_receipt['binary']=={'path':'bin/climax-broker-service',
         'sha256':digest(reader_raw),'bytes':len(reader_raw)},'observation_binary')
    rows=[r for r in manifest['files'] if r['path']=='bin/climax-broker-service']
    need(len(rows)==1 and rows[0]['sha256']==digest(reader_raw)
         and rows[0]['bytes']==len(reader_raw) and rows[0]['mode']==0o555,
         'observation_manifest_reader')
    return {'schema':'climax.controller-observation-release/1','source':source,
      'features':[FEATURE],'manifest_sha256':digest(manifest_raw),
      'reader_sha256':digest(reader_raw),'original_package_qualification':False}


def invoke_with_request(real_native, publication, lease_names, request_fd, request, *args, **kwargs):
    """Test fixture wrapper around the unchanged authenticated native_call.
    Caller supplies the independently authenticated descriptor and held request.
    This function never constructs/relaxes an intent, lease or release manifest.
    Only the direct Popen in the original native_call receives the request FD.
    """
    need(real_native.__name__=='native_call' and real_native.__module__==publication.__name__,
         'observation_native_function')
    bound=inspect.signature(real_native).bind(*args,**kwargs);bound.apply_defaults()
    a=bound.arguments
    need(set(a)=={'system','release','manifest','locator','intent','leases','stopped','code','action','reference'},
         'observation_native_signature')
    validate_request(request)
    value,identity,request_sha=read_request(request_fd)
    need(value==request,'observation_request_changed')
    action=a['action'];intent=a['intent'];v=intent.value
    need(action==request['action'] and action in ('paths','select'),'observation_native_action')
    intent.check()
    need(v['transaction_id']==request['transaction_id'] and str(intent.path)==request['intent']['path']
         and digest(canonical(v))==request['intent']['sha256']
         and v['reader']['broker_image_sha256']==request['reader_sha256'],
         'observation_actual_intent')
    locator=a['locator'];uid=locator['accounts']['host']['uid'];gid=locator['native_group']['gid']
    names=tuple(lease_names)
    need(len(names)==5 and len(set(names))==5 and set(a['leases'])==set(names),
         'observation_original_leases')
    argument=publication._NATIVE_ACTIONS[action][0]
    expected_args=([str(Path(a['release'])/'bin/climax-broker-service'),argument],)
    expected_kwargs=dict(user=uid,group=gid,extra_groups=[],cwd=Path(locator['layout']['host_root']),
        pass_fds=tuple(a['leases'][name] for name in names),
        stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.PIPE,
        env={'PATH':'/usr/bin:/bin','LANG':'C','LC_ALL':'C',
             **{name:str(a['leases'][name]) for name in names}})
    original=subprocess.Popen
    need(not isinstance(original,NativeTransport),'observation_nested_transport')
    transport=NativeTransport(original,expected_args,expected_kwargs,request_fd,request,
                              caller_code=real_native.__code__)
    need(_TRANSPORT_LOCK.acquire(blocking=False),'observation_concurrent_native_call')
    try:
        subprocess.Popen=transport
        with transport.scoped():result=real_native(*args,**kwargs)
    finally:
        # real_native owns child lifetime after wrapper return. Never mask its
        # original injected failure with a later request validation exception.
        subprocess.Popen=original
        _TRANSPORT_LOCK.release()
    need(transport.used,'observation_native_spawn_missing')
    current,after,after_sha=read_request(request_fd)
    need(current==value and after==identity and after_sha==request_sha,'observation_request_changed')
    return result


def target_for_plan(plan,intent):
    """Pure source-matched target derivation; plan never supplies an arbitrary path.
    The caller must have authenticated intent and must pin the returned real inode.
    For selected_fresh file barriers, identity_source names the genuine pending
    inode which production rename will install, never a synthesized future inode.
    """
    validate_plan(plan)
    state=Path(intent['state']);source=Path(intent['source']['path']);candidate=Path(intent['candidate']['path'])
    for path in (state,source,candidate):
        need(path.is_absolute() and '..' not in path.parts,'observation_intent_path')
    need(source.parent==state and candidate.parent==state,'observation_intent_layout')
    site=plan['site']
    if site.startswith('paths_'):
        target=source if site=='paths_retention_rename' else candidate if site=='paths_candidate_rename' else state
        return target,target
    kind='marker' if site.startswith('selection_marker_') else 'floor'
    final=source/'MIGRATION' if kind=='marker' else state/'broker-floor.json'
    pending=final.with_suffix('.pending')
    if site.endswith('_directory_sync'):
        return final.parent,final.parent
    if site.endswith('_selected_file_sync'):
        return final,pending if plan['context']=='selected_fresh' else final
    return pending,pending
