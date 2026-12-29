"""Explicit, crash-resumable installation admission, loaded by verified host.py.

Only lifecycle records and the selected runtime pointer are published here.
Native stores, original leases, generations, floors and operation truth remain
with their owners. No SQL migration, repair, grant or settlement is performed.
"""
from contextlib import ExitStack, contextmanager
import copy
import fcntl
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import sys

SCHEMA = 'climax.production-activation/1'
REQUEST = 'climax.activation-request/1'
REQUEST_FIELDS = {'schema','transaction_id','expected_binding','expected_activation','candidate','fallback','current','mode','retained','enabled_writes','required_recovery','authority','qualification'}


def sha(value):
    return hashlib.sha256(h.canonical(value)).hexdigest()


def digest(value):
    h.require(isinstance(value,str) and re.fullmatch('[0-9a-f]{64}',value),'activation_digest')
    return value


def replacement_fence(request):
    return dict(schema='climax.execution-replacement/1',transaction_id=request['transaction_id'],
                expected_binding=request['expected_binding'],expected_activation=request['expected_activation'],
                current=request['current'])


def closure_api():
    # All imports are pinned to this already verified package, including the
    # closure helper's late runtime imports. No candidate code/search-path plugin.
    h._pin_package_imports()
    directory=Path(__file__).parent
    modules={}
    names=['release_compatibility','release_closure','runtime_contract']
    previous={name:sys.modules.get(name) for name in names}
    try:
        for name in names:
            spec=importlib.util.spec_from_file_location(name,directory/(name+'.py'))
            module=importlib.util.module_from_spec(spec);sys.modules[name]=module
            spec.loader.exec_module(module);modules[name]=module
    finally:
        for name,prior in previous.items():
            if prior is None:sys.modules.pop(name,None)
            else:sys.modules[name]=prior
    def invoke(function,*args,**kwargs):
        previous={name:sys.modules.get(name) for name in names}
        try:
            sys.modules.update(modules)
            return function(*args,**kwargs)
        finally:
            for name,prior in previous.items():
                if prior is None:sys.modules.pop(name,None)
                else:sys.modules[name]=prior
    @contextmanager
    def module_scope():
        # Scoped consumers must see the exact owner class, not a second import
        # of the same source file. No module/proof survives this invocation.
        previous={name:sys.modules.get(name) for name in names}
        try:
            sys.modules.update(modules)
            yield
        finally:
            for name,prior in previous.items():
                if prior is None:sys.modules.pop(name,None)
                else:sys.modules[name]=prior
    return h.types.SimpleNamespace(module_scope=module_scope,**{name:(lambda *args,_function=function,**kwargs:invoke(_function,*args,**kwargs))
        for name,function in vars(modules['release_closure']).items() if callable(function)})


def validate_request(value):
    h.require(isinstance(value,dict) and REQUEST_FIELDS <= set(value) <= REQUEST_FIELDS|{'cohort','purpose','runtime_host'} and value['schema']==REQUEST,'activation_request')
    h.require(value.get('purpose','production') in ['production','qualification'],'installation_purpose')
    if 'cohort' in value:
        h.require(isinstance(value['cohort'],dict) and {'schema','sha256'} <= set(value['cohort']) <= {'schema','sha256','configuration','deployment','administrative'} and value['cohort']['schema']=='climax.root-cohort/1','activation_cohort')
        digest(value['cohort']['sha256'])
        if 'deployment' in value['cohort']:
            validate_deployment(value['cohort']['deployment'],value['mode'],value['enabled_writes'])
        if 'configuration' in value['cohort']:
            expected=value['cohort']['configuration']
            h.require(isinstance(expected,dict) and set(expected)=={'control_revision','desired_revision','desired_sha256'}
                and all(type(expected[k]) is int and expected[k]>=0 for k in ['control_revision','desired_revision']),'activation_configuration_cas')
            digest(expected['desired_sha256'])
        if 'administrative' in value['cohort']:
            admin=value['cohort']['administrative']
            h.require(isinstance(admin,dict) and set(admin)=={'before','successor','funding'}
                and value['expected_activation'] is not None
                and value['cohort'].get('deployment',{}).get('stage')=='execution'
                and (value['mode']=='recovery_only' and admin['before'] is not None and admin['successor'] is None
                     or value['mode']=='active' and admin['successor'] is not None),'activation_administrative_cohort')
            digest(admin['funding'])
            for pin in ('before','successor'):
                if admin[pin] is not None:digest(admin[pin])
    h.require(isinstance(value['transaction_id'],str) and re.fullmatch('[a-zA-Z0-9_-]{1,96}',value['transaction_id']),'activation_transaction')
    for key in ['expected_binding','candidate','current']:digest(value[key])
    if value['fallback'] is not None:digest(value['fallback'])
    if value['expected_activation'] is not None:digest(value['expected_activation'])
    h.require((value['fallback'] is None and value['candidate']==value['current']) or
        (value['fallback'] is not None and value['candidate']!=value['fallback'] and value['current'] in [value['candidate'],value['fallback']]),'activation_pair')
    h.require(value['mode'] in ['active','recovery_only','initializing'],'activation_mode')
    h.require(isinstance(value['retained'],list) and len(value['retained'])<=256 and len(set(value['retained']))==len(value['retained']),'activation_retention')
    for identity in value['retained']:digest(identity)
    for field in ['enabled_writes','required_recovery']:
        h.require(isinstance(value[field],dict) and set(value[field])<={'broker','supervisor','authority'},'activation_domains')
        for names in value[field].values():
            h.require(isinstance(names,list) and len(names)<=256 and all(isinstance(v,str) for v in names) and len(names)==len(set(names)),'activation_capabilities')
    authority=value['authority']
    h.require(authority is None or (isinstance(authority,dict) and set(authority)=={'root','data','restore_from'}),'activation_authority')
    if authority:
        for name in ['root','data']:
            h.require(isinstance(authority[name],str) and Path(authority[name]).is_absolute(),'activation_authority')
    q=value['qualification'];h.require(isinstance(q,dict) and set(q)=={'path','sha256'},'activation_qualification')
    digest(q['sha256']);h.require(isinstance(q['path'],str) and Path(q['path']).is_absolute(),'activation_qualification')
    if 'runtime_host' in value:
        h.require('cohort' in value and 'deployment' in value['cohort'] and isinstance(value['runtime_host'],dict),'activation_runtime_host')
    return value


def validate_deployment(value,mode,writes):
    h.require(isinstance(value,dict) and set(value)=={'schema','stage','units','features'}
        and value['schema']=='climax.deployment-cohort/1','activation_deployment')
    stage=value['stage'];units=value['units'];features=value['features']
    h.require(stage in ['initializing','management','execution'] and isinstance(units,list)
        and units==sorted(set(units)) and set(units)<={'climax-authority.service','climax-host.service','climax-connections.service'}
        and isinstance(features,list) and features==sorted(set(features)) and 'core' in features
        and set(features)<={'core','openai','cloudflare','tailscale'},'activation_deployment')
    expected=[] if stage=='initializing' else ['climax-authority.service']
    if stage=='execution':expected+=['climax-host.service']
    h.require(set(units)==set(expected)|({'climax-connections.service'} if stage=='execution' and len(features)>1 else set())
        and (mode in ['initializing','recovery_only'] if stage=='initializing' else mode in ['active','recovery_only'])
        and (stage=='execution' or features==['core']),'activation_deployment')
    if stage=='management':
        h.require(set(writes.get('authority',[]))<={'control-authority/2','configuration/3','permission-group/1',
                'authority.access-projection/2','authority.management-archive/1','authority.funded-revocation/1'}
            and set(writes.get('broker',[]))<={'broker.native-policy/1','broker.checkpoint/1','broker.migrated-history/1',
                'broker.completion-capacity/1','broker.output-collection/1'}
            and set(writes.get('supervisor',[]))<={'supervisor.completion-capacity/1'},'management_execution_denied')
    return value


def private_directory(path):
    """Publish or reuse a lifecycle directory only after its parent barrier."""
    if not path.exists():path.mkdir(mode=0o700)
    h.path_check(path,True)
    # An existing entry can be a mkdir whose parent fsync failed last time.
    h.upgrade_api().sync(path.parent)


def publication_barrier(path,temporary=None):
    """Finish a new or previously renamed record before depending on it."""
    h.path_check(path)
    with path.open('rb') as file:os.fsync(file.fileno())
    h.upgrade_api().sync(path.parent)
    if temporary is not None and temporary.parent!=path.parent:
        h.path_check(temporary.parent,True)
        h.upgrade_api().sync(temporary.parent)


def atomic(path,value,check,checkpoint,label,temporary=None):
    """Same transaction resumes a complete or prefix-written private successor."""
    check();h.path_check(path.parent,True)
    raw=publication_bytes(value); temporary=temporary or path.with_name(path.name+'.pending')
    if temporary.exists():
        h.path_check(temporary); prior=temporary.read_bytes()
        h.require(raw.startswith(prior),'activation_pending_conflict')
        mode='ab'
    else:prior=b'';mode='xb'
    with temporary.open(mode) as file:
        os.chmod(temporary,0o600)
        file.write(raw[len(prior):]);file.flush();checkpoint(label+'.written')
        os.fsync(file.fileno());checkpoint(label+'.fsynced')
    check();os.replace(temporary,path);checkpoint(label+'.renamed')
    publication_barrier(path,temporary);checkpoint(label+'.durable')


def staging_path(root,request,kind):
    # An incomplete first intent is unreferenced until canonical rename. Keep
    # it in its own transaction namespace so a different explicit transaction
    # cannot collide with, interpret or delete opaque abandoned bytes.
    directory=root/'lifecycle/pending-intents'
    private_directory(directory)
    h.require(kind in ['transition','abort'],'activation_staging_kind')
    return directory/(request['transaction_id']+'.'+kind+'.pending')


@contextmanager
def lease(root, *, existing=False):
    directory=root/'lifecycle'
    if existing:h.path_check(directory,True)
    else:private_directory(directory)
    path=directory/'writer.lock'
    if existing:h.path_check(path)
    fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_CLOEXEC|(0 if existing else os.O_CREAT),0o600)
    with os.fdopen(fd,'rb') as held:
        h.path_check(path); h.require(os.fstat(held.fileno()).st_size==0,'activation_lock')
        pin=path.stat();opened=os.fstat(held.fileno())
        h.require((pin.st_dev,pin.st_ino)==(opened.st_dev,opened.st_ino),'activation_lock_changed')
        fcntl.flock(held,fcntl.LOCK_EX|fcntl.LOCK_NB)
        current=path.stat();h.require((current.st_dev,current.st_ino)==(pin.st_dev,pin.st_ino),'activation_lock_changed')
        os.fsync(held.fileno());h.upgrade_api().sync(directory)
        def identity(path):
            m=path.lstat();return (m.st_dev,m.st_ino,m.st_uid,m.st_gid,m.st_mode)
        parents={path:identity(path) for path in [root,directory]}
        def unchanged():
            h.path_check(root,True);h.path_check(directory,True);h.path_check(path)
            current=path.stat();opened=os.fstat(held.fileno())
            h.require(all(identity(p)==expected for p,expected in parents.items())
                and (current.st_dev,current.st_ino,current.st_size)==(pin.st_dev,pin.st_ino,0)
                and (opened.st_dev,opened.st_ino)==(pin.st_dev,pin.st_ino),'activation_lock_changed')
        yield unchanged
        unchanged()


@contextmanager
def borrowed_existing_lease(root,fd):
    """Borrow only the authenticated root peer's exact existing native OFD.

    Parent and helper share this description, so every close is close-only.
    Never flock(LOCK_UN), unlock/reacquire, create, or replace writer.lock.
    """
    h.require(type(fd) is int and fd>=3,'admin_writer_descriptor')
    path=root/'lifecycle/writer.lock';directory=path.parent
    h.path_check(root,True);h.path_check(directory,True);h.path_check(path)
    def stamp(m):return (m.st_dev,m.st_ino,m.st_uid,m.st_gid,m.st_mode,m.st_nlink,m.st_size)
    original=stamp(os.fstat(fd));parents={p:stamp(p.lstat())[:5] for p in [root,directory]}
    held=os.dup(fd)
    try:
        def check():
            h.path_check(root,True);h.path_check(directory,True);h.path_check(path)
            meta=os.fstat(held)
            h.require(stat.S_ISREG(meta.st_mode) and stat.S_IMODE(meta.st_mode)==0o600
                and meta.st_uid==os.geteuid() and meta.st_gid==os.getegid() and meta.st_nlink==1 and meta.st_size==0
                and fcntl.fcntl(held,fcntl.F_GETFL)&os.O_ACCMODE==os.O_RDONLY
                and stamp(meta)==stamp(os.fstat(fd))==stamp(path.lstat())==original
                and all(stamp(p.lstat())[:5]==value for p,value in parents.items()),'admin_writer_changed')
        check();fcntl.flock(held,fcntl.LOCK_EX|fcntl.LOCK_NB);check()
        os.fsync(held);h.upgrade_api().sync(directory)
        yield check
        check()
    finally:os.close(held)


def selection(root):
    path=root/'lifecycle/activation.json'
    floor=root/'lifecycle/floor.json'
    if not path.exists():
        h.require(not floor.exists(),'activation_floor_without_record');return None
    value=h.load(path);observed=h.load(floor)
    h.require(value.get('schema')==SCHEMA and value['root']==str(root),'activation_record')
    h.require(observed==dict(schema='climax.activation-floor/1',epoch=value['epoch'],activation_digest=sha(value)),'activation_floor')
    return value


def artifact_guard(releases,retained,catalogue=None):
    paths=[]
    for identity in retained:
        directory=releases/identity
        if catalogue is not None and catalogue.scope(directory,identity) is not None:continue
        paths.extend([directory,*directory.rglob('*')])
    def stamp(path):
        m=path.lstat();return (m.st_dev,m.st_ino,m.st_mode,m.st_uid,m.st_gid,m.st_nlink,m.st_size,m.st_mtime_ns,m.st_ctime_ns)
    pins={path:stamp(path) for path in paths}
    def check():
        h.require(all(stamp(path)==pin for path,pin in pins.items()),'activation_artifact_changed')
        if catalogue is not None:catalogue.check(releases,retained)
    return check


@contextmanager
def inspect_authority(target,locator,*,inspection=None,scratch=None):
    argv=[str(target/'bin/climax-authority'),'inspect',locator['root'],'--data',locator['data'],'--hold']
    api=h.upgrade_api()
    env={'PATH':'/usr/bin:/bin','LANG':'C.UTF-8'}
    if scratch is not None:env['TMPDIR']=str(scratch.path)
    if inspection is not None:api._inspection_checkpoint(inspection['cancelled'],inspection['deadline'])
    try:
        child=subprocess.Popen(argv,stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.PIPE,
            env=env,**({'pass_fds':(scratch.lease_fd,)} if scratch is not None else {}))
    except OSError as error:
        raise h.startup_failure(error,'authority','inspect-authority','spawn') from error
    # Cleanup owns the child before tracking, diagnostics, or protocol setup.
    phase=None
    try:
        if inspection is not None:api._inspection_checkpoint(inspection['cancelled'],inspection['deadline'])
        if scratch is not None:scratch.track(child)
        # Diagnostics attribute only protocol errors, not the caller's body.
        with h.child_diagnostics(child,'authority','inspect-authority',attribute=False,cleanup_owner=True) as phase:
            try:
                phase.value='read';report=(h.frame_read(child.stdout) if inspection is None else api._inspection_frame_read(child.stdout,inspection['policy'],inspection['cancelled'],inspection['deadline']))
                h.require(report.get('schema')=='climax.authority-inspection/1','activation_authority_inspection')
            except Exception as error:raise phase.diagnose(error) from error
            def check():
                try:
                    phase.value='check';h.require(child.poll() is None,'activation_authority_snapshot')
                    (h.frame_write(child.stdin,{'action':'check'}) if inspection is None else api._inspection_frame_write(child.stdin,{'action':'check'},inspection['deadline'],inspection['cancelled']));answer=(h.frame_read(child.stdout) if inspection is None else api._inspection_frame_read(child.stdout,inspection['policy'],inspection['cancelled'],inspection['deadline']))
                    h.require(answer==dict(checked=True,owner=report['owner'],floor=report['floor']),'activation_authority_snapshot')
                except Exception as error:raise phase.diagnose(error) from error
            check();yield report,check
    finally:
        if phase is not None and not __import__('sys').exc_info()[0]:phase.value='exit'
        try:
            if inspection is None:h.finish_child(child,seconds=5)
            else:api._finish_inspection_child(child,inspection['cancelled'],abort_on_failure=True)
        except Exception as error:
            if phase is None:raise
            raise phase.diagnose(error) from error



@contextmanager
def inspections(root,target,request,*,inspection=None,migration=None):
    if inspection is not None and inspection['deadline'] is None:
        inspection=dict(inspection,deadline=h.time.monotonic()+inspection['policy']['wait_ms']/1000)
    with ExitStack() as stack:
        reports={};checks=[];api=h.upgrade_api()
        scratch=(stack.enter_context(api._activation_inspection_scratch(root)) if inspection is not None else None)
        if (root/'config/enrollment.json').exists():
            e=api.effective_enrollment(h.load(root/'config/enrollment.json'))
            options=({'initial_ready_observation':inspection['policy'],'cancelled':inspection['cancelled'],
                      'deadline':inspection['deadline'],'inspection_scratch':scratch} if inspection is not None else {})
            if migration is not None:options['migration']=migration
            result,check=stack.enter_context(api.inspect_owners(root,target,e,**options))
            for domain,report in result.items():
                h.require(report['outcome']=='compatible','activation_'+report['outcome'])
                reports[domain]=report
            checks.append(check)
        if request['authority'] is not None:
            report,check=stack.enter_context(inspect_authority(target,request['authority'],**({'inspection':inspection,'scratch':scratch} if inspection is not None else {})))
            reports['authority']=report;checks.append(check)
        h.require(reports,'activation_no_domains')
        def check():
            for verify in checks:verify()
        yield reports,check


def initialization_description(root,reports):
    return dict(enrollment_sha256=h.sha(root/'config/enrollment.json'),domains={d:r['reservation'] for d,r in reports.items()})


@contextmanager
def initializing(root,target,request,old):
    # This is fresh-domain creation admission, never inspection of an existing
    # store. Partial creation may only resume after this record is committed,
    # through the opaque native InitializationAdmission and its own journal.
    h.require(request['authority'] is None and old['revision']==0 and old['bootstrap_sha256'] is None
        and old['release']==old['durable_release']==request['current'],'initialization_source')
    e=h.load(root/'config/enrollment.json')
    h.require(e.get('schema') in ['climax.packaged-native-host/1','climax.packaged-native-host/2']
        and e['workspace']==str(root/'workspace'),'initialization_enrollment')
    for directory in [root/'state',root/'workspace',root/'lifecycle']:h.path_check(directory,True)
    paths={'broker':(root/'state/broker',root/'state/broker-floor.json'),
           'supervisor':(root/'workspace/receipts',root/'state/supervisor-floor.json')}
    def absent():
        h.require(not list((root/'state').iterdir()) and not (root/'workspace/receipts').exists()
            and not (root/'workspace/receipts').is_symlink(),'initialization_existing_or_partial_domain')
    absent();reports={}
    for domain,(store,floor) in paths.items():
        image=target/h.upgrade_api().ROLES[domain]
        h.require(e['components'][domain]['build_digest']==h.sha(image),'initialization_owner_image')
        journal=root/'lifecycle'/('genesis-'+domain+'.json')
        pending=journal.with_suffix('.pending');lock=journal.with_suffix('.lock')
        h.require(not journal.exists() and not pending.exists() and not journal.is_symlink() and not pending.is_symlink(), 'initialization_existing_journal')
        fd=os.open(lock,os.O_RDONLY|os.O_CREAT|os.O_NOFOLLOW,0o600)
        try:
            h.path_check(lock);h.require(os.fstat(fd).st_size==0,'initialization_lock')
            os.fsync(fd)
        finally:os.close(fd)
        def identity(path):
            m=path.stat();return dict(dev=m.st_dev,ino=m.st_ino)
        reservation=dict(root=str(store),floor=str(floor),context_sha256=(sha(h.upgrade_api().context(e)) if domain=='supervisor' else None),
            journal=str(journal),root_parent=identity(store.parent),floor_parent=identity(floor.parent),journal_parent=identity(journal.parent))
        reports[domain]=dict(schema='climax.store-initialization/1',domain=domain,owner=e['components'][domain],floor=None,required_capabilities=[],reservation=reservation)
    h.upgrade_api().sync(root/'lifecycle');enrollment=h.sha(root/'config/enrollment.json')
    def check():
        absent();h.require(h.sha(root/'config/enrollment.json')==enrollment,'initialization_enrollment_changed')
        for report in reports.values():
            reservation=report['reservation']
            for key in ['root','floor','journal']:
                m=Path(reservation[key]).parent.stat()
                h.require(dict(dev=m.st_dev,ino=m.st_ino)==reservation[key+'_parent'],'initialization_parent_changed')
    yield reports,check


def requirements(policy,request,reports):
    domains={};owners={}
    for domain,spec in policy['domains'].items():
        report=reports.get(domain)
        if report:
            history=report['history'] if domain=='authority' else report['required_capabilities']
            owners[domain]=dict(owner=report['owner'],floor=report['floor'])
        else:history=[];owners[domain]=dict(owner=None,floor=None)
        enabled=request['enabled_writes'].get(domain,[]);recovery=request['required_recovery'].get(domain,[])
        h.require(report is not None or (not enabled and not recovery),'activation_absent_domain')
        domains[domain]=dict(store_format=spec['store_format'],history=history,enabled_writes=enabled,recovery=recovery)
    h.require(set(reports)<=set(domains),'activation_domain_manifest')
    return dict(schema='climax.recovery-requirements/1',domains=domains),owners


def request_evidence(request):
    source=request['qualification']
    # Existing journals pin the digest even when the release has no evidence.
    if request.get('purpose','production')=='production' and source['sha256']==sha({}):
        return {}
    record=h.load(Path(source['path']))
    h.require(sha(record)==source['sha256'],'activation_qualification_identity')
    return record


def qualification(request, manifest=None, releases=None, catalogue=None):
    source=request['qualification'];record=request_evidence(request)
    if manifest is not None and 'target_build' in manifest:
        from platform_contract import qualification_record
        manifests=None
        if request['fallback'] is not None:
            h.require(releases is not None,'activation_release_store')
            root=Path(releases)
            manifests={}
            for identity in {request['candidate'],request['fallback']}:
                scope=catalogue.scope(root/identity,identity) if catalogue is not None else None
                arguments={'_code_scope':scope} if scope is not None else {}
                manifests[identity]=h.verified_release_files(root/identity,identity,purpose=request.get('purpose','production'),**qualification_arguments(record),**arguments)
        actual=qualification_record(manifest,request['current'],request['candidate'],request['fallback'],request.get('purpose','production'),record,manifests=manifests)
        h.require(actual==record,'activation_qualification_identity')
        return dict(sha256=source['sha256'],record=record)
    if request['fallback'] is None:
        h.require(record.get('schema')=='climax.single-release-qualification/1' and record.get('current')==request['current']
            and record.get('interrupted_transition')=='passed','activation_qualification_required')
        return dict(sha256=source['sha256'],record=record)
    h.require(record.get('schema')=='climax.release-pair-qualification/1'
        and record.get('candidate')==request['candidate'] and record.get('fallback')==request['fallback']
        and record.get('post_expansion')=='passed' and record.get('interrupted_transition')=='passed',
        'activation_qualification_required')
    # This is an explicit admitted evidence record, never generated from a
    # metadata check or promoted to a production qualification by this module.
    return dict(sha256=source['sha256'],record=record)


def qualification_arguments(record):
    return {'qualification':record} if record.get('schema')=='climax.native-release-qualification/1' else {}


def selected_files(releases,identities,candidate,fallback,purpose,evidence,catalogue=None):
    selected={candidate,fallback}-{None}
    for identity in identities:
        scope=catalogue.scope(releases/identity,identity) if catalogue is not None else None
        arguments={'_code_scope':scope} if scope is not None else {}
        if identity in selected:h.verified_release_files(releases/identity,identity,purpose=purpose,**qualification_arguments(evidence),**arguments)
        else:h.verified_retained_files(releases/identity,identity,**arguments)


def owner_continuity(previous,request,owners,reports):
    if previous is None:return
    for domain,old in previous['domains'].items():
        new=owners[domain]
        if old['owner'] is None:continue
        h.require(new['owner'] is not None,'activation_owner_removal')
        if new['owner']==old['owner']:continue
        h.require(domain=='authority' and request['mode']=='recovery_only','activation_owner_changed')
        locator=request['authority'];proof=reports['authority']['restoration']
        h.require(locator['restore_from']==old['owner'] and proof['original_owner']==old['owner']
            and proof['recovery_open'] is True and proof['maintenance'] is True and proof['issuer_fenced'] is True,
            'activation_restore_proof')


def publication_bytes(value):
    """Every activation record must remain readable by existing host.load."""
    raw=h.canonical(value)
    h.require(0<len(raw)<=h.MAX_FRAME,'activation_publication_limit')
    return raw


def publication_records(intent):
    """Pure exact write set, shared by admission and the actual publisher."""
    value=intent['activation'];new=intent['new'];identity=sha(value)
    transaction=value['transaction_id']
    h.require(re.fullmatch(r'[a-zA-Z0-9_-]{1,96}',transaction) is not None,'activation_transaction')
    result=dict(schema='climax.activation-result/1',transaction_id=transaction,epoch=value['epoch'],
        activation_digest=identity,release=value['current'],mode=value['mode'],durable_release=new['durable_release'])
    records=[('intent','lifecycle/transition.json',intent),
        ('legacy_fence','installation.json',new),
        ('history','lifecycle/history/'+identity+'.json',value),
        ('activation','lifecycle/activation.json',value),
        ('floor','lifecycle/floor.json',dict(schema='climax.activation-floor/1',epoch=value['epoch'],activation_digest=identity)),
        ('receipt','lifecycle/transactions/'+transaction+'.json',dict(request=intent['request'],result=result))]
    for _,_,record in records:publication_bytes(record)
    return records,result


def publication_capacity_bound():
    """Finite enforced producer ceiling, not a probe-output size estimate.

    Existing old files are baseline usage. Each successor allocation persists
    across rename; summing all six is conservative even when transition is
    removed. Filesystem block/dir allocation and existing staging are separate.
    """
    return dict(schema='climax.activation-publication-capacity/1',record_count=6,
                max_record_bytes=h.MAX_FRAME,payload_bytes=6*h.MAX_FRAME,
                successor_inodes=6,new_directories=3,
                directories=['lifecycle/pending-intents','lifecycle/history','lifecycle/transactions'],
                writes=[dict(label=label,parent=parent,temporary_parent=temporary,max_bytes=h.MAX_FRAME)
                    for label,parent,temporary in [('intent','lifecycle','lifecycle/pending-intents'),
                    ('legacy_fence','.','.'),('history','lifecycle/history','lifecycle/history'),
                    ('activation','lifecycle','lifecycle'),('floor','lifecycle','lifecycle'),
                    ('receipt','lifecycle/transactions','lifecycle/transactions')]])


def commit(root,intent,check,checkpoint,cohort=None):
    """Order deliberately exposes mismatches only while admission is fenced.

    Every mismatch is resumable from transition.json. Native writers reject the
    intent and both pointer/floor disagreement, rather than repairing either.
    """
    records,result=publication_records(intent)
    lifecycle=root/'lifecycle';new=intent['new']
    def verify():
        check()
        if cohort is not None:cohort.exchange('verify',intent)
        h.require(h.load(root/'installation.json') in [intent['old'],new],'activation_selection_conflict')
    # Preserve the exact prior order; records were all bounded before effects.
    for label,relative,record in records[1:]:
        if label=='receipt':verify()
        if label in ('history','receipt'):private_directory((root/relative).parent)
        atomic(root/relative,record,verify,checkpoint,label)
    verify();(lifecycle/'transition.json').unlink();checkpoint('intent.removed')
    h.upgrade_api().sync(lifecycle);checkpoint('intent.removal_durable')
    return result


def require_no_admin_rebind(root):
    """Any adjunct presence requires an explicit rebind-capable lifecycle.

    Do not parse or trust a coherent pair: partial, malformed and symlinked
    objects also block ordinary activation changes. Only ENOENT is absence.
    """
    for path in [Path('/etc/climax/admin-launcher.json'),Path(root)/'config/administrative.json',
                 Path('/usr/libexec/climax/climax-admin-launcher')]:
        try:path.lstat()
        except FileNotFoundError:continue
        except OSError as error:raise ValueError('admin_rebind_required') from error
        raise ValueError('admin_rebind_required')


def admin_policy_transition(args, *, request, cohort):
    return _admin_adjunct_transition(args,request=request,cohort=cohort,initial=False)


def admin_disabled_install_transition(args, *, request, cohort):
    return _admin_adjunct_transition(args,request=request,cohort=cohort,initial=True)


def _admin_adjunct_transition(args, *, request, cohort, initial):
    """Hold existing native custody while root publishes fixed adjunct rows.

    This is not activation: no epoch, floor, history, binding or store changes.
    The root peer owns review/CAS/journal publication; it cannot nominate paths
    through this handoff. Both acknowledgements occur under the same locks.
    """
    fields={'schema','transaction_id','current','expected_binding','expected_activation',
            'expected_epoch','selector_sha256','cohort','purpose','qualification'}
    h.require(isinstance(request,dict) and set(request)==fields
        and request['schema']==('climax.admin-disabled-install-handoff/1' if initial else 'climax.admin-policy-handoff/1'),
        'admin_update_handoff')
    h.require(isinstance(request['transaction_id'],str)
        and re.fullmatch(r'[A-Za-z0-9._-]{1,128}',request['transaction_id'])
        and request['transaction_id'] not in ['.','..'],'admin_update_handoff')
    for name in ['current','expected_binding','expected_activation','selector_sha256']:digest(request[name])
    h.require(type(request['expected_epoch']) is int and request['expected_epoch']>0
        and request['cohort']==dict(schema='climax.root-cohort/1',sha256=cohort.sha256),'admin_update_handoff')
    digest(cohort.sha256)
    root=args.root;h.path_check(root,True)
    h.require(args.manifest_sha==request['current'],'admin_update_release_changed')
    with h.launcher_lease(root,existing=True) as launcher:
        h.require_stopped_owners(root,Path(__file__).resolve().parent)
        with borrowed_existing_lease(root,args.writer_lease_fd) as locked:
            path=root/'lifecycle/transition.json'
            abort=root/'lifecycle/abort.json'
            fence=replacement_fence(request)
            fenced=True
            def check(*,final=False):
                launcher.check();locked()
                h.require_stopped_owners(root,Path(__file__).resolve().parent)
                selected_fence=h.load(path) if fenced else None
                h.require((selected_fence==fence if fenced else not path.exists() and not path.is_symlink())
                          and not abort.exists() and not abort.is_symlink(),'admin_update_activation_pending')
                record=h.load(root/'installation.json');active=selection(root)
                h.require(active is not None and active['mode']=='active'
                    and sha(record)==request['expected_binding']
                    and sha(active)==request['expected_activation']==record['activation_digest']
                    and active['epoch']==request['expected_epoch']==record['activation_epoch']
                    and active['current']==request['current']==record['release']
                    and record['hostname']==args.hostname and request['purpose']==record.get('purpose','production'),
                    'admin_update_expected_changed')
                # Existing-only selector admission; never bootstrap this adjunct.
                try:selected=h.load(root/'config/administrative.json')
                except FileNotFoundError:
                    h.require(initial and not final,'admin_update_selector_missing');return
                h.require(set(selected)=={'schema','policy_sha256'}
                    and selected['schema']=='climax.administrative-selection/1','admin_update_selector')
                digest(selected['policy_sha256'])
                if initial or final:h.require(sha(selected)==request['selector_sha256'],'admin_update_selector_changed')
            check()
            h.upgrade_api().retire_stopped_online_inspection(root,fence,check)
            check()
            if initial:
                # The stopped inspector has retired. Keep both exclusive
                # locks through publication of the disabled owner and funding.
                path.unlink();h.upgrade_api().sync(path.parent);fenced=False
            check();cohort._exchange('publish',request['expected_activation'])
            check(final=True);cohort._exchange('verify',request['expected_activation'])
            check(final=True)
            if fenced:
                path.unlink();h.upgrade_api().sync(path.parent)
            return dict(schema='climax.admin-disabled-install-result/1' if initial else 'climax.admin-policy-update-result/1',
                transaction_id=request['transaction_id'],release=request['current'],activation_digest=request['expected_activation'],
                selector_sha256=request['selector_sha256'])


def transition(args,checkpoint=lambda _:None,*,request=None,cohort=None):
    root=args.root;h.path_check(root,True);request=validate_request(request if request is not None else h.load(args.activation_request))
    h.require(('cohort' in request)==(cohort is not None),'activation_cohort_handoff_required')
    if cohort is not None:h.require(cohort.sha256==request['cohort']['sha256'],'activation_cohort_changed')
    administrative=request.get('cohort',{}).get('administrative')
    writer_fd=getattr(args,'writer_lease_fd',None)
    h.require((administrative is not None)==(writer_fd is not None),'admin_writer_unexpected')
    if administrative is None:require_no_admin_rebind(root)
    h.require(not (root/'lifecycle/aborted'/(request['transaction_id']+'.json')).exists(),'activation_transaction_aborted')
    receipt=root/'lifecycle/transactions'/(request['transaction_id']+'.json')
    if receipt.exists():
        prior=h.load(receipt);h.require(prior['request']==request,'activation_transaction_conflict')
        if cohort is None and not (root/'lifecycle/transition.json').exists():
            # Returning an immutable completed receipt does not reacquire writer
            # admission. Repeat its publication and absent-intent barriers only.
            publication_barrier(receipt);h.upgrade_api().sync(root/'lifecycle')
            return prior['result']
    # No reconciliation or native store mutation: live cohorts must be stopped
    # by their existing owner before this explicit source-only lifecycle step.
    with ExitStack() as custody:
        migration=None
        if getattr(args,'migration_intent',None) is not None:
            h.require(cohort is not None and administrative is None,'migration_cohort_required')
            module=h.runpy.run_path(str(Path(__file__).with_name('broker_migration_activation.py')))
            migration=custody.enter_context(module['Admission'](root,args.migration_intent,request))
        launcher_args={'existing':True} if administrative is not None or migration is not None else {}
        if migration is not None:launcher_args['borrowed_fd']=migration.fds['CLIMAX_HOST_CUSTODY_FD']
        launcher=custody.enter_context(h.launcher_lease(root,**launcher_args))
        h.require_stopped_owners(root,Path(__file__).resolve().parent)
        if migration is not None:writer_fd=migration.fds['CLIMAX_MIGRATION_WRITER_FD']
        locked=custody.enter_context(borrowed_existing_lease(root,writer_fd) if writer_fd is not None else lease(root))
        def check():
            launcher.check();locked()
            if migration is not None:migration.check()
        return transition_locked(root,request,receipt,check,checkpoint,cohort,
            inspection=getattr(args,'inspection_context',None),**({'migration':migration} if migration is not None else {}))


def transition_locked(root,request,receipt,locked,checkpoint,cohort,*,inspection=None,migration=None):
        if inspection is not None:h.require(not inspection['cancelled'](),'startup_cancelled')
        administrative=request.get('cohort',{}).get('administrative')
        if administrative is None:require_no_admin_rebind(root)
        else:h.require(cohort is not None and migration is None,'activation_administrative_cohort')
        h.require_stopped_owners(root,Path(__file__).resolve().parent)
        h.require(not (root/'lifecycle/abort.json').exists(),'activation_abort_resume_required')
        path=root/'lifecycle/transition.json';resuming=path.exists()
        replacing=resuming and h.load(path)==replacement_fence(request)
        if administrative is not None and (replacing or not resuming and not receipt.exists()):
            # A funded helper rebind uses this same activation intent directly.
            # Check the predecessor while holding the inherited writer. After
            # intent publication, root verifies each admitted before/after
            # prefix, including an already removed or published selector.
            selector=h.administrative_configuration(root)
            h.require((None if selector is None else selector['policy_sha256'])==administrative['before'],
                      'activation_administrative_selector_changed')
        if replacing:
            h.require(cohort is not None and migration is None and not receipt.exists()
                and (request['fallback'] is None or request['cohort'].get('configuration') is not None),
                'replacement_transaction')
            def stopped():
                locked()
                h.require(h.load(path)==replacement_fence(request),'replacement_fence_changed')
                h.require_stopped_owners(root,Path(__file__).resolve().parent)
            h.upgrade_api().retire_stopped_online_inspection(root,replacement_fence(request),stopped)
            # The package has renewed both stores under the original fence.
            # Atomically extend that fence to the normal publication intent.
            resuming=False
        if migration is not None:
            migration.check()
            # Preserve the old-reader fence until atomic replacement with the
            # normal activation intent. No unlink or rename-away admission gap.
            if migration.original_fence(path):
                h.require(not receipt.exists(),'migration_activation_receipt_conflict')
                resuming=False
        if receipt.exists():
            prior=h.load(receipt);h.require(prior['request']==request,'activation_transaction_conflict')
            publication_barrier(receipt)
            # Retry a possibly interrupted intent unlink even when already absent.
            h.upgrade_api().sync(path.parent)
            if not resuming:
                if cohort is not None:cohort.completed(prior['result'])
                return prior['result']
        if receipt.exists() and resuming:
            completed=h.load(receipt);intent=h.load(path)
            h.require(completed['request']==request and intent['request']==request,'activation_transaction_conflict')
            h.require(h.load(root/'installation.json')==intent['new'] and selection(root)==intent['activation'], 'activation_completion_conflict')
            if cohort is not None:cohort.exchange('verify',intent)
            path.unlink();h.upgrade_api().sync(path.parent)
            return completed['result']
        if resuming:
            intent=h.load(path);h.require(intent.get('schema')=='climax.activation-transition/1' and intent['request']==request,'activation_transaction_conflict')
            old=intent['old'];previous=intent['previous']
            h.require(h.load(root/'installation.json') in [old,intent['new']],'activation_selection_conflict')
        else:
            old=h.load(root/'installation.json');previous=selection(root)
            h.require(old['schema'] in ['climax.installation/2','climax.installation/3','climax.installation-staged/1'],'activation_legacy_upgrade_required')
            h.require(old['schema']!='climax.installation-staged/1' or request['mode']=='initializing','initialization_admission_required')
            h.require(sha(old)==request['expected_binding'],'activation_stale_binding')
            h.require((sha(previous) if previous else None)==request['expected_activation'],'activation_stale_epoch')
            h.require(previous is not None or request['mode'] in ['recovery_only','initializing'],'activation_initial_recovery_required')
        h.require(sha(old)==request['expected_binding'],'activation_stale_binding')
        h.require(request.get('purpose','production')==old.get('purpose','production'),'installation_purpose_changed')
        if previous is not None and previous['mode']=='initializing':
            h.require(request['mode']=='recovery_only','initialization_recovery_required')
            complete=h.load(root/'lifecycle/genesis-complete.json')
            h.require(complete.get('schema')=='climax.genesis-complete/1' and complete['activation_digest']==sha(previous)
                and complete['installation']==old and old['bootstrap_sha256'] is not None
                and not (root/'lifecycle/genesis-completion.json').exists(),'initialization_completion_required')
        # Retention is explicit package availability, never a code identity of
        # the stable original store owner. No perpetual genesis-client pin.
        retained=sorted(set(request['retained']+[request['candidate']]+([request['fallback']] if request['fallback'] else [])))
        if old.get('release_store')=='/opt/climax/releases' and old['release']!=request['current']:
            h.require(cohort is not None,'activation_cohort_handoff_required')
        releases=h.release_store(root,old);target=releases/request['current'];api=h.upgrade_api();closure=closure_api()
        evidence=request_evidence(request)
        with closure.module_scope(), closure.verified_catalogue(releases,retained) as catalogue:
            catalogue_arguments={'catalogue':catalogue} if catalogue is not None else {}
            selected_scope=catalogue.scope(target,request['current']) if catalogue is not None else None
            selected_scope_arguments={'_code_scope':selected_scope} if selected_scope is not None else {}
            selected_files(releases,retained,request['candidate'],request['fallback'],request.get('purpose','production'),evidence,catalogue)
            policy=api.policy(target);h.require(policy['schema']=='climax.runtime-compatibility/3','semantic_compatibility_required')
            # Complete content/closure admission before holding native snapshots;
            # publication checks below retain mutable custody within this invocation.
            empty={d:dict(store_format=s['store_format'],history=[],enabled_writes=request['enabled_writes'].get(d,[]),recovery=request['required_recovery'].get(d,[])) for d,s in policy['domains'].items()}
            if request['fallback'] is None:
                closure.verify_current(releases,request['current'],dict(schema='climax.recovery-requirements/1',domains=empty),retained,**catalogue_arguments)
            else:closure.verify_pair(releases,request['candidate'],request['fallback'],dict(schema='climax.recovery-requirements/1',domains=empty),retained,**catalogue_arguments)
            manifest=h.verified_release_files(target,request['current'],purpose=request.get('purpose','production'),**qualification_arguments(evidence),**selected_scope_arguments)
            runtime=request.get('runtime_host')
            if 'runtime_host_contract' in manifest:
                from runtime_host import runtime_verification
                h.require(runtime is not None and runtime.get('features')==request.get('cohort',{}).get('deployment',{}).get('features'),'activation_runtime_host')
            else:h.require(runtime is None,'activation_runtime_host_unexpected')
            q=qualification(request,manifest,releases,catalogue);artifacts=artifact_guard(releases,retained,catalogue)
            if request['mode']=='initializing':h.require(previous is None,'initialization_already_admitted')
            with ExitStack() as verification:
                # Full runtime content/ELF validation precedes held native snapshots.
                # The same checked owner scope retains all mutable path/dependency
                # checks through every subsequent publication boundary.
                runtime_guard=verification.enter_context(runtime_verification(target,manifest,runtime,
                    features=request['cohort']['deployment']['features'],package_check=artifacts)) if runtime is not None else None
                original_inputs=api.snapshots(root)
                bootstrap=root/'state/bootstrap.json'
                if bootstrap.exists():h.require(h.sha(bootstrap)==old['bootstrap_sha256'],'activation_genesis_changed')
                with (initializing(root,target,request,old) if request['mode']=='initializing' else inspections(root,target,request,**({'inspection':inspection} if inspection is not None else {}),**({'migration':migration} if migration is not None else {}))) as (reports,live):
                    req,owners=requirements(policy,request,reports);owner_continuity(previous,request,owners,reports)
                    # A root-cohort recovery-only handoff can remove service/material
                    # availability (retain uninstall). Process absence is not proof of
                    # terminal native work. Reuse the held native predicate before any
                    # intent or root publication; ordinary recovery-only inspection has
                    # no root cohort and must remain available for unresolved history.
                    if request['mode']=='active' or (request['mode']=='recovery_only' and cohort is not None):
                        h.require(all(report.get('proof',{}).get('quiescent') is True for domain,report in reports.items() if domain in ['broker','supervisor']),'activation_owner_not_quiescent')
                    expected=request.get('cohort',{}).get('configuration')
                    if expected is not None:
                        proof=reports.get('authority',{})
                        h.require(proof.get('control_revision')==expected['control_revision'] and proof.get('configuration')==
                            dict(desired_revision=expected['desired_revision'],desired_sha256=expected['desired_sha256']),'activation_configuration_changed')
                    if request['fallback'] is None:api.semantic_api().require_current(api.policy(target),req)
                    else:api.semantic_api().require_pair(api.policy(releases/request['candidate']),api.policy(releases/request['fallback']),req)
                    value=dict(schema=SCHEMA,purpose=request.get('purpose','production'),root=str(root),release_store=str(releases),transaction_id=request['transaction_id'],epoch=(previous['epoch']+1 if previous else 1),
                        previous=sha(previous) if previous else None,mode=request['mode'],current=request['current'],candidate=request['candidate'],fallback=request['fallback'],
                        retained=retained,requirements=req,domains=owners,qualification=q,initialization=(initialization_description(root,reports) if request['mode']=='initializing' else None))
                    if 'deployment' in request.get('cohort',{}):
                        value['deployment']=dict(request['cohort']['deployment'],cohort_sha256=request['cohort']['sha256'])
                    if runtime is not None:value['runtime_host']=runtime
                    new=dict(old,schema='climax.installation/3',purpose=request.get('purpose','production'),release_store=str(releases),release=request['current'],revision=old['revision']+1,previous=sha(old),activation_epoch=value['epoch'],activation_digest=sha(value))
                    if q['record'].get('schema')=='climax.native-release-qualification/1':new['qualification_sha256']=q['sha256']
                    elif 'qualification_sha256' in new:new.pop('qualification_sha256')
                    computed=dict(schema='climax.activation-transition/1',request=request,old=old,new=new,previous=previous,activation=value,inputs=original_inputs,proofs=reports)
                    if resuming:h.require(computed==intent,'activation_input_changed')
                    else:intent=computed
                    def check():
                        if inspection is not None:h.require(not inspection['cancelled'](),'startup_cancelled')
                        locked();live();artifacts();h.require(api.snapshots(root)==intent['inputs'],'activation_input_changed')
                        if runtime_guard is not None:runtime_guard.check(target,manifest,runtime,features=request['cohort']['deployment']['features'])
                        if bootstrap.exists():h.require(h.sha(bootstrap)==old['bootstrap_sha256'],'activation_genesis_changed')
                    publication_records(intent)  # Bound every successor before publishing the intent.
                    temporary=staging_path(root,request,'transition')
                    if not resuming:
                        if replacing:h.require(h.load(path)==replacement_fence(request),'replacement_fence_changed')
                        atomic(path,intent,check,checkpoint,'intent',temporary)
                    else:check();publication_barrier(path,temporary)
                    if cohort is not None:
                        check();cohort.exchange('publish',intent);checkpoint('cohort.published')
                        check();cohort.exchange('verify',intent);checkpoint('cohort.verified')
                    return commit(root,intent,check,checkpoint,cohort)



def abort(args,checkpoint=lambda _:None):
    """Resumably abandon only pre-fence lifecycle staging, never native state.

    Exact owned records/prefixes may be removed after a durable cleanup intent.
    Opaque unreferenced first-write bytes are retained in place; their old ID is
    recorded aborted and a new explicit ID may inspect the current domains.
    """
    root=args.root;require_no_admin_rebind(root);request=validate_request(h.load(args.activation_request));lifecycle=root/'lifecycle'
    # Root publication is forward-only. Only the root coordinator can prove a
    # staged cohort has never begun publication; generic abort cannot do that.
    h.require('cohort' not in request,'activation_cohort_resume_required')
    path=lifecycle/'transition.json';active=lifecycle/'abort.json'
    history=lifecycle/'aborted';receipt=history/(request['transaction_id']+'.json')
    result=dict(aborted=True,transaction_id=request['transaction_id'],native_state_changed=False)
    def present(path):return path.exists() or path.is_symlink()
    def pin(path):
        h.path_check(path);m=path.lstat()
        return dict(dev=m.st_dev,ino=m.st_ino,uid=m.st_uid,gid=m.st_gid,mode=m.st_mode,
            links=m.st_nlink,length=m.st_size,mtime=m.st_mtime_ns,ctime=m.st_ctime_ns,sha256=h.sha(path))
    with h.launcher_lease(root),lease(root) as locked:
        require_no_admin_rebind(root)
        if receipt.exists():
            done=h.load(receipt);h.require(done.get('schema')=='climax.activation-aborted/1' and done['request']==request,'activation_transaction_conflict')
            publication_barrier(receipt)
            if active.exists():
                h.require(sha(h.load(active))==done['cleanup_sha256'],'activation_abort_conflict')
                active.unlink();checkpoint('abort_intent.removed')
            # A previous unlink may have succeeded before its fsync failed.
            h.upgrade_api().sync(lifecycle);checkpoint('abort_intent.removal_durable')
            return done['result']
        if active.exists():
            cleanup=h.load(active);h.require(cleanup.get('schema')=='climax.activation-abort/1' and cleanup['request']==request,'activation_abort_conflict')
        else:
            staged=lifecycle/'pending-intents'/(request['transaction_id']+'.transition.pending')
            legacy=path.with_name(path.name+'.pending');intent=None;legacy_owned=False
            for candidate in [path,staged,legacy]:
                if not present(candidate):continue
                h.path_check(candidate)
                try:value=h.load(candidate)
                except (ValueError,UnicodeDecodeError):
                    h.require(candidate!=path,'activation_canonical_intent_invalid');continue
                matching=(isinstance(value,dict) and set(value)=={'schema','request','old','new','previous','activation','inputs','proofs'}
                    and value['schema']=='climax.activation-transition/1' and value['request']==request)
                # The historical global temporary has no transaction namespace.
                # Only a complete matching record proves it belongs to this abort.
                if candidate==legacy and not matching:continue
                h.require(matching,'activation_transaction_conflict')
                h.require(intent is None or intent==value,'activation_pending_conflict');intent=value
                if candidate==legacy:legacy_owned=True
            old=intent['old'] if intent else h.load(root/'installation.json')
            previous=intent['previous'] if intent else selection(root)
            h.require(sha(old)==request['expected_binding'] and (sha(previous) if previous else None)==request['expected_activation'], 'activation_fenced_must_resume')
            h.require(h.load(root/'installation.json')==old and selection(root)==previous,'activation_fenced_must_resume')
            if intent:
                value=intent['activation'];expected=dict(old,schema='climax.installation/3',purpose=request.get('purpose','production'),release_store=value['release_store'],
                    release=request['current'],revision=old['revision']+1,previous=sha(old),activation_epoch=value['epoch'],activation_digest=sha(value))
                if value['qualification']['record'].get('schema')=='climax.native-release-qualification/1':expected['qualification_sha256']=value['qualification']['sha256']
                else:expected.pop('qualification_sha256',None)
                h.require(value.get('schema')==SCHEMA and value['root']==str(root) and value['transaction_id']==request['transaction_id']
                    and value['current']==request['current'] and value['candidate']==request['candidate'] and value['fallback']==request['fallback']
                    and intent['new']==expected,'activation_pending_conflict')
            owned=[];preserved=[]
            for candidate,expected in [(path,intent),(staged,intent),(legacy,intent if legacy_owned else None),(root/'installation.json.pending',intent['new'] if intent else None)]:
                if not present(candidate):continue
                observed=pin(candidate)
                if expected is None:
                    h.require(candidate not in [path,root/'installation.json.pending'],'activation_pending_conflict')
                    preserved.append(dict(path=str(candidate.relative_to(root)),pin=observed));continue
                raw=candidate.read_bytes();wanted=h.canonical(expected)
                h.require((raw==wanted if candidate in [path,legacy] else wanted.startswith(raw)),'activation_pending_conflict')
                owned.append(dict(path=str(candidate.relative_to(root)),pin=observed))
            h.require(owned or preserved,'activation_abort_missing_intent')
            cleanup=dict(schema='climax.activation-abort/1',request=request,old=old,previous=previous,owned=owned,preserved=preserved)
        def check():
            locked();h.require(h.load(root/'installation.json')==cleanup['old'] and selection(root)==cleanup['previous'],'activation_fenced_must_resume')
        check()
        temporary=staging_path(root,request,'abort')
        if not active.exists():atomic(active,cleanup,check,checkpoint,'abort_intent',temporary)
        else:publication_barrier(active,temporary)
        for index,item in enumerate(cleanup['owned']):
            candidate=root/item['path']
            h.require(item['path'] in ['lifecycle/transition.json','lifecycle/transition.json.pending','installation.json.pending',
                'lifecycle/pending-intents/'+request['transaction_id']+'.transition.pending'],'activation_abort_path')
            check()
            if present(candidate):
                h.require(pin(candidate)==item['pin'],'activation_abort_file_changed');candidate.unlink();checkpoint('abort_cleanup.'+str(index)+'.removed')
            # Absence may be the result of our unlink before a failed barrier.
            h.upgrade_api().sync(candidate.parent);checkpoint('abort_cleanup.'+str(index)+'.durable')
        private_directory(history)
        done=dict(schema='climax.activation-aborted/1',request=request,cleanup_sha256=sha(cleanup),result=result,preserved=cleanup['preserved'])
        atomic(receipt,done,check,checkpoint,'abort_receipt')
        check();h.require(h.load(active)==cleanup,'activation_abort_conflict');active.unlink();checkpoint('abort_intent.removed')
        h.upgrade_api().sync(lifecycle);checkpoint('abort_intent.removal_durable')
        return result


def complete_genesis(root,record,value,e,target,checkpoint):
    """Publish the immutable bootstrap only after both original owners prove genesis.

    An explicit completion intent lets a crash between bootstrap and pointer
    resume without reopening any writer or changing the activation epoch.
    """
    api=h.upgrade_api();lifecycle=root/'lifecycle';path=lifecycle/'genesis-completion.json'
    receipt=lifecycle/'genesis-complete.json';wrapped=api.envelope(h.canonical(api.enrollment_binding(e)))
    expected=copy.deepcopy(record);expected['bootstrap_sha256']=sha(wrapped)
    with lease(root) as locked:
        require_no_admin_rebind(root)
        h.require(selection(root)==value,'initialization_activation_changed')
        with api.inspect_owners(root,target,e) as (reports,live):
            for domain in ['broker','supervisor']:
                report=reports[domain]
                h.require(report['outcome']=='compatible' and report['owner']==value['domains'][domain]['owner']
                    and report['floor']==h.load(root/f'state/{domain}-floor.json'),'initialization_owner_proof')
                floor=report['floor'];h.require(floor['sequence']==0 and (domain!='broker' or floor['revision']==0),'initialization_advanced_history')
                h.require(report['proof']['quiescent'] is True,'initialization_not_genesis')
            computed=dict(schema='climax.genesis-completion/1',activation_digest=sha(value),old=record,new=expected,
                bootstrap=wrapped,inputs=api.snapshots(root),proofs=reports)
            if path.exists():
                intent=h.load(path);h.require(intent==computed,'initialization_completion_changed')
            else:intent=computed
            def check():
                locked();live();h.require(selection(root)==value and api.snapshots(root)==intent['inputs'],'initialization_completion_changed')
                h.require(h.load(root/'installation.json') in [record,expected],'initialization_selection_changed')
                bootstrap=root/'state/bootstrap.json'
                if bootstrap.exists():h.require(h.load(bootstrap)==wrapped,'initialization_bootstrap_conflict')
            check()
            if not path.exists():atomic(path,intent,check,checkpoint,'genesis_intent')
            else:publication_barrier(path)
            atomic(root/'state/bootstrap.json',wrapped,check,checkpoint,'genesis_bootstrap')
            atomic(root/'installation.json',expected,check,checkpoint,'genesis_binding')
            result=dict(initialized=True,admissions=False,model='online',mode='initializing',activation_digest=sha(value),
                bootstrap_sha256=sha(wrapped),next='activate-recovery-only')
            atomic(receipt,dict(schema='climax.genesis-complete/1',activation_digest=sha(value),installation=expected,result=result),check,checkpoint,'genesis_receipt')
            check();path.unlink();checkpoint('genesis_intent.removed');api.sync(lifecycle);checkpoint('genesis_intent.removal_durable')
            return result


def initialize_native(args,checkpoint=lambda _:None):
    """Create/resume only the two exact roots reserved by initializing admission.

    Policy bootstrap remains in the existing explicit native-stage workflow,
    after a recovery-only inspection epoch and active capability admission.
    """
    root=args.root;require_no_admin_rebind(root);api=h.upgrade_api()
    with h.launcher_lease(root):
        require_no_admin_rebind(root)
        h.require_stopped_owners(root,Path(__file__).resolve().parent)
        record=h.load(root/'installation.json');value=selection(root)
        h.require(value is not None and value['mode']=='initializing' and record['schema']=='climax.installation/3'
            and record['activation_digest']==sha(value) and record['activation_epoch']==value['epoch']
            and record['release']==args.manifest_sha==value['current'] and record['hostname']==args.hostname,
            'initialization_admission_required')
        h.require(not (root/'lifecycle/transition.json').exists(),'activation_resume_required')
        e=h.load(root/'config/enrollment.json')
        h.require(h.sha(root/'config/enrollment.json')==value['initialization']['enrollment_sha256'],'initialization_enrollment_changed')
        target=h.release_path(root,args.manifest_sha,record);h.verified_release_files(target,args.manifest_sha,purpose=record.get('purpose','production'),**qualification_arguments(value['qualification']['record']))
        api.compatible(root,record,e,target,args.manifest_sha)
        receipt=root/'lifecycle/genesis-complete.json';pending=root/'lifecycle/genesis-completion.json'
        if receipt.exists():
            done=h.load(receipt)
            h.require(done.get('schema')=='climax.genesis-complete/1' and done['activation_digest']==sha(value)
                and record==done['installation'] and h.sha(root/'state/bootstrap.json')==record['bootstrap_sha256'],
                'initialization_completion_changed')
            with lease(root):
                publication_barrier(receipt)
                if pending.exists():
                    intent=h.load(pending);h.require(intent['new']==record and intent['activation_digest']==sha(value),'initialization_completion_changed')
                    pending.unlink()
                api.sync(pending.parent)
            return done['result']
        if pending.exists() or pending.with_name(pending.name+'.pending').exists():
            intent=h.load(pending) if pending.exists() else dict(schema='climax.genesis-completion/1',activation_digest=sha(value),old=record,new=record)
            h.require(intent.get('schema')=='climax.genesis-completion/1' and intent['activation_digest']==sha(value)
                and record in [intent['old'],intent['new']],'initialization_completion_changed')
            record=intent['old']
        else:
            h.require(record['bootstrap_sha256'] is None and not (root/'state/bootstrap.json').exists(),'initialization_bootstrap_conflict')
            with api.native_admin(root,target,True) as (state,_):
                h.require(state['revision']==0 and state['native_policy'] is None and state['floor']['sequence']==0,'initialization_advanced_history')
            checkpoint('genesis.broker_exited')
            binary=target/api.ROLES['supervisor']
            try:
                child=h.writer_process(root,[str(binary),'--initialize-online'],stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.PIPE,
                    env={'PATH':'/usr/bin:/bin','LANG':'C.UTF-8'})
            except OSError as error:
                raise h.startup_failure(error,'supervisor','initialize-online','spawn') from error
            with h.child_diagnostics(child,'supervisor','initialize-online') as phase:
                try:
                    h.frame_write(child.stdin,dict(context=api.context(e),state=str(root/'state'),image=h.sha(binary),compatibility=api.policy(target),**api.writer_fields(root,record)))
                    phase.value='read';result=h.frame_read(child.stdout)
                    h.require(result.get('initialized') is True and result.get('writer')==e['components']['supervisor']
                        and result.get('floor',{}).get('sequence')==0,'initialization_supervisor_result')
                finally:
                    if not __import__('sys').exc_info()[0]:phase.value='exit'
                    h.finish_child(child)
            checkpoint('genesis.supervisor_exited')
        return complete_genesis(root,record,value,e,target,checkpoint)


@contextmanager
def read_lease(root):
    """Read existing lifecycle custody without creating a path or writer lease."""
    directory=root/'lifecycle';path=directory/'writer.lock'
    h.path_check(root,True);h.path_check(directory,True);h.path_check(path)
    with os.fdopen(os.open(path,os.O_RDONLY|os.O_NOFOLLOW),'rb') as held:
        original=os.fstat(held.fileno());h.require(original.st_size==0,'activation_lock')
        fcntl.flock(held,fcntl.LOCK_SH|fcntl.LOCK_NB)
        def check():
            h.path_check(path);current=path.stat()
            h.require((current.st_dev,current.st_ino,current.st_size)==(original.st_dev,original.st_ino,0),'activation_lock_changed')
        check();yield check;check()


def status(args):
    root=args.root;api=h.upgrade_api()
    with read_lease(root) as locked:
        record=h.load(root/'installation.json');api.binding(record);value=selection(root)
        h.require(record['schema']=='climax.installation/3' and value is not None
            and record['activation_digest']==sha(value) and record['activation_epoch']==value['epoch']
            and record['release']==args.manifest_sha==value['current'] and record['hostname']==args.hostname,
            'activation_binding')
        h.require(not (root/'lifecycle/transition.json').exists(),'activation_resume_required')
        inspection=getattr(args,'inspection_context',None)
        receipt=h.load(root/'lifecycle/transactions'/(value['transaction_id']+'.json'))
        request=validate_request(receipt['request'])
        h.require(receipt['result']['activation_digest']==record['activation_digest'] and request['transaction_id']==value['transaction_id']
            and request['current']==value['current'] and request['candidate']==value['candidate']
            and request['fallback']==value['fallback'],'activation_receipt')
        releases=h.release_store(root,record);h.require(str(releases)==value['release_store'],'activation_release_store')
        selected_files(releases,value['retained'],value['candidate'],value['fallback'],value.get('purpose','production'),value['qualification']['record'])
        if value['fallback'] is None:closure_api().verify_current(releases,value['current'],value['requirements'],value['retained'])
        else:closure_api().verify_pair(releases,value['candidate'],value['fallback'],value['requirements'],value['retained'])
        artifacts=artifact_guard(releases,value['retained'])
        expected={d for d,binding in value['domains'].items() if binding['owner'] is not None}
        with inspections(root,releases/value['current'],request,**({'inspection':inspection} if inspection is not None else {})) as (reports,live):
            h.require(set(reports)==expected,'activation_domain_changed')
            current=copy.deepcopy(value['requirements'])
            for domain,report in reports.items():
                original=value['domains'][domain]
                h.require(report['owner']==original['owner'],'activation_owner_changed')
                old=original['floor'];now=report['floor'];field='revision' if domain=='broker' else 'sequence'
                h.require(old is not None and now[field]>=old[field] and (now[field]!=old[field] or now==old),'activation_domain_floor')
                current['domains'][domain]['history']=report['history'] if domain=='authority' else report['required_capabilities']
            if value['fallback'] is None:api.semantic_api().require_current(api.policy(releases/value['current']),current)
            else:api.semantic_api().require_pair(api.policy(releases/value['candidate']),api.policy(releases/value['fallback']),current)
            locked();live();artifacts()
            manifest=h.verified_release_files(releases/value['current'],value['current'],purpose=value.get('purpose','production'),**qualification_arguments(value['qualification']['record']))
            if value['mode']=='active' and manifest.get('code_layout')=='root-owned-readable/1':
                with current_deployment(root,value['current'],os.geteuid(),releases,connections=False) as deployed:deployed.check()
            h.require(h.load(root/'installation.json')==record and selection(root)==value,'activation_changed')
            return dict(schema='climax.activation-status/1',activation_digest=record['activation_digest'],epoch=value['epoch'],current=value['current'],
                candidate=value['candidate'],fallback=value['fallback'],mode=value['mode'],authority=request['authority'],
                domains={domain:dict(owner=report['owner'],floor=report['floor']) for domain,report in reports.items()},
                launch_ready=value['mode']=='active' and value.get('deployment',{}).get('stage','execution')=='execution',
                management_available=value['mode']=='active' and 'authority' in reports,
                deployment=value.get('deployment'),rollback_available=value['fallback'] is not None,
                rollback_scope='native_recovery_evidence',service_rollback_readiness='not_observed')


ROOT_CODE_UID=0
WORKLOAD_POLICY=Path('/etc/climax/workload-launcher.json')
WORKLOAD_HELPER=Path('/usr/libexec/climax/climax-workload-launcher')
CONNECTION_POLICY=Path('/etc/climax/connection-launch-policy.json')


def verify_workload_projection(policy,helper_raw,manifest,expected,enrollment,control_uid,control_gid,runtime_host=None):
    assets={row['path']:row for row in manifest['files']}
    from platform_contract import profile_row
    profiles=[profile_row(manifest)]
    h.require(set(policy)=={'schema','generation','release_sha256','profile_sha256','launcher_sha256','supervisors','targets','host_runtime'}
        and policy['schema']=='climax.workload-launcher-policy/2' and policy['release_sha256']==expected
        and policy['generation']==enrollment['identity']['profile']['generation']
        and len(profiles)==1 and policy['profile_sha256']==profiles[0]['sha256']
        and policy['launcher_sha256']==assets['bin/climax-workload-launcher']['sha256']==hashlib.sha256(helper_raw).hexdigest()
        and policy['host_runtime']==(runtime_projection(runtime_host) if runtime_host is not None else manifest['host_dependencies']),'deployment_workload_projection')
    h.require(len(policy['supervisors'])==1 and set(policy['supervisors'][0])=={'uid','gid','image_sha256'}
        and policy['supervisors'][0]['uid']==control_uid and type(policy['supervisors'][0]['gid']) is int
        and policy['supervisors'][0]['gid']==control_gid and control_gid>0 and policy['supervisors'][0]['image_sha256']==assets['bin/climax-supervisor-service']['sha256']
        and len(policy['targets'])==1 and enrollment.get('workload')==dict(schema='climax.workload-context/2',profile_sha256=policy['profile_sha256'],target=policy['targets'][0]),
        'deployment_workload_authority')


def runtime_projection(receipt):
    from runtime_host import projection
    return projection(receipt)


@contextmanager
def current_deployment(root,expected,control_uid,release_store,*,connections=True,control_gid=None):
    with _deployment_guard(root,expected,control_uid,release_store,connections=connections,control_gid=control_gid,maintenance=False) as guard:
        yield guard


@contextmanager
def maintenance_deployment(root,expected,control_uid,release_store,*,connections=True,control_gid=None):
    """Root-only custody preflight for the stopped installer; never admission."""
    h.require(os.getuid()==os.geteuid()==0,'privileged_install_required')
    with _deployment_guard(root,expected,control_uid,release_store,connections=connections,control_gid=control_gid,maintenance=True) as guard:
        yield guard


@contextmanager
def _deployment_guard(root,expected,control_uid,release_store,*,connections=True,control_gid=None,maintenance=False):
    """Read the existing tuple under its shared lease, including from root.

    The root collection supplies arguments from the fixed installer locator.
    It must pass lease_fd to every descendant that can outlive it. This is the
    same flock description, not a new daemon, state store or release selector.
    """
    root=Path(root);release_store=Path(release_store);digest(expected)
    h.require(os.geteuid() in [0,control_uid] and type(control_uid) is int and control_uid>0,'deployment_reader_identity')
    h.require(control_gid is None or (type(control_gid) is int and control_gid>0),'deployment_reader_group')
    held=[];pins=[];ancestors={};immutable=set()
    scope_active=True;scope_failed=False
    scope_identity=(os.getpid(),os.getuid(),os.geteuid())
    def stamp(m):return (m.st_dev,m.st_ino,m.st_uid,m.st_gid,m.st_mode,m.st_nlink,m.st_size,m.st_mtime_ns,m.st_ctime_ns)
    def image_digest(fd,size):
        value=hashlib.sha256();offset=0
        while offset<size:
            chunk=os.pread(fd,min(1024*1024,size-offset),offset);h.require(chunk,'deployment_changed')
            value.update(chunk);offset+=len(chunk)
        h.require(not os.pread(fd,1,size),'deployment_changed');return value.hexdigest()
    def pin(path,uid,*,directory=False,private=False,image=False):
        h.require(path.is_absolute() and path.resolve()==path,'deployment_path')
        for parent in [*reversed(path.parents),path] if directory else reversed(path.parents):
            m=parent.lstat();h.require(stat.S_ISDIR(m.st_mode) and m.st_uid in [0,control_uid] and not m.st_mode&0o022,'deployment_ancestor')
            if parent not in ancestors:
                ancestor=os.open(parent,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW|os.O_CLOEXEC);held.append(ancestor)
                h.require(stamp(os.fstat(ancestor))==stamp(m),'deployment_ancestor_changed')
                ancestors[parent]=(ancestor,stamp(m))
        fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_CLOEXEC|(os.O_DIRECTORY if directory else os.O_NONBLOCK));held.append(fd)
        m=os.fstat(fd)
        h.require(m.st_uid==uid and (stat.S_ISDIR(m.st_mode) if directory else stat.S_ISREG(m.st_mode) and m.st_nlink==1)
            and not m.st_mode&(0o077 if private else 0o022),'deployment_custody')
        raw=None
        if not directory:
            h.require(m.st_size<=(1024*1024*1024 if image else 64*1024*1024),'deployment_size')
            if image:raw={'sha256':image_digest(fd,m.st_size)}
            else:raw=os.pread(fd,m.st_size+1,0);h.require(len(raw)==m.st_size,'deployment_changed')
        pins.append((path,fd,stamp(m),raw));return fd,(raw['sha256'] if image else raw)
    def value(path):
        _,raw=pin(path,control_uid,private=True);v=json.loads(raw);h.require(h.canonical(v)==raw,'deployment_canonical');return v
    try:
        pin(root,control_uid,directory=True,private=True);pin(root/'lifecycle',control_uid,directory=True,private=True)
        fd,_=pin(root/'lifecycle/writer.lock',control_uid,private=True)
        h.require(os.fstat(fd).st_size==0,'activation_lock')
        fcntl.flock(fd,fcntl.LOCK_SH|fcntl.LOCK_NB)
        h.require(not (root/'lifecycle/transition.json').exists() and not (root/'lifecycle/transition.json').is_symlink(),'activation_resume_required')
        record=value(root/'installation.json');active=value(root/'lifecycle/activation.json');floor=value(root/'lifecycle/floor.json')
        h.require(record['schema']=='climax.installation/3' and active['schema']==SCHEMA and active['root']==str(root)
            and record['release']==active['current']==expected and active['mode']=='active'
            and record.get('purpose','production')==active.get('purpose','production')
            and record['activation_epoch']==active['epoch'] and record['activation_digest']==sha(active)
            and floor==dict(schema='climax.activation-floor/1',epoch=active['epoch'],activation_digest=sha(active))
            and record['release_store']==active['release_store']==str(release_store),'activation_binding')
        q=active['qualification'];h.require(q['sha256']==sha(q['record']),'activation_qualification_identity')
        if record.get('qualification_sha256') is not None:h.require(q['sha256']==record['qualification_sha256'],'qualification_changed')
        release=release_store/expected
        manifest=h.verified_release_files(release,expected,purpose=record.get('purpose','production'),
            **({'maintenance':True} if maintenance else {}),**qualification_arguments(q['record']))
        h.require(manifest.get('code_layout')=='root-owned-readable/1','deployment_code_layout')
        runtime=active.get('runtime_host')
        if 'runtime_host_contract' in manifest:
            h.require(runtime is not None and runtime.get('features')==active.get('deployment',{}).get('features'),'activation_runtime_host')
            from runtime_host import validate as validate_runtime, verify_contract
            verify_contract(release,manifest,predecessor=maintenance and h.PLATFORM.predecessor_registry(manifest))
            if not maintenance:validate_runtime(release,manifest,runtime,features=active['deployment']['features'])
        else:h.require(runtime is None,'activation_runtime_host_unexpected')
        if 'deployment' in active:
            deployment=dict(active['deployment']);digest(deployment.pop('cohort_sha256',None))
            validate_deployment(deployment,active['mode'],{name:row['enabled_writes'] for name,row in active['requirements']['domains'].items()})
        pin(release,ROOT_CODE_UID,directory=True)
        _,manifest_raw=pin(release/'manifest.json',ROOT_CODE_UID)
        h.require(hashlib.sha256(manifest_raw).hexdigest()==expected,'deployment_changed')
        immutable.add(release/'manifest.json')
        for row in manifest['files']:
            if row['mode']==0o555:
                _,measured=pin(release/row['path'],ROOT_CODE_UID,image=True)
                h.require(measured==row['sha256'],'deployment_image_changed')
                immutable.add(release/row['path'])
        policy_fd,workload_raw=pin(WORKLOAD_POLICY,ROOT_CODE_UID)
        helper_fd,helper_raw=pin(WORKLOAD_HELPER,ROOT_CODE_UID)
        # Read-only operator status may use supplementary API membership. The
        # fixed root policy GID remains the supervisor's exact execution GID.
        if control_gid is None:control_gid=os.fstat(policy_fd).st_gid
        h.require(stat.S_IMODE(os.fstat(policy_fd).st_mode)==0o640 and os.fstat(policy_fd).st_gid==control_gid
            and stat.S_IMODE(os.fstat(helper_fd).st_mode)==0o4755,'deployment_helper_custody')
        workload=json.loads(workload_raw);h.require(h.canonical(workload)==workload_raw,'deployment_workload_projection')
        enrollment=value(root/'config/enrollment.json')
        e=h.upgrade_api().effective_enrollment(enrollment)
        verify_workload_projection(workload,helper_raw,manifest,expected,e,control_uid,control_gid,runtime)
        immutable.add(WORKLOAD_HELPER)
        if connections and active.get('deployment',{}).get('stage','execution')=='execution':
            _,connections_raw=pin(CONNECTION_POLICY,ROOT_CODE_UID)
            from runtime_contract import runtime_share
            projected=json.loads(connections_raw)
            h.require(h.canonical(projected)==connections_raw and projected.get('schema')=='climax.connection-launch-policy/1'
                and projected.get('release_sha256')==expected and projected.get('runtime_root')==str(release/runtime_share(manifest))
                and projected.get('runtime_host')==runtime,'deployment_connection_projection')
        def custody():
            h.require(scope_active and not scope_failed and
                scope_identity==(os.getpid(),os.getuid(),os.geteuid()),'deployment_scope_invalid')
            h.require(not (root/'lifecycle/transition.json').exists() and not (root/'lifecycle/transition.json').is_symlink(),'activation_resume_required')
            for path,(opened,original) in ancestors.items():
                # Child entries change during ordinary runtime; directory inode,
                # owner and mode are authority, not directory mtime/size.
                h.require(stamp(path.lstat())[:5]==original[:5] and stamp(os.fstat(opened))[:5]==original[:5],'deployment_ancestor_changed')
            for path,opened,original,raw in pins:
                h.require(stamp(path.lstat())==original and stamp(os.fstat(opened))==original,'deployment_changed')
        def check():
            nonlocal scope_failed
            try:
                custody()
                for path,opened,original,raw in pins:
                    if isinstance(raw,dict):h.require(image_digest(opened,original[6])==raw['sha256'],'deployment_changed')
                    elif raw is not None:h.require(os.pread(opened,len(raw)+1,0)==raw,'deployment_changed')
                custody()
            except BaseException:
                scope_failed=True
                raise
        def reconciliation_continuity():
            """Same-process quiet observation of already measured immutable code.

            Mutable tuple/policy bytes stay fresh. This is neither admission nor
            a reusable verification token; original pins are never rebased.
            """
            nonlocal scope_failed
            try:
                h.require(not maintenance,'maintenance_is_not_observation')
                custody()
                for path,opened,original,raw in pins:
                    if raw is not None and path not in immutable:
                        h.require(os.pread(opened,len(raw)+1,0)==raw,'deployment_changed')
                custody()
            except BaseException:
                scope_failed=True
                raise
        def admission_check():
            h.require(not maintenance,'maintenance_is_not_admission')
            check()
            if runtime is not None:validate_runtime(release,manifest,runtime,features=active['deployment']['features'])
        # Periodic held-owner continuity must not turn a harmless root OS
        # pathname replacement into cancellation. New process/dispatch edges
        # call admission_check, which remains strict and never rebases receipt.
        guard=h.types.SimpleNamespace(check=check,admission_check=admission_check,
            reconciliation_continuity=reconciliation_continuity,lease_fd=fd,release=release,
            manifest=manifest,activation=active,installation=record)
        check();yield guard;check()
    finally:
        scope_active=False
        for fd in reversed(held):os.close(fd)
