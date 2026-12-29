"""Maintainer checks against isolated native owners.

The --request producer operates only on existing qualification owners. The
separate fixed `fixture` entry is launched by the existing namespace constructor
to prepare that private installation and real history. Both require actual
namespace isolation before effects; neither may operate on a live installation.
A verified candidate supplies its actual readers and bounded first-policy
supervisor checkpoint primitive without replacing the selected historical owner.

Reports retain canonical decoded native frames, not invented PASS documents.
These checks establish owner/history-preserving maintenance and recovery;
ordinary terminal bounds and platform qualification are separate evidence.
"""
from __future__ import annotations

import argparse
from contextlib import ExitStack,contextmanager
import copy
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import sys

sys.path.insert(0,str(Path(__file__).absolute().parent))
import completion_storage as completion
from broker_migration_activation import RootRecord,absolute,canonical,identity,need
from completion_native_receipt import (
    REQUEST, RECEIPT, LEGACY_REQUEST, LEGACY_RECEIPT,
    LEGACY_CASE, LEGACY_SCOPE, OBSERVATION, LIMIT,
    ROLES, FIXED_HOST, ARTIFACTS, LEGACY_ARTIFACTS,
    sha, validate_request, _read, _facts,
    legacy_history, legacy_selection, verify_observations, verify_receipt,
)


def _wal(path):
    if not completion.present(path):return {'bytes':0,'sha256':hashlib.sha256(b'').hexdigest()}
    pin=path.lstat();need(stat.S_ISREG(pin.st_mode) and pin.st_nlink==1 and pin.st_size<=128*1024**2,
                         'completion_native_check_wal_bound')
    fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_CLOEXEC);size=0;digest=hashlib.sha256()
    try:
        need(identity(os.fstat(fd))==identity(pin),'completion_native_check_wal_changed')
        while True:
            raw=os.read(fd,65536)
            if not raw:break
            size+=len(raw);need(size<=128*1024**2,'completion_native_check_wal_bound');digest.update(raw)
        need(size==pin.st_size and identity(os.fstat(fd))==identity(pin)==identity(path.lstat()),
             'completion_native_check_wal_changed')
    finally:os.close(fd)
    return {'bytes':size,'sha256':digest.hexdigest()}


def _retained_allocation(path,owner,maximum):
    """Count this original's retained scratch/output; never remove residue."""
    if not completion.present(path):return 0
    pending=[path];total=0;count=0
    while pending:
        item=pending.pop();row=item.lstat();count+=1
        need(count<=4096 and row.st_uid==owner and not stat.S_ISLNK(row.st_mode)
             and not row.st_mode&0o022 and (stat.S_ISREG(row.st_mode) and row.st_nlink==1
                 or stat.S_ISDIR(row.st_mode)),'completion_native_check_residue_custody')
        total+=row.st_blocks*512+4096
        need(total<=maximum,'completion_native_check_growth')
        if stat.S_ISDIR(row.st_mode):pending.extend(item.iterdir())
    return total


def _source_copy_bound(path,owner,maximum):
    """Count both real owner snapshots before any native inspection copy."""
    root=path.lstat()
    need(stat.S_ISDIR(root.st_mode) and not stat.S_ISLNK(root.st_mode)
         and root.st_uid==owner and not root.st_mode&0o022,'completion_native_check_source_custody')
    total=4096;rows=list(path.iterdir())
    need(len(rows)<=32,'completion_native_check_source_custody')
    for entry in rows:
        info=entry.lstat()
        need(stat.S_ISREG(info.st_mode) and info.st_nlink==1 and info.st_uid==owner
             and not info.st_mode&0o022,'completion_native_check_source_custody')
        total+=info.st_size+4096
        need(total<=maximum,'completion_native_check_growth')
    return total


def produce(request_path,expected_sha256):
    """Run only inside an already authorized isolated qualification fixture."""
    import host
    import install
    import platform_contract
    import qualification_controller_dispatch as isolation_api
    need(os.getuid()==os.geteuid()==0,'completion_native_check_root_required')
    system=install.System();os.umask(0o077)
    with ExitStack() as held:
        proposed,_=_read(request_path,root_owned=True)
        validate_request(proposed)
        original=RootRecord(request_path,proposed['schema'],held);request=validate_request(original.value)
        legacy=request['schema']==LEGACY_REQUEST
        need(original.digest==expected_sha256,'completion_native_check_request_changed')
        platform_contract.require_host(request['platform'])
        fixture=absolute(request['fixture_root']);control=fixture/'controller'
        need(original.path.parent==control,'completion_native_check_fixture')
        iso_path=absolute(request['isolation']['path']);isolation,iso_raw=_read(iso_path,root_owned=True)
        need(hashlib.sha256(iso_raw).hexdigest()==request['isolation']['sha256']
             and isolation['execution_authority']==request['execution_authority'],
             'completion_native_check_isolation')
        def isolated():
            original.check();current,raw=_read(iso_path,root_owned=True)
            need(raw==iso_raw,'completion_native_check_isolation_changed')
            isolation_api._controller_isolation(current,fixture,
                isolation_api._controller_device_programs(target=request['platform']))
        isolated()
        release=absolute(request['package']['path']);manifest_sha=request['package']['sha256']
        code=held.enter_context(install.installed_code_scope(release,manifest_sha));manifest=code.check(release,manifest_sha)
        need(release==install.RELEASES/manifest_sha and Path(__file__).resolve().parent==release
             and Path(sys.executable).resolve()==(release/manifest['runtime_python']['path']).resolve(),
             'completion_native_check_driver_binding')
        need(manifest['platform']==request['platform'] and completion._native_assets(manifest,ROLES)==request['native_images'],
             'completion_native_check_subject_changed')
        for name in ('completion_profile_native.py','qualification_controller_dispatch.py','completion_storage.py'):
            completion._release_asset(release,manifest,name)
        source_raw=completion._release_asset(release,manifest,'provenance/source.json',limit=16*completion.LIMIT)
        need(hashlib.sha256(source_raw).hexdigest()==request['source_sha256'],'completion_native_check_subject_changed')
        with system.lease(),install.installed_inputs_scope(system) as inputs:
            locator,binding,selected_release,selected_manifest=inputs
            need(locator.get('purpose')==binding.get('purpose')=='qualification'
                 and Path(locator['layout']['host_root'])==FIXED_HOST,'completion_native_check_fixture')
            if legacy:
                need(binding['release']==request['selected_release_sha256'],
                     'completion_native_check_legacy_selection')
                selected_compatibility=json.loads(completion._release_asset(selected_release,selected_manifest,'compatibility.json'))
                legacy_selection(selected_manifest,selected_compatibility,binding['release'],request['platform'])
                need(json.loads(completion._release_asset(release,manifest,'compatibility.json'))
                     ['domains']['broker']['store_format']=='climax.broker-store/1',
                     'completion_native_check_legacy_format')
            uid=locator['accounts']['host']['uid'];gid=locator['native_group']['gid']
            need(not completion.present(completion.RUNTIME) and not completion.present(completion.GUARD)
                 and not completion.present(Path('/etc/climax/admin-launcher.json')),
                 'completion_native_check_first_policy_required')
            enrollment=install.file_bytes(FIXED_HOST/'config/enrollment.json',system,uid=uid,mode=0o600)
            activation=install.file_bytes(FIXED_HOST/'lifecycle/activation.json',system,uid=uid,mode=0o600)
            bootstrap=install.file_bytes(FIXED_HOST/'state/bootstrap.json',system,uid=uid,mode=0o600)
            subject={'request_sha256':original.digest,'package':request['package'],'installation_sha256':sha(binding),
                     'activation_sha256':hashlib.sha256(activation).hexdigest(),
                     'enrollment_sha256':hashlib.sha256(enrollment).hexdigest(),'bootstrap_sha256':hashlib.sha256(bootstrap).hexdigest()}
            if legacy:subject['selected_release_sha256']=binding['release']
            def stopped():
                isolated();system.installer_lease_check();code.check(release,manifest_sha)
                need(install.file_bytes(FIXED_HOST/'installation.json',system,uid=uid,mode=0o600)==canonical(binding)
                     and install.file_bytes(FIXED_HOST/'config/enrollment.json',system,uid=uid,mode=0o600)==enrollment
                     and install.file_bytes(FIXED_HOST/'lifecycle/activation.json',system,uid=uid,mode=0o600)==activation
                     and install.file_bytes(FIXED_HOST/'state/bootstrap.json',system,uid=uid,mode=0o600)==bootstrap,
                     'completion_native_check_selection_changed')
                for unit in install.OWNED_UNITS:host._stopped_unit(unit)
            stopped()
            output=control/(request['transaction_id']+'.evidence');scratch=FIXED_HOST/'run'/request['transaction_id']
            if completion.present(output/'receipt.json'):
                # A lost final reply is a read of the completed original. Do not
                # checkpoint again or replace its after-observation on retry.
                retained,_=_read(output/'receipt.json',root_owned=True)
                before,_=_read(output/'before.json',root_owned=True)
                need(retained['request_sha256']==original.digest and before['subject']==subject,
                     'completion_native_check_original_required')
                verify_receipt(output/'receipt.json',request['source_sha256'],request['native_images'],request['platform'])
                return {'path':str(output/'receipt.json'),'sha256':sha(retained)}
            effective=host.upgrade_api().effective_enrollment(json.loads(enrollment))
            need(Path(effective['workspace'])==FIXED_HOST/'workspace','completion_native_check_fixture')
            database=FIXED_HOST/'workspace/receipts/physical.sqlite3'
            wal_path=database.with_name(database.name+'-wal');wal_bytes=wal_path.stat().st_size if completion.present(wal_path) else 0
            retained=sum(_retained_allocation(path,owner,request['maximum_growth_bytes'])
                         for path,owner in ((output,0),(scratch,uid)))
            sources=sum(_source_copy_bound(path,uid,request['maximum_growth_bytes']) for path in
                        (FIXED_HOST/'state/broker',database.parent))
            record_bound=(len(LEGACY_ARTIFACTS if legacy else ARTIFACTS)+1)*LIMIT+16*completion.LIMIT
            need(0<database.stat().st_size<=128*1024**2 and wal_bytes<=128*1024**2
                 and retained+2*sources+record_bound<=request['maximum_growth_bytes'],
                 'completion_native_check_growth')
            for path,owner,group in ((output,0,0),(scratch,uid,gid)):
                with system.directory(path.parent) as parent:
                    try:os.mkdir(path.name,0o700,dir_fd=parent);os.chown(path.name,owner,group,dir_fd=parent,follow_symlinks=False)
                    except FileExistsError:pass
                    info=path.lstat();need(stat.S_ISDIR(info.st_mode) and not stat.S_ISLNK(info.st_mode)
                         and (info.st_uid,info.st_gid,stat.S_IMODE(info.st_mode))==(owner,group,0o700),
                         'completion_native_check_output_custody');os.fsync(parent)
            def save(name,value):
                stopped();install.atomic_new_file(output/(name+'.json'),canonical(value),0o444,system,token=request['transaction_id'])
                return {'path':name+'.json','sha256':sha(value)}
            artifacts={name:save(name,value) for name,value in (
                ('request',request),('isolation',isolation),('manifest',manifest))}
            if legacy:
                artifacts.update({name:save(name,value) for name,value in (
                    ('selected_manifest',selected_manifest),('selected_compatibility',selected_compatibility))})
            stopped();install.atomic_new_file(output/'source.json',source_raw,0o444,system,token=request['transaction_id'])
            artifacts['source']={'path':'source.json','sha256':hashlib.sha256(source_raw).hexdigest()}
            installer_fd,installer_check=held.enter_context(completion._persistent_installer_lease(system,request['transaction_id']))
            launcher_fd,lifecycle_fd,leases=held.enter_context(completion.stopped_leases(system,locator,stopped,include_lifecycle=True))
            def check():
                installer_check();leases()
                owner_stopped(release,manifest,uid,gid,launcher_fd)
            check()
            def observe():
                with completion.inspect_owners(FIXED_HOST,release,manifest,locator,ROLES,scratch,check) as (reports,unchanged):
                    unchanged();floor=json.loads(install.file_bytes(FIXED_HOST/'state/supervisor-floor.json',system,uid=uid,mode=0o600))
                    result={'schema':OBSERVATION,'subject':subject,'reports':copy.deepcopy(reports),
                            'protected_floor':floor,'wal':_wal(wal_path)}
                    unchanged();return result
            before_path=output/'before.json'
            if completion.present(before_path):before,_=_read(before_path,root_owned=True);need(before['subject']==subject,'completion_native_check_original_required')
            else:
                before=observe()
                need(before['wal']['bytes']>0,'completion_native_check_wal_required')
                artifacts['before']=save('before',before)
            artifacts['before']={'path':'before.json','sha256':sha(before)}
            completion.native_completion_bounds(before['reports'])
            facts=_facts(before['reports']['supervisor'])
            need(facts['completion_observation']['used']['events']>0 and facts['completion_observation']['used']['attempts']>0
                 and facts['completion_observation']['originals'],'completion_native_check_history_required')
            for name in ('checkpoint','repeat'):
                result=completion.recover_supervisor_stopped(system,locator,binding,release,manifest,
                    request['transaction_id'],held,installer_fd,launcher_fd,lifecycle_fd,check,scratch=scratch)
                path=output/(name+'.json')
                if completion.present(path):retained,_=_read(path,root_owned=True);need(_facts(retained)==_facts(result),'completion_native_check_original_changed');result=retained
                artifacts[name]=save(name,result)
            after=observe();artifacts['after']=save('after',after)
            checkpoint_path=completion.RUNTIME.parent/('completion-supervisor-checkpoint-'+completion.sha(request['transaction_id'])[:32]+'.json')
            checkpoint_request=RootRecord(checkpoint_path,'climax.supervisor-checkpoint/1',held)
            artifacts['checkpoint_request']=save('checkpoint_request',checkpoint_request.value)
            first,_=_read(output/'checkpoint.json',root_owned=True);repeat,_=_read(output/'repeat.json',root_owned=True)
            verification=verify_observations(before,first,repeat,after,checkpoint_request.value,
                                             history_case=request.get('history_case'))
            receipt={'schema':LEGACY_RECEIPT if legacy else RECEIPT,'request_sha256':original.digest,'source_sha256':request['source_sha256'],
                     'platform':request['platform'],'native_images':request['native_images'],'artifacts':artifacts,
                     'verification':verification,'scope':LEGACY_SCOPE if legacy else 'packaged-owner-maintenance-recovery/1'}
            save('receipt',receipt);check()
            verify_receipt(output/'receipt.json',request['source_sha256'],request['native_images'],request['platform'])
            return {'path':str(output/'receipt.json'),'sha256':sha(receipt)}


def owner_stopped(release,manifest,uid,gid,launcher_fd):
    """Use the existing owner-UID verifier with the retained launcher description.

    host.path_check and its live custody registry belong to the ordinary owner;
    calling them as root, or acquiring a second independent flock, is invalid.
    """
    import subprocess
    command=[str(release/manifest['runtime_python']['path']),'-I','-B','-c',
        'import sys;from pathlib import Path;sys.path.insert(0,sys.argv[1]);import host\n'
        'root=Path(sys.argv[2])\n'
        'with host.launcher_lease(root,existing=True,borrowed_fd=int(sys.argv[3])):\n'
        ' host.require_stopped_owners(root,Path(sys.argv[1]))\n',
        str(release),str(FIXED_HOST),str(launcher_fd)]
    result=subprocess.run(command,user=uid,group=gid,extra_groups=[],pass_fds=(launcher_fd,),
        stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,timeout=30,
        env={'PATH':'/usr/bin:/bin','LANG':'C','LC_ALL':'C'})
    need(result.returncode==0 and result.stdout==b'','completion_native_check_owner_live')


@contextmanager
def fixture_context(environment,epoch,attempt,step):
    """Only the existing namespace constructor can submit this fixed worker."""
    import importlib.util
    import install
    import platform_contract
    import completion_profile_qualify as qualify
    import qualification_controller_dispatch as dispatch
    from release_closure import verify_release
    need(os.getuid()==os.geteuid()==0,'completion_fixture_root_required')
    need(step in ('setup','history','storage') and all(type(v) is str and re.fullmatch('[0-9a-f]{32}',v)
         for v in (epoch,attempt)),'completion_fixture_action')
    environment=absolute(str(environment));root=environment.parent.parent
    need(environment==root/'controller/environment.json' and root.parent==Path('/tmp')
         and re.fullmatch('climax-completion-root-[0-9a-f]{32}',root.name),
         'completion_fixture_environment')
    with ExitStack() as held:
        original=RootRecord(environment,'climax.completion-environment/1',held)
        value=original.value
        need(root.name=='climax-completion-root-'+value['id'],'completion_fixture_environment')
        prepared,prepared_raw=_read(root/'controller/prepared.json',root_owned=True)
        driver=root/'controller/qualification_controller_environment.py'
        expected=prepared['driver']['tools/climax/production/qualification_controller_environment.py']
        dispatch._controller_read({'path':str(driver),'sha256':expected},root_owned=True)
        spec=importlib.util.spec_from_file_location('completion_environment',driver)
        module=importlib.util.module_from_spec(spec);spec.loader.exec_module(module)
        module.contract(value)
        need(prepared['request_sha256']==original.digest and prepared['fixture_root']==str(root)
             and module.layout(value)[3]==root,'completion_fixture_preparation')
        launch=RootRecord(root/'controller'/('completion-launch-'+attempt+'.json'),
                          'climax.completion-environment-launch/1',held)
        need(set(launch.value)=={'schema','request_sha256','epoch','attempt','step','isolation'}
             and all(launch.value[k]==v for k,v in {'request_sha256':original.digest,'epoch':epoch,
                 'attempt':attempt,'step':step}.items()),'completion_fixture_launch')
        iso_ref=launch.value['isolation']
        need(iso_ref['path']==str(root/'controller'/('isolation-'+epoch+'.json')),
             'completion_fixture_isolation')
        isolation=RootRecord(iso_ref['path'],'climax.root-controller-isolation/2',held)
        need(isolation.digest==iso_ref['sha256'] and isolation.value['epoch']==epoch
             and isolation.value['execution_authority']==value['execution_authority'],
             'completion_fixture_isolation')
        def isolated():
            original.check();launch.check();isolation.check()
            platform_contract.require_host(value['target']['platform'])
            dispatch._controller_isolation(isolation.value,root,
                dispatch._controller_device_programs(target=value['target']['platform']))
        isolated()  # No installer, service, store or output effect precedes this.
        packages={name:root/'packages'/name for name in ('legacy','candidate')}
        manifests={}
        for name,path in packages.items():
            pin=value['packages'][name]['sha256']
            need(prepared['packages'][name]=={'path':str(path),'sha256':pin},'completion_fixture_package')
            manifest=verify_release(path,pin)
            need(manifest['platform']==value['target']['platform'],'completion_fixture_package')
            platform_contract.require_artifact(manifest,pin,purpose='qualification')
            platform_contract.require_target_provenance(path,manifest)
            manifests[name]=manifest
        candidate=packages['candidate'];manifest=manifests['candidate']
        need(Path(__file__).resolve().parent==candidate
             and Path(sys.executable).resolve()==(candidate/manifest['runtime_python']['path']).resolve(),
             'completion_fixture_driver')
        ordinary=absolute(value['ordinary_receipt']['path'])
        _,ordinary_raw=qualify._read(ordinary)
        need(hashlib.sha256(ordinary_raw).hexdigest()==value['ordinary_receipt']['sha256'],
             'completion_fixture_ordinary_changed')
        source_row=next(row for row in manifest['files'] if row['path']=='provenance/source.json')
        qualify.verify_ordinary_receipt(ordinary,source_row['sha256'],completion._native_assets(manifest,ROLES),
                                       value['target']['platform'])
        legacy_policy=json.loads(completion._release_asset(packages['legacy'],manifests['legacy'],'compatibility.json'))
        legacy_selection(manifests['legacy'],legacy_policy,value['packages']['legacy']['sha256'],value['target']['platform'])
        need(json.loads(completion._release_asset(candidate,manifest,'compatibility.json'))
             ['domains']['broker']['store_format']=='climax.broker-store/1','completion_native_check_legacy_format')
        def check():
            isolated()
            need(qualify._read(ordinary)[1]==ordinary_raw,'completion_fixture_ordinary_changed')
            need(_read(root/'controller/prepared.json',root_owned=True)[1]==prepared_raw,'completion_fixture_preparation')
            for name,path in packages.items():
                need(verify_release(path,value['packages'][name]['sha256'])==manifests[name],
                     'completion_fixture_package')
        yield value,root,packages,manifests,original.digest,launch.value,check
        check()


def _legacy_setup_worker():
    """Fixed adapter executed by the authenticated historical package's Python.

    Consent is restricted to this explicitly approved, isolated qualification
    fixture. The real installer owns every setup checkpoint and identity.
    """
    import json,sys
    from pathlib import Path
    package=Path(sys.argv[1]);body=json.loads(sys.argv[2]);control=Path(body['control'])
    sys.path.insert(0,str(package))
    import install as i
    import setup
    system=i.System()
    with system.lease():
        path=control/'completion-setup-plan.json'
        if path.exists():
            planned=json.loads(i.file_bytes(path,system,uid=0,mode=0o444))
            i.need(planned['fixture_request_sha256']==body['request_sha256'],'completion_fixture_setup_changed')
        else:
            for name in ('installation.json','account-transaction.json','account-transaction.json.pending',
                         'install-transaction.json','install-transaction.json.pending'):
                target=i.CONFIG/name
                i.need(not target.exists() and not target.is_symlink(),'completion_fixture_fresh_required')
            choices={'schema':'climax.setup-choices/2','operator':body['operator'],
                'display_name':'Isolated completion qualification','purpose':'qualification','local_execution':True,
                'material_capacity_bytes':128*1024**2,
                'executables':[{'name':'python','path':str(Path('/usr/bin/python3').resolve(strict=True)),
                                'role':'interpreter'}], 'shell_name':'python','allow_workspace_write':False,
                'timeout_ms':10000,'cpu_ms':10000,'memory_bytes':128*1024**2,'pids':32,
                'open_files':64,'disk_bytes':1024**2,'output_bytes':4096,
                'authorization_lifetime':{'kind':'duration','duration_ms':1800000}}
            planned=setup.make_plan(str(package),choices,system,seed=body['id'],startup_wait_seconds=120)
            planned['fixture_request_sha256']=body['request_sha256']
            i.need(planned['plan']['release_sha256']==body['manifest_sha256'],'completion_fixture_legacy_changed')
            i.atomic_new_file(path,i.canonical(planned),0o444,system,token=body['id'])
        setup.resources(planned['plan'],planned['review']['approval_token'],system)
        approvals={}
        for _ in range(16):
            result=setup.run_setup(system,interactive=False,approvals=approvals,output_fn=lambda _:None)
            state=setup.load_state(system);saved=state['setup']
            i.need(saved['intent']==planned['plan'],'completion_fixture_setup_changed')
            if saved['phase']=='complete':
                i.need(result.get('execution_ready') is True,'completion_fixture_execution_unavailable')
                print(json.dumps({'phase':'complete','execution_ready':True,
                    'installation_sha256':i.digest(i.canonical(i.installed_inputs(system)[1]))},sort_keys=True))
                return
            waiting=saved.get('waiting') or {}
            i.need(waiting.get('kind')=='approval' and waiting.get('step') in
                   ('materials','host','configuration','local_access'),'completion_fixture_setup_pending')
            review=waiting['review'];step=waiting['step']
            i.need(step not in approvals,'completion_fixture_setup_pending')
            # Retain the real review that this fixed fixture scope approves.
            i.atomic_new_file(control/('completion-setup-review-'+step+'.json'),
                i.canonical(review),0o444,system,token=body['id'])
            approvals[step]=review['approval_token']
        raise ValueError('completion_fixture_setup_bound')


def fixture_child(command,check,*,uid=0,gid=0,timeout=1200):
    import subprocess
    check()
    def failure(code,stdout,stderr):
        # The existing constructor retains this bounded stream in its original
        # dispatch log. A lost child response is never a grant to repeat effects.
        print(json.dumps({'schema':'climax.completion-fixture-child-observation/1','exit_code':code,
            'stdout_hex':stdout[:LIMIT].hex(),'stderr_hex':stderr[:65536].hex(),
            'truncated':len(stdout)>LIMIT or len(stderr)>65536,'reissue_permitted':False},sort_keys=True),
            file=sys.stderr,flush=True)
    try:
        result=subprocess.run(command,user=uid,group=gid,extra_groups=[],stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,stderr=subprocess.PIPE,timeout=timeout,
            env={'PATH':'/usr/bin:/bin','LANG':'C.UTF-8','LC_ALL':'C.UTF-8',
                 'GIT_CONFIG_NOSYSTEM':'1','GIT_CONFIG_GLOBAL':'/dev/null','GIT_OPTIONAL_LOCKS':'0',
                 'GIT_CONFIG_COUNT':'1','GIT_CONFIG_KEY_0':'core.fsmonitor','GIT_CONFIG_VALUE_0':'false'})
    except subprocess.TimeoutExpired as error:
        failure(None,error.stdout or b'',error.stderr or b'');raise
    check()
    if result.returncode!=0 or len(result.stdout)>LIMIT or len(result.stderr)>65536:
        failure(result.returncode,result.stdout,result.stderr)
    need(len(result.stdout)<=LIMIT and len(result.stderr)<=65536,'completion_fixture_child_bound')
    need(result.returncode==0,'completion_fixture_child_failed')
    return json.loads(result.stdout)


def fixture_setup(value,root,packages,manifests,digest,check):
    import inspect
    body={'control':str(root/'controller'),'request_sha256':digest,'id':value['id'],
          'operator':value['operator'],'manifest_sha256':value['packages']['legacy']['sha256']}
    return fixture_child([str(packages['legacy']/manifests['legacy']['runtime_python']['path']),'-I','-B','-c',
        inspect.getsource(_legacy_setup_worker)+'\n_legacy_setup_worker()\n',str(packages['legacy']),
        canonical(body).decode()],check)


def _fixture_measurements(value,package,manifest):
    import importlib.util
    path=Path(value['source']['path'])/'tools/climax/storage_measurements.py'
    source=json.loads(completion._release_asset(package,manifest,'provenance/source.json',limit=16*completion.LIMIT))
    rows=[row for row in source['files'] if row['path']=='tools/climax/storage_measurements.py']
    need(len(rows)==1 and path.resolve(strict=True)==path
         and hashlib.sha256(path.read_bytes()).hexdigest()==rows[0]['sha256'],
         'completion_fixture_consumer_changed')
    spec=importlib.util.spec_from_file_location('completion_history_consumer',path)
    module=importlib.util.module_from_spec(spec);spec.loader.exec_module(module)
    return path,module


def fixture_host_unit():
    import host
    unit=host._unit_tree_state('climax-host.service')
    need(unit['LoadState']=='loaded' and unit['Restart']=='no'
         and unit['FragmentPath']=='/etc/systemd/system/climax-host.service'
         and unit['DropInPaths']=='' and unit['KillMode']=='control-group'
         and unit['Delegate']=='no','completion_fixture_private_host_unit')
    return unit


def interrupt_fixture_host(original,check):
    """Interrupt only the recorded private service invocation; never restart it."""
    import subprocess
    check();unit=fixture_host_unit()
    if unit['MainPID']=='0':return
    need(all(unit[k]==original[k] for k in ('InvocationID','MainPID','ControlGroup')),
         'completion_fixture_host_invocation_changed')
    subprocess.run(['/usr/bin/systemctl','kill','--kill-whom=all','--signal=SIGKILL','climax-host.service'],
        check=True,stdin=subprocess.DEVNULL,stdout=subprocess.DEVNULL,timeout=15,
        env={'PATH':'/usr/bin:/bin','LANG':'C','LC_ALL':'C'})


def fixture_history(value,root,packages,manifests,digest,check):
    """Two existing campaign originals, then one interrupted real native command.

    No run is ever repeated. An unknown third submission is preserved and judged
    only by the later authenticated inspectors, never by a guessed acknowledgement.
    """
    import install
    import host
    import subprocess
    system=install.System();control=root/'controller'
    setup_result,_=_read(control/'completion-setup-result.json',root_owned=True)
    need(setup_result['request_sha256']==digest and setup_result['result']['execution_ready'] is True,
         'completion_fixture_setup_required')
    with system.lease(),install.installed_inputs_scope(system) as selected:
        locator,binding,release,manifest=selected
        need(binding['release']==value['packages']['legacy']['sha256']
             and locator.get('purpose')==binding.get('purpose')=='qualification'
             and locator['layout']['host_root']==str(FIXED_HOST),'completion_fixture_legacy_changed')
        uid=locator['accounts']['host']['uid'];gid=locator['native_group']['gid']
        profile=json.loads(install.file_bytes(Path('/etc/climax/installed-profile.json'),system,uid=0,mode=0o644))
        interpreter=absolute(profile['shell']['path']);cli=Path('/usr/local/bin/climax')
        need(interpreter.is_relative_to(Path('/var/lib/climax/materials/store'))
             and hashlib.sha256(interpreter.read_bytes()).hexdigest()==profile['shell']['sha256'],
             'completion_fixture_interpreter')
        script,consumer=_fixture_measurements(value,packages['candidate'],manifests['candidate'])
        campaign='cf'+value['id'][:24];plan=consumer.campaign_plan(campaign)
        evidence=FIXED_HOST/'run'/('completion-fixture-'+value['id'])
        plan_path=evidence.with_suffix('.plan.json')
        with system.directory(evidence.parent) as fd:
            try:os.mkdir(evidence.name,0o700,dir_fd=fd);os.chown(evidence.name,uid,gid,dir_fd=fd,follow_symlinks=False)
            except FileExistsError:pass
            pin=evidence.lstat()
            need(stat.S_ISDIR(pin.st_mode) and (pin.st_uid,pin.st_gid,stat.S_IMODE(pin.st_mode))==(uid,gid,0o700),
                 'completion_fixture_evidence_custody');os.fsync(fd)
        install.atomic_new_file(plan_path,canonical(plan),0o444,system,token=value['id'])
        third=control/'completion-third-original.json'
        original_present=completion.present(third)
        if not original_present:
            command=[str(packages['candidate']/manifests['candidate']['runtime_python']['path']),'-I','-B',str(script),
                'campaign-run','--repository',value['source']['path'],'--source',value['source']['head'],
                '--tree',value['source']['tree'],'--plan',str(plan_path),'--evidence',str(evidence),
                '--profile','default','--command-form','profile-shell/1',
                '--cli',str(cli),'--cli-sha256',hashlib.sha256(cli.read_bytes()).hexdigest(),
                '--interpreter',str(interpreter),'--interpreter-sha256',profile['shell']['sha256'],
                '--binding',str(FIXED_HOST/'installation.json'),'--binding-sha256',sha(binding),
                '--execution-authority',value['execution_authority'],'--bounded-owners','2',
                '--concurrency','1','--poll-seconds','0.25','--owner-timeout','120']
            result=fixture_child(command,check,uid=uid,gid=gid,timeout=360)
            need(result.get('completed_owners')==2,'completion_fixture_history_incomplete')
        campaign_binding=json.loads(install.file_bytes(evidence/'campaign.json',system,uid=uid,mode=0o600))['binding']
        need(all(campaign_binding.get(k)==v for k,v in {
            'source':value['source']['head'],'tree':value['source']['tree'],
            'plan_sha256':consumer.digest(consumer.encode(plan)),'profile':'default','owner_count':2,
            'command_form':'profile-shell/1','execution_authority':value['execution_authority']}.items()),
            'completion_fixture_campaign_changed')
        targets=campaign_binding.get('targets')
        need(type(targets) is list and len(targets)==3 and
            {r['kind']:(r['path'],r['sha256']) for r in targets}=={
                'cli':(str(cli),hashlib.sha256(cli.read_bytes()).hexdigest()),
                'interpreter':(str(interpreter),profile['shell']['sha256']),
                'binding':(str(FIXED_HOST/'installation.json'),sha(binding))},
            'completion_fixture_campaign_changed')
        # Replay the existing bounded trace, including acknowledgements and
        # status calls after collection. A collection hash alone cannot prove
        # that its parsed reply agrees with the raw CLI bytes or prior owner.
        event_paths=[]
        for path in evidence.glob('event-*.json'):
            event_paths.append(path)
            need(len(event_paths)<=4096,'completion_fixture_history_bound')
        events=[];history_bytes=0
        for sequence,path in enumerate(sorted(event_paths)):
            need(path.name==f'event-{sequence:08d}.json','completion_fixture_history_event')
            raw=install.file_bytes(path,system,uid=uid,mode=0o600,
                limit=min(16*1024**2,64*1024**2-history_bytes))
            history_bytes+=len(raw)
            need(history_bytes<=64*1024**2,'completion_fixture_history_bound')
            event=consumer.decode(raw)
            need(raw==consumer.encode(event)+b'\n','completion_fixture_history_event')
            events.append(event)
        completed_owners=[]
        for row in plan['owners'][:2]:
            retained=json.loads(install.file_bytes(evidence/(row['operation_id']+'.original.json'),
                system,uid=uid,mode=0o600))
            need(retained=={'row':row,'command':consumer.campaign_command(cli,interpreter,'default',row,
                command_form='profile-shell/1'),'binding_sha256':consumer.digest(consumer.encode(campaign_binding))},
                'completion_fixture_original_changed')
            complete=json.loads(install.file_bytes(evidence/(row['operation_id']+'.complete.json'),
                system,uid=uid,mode=0o600))
            ref=complete.get('collection_event')
            need(type(ref) is dict and set(ref)=={'path','sha256'} and type(ref['path']) is str
                 and re.fullmatch(r'event-[0-9]{8}\.json',ref['path']),'completion_fixture_history_event')
            owner=consumer.campaign_completion_owner(row,complete,events,command=retained['command'])
            need(complete['eof'] is True and complete['receipt']['facts']['start']=='started'
                 and all(saved['owner']!=owner for saved in completed_owners),
                 'completion_fixture_history_incomplete')
            completed_owners.append({'request_id':row['operation_id'],'owner':owner})
        if not original_present:
            row=dict(plan['owners'][2],cancel_requested=True)
            # Only the command's finite hold is reused. No cancel is requested.
            argv=consumer.campaign_command(cli,interpreter,'default',row,command_form='profile-shell/1')
            check();unit=fixture_host_unit()
            need(re.fullmatch('[0-9a-f]{32}',unit['InvocationID']) and unit['MainPID'].isdecimal()
                 and int(unit['MainPID'])>0 and unit['ControlGroup'].startswith('/'),
                 'completion_fixture_private_host_unit')
            intent={'schema':'climax.completion-fixture-original/1','request_sha256':digest,
                    'installation_sha256':sha(binding),'operation_id':row['operation_id'],'command':argv,
                    'cancel_requested':False,'reissue_permitted':False,
                    'private_host_unit':{k:unit[k] for k in ('InvocationID','MainPID','ControlGroup')}}
            check();install.atomic_new_file(third,canonical(intent),0o444,system,token=value['id'])
            try:
                call=subprocess.run(argv,user=uid,group=gid,extra_groups=[],stdin=subprocess.DEVNULL,
                    stdout=subprocess.PIPE,stderr=subprocess.PIPE,timeout=5,
                    env={'PATH':'/usr/bin:/bin','LANG':'C.UTF-8','LC_ALL':'C.UTF-8'})
                observed={'exit_code':call.returncode,'stdout_hex':call.stdout[:LIMIT].hex(),
                          'stderr_hex':call.stderr[:65536].hex(),'outcome':'requires_native_inspection'}
            except subprocess.TimeoutExpired as failure:
                observed={'exit_code':None,'stdout_hex':(failure.stdout or b'')[:LIMIT].hex(),
                          'stderr_hex':(failure.stderr or b'')[:65536].hex(),'outcome':'unknown_no_reissue'}
            # Never stop an arbitrary PID, enable restart, or replace a unit.
            interrupt_fixture_host(intent['private_host_unit'],check)
            install.atomic_new_file(control/'completion-third-call.json',canonical(observed),0o444,system,token=value['id'])
        else:
            original,_=_read(third,root_owned=True)
            need(original['request_sha256']==digest and original['installation_sha256']==sha(binding),
                 'completion_fixture_original_changed')
            # If the response/kill was interrupted, stop only this same private
            # no-restart service. Do not run, collect, cancel or restart the owner.
            interrupt_fixture_host(original['private_host_unit'],check)
        for unit in install.OWNED_UNITS:
            check()
            if not system.inactive(unit,allow_missing=True):system.service('stop',unit)
            need(system.inactive(unit,allow_missing=True),'completion_fixture_stop_incomplete')
        check()
        wal=_wal(FIXED_HOST/'workspace/receipts/physical.sqlite3-wal')
        need(wal['bytes']>0,'completion_native_check_wal_required')
        return {'history_case':LEGACY_CASE,'campaign_evidence':str(evidence),
                'request_ids':[r['operation_id'] for r in plan['owners'][:3]],
                'completed_native_owners':completed_owners,'wal':wal,
                'native_inspection':'pending','native_retirement_qualified':False}


def fixture_storage(value,root,packages,manifests,digest,launch,check):
    import install
    import completion_profile_qualify as qualify
    system=install.System();control=root/'controller'
    history,_=_read(control/'completion-history-result.json',root_owned=True)
    need(history['request_sha256']==digest,'completion_fixture_history_required')
    candidate=packages['candidate'];manifest=manifests['candidate'];expected=value['packages']['candidate']['sha256']
    release=install.RELEASES/expected
    with system.lease():
        check()
        # Copy immutable tools only. The legacy selector, enrollment, activation,
        # service units and all owner stores remain selected and untouched.
        install.stage_release(candidate,release,expected,manifest,system,resume=True)
        check()
        source=completion._release_asset(release,manifest,'provenance/source.json',limit=16*completion.LIMIT)
        request={'schema':LEGACY_REQUEST,'transaction_id':'completion-native-'+value['id'],
            'execution_authority':value['execution_authority'],'fixture_root':str(root),
            'isolation':launch['isolation'],'package':{'path':str(release),'sha256':expected},
            'source_sha256':hashlib.sha256(source).hexdigest(),'native_images':completion._native_assets(manifest,ROLES),
            'platform':value['target']['platform'],'maximum_growth_bytes':512*1024**2,
            'history_case':LEGACY_CASE,'selected_release_sha256':value['packages']['legacy']['sha256']}
        validate_request(request)
        path=control/'completion-native-request.json'
        install.atomic_new_file(path,canonical(request),0o444,system,token=value['id'])
    receipt=fixture_child([str(release/manifest['runtime_python']['path']),'-I','-B',str(release/'completion_profile_native.py'),
                          '--request',str(path),'--request-sha256',sha(request)],check,timeout=600)
    ordinary=absolute(value['ordinary_receipt']['path'])
    _,raw=qualify._read(ordinary)
    need(hashlib.sha256(raw).hexdigest()==value['ordinary_receipt']['sha256'],
         'completion_fixture_ordinary_changed')
    # Aggregate while native evidence still has its root-owned private ancestry.
    # A new reviewed attempt after an interrupted copy retains the old partial
    # output and reuses the exact completed native receipt without native effects.
    need(type(launch['attempt']) is str and re.fullmatch('[0-9a-f]{32}',launch['attempt']),
         'completion_fixture_action')
    out=control/('completion-evidence-'+launch['attempt'])
    check()
    evidence=qualify.produce_evidence(candidate,expected,ordinary,Path(receipt['path']),out,
                                     maximum_output_bytes=256*1024**2)
    check()
    return {'storage_receipt':receipt,'completion_evidence':evidence,
            'history_case':LEGACY_CASE,'native_retirement_qualified':False,
            'production_qualification':'not_established'}


def fixture(environment,epoch,attempt,step):
    import install
    os.umask(0o077)
    with fixture_context(environment,epoch,attempt,step) as (value,root,packages,manifests,digest,launch,check):
        system=install.System();control=root/'controller';done=control/('completion-'+step+'-result.json')
        if completion.present(done):
            saved,_=_read(done,root_owned=True)
            need(saved['request_sha256']==digest and saved['step']==step,'completion_fixture_result_changed')
        else:
            args=(value,root,packages,manifests,digest)
            result=(fixture_storage(*args,launch,check) if step=='storage' else
                    {'setup':fixture_setup,'history':fixture_history}[step](*args,check))
            check();saved={'request_sha256':digest,'step':step,'result':result}
            install.atomic_new_file(done,canonical(saved),0o444,system,token=value['id'])
        result={'schema':'climax.completion-fixture-result/1','request_sha256':digest,
                'epoch':epoch,'attempt':attempt,'step':step,'phase_result':{'path':str(done),'sha256':sha(saved)},
                'result':saved['result'],'production_qualification':'not_established'}
        check();install.atomic_new_file(control/('completion-result-'+attempt+'.json'),canonical(result),
                                       0o444,system,token=attempt)
        return result


def main(argv=None):
    argv=list(sys.argv[1:] if argv is None else argv)
    if argv[:1]==['fixture']:
        parser=argparse.ArgumentParser(description='Fixed isolated completion qualification phases')
        parser.add_argument('environment',type=Path)
        parser.add_argument('--epoch',required=True);parser.add_argument('--attempt',required=True)
        parser.add_argument('--step',choices=('setup','history','storage'),required=True)
        args=parser.parse_args(argv[1:])
        print(json.dumps(fixture(args.environment,args.epoch,args.attempt,args.step),sort_keys=True));return
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--request',type=Path,required=True)
    parser.add_argument('--request-sha256',required=True)
    args=parser.parse_args(argv)
    result=produce(args.request,args.request_sha256)
    print(canonical(result).decode())


if __name__=='__main__':main()
