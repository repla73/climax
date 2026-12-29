"""Bounded owner-controlled /1 checkpoint; no migration or admission reset.

The cohort must already be stopped. The current installed image authenticates
all history, uses its original completion reservation and returns the unchanged
independent floor. This command never starts a service or relaxes a legacy mode.
"""
from contextlib import ExitStack,contextmanager
import argparse
import fcntl
import hashlib
import json
import os
from pathlib import Path
import stat
import subprocess
import time

from broker_migration_activation import canonical,identity,need,directory_stamp,RootRecord,absolute,INSTALLER_LOCK,LEASE_ENV


def sha(value):return hashlib.sha256(canonical(value)).hexdigest()


@contextmanager
def launcher(system,root,uid,gid):
    """Retain the original launcher description, with no creation or unlock."""
    path=root/'run/launcher.lock'
    with system.directory(path.parent) as parent:
        ancestry={p:directory_stamp(p) for p in (root,path.parent)}
        fd=os.open(path.name,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK|os.O_CLOEXEC,dir_fd=parent)
        try:
            original=identity(os.fstat(fd))
            need(original['uid']==uid and original['gid']==gid and original['mode']==stat.S_IFREG|0o600
                 and original['links']==1 and original['bytes']==0,'legacy_launcher_custody')
            fcntl.flock(fd,fcntl.LOCK_EX|fcntl.LOCK_NB)
            def check():
                system.installer_lease_check()
                need(identity(os.fstat(fd))==identity(path.lstat())==original
                     and all(directory_stamp(p)==pin for p,pin in ancestry.items()),'legacy_launcher_changed')
            check();yield fd,check;check()
        finally:os.close(fd)


def status(system,release,manifest,check,request=None,*,standalone=False):
    # Only a standalone observation may wait for the Book writer. Transition
    # proofs and legacy snapshots must still fail on the first unavailable read.
    need(not standalone or request is None,'legacy_status_arguments')
    command=[str(release/'bin/climax-workload-launcher'),'--completion-installer']
    raw=canonical(request or {'action':'status'})
    deadline=time.monotonic()+30 if standalone else None
    for attempt in range(3):
        check()
        remaining=deadline-time.monotonic() if standalone else 30
        need(remaining>0,'legacy_storage_status_unavailable')
        try:
            result=subprocess.run(command,input=raw,stdout=subprocess.PIPE,
                stderr=subprocess.PIPE if standalone else subprocess.DEVNULL,
                user=0,group=0,extra_groups=[],env={'PATH':'/usr/bin:/bin','LANG':'C','LC_ALL':'C'},
                timeout=remaining)
        except (OSError,subprocess.TimeoutExpired):
            check()
            if not standalone:raise
            raise ValueError('legacy_storage_status_unavailable') from None
        check()
        if not (standalone and result.returncode==125 and result.stdout==b'' and
                result.stderr==b'climax workload launcher refused: capacity_admission_busy\n'):
            break
        delay=.05*(attempt+1)
        need(attempt<2 and time.monotonic()+delay<deadline,'capacity_admission_busy')
        time.sleep(delay)
    need(result.returncode==0 and 0<len(result.stdout)<=1048576,'legacy_storage_status_unavailable')
    try:
        value=json.loads(result.stdout)
        need(isinstance(value,dict) and canonical(value)==result.stdout
             and (request is not None or value.get('schema')=='climax.storage-status/1'),
             'legacy_storage_status_invalid')
    except (ValueError,RecursionError):
        raise ValueError('legacy_storage_status_invalid') from None
    return value


def checkpoint(system,locator,record,release,manifest,code,expected_binding,expected_activation,
               *,inspect_only=False,maximum=None,verified=None):
    import host
    import install as i
    uid=locator['accounts']['host']['uid'];gid=locator['native_group']['gid']
    root=Path(locator['layout']['host_root']);system.allowed_owners=frozenset({0,uid})
    need(sha(record)==expected_binding and record['activation_digest']==expected_activation,'legacy_expected_changed')
    binding=canonical(record)
    def unchanged():
        system.installer_lease_check()
        need(code.check(release,record['release'])==manifest,'installed_code_changed')
        need(i.file_bytes(root/'installation.json',system,uid=uid,mode=0o600)==binding
             and hashlib.sha256(i.file_bytes(root/'lifecycle/activation.json',system,uid=uid,mode=0o600)).hexdigest()==expected_activation,
             'legacy_expected_changed')
        need(all(system.inactive(name,allow_missing=True) for name in i.OWNED_UNITS),'legacy_stop_cohort_required')
        host.require_stopped_owners(root,release)
    unchanged()
    with launcher(system,root,uid,gid) as (fd,lease):
        def check():unchanged();lease()
        before=i.file_bytes(root/'state/broker-floor.json',system,uid=uid,mode=0o600,limit=16384)
        assets={r['path']:r['sha256'] for r in manifest['files']}
        request={'state':str(root/'state'),'enrollment':str(root/'config/enrollment.json'),
            'activation':str(root/'lifecycle/activation.json'),'image':assets['bin/climax-broker-service'],
            'compatibility':json.loads((release/'compatibility.json').read_text())}
        if inspect_only:
            need(type(maximum) is int and maximum>0,'legacy_measurement_required');request['maximum_bytes']=maximum
        child=None;deadline=time.monotonic()+180
        try:
            check()
            child=subprocess.Popen([str(release/'bin/climax-broker-service'),
                '--verify-legacy-store' if inspect_only else '--maintain-legacy-store'],
                user=uid,group=gid,extra_groups=[],cwd=root,pass_fds=(fd,),
                stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.PIPE,
                env={'PATH':'/usr/bin:/bin','LANG':'C','LC_ALL':'C','CLIMAX_HOST_CUSTODY_FD':str(fd)})
            with host.child_diagnostics(child,'broker','legacy-checkpoint') as phase:
                try:
                    host.inspection_frame_write(child.stdin,request,deadline=min(deadline,time.monotonic()+20))
                    phase.value='read';value=host.frame_read(child.stdout,seconds=max(0,deadline-time.monotonic()))
                    check()
                    history=value.get('history') if inspect_only else value.get('checkpoint',{}).get('history')
                    need(value.get('schema')==('climax.legacy-readonly-inspection/1' if inspect_only else 'climax.legacy-maintenance-result/1')
                        and canonical(value['floor'])==before
                        and (value['wal_bytes']==0 if inspect_only else value['checkpoint']['wal_after']==0)
                        and history['old_independent_floor']==value['floor'],'legacy_checkpoint_unverified')
                    observed=value
                    def recheck():
                        check();host.inspection_frame_write(child.stdin,{'action':'recheck'},deadline=time.monotonic()+20)
                        need(host.frame_read(child.stdout,seconds=20)==observed,'legacy_history_changed');check()
                        need(i.file_bytes(root/'state/broker-floor.json',system,uid=uid,mode=0o600,limit=16384)==before,
                            'legacy_independent_floor_changed')
                    recheck()
                    if verified is not None:value=verified(value,recheck)
                finally:
                    phase.value='exit';host.finish_child(child,max(0.001,min(10,deadline-time.monotonic())))
            check();return value
        except OSError as error:
            raise host.startup_failure(error,'broker','legacy-checkpoint','spawn' if child is None else 'operation') from error


def requalify(system,locator,binding,release,manifest,code,args,stack,installer_fd):
    import re
    import install as i
    from installer_capacity import validate_plan,admit_capacity,consume_capacity,release_capacity
    need(args.expected_binding is not None and args.expected_activation is not None,'legacy_expected_required')
    certificate=None;capacity=None
    if args.dry_run:
        need(args.mode is not None and args.transaction is not None and args.certificate is None
            and args.approve is None and args.capacity_plan is None and args.capacity_approval is None,'legacy_requalification_arguments')
        transaction=args.transaction;mode=args.mode
    else:
        need(args.certificate is not None and args.approve is not None and args.mode is None and args.transaction is None
            and args.capacity_plan is not None and args.capacity_approval is not None,'legacy_requalification_approval_required')
        certificate=RootRecord(absolute(str(args.certificate)),'climax.legacy-requalification/1',stack)
        need(certificate.digest==args.approve,'legacy_certificate_changed')
        capacity=RootRecord(absolute(str(args.capacity_plan)),'climax.installer-capacity/1',stack)
        need(capacity.digest==args.capacity_approval,'legacy_capacity_changed');validate_plan(capacity.value)
        transaction=certificate.value['transaction_id'];mode=certificate.value['mode']
        need(capacity.value['transaction']==transaction,'legacy_original_capacity_required')
        for member in capacity.value['filesystems']:
            need(len(member['steps'])==2 and {s['name'] for s in member['steps']}=={'legacy-root','legacy-finish'}
                and all(s['bytes']>=32*1024*1024 and s['inodes']>=128 for s in member['steps']),'legacy_root_capacity')
    need(type(transaction) is str and re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9_-]{0,63}',transaction),'legacy_transaction')
    need(mode in ('legacy_controlled','legacy_degraded','legacy_recovery_only'),'legacy_requalification_mode')
    def check():
        system.installer_lease_check();need(code.check(release,binding['release'])==manifest,'installed_code_changed')
        if certificate is not None:certificate.check();capacity.check()
    base=Path('/etc/climax')/('legacy-requalification-'+transaction+'.json')
    if certificate is not None:
        try:completed=RootRecord(base.with_suffix('.result.json'),'climax.legacy-requalification-result/1',stack)
        except FileNotFoundError:completed=None
        if completed is not None:
            need(completed.value['transaction_id']==transaction and completed.value['certificate']==certificate.reference
                and completed.value['capacity']==capacity.reference,'legacy_original_result_changed')
            def terminal():
                check();completed.check()
                return {'transaction':transaction,'binding_sha256':capacity.value['binding_sha256'],
                    'terminal_sha256':completed.digest,'reservation_retired':True}
            release_capacity(capacity.value,check,terminal,owner_uid=0)
            # A durable original receipt may outlive later native writes or a
            # stricter mode. Return it without requalifying or restoring state.
            return {'result':completed.value,'receipt':completed.reference,'historical':True}
    observed=status(system,release,manifest,check)
    q=observed['legacy_qualification'];need(type(q) is dict and type(q['bounds']) is dict,'legacy_measurement_required')
    def verified(value,recheck):
        current=status(system,release,manifest,recheck,{'action':'legacy_snapshot','mode':mode})
        snapshot=current['snapshot'];history=value['history']
        need(snapshot['usage']['broker']['floor_sha256']==sha(value['floor']),'legacy_native_floor_changed')
        native={'transaction_id':transaction,'book':snapshot['book'],'runtime':snapshot['runtime'],
            'floor_sha256':sha(value['floor']),'usage_sha256':sha(snapshot['usage']),
            'originals_sha256':snapshot['originals_sha256'],'bounds_sha256':snapshot['bounds_sha256'],
            'history_sha256':sha(history),'measurement_sha256':q['measurement_sha256'],'checkpoint_verified':True}
        proposal={'schema':'climax.legacy-requalification/1','transaction_id':transaction,
            'expected_state_sha256':sha(current['state']),'expected_generation':current['state']['generation'],
            'mode':mode,'snapshot_sha256':sha(snapshot),'native_proof':native}
        if args.dry_run:
            ranks=('legacy_controlled','legacy_degraded','legacy_recovery_only','legacy_operator_action_required')
            need(ranks.index(mode)<ranks.index(current['state']['mode']),'legacy_requalification_stale')
            recheck();return {'certificate':proposal,'sha256':sha(proposal),'native_changed':False,'admission_changed':False}
        need(certificate.value['native_proof']==native and certificate.value['snapshot_sha256']==sha(snapshot),
            'legacy_certificate_observation_changed')
        # Expected generation/state and exact lost-ack retries are enforced by
        # the native journal, not inferred from a Python status response.
        plan=capacity.value
        need(Path('/etc/climax').stat().st_dev in {s['device'] for s in plan['filesystems']},'legacy_unfunded_root')
        admit_capacity(plan,recheck,owner_uid=0)
        for member in plan['filesystems']:consume_capacity(plan,member['key'],'legacy-root',recheck,owner_uid=0)
        token='legacy-'+sha(transaction)[:32]
        def record(suffix,data):
            recheck();raw=canonical(data);need(len(raw)<=1048576,'legacy_record_bounds')
            i.atomic_new_file(base.with_suffix(suffix),raw,0o444,system,token=token)
            result=RootRecord(base.with_suffix(suffix),data['schema'],stack)
            need(result.value==data,'legacy_original_record_changed');recheck();return result
        proof=record('.proof.json',{'schema':'climax.completion-native-proof/1','transaction_id':transaction,
            'book':{k:snapshot['book'][k] for k in ('path','sha256')},
            'producer':{'release_sha256':binding['release'],
                'image_sha256':next(row['sha256'] for row in manifest['files'] if row['path']=='bin/climax-broker-service')},
            'value':{'certificate':{k:certificate.reference[k] for k in ('path','sha256')},'native':native}})
        call=record('.call.json',{'schema':'climax.completion-installer/1','transaction_id':transaction,
            'lease':{'path':str(INSTALLER_LOCK),'identity':identity(os.fstat(installer_fd))},
            'book':{k:snapshot['book'][k] for k in ('path','sha256')},
            'runtime':{k:snapshot['runtime'][k] for k in ('path','sha256')},
            'proof':{k:proof.reference[k] for k in ('path','sha256')},'provision':None})
        recheck();child=subprocess.run([str(release/'bin/climax-workload-launcher'),'--completion-installer'],
            input=canonical({'record':{k:call.reference[k] for k in ('path','sha256')},'action':'legacy_requalify'}),
            stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,user=0,group=0,extra_groups=[],timeout=60,pass_fds=(installer_fd,),
            env={'PATH':'/usr/bin:/bin','LANG':'C','LC_ALL':'C',LEASE_ENV[0]:str(installer_fd)})
        recheck();need(child.returncode==0 and 0<len(child.stdout)<=1048576,'legacy_original_requalification_required')
        state=json.loads(child.stdout);need(canonical(state)==child.stdout and state['requalification_sha256']==certificate.digest,
            'legacy_native_requalification_unverified')
        for member in plan['filesystems']:consume_capacity(plan,member['key'],'legacy-finish',recheck,owner_uid=0)
        result=record('.result.json',{'schema':'climax.legacy-requalification-result/1','transaction_id':transaction,
            'certificate':certificate.reference,'capacity':capacity.reference,'state':state,'native_history_sha256':sha(history)})
        def terminal():
            recheck();result.check()
            return {'transaction':transaction,'binding_sha256':plan['binding_sha256'],
                'terminal_sha256':result.digest,'reservation_retired':True}
        release_capacity(plan,recheck,terminal,owner_uid=0)
        return {'result':result.value,'receipt':result.reference}
    return checkpoint(system,locator,binding,release,manifest,code,args.expected_binding,args.expected_activation,
        inspect_only=True,maximum=q['bounds']['inspection_bytes'],verified=verified)


def main(arguments=None):
    import install as i
    parser=argparse.ArgumentParser(prog='climax storage legacy')
    parser.add_argument('action',choices=('status','checkpoint','requalify'))
    parser.add_argument('--expected-binding');parser.add_argument('--expected-activation')
    parser.add_argument('--dry-run',action='store_true');parser.add_argument('--mode');parser.add_argument('--transaction')
    parser.add_argument('--certificate',type=Path);parser.add_argument('--approve')
    parser.add_argument('--capacity-plan',type=Path);parser.add_argument('--capacity-approval')
    args=parser.parse_args(arguments)
    if args.action!='requalify':
        need(not args.dry_run and all(getattr(args,name) is None for name in
            ('mode','transaction','certificate','approve','capacity_plan','capacity_approval')),'legacy_action_arguments')
    need(os.getuid()==os.geteuid()==0,'privileged_install_required')
    system=i.System()
    with ExitStack() as stack:
        fd=None
        if args.action=='requalify' and not args.dry_run:
            need(args.certificate is not None and args.approve is not None,'legacy_requalification_approval_required')
            selected=RootRecord(absolute(str(args.certificate)),'climax.legacy-requalification/1',stack)
            need(selected.digest==args.approve,'legacy_certificate_changed')
            fd,_=stack.enter_context(system.broker_migration_lease(selected.value['transaction_id']))
        elif args.action!='status':stack.enter_context(system.lease())
        with i.installed_inputs_scope(system) as (locator,record,release,manifest):
            with i.installed_code_scope(release,record['release']) as code:
                from installer_state_adapter import require_storage_command_contract
                require_storage_command_contract(manifest)
                def check():
                    if args.action!='status':system.installer_lease_check()
                    need(code.check(release,record['release'])==manifest,'installed_code_changed')
                if args.action=='status':
                    need(args.expected_binding is None and args.expected_activation is None,'legacy_status_arguments')
                    result=status(system,release,manifest,check,standalone=True)
                elif args.action=='checkpoint':
                    need(args.expected_binding is not None and args.expected_activation is not None,'legacy_expected_required')
                    result=checkpoint(system,locator,record,release,manifest,code,args.expected_binding,args.expected_activation)
                else:result=requalify(system,locator,record,release,manifest,code,args,stack,fd)
                check();print(canonical(result).decode());return 0
