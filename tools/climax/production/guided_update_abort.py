"""Explicit guarded cancellation of an uncommitted guided update.

This module also has an approval-gated maintenance entry for an older installed
controller. It never selects a candidate facade or changes installed code.
"""
import argparse
import copy
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import re
import stat
import sys


def cancellation_request(transaction, plan_sha256, active_manifest):
    from release_compatibility import need
    need(type(transaction) is str and re.fullmatch('update-[0-9a-f]{32}',transaction),'guided_abort_identity')
    need(all(type(v) is str and re.fullmatch('[0-9a-f]{64}',v) for v in (plan_sha256,active_manifest)),'guided_abort_identity')
    return dict(schema='climax.guided-update-cancellation/1',transaction=transaction,
        plan_sha256=plan_sha256,active_manifest=active_manifest,operation='abort-uncommitted-guided-update')


def validate_abort(saved, system, *, allow_aborted=False):
    """Existing abort-switch no-effect guards, shared without a checkpoint."""
    import install as i
    i.need(saved['phase'] in (['staging','prepared','aborted'] if allow_aborted else ['staging','prepared'])
           and not saved['completed'] and 'replacement_stores' not in saved,'cohort_forward_recovery_required')
    i.need(saved.get('safe_stop') is None,'cohort_stop_recovery_required')
    locator=saved['locator'];i.require_no_admin_rebind(system,Path(locator['layout']['host_root']))
    root=system.path(locator['layout']['host_root']);role=locator['accounts']['host']
    system.allowed_owners=frozenset(set(system.allowed_owners)|{role['uid']})
    i.need(not (root/'lifecycle/transition.json').exists() and not (root/'lifecycle/transition.json').is_symlink(),'cohort_forward_recovery_required')
    i.need(json.loads(i.file_bytes(root/'installation.json',system,uid=role['uid'],mode=0o600))==saved['old'],'cohort_forward_recovery_required')
    for row in saved['files'] or []:
        if row['kind']=='connection_projection':
            path=Path(row['path']);name=path.parent.name
            i.need(i.NAMES.fullmatch(name) is not None and path==i.CONNECTION_ROOT/name/'projection.json'
                and type(row['mode']) is int and row['mode']==0o640,'connection_projection_slot')
            slot=json.loads(i.file_bytes(system.path(i.CONFIG/'connections'/(name+'.json')),system,
                uid=system.journal_uid,mode=0o644))
            i.need(slot['connection']==name and slot['configuration_ref']==str(path)
                and type(row['uid']) is int and type(row['gid']) is int
                and row['uid']==slot['backend']['uid'] and row['gid']==slot['native']['gid']==locator['native_group']['gid'],
                'connection_projection_slot')
            before=i.payload_bytes(row['before_hex']) if row['before_hex'] is not None else None
            # Use the existing backend-owned projection custody contract, not
            # generic root-managed traversal or a widened allowed-owner set.
            raw=i.read_connection_projection(system.path(path),system,row['uid'],row['gid'],missing=before is None)
            i.need(raw==before,'cohort_forward_recovery_required')
            continue
        if row['before_hex'] is None:i.need(not system.path(row['path']).exists() and not system.path(row['path']).is_symlink(),'cohort_forward_recovery_required')
        else:i.need(i.file_bytes(system.path(row['path']),system,uid=row['uid'],mode=row['mode'])==i.payload_bytes(row['before_hex']),'cohort_forward_recovery_required')


def _bind(guided, cohort, request):
    import install as i
    import setup as s
    i.need(type(guided) is dict and type(cohort) is dict,'guided_abort_original_missing')
    plan=guided.get('plan');i.need(type(plan) is dict,'guided_abort_original_changed')
    s.validate_update_plan(plan)
    i.need(guided.get('approval')==request['plan_sha256']==i.digest(i.canonical(plan))
        and s._update_start_completion(guided) is False,'guided_abort_original_changed')
    q=plan.get('request');i.need(type(q) is dict and q.get('transaction_id')==request['transaction']
        and cohort.get('request')==q and cohort.get('transaction')==request['transaction']
        and cohort.get('operation')=='code_update' and cohort.get('reconfigure') is None
        and cohort.get('package')==plan.get('package'),'guided_abort_original_changed')
    return plan


def _archive(guided, cohort, request, approval):
    import install as i
    original=dict(guided_update=copy.deepcopy(guided),cohort_switch=copy.deepcopy(cohort))
    receipt=dict(schema='climax.guided-update-cancellation-receipt/1',transaction=request['transaction'],
        plan_sha256=request['plan_sha256'],cancellation_sha256=approval,
        original_sha256=i.logical_digest(original),outcome='cancelled_uncommitted',
        stores_preserved=True,staged_code_retained=True)
    return dict(request=request,approval=approval,original=original,receipt=receipt)


def abort_guided_update(*, transaction, plan_sha256, active_manifest, approval, system):
    """Caller holds the original root installer lease. One journal transition."""
    import install as i
    request=cancellation_request(transaction,plan_sha256,active_manifest)
    i.need(type(approval) is str and approval==i.digest(i.canonical(request)),'guided_abort_approval_required')
    i.need(callable(getattr(system,'installer_lease_check',None)),'installer_lease_required')
    system.installer_lease_check()
    journal=system.path(i.CONFIG/'install-transaction.json');pending=journal.with_name(journal.name+'.pending')
    with i.installed_inputs_scope(system) as (locator,record,release,manifest):
        i.need(record['release']==active_manifest,'guided_abort_active_changed')
        state=i.root_state_unrecovered(journal,system)
        i.need(state.get('pending') is None and state.get('setup',{}).get('phase')=='complete'
            and state.get('phase') in ['services_published','services_start_requested'],'guided_abort_controller_busy')
        for name in ('guided_retention','guided_reactivation','guided_local_control','guided_configuration'):
            other=state.get(name)
            i.need(other is None or type(other) is dict and other.get('phase')=='complete','guided_abort_controller_busy')
        historical=state.get('guided_reconfiguration')
        if historical is not None:
            i.need(type(historical) is dict and type(historical.get('plan')) is dict
                and historical.get('approval')==i.digest(i.canonical(historical['plan']))
                and historical['plan'].get('request',{}).get('expected_activation')!=record.get('activation_digest'),
                'guided_abort_controller_busy')
        i.need(not any(system.path(i.CONFIG).glob('slot-transaction-*.json.pending')),'guided_abort_controller_busy')
        for path in system.path(i.CONFIG).glob('slot-transaction-*.json'):
            other_pending=path.with_name(path.name+'.pending')
            i.need(not other_pending.exists() and not other_pending.is_symlink(),'guided_abort_controller_busy')
            slot=json.loads(i.file_bytes(path,system,uid=system.journal_uid,mode=0o600))
            i.need(slot.get('phase')=='slot_ready','guided_abort_controller_busy')
        from installer_state_adapter import lookup_history,stage_history
        old=lookup_history(state,'guided_update_cancellations',transaction)
        if old is not None:
            i.need(type(old) is dict and type(old.get('original')) is dict,'guided_abort_archive_conflict')
            original=old['original'];_bind(original.get('guided_update'),original.get('cohort_switch'),request)
            i.need(old==_archive(original['guided_update'],original['cohort_switch'],request,approval)
                and (state.get('guided_update') is None or state['guided_update'].get('plan',{}).get('request',{}).get('transaction_id')!=transaction)
                and not pending.exists() and not pending.is_symlink(),'guided_abort_archive_conflict')
            return old['receipt']
        guided=state.get('guided_update');cohort=state.get('cohort_switch');plan=_bind(guided,cohort,request)
        i.need(cohort.get('locator')==locator and cohort.get('old')==record
            and plan['request'].get('expected_binding')==i.digest(i.canonical(record))
            and plan['request'].get('expected_activation')==record.get('activation_digest'),'guided_abort_active_changed')
        i.need(cohort.get('runtime_host') is None,'cohort_forward_recovery_required')
        validate_abort(cohort,system,allow_aborted=True)
        entry=_archive(guided,cohort,request,approval)
        next_state=copy.deepcopy(state)
        stage_history(next_state,'guided_update_cancellations',transaction,entry)
        next_state['cohort_switch']['phase']='aborted'
        del next_state['guided_update']
        # Only our exact interrupted atomic cancellation may be resumed. Other
        # pending publications are not silently recovered by this operation.
        if pending.exists() or pending.is_symlink():
            pending_raw=i.file_bytes(pending,system,uid=system.journal_uid,mode=0o600)
            candidate=json.loads(pending_raw)
            expected=copy.deepcopy(next_state);expected['journal_revision']=state.get('journal_revision',0)+1
            i.need(candidate==expected and i.canonical(candidate)==pending_raw,'guided_abort_pending_conflict')
            system.installer_lease_check()
            i.need(i.recover_checkpoint(journal,system)==expected,'guided_abort_pending_conflict')
        else:
            system.installer_lease_check();i.checkpoint(journal,next_state,system)
        return entry['receipt']


def add_arguments(parser):
    parser.add_argument('--expected-transaction',required=True)
    parser.add_argument('--expected-plan-sha256',required=True)
    parser.add_argument('--expected-active-manifest',required=True)
    parser.add_argument('--approve',required=True)


def invoke(args, system):
    return abort_guided_update(transaction=args.expected_transaction,plan_sha256=args.expected_plan_sha256,
        active_manifest=args.expected_active_manifest,approval=args.approve,system=system)


def _root_file(path, expected=None, maximum=16*1024*1024, *, allow_empty=False):
    """Bootstrap trust only: fixed selected release, no writable import root."""
    if not path.is_absolute() or path.resolve()!=path:raise ValueError('guided_abort_bootstrap_custody')
    for parent in path.parents:
        m=parent.lstat()
        if not stat.S_ISDIR(m.st_mode) or m.st_uid!=0 or m.st_mode&0o022:raise ValueError('guided_abort_bootstrap_custody')
    fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_CLOEXEC)
    try:
        before=os.fstat(fd)
        minimum=0 if allow_empty and type(expected) is str and re.fullmatch('[0-9a-f]{64}',expected) else 1
        if not stat.S_ISREG(before.st_mode) or before.st_uid!=0 or before.st_mode&0o022 or before.st_nlink!=1 or not minimum<=before.st_size<=maximum:
            raise ValueError('guided_abort_bootstrap_custody')
        raw=os.read(fd,before.st_size+1);after=os.fstat(fd)
        stamp=lambda m:(m.st_dev,m.st_ino,m.st_mode,m.st_uid,m.st_nlink,m.st_size,m.st_mtime_ns,m.st_ctime_ns)
        if stamp(before)!=stamp(after) or stamp(after)!=stamp(path.lstat()) or len(raw)!=before.st_size or expected is not None and hashlib.sha256(raw).hexdigest()!=expected:
            raise ValueError('guided_abort_bootstrap_identity')
        return raw
    finally:os.close(fd)


def _verify_import_closure(release,assets):
    # Verify the whole manifest-covered Python/extension import closure BEFORE
    # importing any installed validation code. Reject unmanifested source/cache
    # files rather than relying on -B (which only suppresses cache writes).
    for path in release.rglob('*'):
        if path.is_symlink() and path.is_dir():raise ValueError('guided_abort_bootstrap_import')
        if path.suffix not in ('.py','.pyc','.so','.zip'):continue
        relative=str(path.relative_to(release));row=assets.get(relative)
        if row is None:raise ValueError('guided_abort_bootstrap_import')
        _root_file(path,row['sha256'],maximum=256*1024*1024,allow_empty=path.suffix=='.py')

def _bootstrap(expected):
    if os.getuid()!=0 or os.geteuid()!=0 or not sys.flags.isolated or not sys.dont_write_bytecode or not sys.flags.no_site or sys.flags.optimize!=0:
        raise ValueError('guided_abort_bootstrap_runtime')
    if not re.fullmatch('[0-9a-f]{64}',expected):raise ValueError('guided_abort_identity')
    release=Path('/opt/climax/releases')/expected
    manifest=json.loads(_root_file(release/'manifest.json',expected))
    assets={row['path']:row for row in manifest['files']}
    runtime=manifest['runtime_python']['path']
    if not isinstance(runtime,str) or Path(runtime).is_absolute() or '..' in Path(runtime).parts or Path(sys.executable).resolve()!=(release/runtime).resolve():
        raise ValueError('guided_abort_bootstrap_runtime')
    _root_file(release/runtime,assets[runtime]['sha256'],maximum=256*1024*1024)
    # Installed sibling imports may not select unmanifested cached bytecode.
    if (release/'__pycache__').exists():raise ValueError('guided_abort_bootstrap_cache')
    for name in ('install','setup'):
        if name in sys.modules:raise ValueError('guided_abort_bootstrap_module')
    _verify_import_closure(release,assets)
    sys.path.insert(0,str(release))
    for name in ('install','setup'):
        path=release/(name+'.py');raw=_root_file(path,assets[path.name]['sha256'])
        spec=importlib.util.spec_from_file_location(name,path);module=importlib.util.module_from_spec(spec)
        sys.modules[name]=module;exec(compile(raw,str(path),'exec',dont_inherit=True,optimize=0),module.__dict__)
    return sys.modules['install']


def main():
    parser=argparse.ArgumentParser(description=__doc__);add_arguments(parser);args=parser.parse_args()
    i=_bootstrap(args.expected_active_manifest)
    system=i.System()
    with system.lease():result=invoke(args,system)
    print(i.canonical(result).decode())


if __name__=='__main__':
    try:main()
    except Exception:
        # A failed acknowledgement may follow a committed checkpoint. Never
        # claim absence of cancellation or disclose private journal/import text.
        print('{"outcome":"unconfirmed","error":"guided_abort_failed"}',file=sys.stderr)
        raise SystemExit(1) from None
