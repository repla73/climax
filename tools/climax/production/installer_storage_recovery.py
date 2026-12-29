"""Explicit trusted-candidate SQLite cutover and original recovery orchestration.

No generic database path, source import path, grant mutation or migration replay.
Each consequential stage has a separately named action bound to one saved plan.
"""
from __future__ import annotations
import argparse
import copy
from contextlib import contextmanager
import hashlib
import json
import os
from pathlib import Path
import sys
import uuid


def _pin_package_imports():
    """Admit only this executing package for sibling imports under -I too.

    A requested candidate, cwd or PYTHONPATH never selects sibling modules.
    Preloaded siblings from another image fail closed before CLI processing.
    """
    package=Path(__file__).absolute().parent
    for sibling in package.glob('*.py'):
        if sibling.stem not in sys.modules:continue
        origin=getattr(sys.modules[sibling.stem],'__file__',None)
        if not isinstance(origin,str) or Path(origin).absolute()!=sibling:
            raise ValueError('package_module_conflict')
    location=str(package)
    sys.path[:]=[location,*[item for item in sys.path if item!=location]]
    return package


_PACKAGE=_pin_package_imports()

SCHEMA = 'climax.installer-storage-recovery/1'
STORAGE_CONTRACT = {'schema':'climax.installer-storage-contract/1',
                    'read':['legacy-json/1','sqlite/1'],'write':['legacy-json/1','sqlite/1']}
REQUIRED = ('install.py','setup.py','continuity_recovery.py','collection.py',
            'installer_storage.py','installer_capacity.py','installer_state_adapter.py','installer_storage_migration.py',
            'installer_storage_recovery.py')

def identity(value):
    from installer_state_adapter import logical_identity
    return logical_identity(value)[0]

def require_capability(package, manifest, *, loaded=True):
    """Manifest-covered reader code, not a caller-supplied supports-SQLite flag."""
    import install as i
    i.need(manifest.get('installer_storage_contract')==STORAGE_CONTRACT,'storage_reader_contract')
    rows={row['path']:row for row in manifest['files']}
    for name in REQUIRED:
        i.need(name in rows,'storage_reader_missing')
        row=rows[name];raw=(package/name).read_bytes()
        i.need(len(raw)==row['bytes'] and hashlib.sha256(raw).hexdigest()==row['sha256'],
               'storage_reader_changed')
    # All lifecycle modules must resolve to this already custody-verified image.
    import importlib
    if loaded:
        for name in REQUIRED:
            module=importlib.import_module(name[:-3])
            i.need(Path(module.__file__).resolve().parent==package.resolve(),'storage_reader_mixed_image')
    import installer_storage_migration as migration
    import installer_state_adapter as adapter
    i.need(migration.MAGIC==b'CLIMAX-INSTALLER-SQLITE/1\n' and
           callable(getattr(adapter,'stage_recovery_supersession',None)) and
           callable(getattr(adapter,'checkpoint_selected',None)) and
           callable(getattr(i,'root_storage_selected',None)), 'storage_reader_missing')
    class PathOnly:
        @staticmethod
        def path(value): return value
    probe=migration.selector_bytes({'migration_id':'0'*32,'legacy_sha256':'0'*64},1)
    i.need(i.root_storage_selected(i.CONFIG/'install-transaction.json',PathOnly(),probe) and
           not i.root_storage_selected(i.CONFIG/'slot-transaction-probe.json',PathOnly(),probe),
           'storage_reader_routing')

@contextmanager
def trusted_candidate(package, expected, system):
    import install as i
    from platform_contract import read_qualification, qualification_record
    i.need(os.getuid()==os.geteuid()==0,'privileged_install_required')
    locator=json.loads(i.file_bytes(system.path(i.CONFIG/'installation.json'),system,mode=0o644))
    purpose=locator.get('purpose','production')
    i.need(locator.get('schema')=='climax.installation-locator/1','installation_locator')
    system.allowed_owners=frozenset(set(system.allowed_owners)|{v['uid'] for v in locator['accounts'].values()})
    with i.installed_code_verification(package,expected) as held:
        envelope=read_qualification(package,expected)
        manifest=i.validate_package(package,expected,purpose=purpose,
             **({'qualification_sha256':envelope['sha256']} if envelope else {}))
        i.need(manifest==held and Path(i.__file__).resolve().parent==package.resolve() and
               Path(sys.executable).resolve()==(package/manifest['runtime_python']['path']).resolve(),
               'storage_bootstrap_identity')
        require_capability(package,manifest)
        supplied=envelope['record'] if envelope else None
        qualification_record(manifest,expected,expected,None,purpose,supplied)
        system.privileged(manifest,purpose=purpose,qualification=supplied)
        with system.lease():
            yield locator,manifest


def require_uncommitted(system,state):
    """Actual saved slot + current native-file absence, never a Boolean claim."""
    import install as i
    import continuity_recovery as r
    import guided_update_abort as abort
    saved,_=r.origin(state);slot=saved.get('recovery_code')
    i.need(saved['continuity_phase']=='authority_adopted' and type(slot) is dict,
           'storage_original_pending')
    old=slot.get('plan');r.code_slot(state,old['code']['request'],old['code']['package'],old)
    child=slot.get('cohort')
    i.need(type(child) is dict and child.get('phase')=='staging' and child.get('files') is None and
           child.get('completed')==[] and child.get('safe_stop') is None,
           'storage_nested_committed_or_prepared')
    abort.validate_abort(child,system)
    root=system.path(child['locator']['layout']['host_root'])
    paths=[root/'lifecycle/transition.json',root/'lifecycle/transition.json.pending',root/'lifecycle/abort.json',
           root/'lifecycle/transactions'/(child['transaction']+'.json'),
           root/'lifecycle/transactions'/(child['transaction']+'.json.pending')]
    for path in paths:
        i.need(not path.exists() and not path.is_symlink(),'storage_nested_native_effect')
    i.need(system.inactive('climax-host.service') and system.inactive('climax-connections.service'),
           'storage_frontend_active')
    return saved,slot


def plan_recovery(package, expected, system):
    import install as i
    import setup
    import continuity_recovery as r
    path=system.path(i.CONFIG/'install-transaction.json')
    raw=i.file_bytes(path,system,mode=0o600)
    with i.checkpoint_observation(path,system) as state:
        saved,slot=require_uncommitted(system,state)
        origin=r.origin(state)[1]
        with i.installed_inputs_scope(system) as inputs:
            locator,record,release,manifest=inputs
            i.need(record['release']==saved['request']['current'] and
                   record['activation_digest']==saved['activation_digest'],'storage_old_selection_changed')
            receipt,observation=r.observe_original(system,locator,release,manifest,saved)
            configured=system.authority_query(release,locator,'configuration');desired=configured.get('configuration')
            i.need(type(desired) is dict,'config_missing')
            code=setup._update_plan(package,system,inputs,preflight_fallback=False)['plan']
            new=dict(schema=r.SCHEMA,origin_sha256=identity(origin),code=code,
                configuration=dict(control_revision=configured['revision'],desired_revision=desired['desired_revision'],
                                   desired_sha256=identity(desired['desired'])),native_receipt=receipt,
                native_observation=observation,native_config_sha256=r.native_configuration_hash(system,locator))
            r.validate_origin(state,new)
            i.need(code['request']['current']==expected and code['previous_release']==record['release'] and
                   code['request']['current']!=slot['plan']['code']['request']['current'],'storage_new_candidate_required')
            plan=dict(schema=SCHEMA,migration_id=uuid.uuid4().hex,legacy_sha256=i.digest(raw),
                legacy_revision=state['journal_revision'],candidate=expected,package=str(package),
                old_manifest=record['release'],old_record_sha256=identity(record),origin_sha256=identity(origin),
                old_transaction=slot['cohort']['transaction'],old_slot_sha256=identity(slot),new_plan=new)
    i.need(i.file_bytes(path,system,mode=0o600)==raw,'storage_legacy_changed')
    return {'plan':plan,'review':{'approval_token':identity(plan),'stages':[
        'migrate: stop the exact already-idle managed cohort; import and switch installer storage only',
        'activate-code: archive exact uncommitted nested target; select this compatible code with services stopped',
        'resume-original: continue the same original migration and guarded ordered services'],
        'original_native_request_id':new['native_receipt']['request_id'],'native_migration_replay':False}}


def validate_plan(plan,approval,package,expected):
    import install as i
    import continuity_recovery as r
    i.need(type(plan) is dict and set(plan)=={'schema','migration_id','legacy_sha256','legacy_revision','candidate','package',
        'old_manifest','old_record_sha256','origin_sha256','old_transaction','old_slot_sha256','new_plan'} and
        plan['schema']==SCHEMA and identity(plan)==approval and plan['candidate']==expected and
        Path(plan['package'])==package,'storage_recovery_plan')
    import installer_storage_migration as m
    m.selector_bytes({k:plan[k] for k in ('migration_id','legacy_sha256')},1)
    r.validate_plan(plan['new_plan'])
    i.need(plan['new_plan']['code']['request']['current']==expected and
           plan['new_plan']['code']['previous_release']==plan['old_manifest'] and
           plan['new_plan']['origin_sha256']==plan['origin_sha256'],'storage_recovery_plan')


def verify_original_selection(system,state,plan):
    import install as i
    import continuity_recovery as r
    saved,slot=require_uncommitted(system,state)
    i.need(identity(r.origin(state)[1])==plan['origin_sha256'] and identity(slot)==plan['old_slot_sha256'] and
           slot['cohort']['transaction']==plan['old_transaction'],'storage_original_changed')
    with i.installed_inputs_scope(system) as (locator,record,release,manifest):
        i.need(record['release']==plan['old_manifest'] and identity(record)==plan['old_record_sha256'],
               'storage_old_selection_changed')
        i.need(r.native_configuration_hash(system,locator)==plan['new_plan']['native_config_sha256'],
               'storage_native_configuration_changed')
        # When Authority is running, repeat native receipt observation. If it is
        # already stopped after an interrupted cutover, do not start old code or
        # claim fresh observation; the later native activation enforces exact CAS.
        if not system.inactive('climax-authority.service'):
            r.observe_original(system,locator,release,manifest,saved)
        return locator,record,release,manifest


def migrate(plan,system):
    import install as i
    import continuity_recovery as r
    import installer_storage_migration as m
    path=system.path(i.CONFIG/'install-transaction.json')
    cut=m.Cutover(path,m.EngineBackend(owner_uid=system.root_uid,decode_completed=r.history_record),
                  system.installer_lease_check,owner_uid=system.root_uid)
    raw=i.file_bytes(path,system,mode=0o600)
    if m.is_selected(raw):
        selected=m.parse_selector(raw)
        i.need(all(selected[k]==plan[k] for k in ('migration_id','legacy_sha256')),'storage_recovery_conflict')
        # Reconcile same completed storage switch without stopping/replaying.
        return cut.publish(selected,lambda:(_ for _ in ()).throw(ValueError('unexpected_cutover_gate')))
    i.need(i.digest(raw)==plan['legacy_sha256'],'storage_legacy_changed')
    with i.checkpoint_observation(path,system) as observed:
        state=copy.deepcopy(observed)
    locator,record,release,manifest=verify_original_selection(system,state,plan)
    # Allocate/import/verify while legacy remains authoritative and before stop.
    # This stage's complete output is allocated, not merely estimated. Later
    # code activation has a separate prepared-projection capacity admission.
    selected=cut.prepare(plan['migration_id'],plan['legacy_sha256'])
    cut.stage(selected)
    expected_unit=i.file_bytes(system.path(i.UNIT_DIR/'climax-host.service'),system,mode=0o644)
    saved=state['cohort_switch']
    # This migration only admits the already-offline host/frontends case.
    # Existing guard still performs its real inactive check; live-host safe
    # stop must be an explicitly supported separate route, not a callback.
    with system.cohort_stop_guard(locator,[(name,False) for name in i.OWNED_UNITS],current=record,
         transaction=plan['new_plan']['code']['request']['transaction_id'],
         cohort_sha256=saved.get('stop_scope_sha256',saved['cohort_sha256']),expected_unit=expected_unit) as check:
        check()
        for unit in reversed(i.OWNED_UNITS):
            if not system.inactive(unit):system.service('stop',unit)
        def gate():
            system.installer_lease_check();check()
            i.need(all(system.inactive(unit) for unit in i.OWNED_UNITS),'storage_old_consumer_active')
            verify_original_selection(system,state,plan)
        gate()
        return cut.publish(selected,gate,pre_staged=True)


def activate_code(plan,system):
    import install as i
    import continuity_recovery as r
    import installer_storage as engine
    import installer_storage_migration as m
    import installer_state_adapter as a
    path=system.path(i.CONFIG/'install-transaction.json');raw=i.file_bytes(path,system,mode=0o600)
    selected=m.parse_selector(raw)
    i.need(all(selected[k]==plan[k] for k in ('migration_id','legacy_sha256')),'storage_recovery_conflict')
    with engine.Store.open_writer(path.with_name(m.DATABASE),system.installer_lease_check,
                                  owner_uid=system.root_uid,recover=True) as store:
        state=a.selected_state(store,raw,writable=True)
        old=a.history_record(store,a.SUPERSESSION_NAMESPACE,plan['old_transaction'])
        # Validate the proposed semantic scope BEFORE any archival/root commit.
        r.validate_origin(state,plan['new_plan'])
        if old is None:
            verify_original_selection(system,state,plan)
            i.need(all(system.inactive(unit) for unit in i.OWNED_UNITS),'storage_old_consumer_active')
            saved=state['cohort_switch'];slot=saved['recovery_code'];new=plan['new_plan']
            receipt=dict(schema='climax.storage-code-supersession/1',original_transaction=saved['transaction'],
                original_native_request_id=new['native_receipt']['request_id'],previous_transaction=plan['old_transaction'],
                new_transaction=new['code']['request']['transaction_id'],previous_slot_sha256=identity(slot),
                new_plan_sha256=identity(new),origin_sha256=plan['origin_sha256'],
                outcome='superseded_uncommitted',native_effects=False)
            replacement=dict(plan=copy.deepcopy(new),approval=identity(new),original_guided=copy.deepcopy(slot['original_guided']))
            prospective=copy.deepcopy(state)
            prospective['cohort_switch']['recovery_code']=copy.deepcopy(replacement)
            r.code_slot(prospective,new['code']['request'],new['code']['package'],new)
            a.stage_recovery_supersession(state,plan['old_transaction'],{'original_slot':copy.deepcopy(slot),'receipt':receipt},replacement)
            a.checkpoint_selected(state)
        else:
            i.need(old['receipt']['previous_slot_sha256']==plan['old_slot_sha256'] and
                   old['receipt']['new_plan_sha256']==identity(plan['new_plan']),'storage_recovery_conflict')
        require_replacement_binding(state,plan)
        i.need(i.file_bytes(path,system,mode=0o600)==raw,'storage_selector_changed')
    # Existing publisher controls exact new activation and stopped native CAS;
    # it does not start services and cannot replay the original migration.
    return r.apply_code(plan['new_plan'],identity(plan['new_plan']),system)



def require_replacement_binding(state,plan):
    """Bind approved operation to selected DB, original and archived replacement."""
    import install as i
    import continuity_recovery as r
    import installer_storage_migration as m
    import installer_state_adapter as a
    i.need(type(state) is a.SelectedState,'storage_recovery_binding')
    selected=m.parse_selector(state.selector_raw)
    i.need(all(selected[k]==plan[k] for k in ('migration_id','legacy_sha256')),
           'storage_recovery_binding')
    a.selected_identity(state.store,selected)
    saved=r.validate_origin(state,plan['new_plan'])
    r.code_slot(state,plan['new_plan']['code']['request'],plan['new_plan']['code']['package'],plan['new_plan'])
    i.need(identity(r.origin(state)[1])==plan['origin_sha256'],'storage_recovery_binding')
    slot=saved.get('recovery_code')
    i.need(type(slot) is dict and slot.get('plan')==plan['new_plan'] and
           slot.get('approval')==identity(plan['new_plan']),'storage_recovery_binding')
    old=a.history_record(state.store,a.SUPERSESSION_NAMESPACE,plan['old_transaction'])
    i.need(type(old) is dict and type(old.get('original_slot')) is dict,'storage_recovery_binding')
    previous=old['original_slot']
    i.need(identity(previous)==plan['old_slot_sha256'] and
           previous.get('cohort',{}).get('transaction')==plan['old_transaction'],
           'storage_recovery_binding')
    expected=dict(schema='climax.storage-code-supersession/1',original_transaction=saved['transaction'],
        original_native_request_id=plan['new_plan']['native_receipt']['request_id'],
        previous_transaction=plan['old_transaction'],new_transaction=plan['new_plan']['code']['request']['transaction_id'],
        previous_slot_sha256=plan['old_slot_sha256'],new_plan_sha256=identity(plan['new_plan']),
        origin_sha256=plan['origin_sha256'],outcome='superseded_uncommitted',native_effects=False)
    i.need(old.get('receipt')==expected,'storage_recovery_binding')


def resume_original(plan,system):
    import install as i
    import continuity_recovery as r
    with i.checkpoint_observation(system.path(i.CONFIG/'install-transaction.json'),system) as state:
        require_replacement_binding(state,plan)
        with i.installed_inputs_scope(system) as (locator,record,release,manifest):
            i.need(record['release']==plan['candidate'],'storage_compatible_selection_pending')
            require_capability(release,manifest,loaded=False)
            r.effective_publication(system,state,locator,plan['candidate'])
    return r.resume_original(system)


# Closed public diagnostic vocabulary; never reflect arbitrary exception text.
SAFE_ERRORS = frozenset({'storage_recovery_binding','code_recovery_scope_changed','code_recovery_original_changed','code_recovery_distinct_code_request','migration_prepare_changed','migration_staged_changed','activation_publication_limit'}) | frozenset(('activation_stale_binding', 'activation_stale_epoch', 'code_recovery_qualification_required', 'cohort_forward_recovery_required', 'config_missing', 'installation_locator', 'installer_checkpoint_invalid', 'installer_lease_required', 'installer_storage_reader_incompatible', 'migration_absolute_path', 'migration_backup_changed', 'migration_checkpoint_pending', 'migration_database_binding', 'migration_existing_conflict', 'migration_file_changed', 'migration_file_custody', 'migration_file_limit', 'migration_identity', 'migration_import_already_advanced', 'migration_import_changed', 'migration_legacy_changed', 'migration_legacy_format', 'migration_parent_custody', 'migration_plan_changed', 'migration_root_only', 'migration_selected_conflict', 'migration_unowned_database', 'privileged_install_required', 'storage_arguments', 'storage_blob_conflict', 'storage_blob_corrupt', 'storage_blob_digest', 'storage_blob_length', 'storage_blob_limit', 'storage_blob_missing', 'storage_bootstrap_identity', 'storage_busy', 'storage_chunk_limit', 'storage_commit_observation_failed', 'storage_commit_unconfirmed', 'storage_compatible_selection_pending', 'storage_conflict', 'storage_corrupt', 'storage_custody_error', 'storage_descriptor_limit', 'storage_digest', 'storage_directory_changed', 'storage_directory_custody', 'storage_file_changed', 'storage_file_custody', 'storage_file_metadata', 'storage_file_path', 'storage_format', 'storage_frontend_active', 'storage_full', 'storage_history_conflict', 'storage_history_snapshot', 'storage_identity', 'storage_identity_already_initialized', 'storage_identity_changed', 'storage_initialization_unconfirmed', 'storage_internal_query', 'storage_io_error', 'storage_legacy_changed', 'storage_metadata_conflict', 'storage_metadata_invalid', 'storage_metadata_limit', 'storage_missing', 'storage_native_configuration_changed', 'storage_nested_committed_or_prepared', 'storage_nested_native_effect', 'storage_new_candidate_required', 'storage_not_initial_empty', 'storage_old_consumer_active', 'storage_old_selection_changed', 'storage_original_changed', 'storage_original_pending', 'storage_owner', 'storage_page_limit', 'storage_path', 'storage_prepare_identity', 'storage_reader_changed', 'storage_reader_contract', 'storage_reader_missing', 'storage_reader_mixed_image', 'storage_reader_routing', 'storage_readonly', 'storage_recovery_approval', 'storage_recovery_conflict', 'storage_recovery_plan', 'storage_recovery_required', 'storage_resource_conflict', 'storage_resource_identity', 'storage_resource_order', 'storage_revision', 'storage_revision_changed', 'storage_rollback_unconfirmed', 'storage_root_limit', 'storage_runtime_unsupported', 'storage_schema_changed', 'storage_selector_binding', 'storage_selector_canonical', 'storage_selector_changed', 'storage_selector_fields', 'storage_selector_format', 'storage_selector_identity', 'storage_selector_revision', 'storage_sidefile_custody', 'storage_snapshot_limit', 'storage_sqlite_error', 'storage_transaction_changed', 'storage_transaction_poisoned'))

SAFE_ERRORS = SAFE_ERRORS | frozenset(('capacity_admission_changed', 'capacity_allocation_failed', 'capacity_allocation_unsupported', 'capacity_bytes_unavailable', 'capacity_checkpoint_phase', 'capacity_context', 'capacity_directory_custody', 'capacity_duplicate_filesystem', 'capacity_duplicate_step', 'capacity_empty_extent', 'capacity_file_custody', 'capacity_filesystem', 'capacity_filesystem_block', 'capacity_filesystem_changed', 'capacity_inode_reserve_changed', 'capacity_inode_reserve_missing', 'capacity_inodes_unavailable', 'capacity_integer', 'capacity_native_cross_filesystem', 'capacity_native_footprint_unqualified', 'capacity_not_admitted', 'capacity_original_required', 'capacity_page_size', 'capacity_path', 'capacity_plan', 'capacity_plan_changed', 'capacity_plan_limit', 'capacity_released', 'capacity_replenishment_failed', 'capacity_reserve_changed', 'capacity_reserve_missing', 'capacity_root_anchor_required', 'capacity_row_accounting', 'capacity_schema_unsupported', 'capacity_sector_size', 'capacity_settlement_changed', 'capacity_settlement_required', 'capacity_sqlite_size_unsupported', 'capacity_step', 'capacity_terminal_changed', 'capacity_terminal_required', 'capacity_write_failed'))

def failure_report(error, action, stage, plan=None):
    import errno
    import re
    code=str(error) if isinstance(error,ValueError) else None
    if code not in SAFE_ERRORS:
        code=("storage_full" if isinstance(error,OSError) and error.errno==errno.ENOSPC
              else "storage_permission_denied" if isinstance(error,OSError) and error.errno in (errno.EACCES,errno.EPERM)
              else "storage_io_error" if isinstance(error,OSError) else "storage_operation_failed")
    request=None;code_transaction=None
    if type(plan) is dict:
        token=plan.get('transaction')
        if type(token) is str and re.fullmatch(r'update-[0-9a-f]{32}',token):code_transaction=token
        nested=plan.get("new_plan")
        receipt=nested.get("native_receipt") if type(nested) is dict else None
        value=receipt.get("request_id") if type(receipt) is dict else None
        if type(value) is str and re.fullmatch(r"continuity-[0-9a-f]{32}",value): request=value
    # This describes the failed DB operation only, not all earlier external effects.
    from installer_storage import StorageError
    commit=("uncertain" if error.committed is None else "committed" if error.committed else "not_committed") if isinstance(error,StorageError) else "unknown"
    result={"schema":"climax.storage-recovery-result/1","ok":False,"action":action,"stage":stage,
            "error":code,"original_native_request_id":request,"original_code_transaction":code_transaction,"storage_commit":commit,
            "workflow_outcome":"unconfirmed","reconciliation_required":True,"automatic_retry":False}
    # Preserve only the existing closed, finite controller diagnostic. Never
    # reflect the exception string, arbitrary attributes or child output.
    saved=getattr(error,'climax_diagnostic',None)
    if type(saved) is dict:
        try:
            import host
            safe=host.validate_cohort_diagnostic(saved,root_controller=True)
            raw=host.canonical(safe)
            if len(raw)<=4096:result['diagnostic']=json.loads(raw)
        except (ValueError,KeyError,TypeError,OverflowError):pass
    return result


SAFE_ERRORS=SAFE_ERRORS | frozenset({'capacity_staging_changed','capacity_staging_state_changed','runtime_capacity_inputs_changed','capacity_original_required','capacity_root_anchor_required','capacity_native_cross_filesystem','capacity_native_footprint_unqualified','capacity_checkpoint_phase','capacity_database_bound_changed','capacity_plan_shape_changed','capacity_filesystem_changed','storage_clean_plan','storage_clean_completed_update_required','storage_clean_selection_changed','storage_clean_already_selected','storage_clean_compatible_install_required','storage_clean_request_changed','storage_clean_stop_changed'})
CLEAN_SCHEMA='climax.installer-storage-clean/1'

def validate_clean_plan(plan,approval,package,expected):
    import install as i
    import installer_storage_migration as m
    i.need(type(plan) is dict and set(plan)=={'schema','migration_id','legacy_sha256','legacy_revision',
        'candidate','package','record_sha256','cohort_sha256','transaction','request_path'} and
        plan['schema']==CLEAN_SCHEMA and identity(plan)==approval and plan['candidate']==expected and
        Path(plan['package'])==package,'storage_clean_plan')
    m.selector_bytes({k:plan[k] for k in ('migration_id','legacy_sha256')},1)
    import setup
    i.need(plan['request_path']==str(setup.PRIVATE/(plan['transaction']+'.json')),'storage_clean_plan')


def clean_binding(system,state,plan=None):
    import install as i
    saved=state.get('cohort_switch')
    i.need(type(saved) is dict and saved.get('phase')=='complete' and saved.get('operation')=='code_update'
        and saved.get('reconfigure') is None and saved.get('recovery_code') is None
        and state.get('pending') is None,'storage_clean_completed_update_required')
    with i.installed_inputs_scope(system) as (locator,record,release,manifest):
        require_capability(release,manifest,loaded=False)
        i.need(saved['request']['current']==record['release'] and saved['activation_digest']==record['activation_digest'],
               'storage_clean_selection_changed')
        if plan is not None:
            i.need(record['release']==plan['candidate'] and identity(record)==plan['record_sha256']
                and identity(saved)==plan['cohort_sha256'] and saved['transaction']==plan['transaction'],
                'storage_clean_selection_changed')
        return locator,record,release,manifest,saved


def plan_clean(package,expected,system):
    import install as i
    import setup
    path=system.path(i.CONFIG/'install-transaction.json');raw=i.file_bytes(path,system,mode=0o600)
    import installer_storage_migration as m
    i.need(not m.is_selected(raw),'storage_clean_already_selected')
    with i.checkpoint_observation(path,system) as state:
        locator,record,release,manifest,saved=clean_binding(system,state)
        i.need(record['release']==expected,'storage_clean_compatible_install_required')
        request_path=str(setup.PRIVATE/(saved['transaction']+'.json'))
        request=json.loads(i.file_bytes(system.path(request_path),system,uid=locator['accounts']['host']['uid'],mode=0o600))
        i.need(request==saved['request'],'storage_clean_request_changed')
        plan=dict(schema=CLEAN_SCHEMA,migration_id=uuid.uuid4().hex,legacy_sha256=i.digest(raw),
            legacy_revision=state['journal_revision'],candidate=expected,package=str(package),
            record_sha256=identity(record),cohort_sha256=identity(saved),transaction=saved['transaction'],request_path=request_path)
    i.need(i.file_bytes(path,system,mode=0o600)==raw,'storage_legacy_changed')
    return {'plan':plan,'review':{'approval_token':identity(plan),'stages':[
        'migrate-clean: preallocate imported database and selector; safely stop exact compatible cohort; select SQLite',
        'resume-clean: validate and restart the SAME completed code-update request; no native migration or workload'],
        'original_code_transaction':plan['transaction'],'new_native_operation':False}}


def migrate_clean(plan,system):
    import install as i
    import continuity_recovery as r
    import installer_storage_migration as m
    path=system.path(i.CONFIG/'install-transaction.json')
    cut=m.Cutover(path,m.EngineBackend(owner_uid=system.root_uid,decode_completed=r.history_record),
                  system.installer_lease_check,owner_uid=system.root_uid)
    raw=i.file_bytes(path,system,mode=0o600)
    if m.is_selected(raw):
        selected=m.parse_selector(raw)
        i.need(all(selected[k]==plan[k] for k in ('migration_id','legacy_sha256')),'storage_clean_selection_changed')
        return cut.publish(selected,lambda:(_ for _ in ()).throw(ValueError('unexpected_cutover_gate')))
    i.need(i.digest(raw)==plan['legacy_sha256'],'storage_legacy_changed')
    with i.checkpoint_observation(path,system) as observed:state=copy.deepcopy(observed)
    locator,record,release,manifest,saved=clean_binding(system,state,plan)
    selected=cut.prepare(plan['migration_id'],plan['legacy_sha256']);cut.stage(selected)
    stop_name='.install-state-stop.'+plan['migration_id']+'.json'
    def stop_record(value):
        # Dispatch proof is durable BEFORE the existing guard sends stop. A
        # stopped reply adds no new disk requirement: it validates that proof.
        normalized=dict(value,phase='stop_dispatched')
        evidence=dict(schema='climax.storage-clean-stop/1',plan_sha256=identity(plan),stop=normalized)
        parent=cut._parent()
        try:
            if value['phase']=='stop_dispatched':
                cut._new(parent,stop_name,m.canonical(evidence))
                fd=os.open(stop_name,os.O_RDONLY|os.O_NOFOLLOW|os.O_CLOEXEC,dir_fd=parent)
                try:os.fsync(fd)
                finally:os.close(fd)
                os.fsync(parent)
            else:i.need(cut._read(parent,stop_name)==m.canonical(evidence),'storage_clean_stop_changed')
        finally:os.close(parent)
    parent=cut._parent()
    try:
        previous=None
        if not cut._absent(parent,stop_name):
            evidence=json.loads(cut._read(parent,stop_name))
            i.need(type(evidence) is dict and set(evidence)=={'schema','plan_sha256','stop'} and
                evidence['schema']=='climax.storage-clean-stop/1' and evidence['plan_sha256']==identity(plan),'storage_clean_stop_changed')
            previous=evidence['stop']
    finally:os.close(parent)
    expected_unit=i.file_bytes(system.path(i.UNIT_DIR/'climax-host.service'),system,mode=0o644)
    with system.cohort_stop_guard(locator,[(unit,False) for unit in i.OWNED_UNITS],current=record,
         transaction='storage-'+plan['migration_id'],cohort_sha256=identity(plan),expected_unit=expected_unit,
         previous=previous,record_stop=stop_record) as check:
        check()
        for unit in reversed(i.OWNED_UNITS):
            if not system.inactive(unit):
                if unit=='climax-host.service':check()
                system.service('stop',unit)
        def gate():
            # The acknowledged launcher has now intentionally exited. Its
            # live PID/socket check is no longer a valid stopped predicate.
            system.installer_lease_check()
            i.need(all(system.inactive(unit) for unit in i.OWNED_UNITS),'storage_old_consumer_active')
            i.need(i.file_bytes(system.path(i.UNIT_DIR/'climax-host.service'),system,mode=0o644)==expected_unit,
                   'storage_clean_stop_changed')
            clean_binding(system,state,plan)
        return cut.publish(selected,gate,pre_staged=True)


def resume_clean(plan,system):
    import install as i
    import installer_storage_migration as m
    import installer_state_adapter as a
    with i.checkpoint_observation(system.path(i.CONFIG/'install-transaction.json'),system) as state:
        i.need(type(state) is a.SelectedState,'storage_clean_selection_changed')
        selected=m.parse_selector(state.selector_raw)
        i.need(all(selected[k]==plan[k] for k in ('migration_id','legacy_sha256')),'storage_clean_selection_changed')
        a.selected_identity(state.store,selected)
        locator,record,release,manifest,saved=clean_binding(system,state,plan)
        request=json.loads(i.file_bytes(system.path(plan['request_path']),system,uid=locator['accounts']['host']['uid'],mode=0o600))
        i.need(request==saved['request'],'storage_clean_request_changed')
        package=saved['package']
    # Existing completed-request branch verifies publication/native receipt and
    # projection custody before ordered starts; it cannot create a new intent.
    return i.switch_release(Path(package),system.path(plan['request_path']),system,start=True,
                            reviewed_request=saved['request'])


def main(arguments=None):
    import install as i
    import setup
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('action',choices=('plan','migrate','activate-code','resume-original','plan-clean','migrate-clean','resume-clean'))
    p.add_argument('--manifest-sha256',required=True);p.add_argument('--save-plan',type=Path)
    p.add_argument('--plan-file',type=Path);p.add_argument('--approve')
    args=p.parse_args(arguments);package=Path(__file__).resolve().parent;system=i.System()
    stage='bootstrap';plan=None
    try:
        with trusted_candidate(package,args.manifest_sha256,system):
            if args.action in ('plan','plan-clean'):
                i.need(args.save_plan is not None and args.plan_file is None and args.approve is None,'storage_arguments')
                stage='plan'
                result=(plan_clean if args.action=='plan-clean' else plan_recovery)(package,args.manifest_sha256,system);setup.save_plan(args.save_plan,result,system)
            else:
                i.need(args.save_plan is None and args.plan_file is not None and args.approve is not None,'storage_arguments')
                stage='read-plan'
                reviewed=setup.saved_plan(args.plan_file,system);plan=reviewed['plan']
                i.need(reviewed['review']['approval_token']==args.approve,'storage_recovery_approval')
                stage='validate-plan'
                (validate_clean_plan if args.action in ('migrate-clean','resume-clean') else validate_plan)(plan,args.approve,package,args.manifest_sha256)
                stage=args.action
                result={'migrate':migrate,'activate-code':activate_code,'resume-original':resume_original,'migrate-clean':migrate_clean,'resume-clean':resume_clean}[args.action](plan,system)
    except Exception as error:
        print(json.dumps(failure_report(error,args.action,stage,plan),sort_keys=True,separators=(',',':')))
        return 1
    print(json.dumps(result,sort_keys=True,separators=(',',':')));return 0

if __name__=='__main__':raise SystemExit(main())
