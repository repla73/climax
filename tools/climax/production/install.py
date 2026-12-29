"""Source-managed system installation and explicit retain-data removal.

Plans contain identities and resource ownership, never credentials or grants.
The CLI has no fixture/sysroot override: real writes require an admitted,
qualified package and explicit privileged invocation. Tests inject a disposable
filesystem adapter into the functions, never relax the production checks.
"""
from __future__ import annotations
import argparse
from contextlib import contextmanager, nullcontext, ExitStack
import copy
import ctypes
import errno
import fcntl
import hashlib
import grp
import json
import os
from pathlib import Path
import pwd
import re
import signal
import socket
import stat
import subprocess
import sys
import tempfile
import time
import uuid

sys.path.insert(0,str(Path(__file__).absolute().parent))
from release_closure import (canonical as _canonical, digest, load, package_directories, package_entries, verify_release, verify_installed_code,
                             installed_code_verification, installed_code_scope, require_runtime_closure, ROOT_READABLE)


def canonical(value):
    from installer_state_adapter import SelectedState
    if type(value) is SelectedState:
        raise ValueError('installer_current_state_not_lifetime_document')
    return _canonical(value)


def logical_digest(value):
    from installer_state_adapter import logical_identity
    return logical_identity(value)[0]


def payload_bytes(value):
    from installer_state_adapter import HexPayload, materialize_payload
    if type(value) is HexPayload:
        return materialize_payload(value,maximum=value.size)
    return bytes.fromhex(value)


def root_storage_selected(path,system,raw=None):
    if path != system.path(CONFIG/'install-transaction.json'):return False
    if raw is None:
        if not path.exists() and not path.is_symlink():return False
        raw=file_bytes(path,system,uid=system.journal_uid,mode=0o600)
    from installer_storage_migration import is_selected
    return is_selected(raw)


def root_storage_writer(path,system,raw):
    from installer_storage import Store
    from installer_storage_migration import parse_selector,DATABASE
    from installer_state_adapter import selected_identity
    selector=parse_selector(raw)
    check=getattr(system,'installer_lease_check',None)
    need(callable(check),'installer_lease_required');check()
    opened=getattr(system,'_installer_storage_writer',None)
    if opened is None:
        store=Store.open_writer(path.with_name(DATABASE),check,owner_uid=system.journal_uid)
        try:selected_identity(store,selector)
        except BaseException:store.close();raise
        import installer_checkpoint
        store.checkpoint_probe=lambda:installer_checkpoint.allocation_probe(path,system,raw,store)
        system._installer_storage_writer=(raw,store)
    else:
        previous,store=opened
        need(previous==raw,'installer_storage_selection_changed')
        selected_identity(store,selector)
    return store


def close_root_storage(system):
    opened=getattr(system,'_installer_storage_writer',None)
    if opened is not None:
        system._installer_storage_writer=None
        opened[1].close()


def checkpoint_fits(state, legacy_limit):
    from installer_state_adapter import SelectedState,validate_current_shape
    if type(state) is SelectedState:return validate_current_shape(state)
    return len(canonical(state))<=legacy_limit


def resource_index(state):
    from installer_state_adapter import resource_index as index
    return index(state)


def resource_rows(state,kind=None):
    from installer_state_adapter import resource_rows as rows
    return rows(state,kind)


def resource_get(state,kind,path):
    return resource_index(state).get((kind,path))


def resource_at_path(state,path):
    from installer_state_adapter import resource_at_path as at_path
    return at_path(state,path)


def resource_path_index(state):
    from installer_state_adapter import resource_path_index as index
    return index(state)


def root_state_unrecovered(path,system):
    """Observe current root without reconciling an unrelated pending intent."""
    raw=file_bytes(path,system,uid=system.journal_uid,mode=0o600)
    if root_storage_selected(path,system,raw):
        need(not path.with_name(path.name+'.pending').exists()
             and not path.with_name(path.name+'.pending').is_symlink(),'installer_checkpoint_pending')
        from installer_state_adapter import selected_state
        return selected_state(root_storage_writer(path,system,raw),raw,writable=True)
    state=json.loads(raw);need(type(state) is dict and canonical(state)==raw,'canonical_configuration_required')
    return state
from release_compatibility import need, DIGEST, AUTHORITY_STORAGE_WRITES

CONFIG = Path('/etc/climax')
RELEASES = Path('/opt/climax/releases')
UNIT_DIR = Path('/etc/systemd/system')
CONFIGURATION_CARRIER = 'climax-connections.service'
CONFIGURATION_CARRIER_FENCE = 'climax-configuration-recovery.target'
PUBLIC_COMMAND = Path('/usr/local/bin/climax')
NAMES = re.compile(r'[a-z][a-z0-9_-]{0,31}')
PROVIDERS = {'openai_tunnel', 'cloudflare_tunnel', 'tailscale'}
ACCOUNT_MARKER = re.compile(r'climax:([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}):([a-z0-9_-]{1,64})')



PRESERVATION_FORMAT = 'climax.guided-update/9'
GUIDED_UPDATE_READER = {'schema':'climax.guided-update-reader/2',
    'read':['climax.guided-update/'+str(n) for n in range(1,10)]}
GUIDED_REACTIVATION_READER = {'schema':'climax.guided-reactivation-reader/1',
    'read':['climax.guided-reactivation/1','climax.guided-reactivation/2']}


STAGED_READER_MODULES=('installer_storage_migration.py','installer_state_adapter.py','facade.py')
STAGED_BOOTSTRAP='runtime/python/lib/python3.13/site-packages/arch_gpt/native_bootstrap.py'
PRESERVATION_MODULES=('activation.py','guided_connections.py','guided_update_abort.py','operator_service.py')
CONFIGURATION_READER='runtime/python/lib/python3.13/site-packages/arch_gpt/configuration.py'


def guided_update_reader_contract(manifest):
    """Builder declaration only for the exact supporting reader source shipped."""
    for name in ('install.py','setup.py','host.py','completion_storage.py','release_compatibility.py','installer_checkpoint.py',
                 'services/climax-host-initial-ready.service.in',*STAGED_READER_MODULES,STAGED_BOOTSTRAP,
                 *PRESERVATION_MODULES,CONFIGURATION_READER):
        source=Path(__file__).parent/name
        if name in (STAGED_BOOTSTRAP,CONFIGURATION_READER):
            source=Path(__file__).resolve().parents[3]/'src/arch_gpt'/Path(name).name
        raw=source.read_bytes()
        rows=[row for row in manifest['files'] if row['path']==name]
        need(len(rows)==1 and rows[0]['sha256']==digest(raw) and rows[0]['bytes']==len(raw),
            'guided_update_reader_source')
    return copy.deepcopy(GUIDED_UPDATE_READER)


def require_journal_reader(state,manifest):
    from installer_state_adapter import SelectedState
    from installer_storage_migration import parse_selector,STAGED_SCHEMA
    current=[state.get(key,{}).get('plan',{}) for key in
             ('guided_update','guided_retention','guided_reactivation','guided_reconfiguration','cohort_switch')]
    current.append(state.get('setup',{}).get('intent',{}))
    current.append(state.get('guided_configuration',{}).get('plans',{}).get('configuration',{}).get('plan',{}))
    if any(isinstance(p,dict) and (p.get('schema')==PRESERVATION_FORMAT or 'lifecycle' in p) for p in current):
        require_guided_update_reader(manifest,PRESERVATION_FORMAT)
    if isinstance(state,SelectedState) and parse_selector(state.selector_raw)['schema']==STAGED_SCHEMA:
        require_guided_update_reader(manifest,'climax.guided-update/8')


def require_guided_update_reader(manifest,version='climax.guided-update/4'):
    """Require an authenticated artifact's explicit reader-format commitment.

    Package custody/qualification is owned by the caller. This metadata never
    substitutes for those checks or binds a different artifact's implementation.
    """
    value=manifest.get('guided_update_contract')
    need(isinstance(value,dict) and set(value)=={'schema','read'}
        and value['schema'] in ('climax.guided-update-reader/1',GUIDED_UPDATE_READER['schema']),'incompatible_reader')
    formats=value['read']
    need(isinstance(formats,list) and all(isinstance(item,str) and
        re.fullmatch(r'climax\.guided-update/[1-9][0-9]*',item) for item in formats)
        and formats==sorted(set(formats)) and version in formats,'incompatible_reader')
    if value['schema']=='climax.guided-update-reader/1':
        need(set(formats)<=set(GUIDED_UPDATE_READER['read'][:-1]),'incompatible_reader')
    if version==PRESERVATION_FORMAT:
        need(value==GUIDED_UPDATE_READER,'incompatible_reader')
    if version in ('climax.guided-update/7','climax.guided-update/8'):
        need(set('climax.guided-update/'+str(n) for n in range(1,8))<=set(formats),'incompatible_reader')
    required=('install.py','setup.py')+ (('host.py','services/climax-host-initial-ready.service.in') if version in ('climax.guided-update/6','climax.guided-update/7','climax.guided-update/8') else ())
    if version in ('climax.guided-update/7','climax.guided-update/8'):required+=('completion_storage.py','release_compatibility.py','installer_checkpoint.py')
    if version==PRESERVATION_FORMAT:
        required+=('host.py','services/climax-host-initial-ready.service.in','completion_storage.py',
                   'release_compatibility.py','installer_checkpoint.py',*PRESERVATION_MODULES,CONFIGURATION_READER)
    if version in ('climax.guided-update/8',PRESERVATION_FORMAT):required+=(*STAGED_READER_MODULES,STAGED_BOOTSTRAP)
    for name in required:
        need(sum(row.get('path')==name for row in manifest.get('files',[]))==1,'incompatible_reader')
    return value



def guided_reactivation_reader_contract(manifest):
    """Declare retained restoration only for the exact supporting source set."""
    guided_update_reader_contract(manifest)
    return copy.deepcopy(GUIDED_REACTIVATION_READER)


def require_guided_reactivation_reader(manifest,version='climax.guided-reactivation/2'):
    """An update /7 reader alone does not promise retained-reinstall /2 resume."""
    value=manifest.get('guided_reactivation_contract')
    need(type(value) is dict and set(value)=={'schema','read'}
        and value['schema']=='climax.guided-reactivation-reader/1','incompatible_reader')
    formats=value['read']
    need(type(formats) is list and all(type(item) is str and
        re.fullmatch(r'climax\.guided-reactivation/[1-9][0-9]*',item) for item in formats)
        and formats==sorted(set(formats)) and version in formats,'incompatible_reader')
    if version=='climax.guided-reactivation/2':
        need(set(GUIDED_REACTIVATION_READER['read'])<=set(formats),'incompatible_reader')
        require_guided_update_reader(manifest,'climax.guided-update/7')
    return value


def require_initial_ready_reader(manifest):
    """Authenticated /6 declares initial-ready CLI and service-plan/2 support."""
    require_guided_update_reader(manifest,'climax.guided-update/6')
    for name in ('host.py','services/climax-host-initial-ready.service.in'):
        need(sum(row.get('path')==name for row in manifest.get('files',[]))==1,'incompatible_reader')


def validate_initial_ready_observation(value):
    validate_startup_observation(value)
    need(value['wait_ms']>0,'initial_ready_observation_policy')
    return value


def configure_initial_ready_observation(system,plan):
    value=plan.get('initial_ready_observation')
    system.initial_ready_observation=(None if value is None else
        copy.deepcopy(validate_initial_ready_observation(value)))


def initial_ready_for_services(system,state,prepared=None):
    if prepared is not None:
        value=prepared['publication'].get('initial_ready_observation')
        if hasattr(system,'initial_ready_observation'):
            need(value==system.initial_ready_observation,'initial_ready_observation_changed')
    elif hasattr(system,'initial_ready_observation'):
        value=system.initial_ready_observation
    else:
        value=state.get('service_publication',{}).get('initial_ready_observation')
    return None if value is None else copy.deepcopy(validate_initial_ready_observation(value))


def published_initial_ready(publication):
    value=publication.get('initial_ready_observation')
    return {} if value is None else {'initial_ready_observation':copy.deepcopy(validate_initial_ready_observation(value))}


def startup_observation_policy(seconds=0):
    """Root caller preference, not a service-health or initialization deadline."""
    need(type(seconds) is int and 0<=seconds<=(2**53-1)//1000,'startup_observation_policy')
    return {'schema':'climax.startup-observation/1','wait_ms':seconds*1000}


def validate_startup_observation(value):
    need(isinstance(value,dict) and set(value)=={'schema','wait_ms'}
        and value['schema']=='climax.startup-observation/1'
        and type(value['wait_ms']) is int and 0<=value['wait_ms']<=2**53-1,'startup_observation_policy')
    return value


def configure_startup_observation(system,plan):
    # Old approved plans have no policy. Preserve their observation preference,
    # without interpreting its expiry as service failure. New plans must carry
    # an explicitly selected policy; zero is an opt-in to no polling.
    system.startup_observation=copy.deepcopy(validate_startup_observation(
        plan.get('startup_observation',startup_observation_policy(30))))
    system._startup_observation_legacy='startup_observation' not in plan


class StartupObservationPending(ValueError):
    """Internal control flow only; public reporting uses validated root metadata."""
    def __init__(self):super().__init__('startup_timeout')


class StartupObservationRequired(ValueError):
    def __init__(self):super().__init__('startup_observation_configuration_required')


def startup_pending(diagnostic):
    return diagnostic.get('service_start',{}).get('observation')=='pending'


def startup_observation_diagnostic(error,unit,stage,started,*,pending=False,budget_ms=0):
    import host
    elapsed=min(2**53-1,max(0,int((time.monotonic()-started)*1000)))
    observed=dict(unit=unit,stage=stage,elapsed_ms=elapsed,stage_elapsed_ms=elapsed,
        budget_ms=budget_ms,budget_elapsed_ms=elapsed,budget_scope='caller_observation')
    if pending:observed['observation']='pending'
    return {**host.cohort_diagnostic(error),'service_start':observed}

# Root setup reporting only. These in-process observations are not accepted by
# the child-service diagnostic protocol and never authorize an installer action.
SETUP_PREFLIGHT_STAGES=frozenset({'choices','artifact','package','provenance','runtime_closure',
    'guest_prerequisites','runtime_abi','operator','plan','save_plan'})
_SETUP_PREREQUISITE_CODES=frozenset({'privileged_install_required','setup_systemd_required',
    'setup_loop_required','setup_fsverity_required','setup_material_capacity',
    'setup_prerequisite_custody','setup_prerequisite_missing','setup_operator_missing'})


class _SetupPreflightDiagnostic:
    __slots__=('stage','code')

    def __init__(self,stage,code=None):
        self.stage=stage;self.code=code


def setup_preflight_diagnostic(error):
    """Read only source-produced, closed metadata; never parse exception text."""
    value=getattr(error,'_climax_setup_preflight',None)
    if type(value) is not _SetupPreflightDiagnostic or not isinstance(value.stage,str) or value.stage not in SETUP_PREFLIGHT_STAGES:
        return None
    if value.code is not None and (not isinstance(value.code,str) or value.code not in _SETUP_PREREQUISITE_CODES):return None
    return dict(stage=value.stage,**({'code':value.code} if value.code is not None else {}))


@contextmanager
def setup_preflight_stage(stage):
    need(stage in SETUP_PREFLIGHT_STAGES,'setup_preflight_stage')
    try:yield
    except (ValueError,OSError,subprocess.SubprocessError) as error:
        if setup_preflight_diagnostic(error) is None:
            error._climax_setup_preflight=_SetupPreflightDiagnostic(stage)
        raise


def _setup_prerequisite_error(message,code,*,stage='guest_prerequisites'):
    need(code in _SETUP_PREREQUISITE_CODES,'setup_preflight_code')
    need(stage in SETUP_PREFLIGHT_STAGES,'setup_preflight_stage')
    error=ValueError(message)
    error._climax_setup_preflight=_SetupPreflightDiagnostic(stage,code)
    return error


def _setup_prerequisite_need(condition,code,message):
    if not condition:raise _setup_prerequisite_error(message,code)


# Root-local reporting only. Native child diagnostic frames keep their own
# closed code set. These labels identify existing guards, never change them.
INSTALLATION_ERROR_CODES=frozenset("""
    installation_resource_exists installation_resource_changed installation_resource_missing
    installation_pending_mismatch installation_unrecorded_resource installation_file_changed
    installation_plan_identity installation_resume_phase installation_exists
    installation_accounts_changed installation_resume_intent_required fresh_accounts_required
    fresh_existing_native_state fresh_legacy_pending capacity_staging_state_changed
    capacity_plan_shape_changed capacity_original_required capacity_staging_changed
    capacity_filesystem_changed capacity_filesystem_block capacity_plan_changed
    release_copy_source release_copy_changed release_copy_manifest release_already_present
    release_staging_exists release_staging_mode release_staging_filesystem release_staging_foreign_file
    system_code_directory_mode installer_checkpoint_pending installer_checkpoint_invalid
    installer_checkpoint_changed installer_first_checkpoint_incomplete installer_storage_selection_changed
    installer_lease_required installer_resource_exists installer_resource_path_conflict
    storage_recovery_required storage_selector_changed storage_selector_binding
    storage_revision_changed storage_custody_error storage_full storage_io_error
    storage_format storage_corrupt storage_sqlite_error capacity_insufficient
    runtime_host_refresh_required
""".split())
INSTALLATION_MODULES=frozenset("""
    install.py setup.py host.py release_compatibility.py release_closure.py
    installer_state_adapter.py installer_storage.py installer_storage_migration.py
    installer_checkpoint.py installer_capacity.py runtime_host.py
""".split())
INSTALLATION_PHASES=frozenset({
    'preparing','awaiting_native_enrollment','services_published','services_start_requested',
    'uninstalling_retain','uninstalled_retained'})
INSTALLATION_OPERATIONS=frozenset({'mkdir','copy_release','write_file','remove_unit','publish_policy'})
_INSTALLATION_STAGES={
    ('setup.py','repair_original_configuration'):'original_configuration_recovery',
    ('install.py','exchange'):'cohort_publication',
    ('installer_state_adapter.py','capacity_before_checkpoint'):'checkpoint_capacity',
    ('setup.py','resources'):'resource_preparation',
    ('install.py','install'):'initial_install',
    ('install.py','recover_install'):'journal_recovery',
    ('install.py','recover_checkpoint'):'journal_recovery',
    ('installer_storage_migration.py','initialize_fresh'):'journal_initialization',
    ('install.py','checkpoint'):'journal_checkpoint',
    ('install.py','resource_directory'):'resource_preparation',
    ('installer_state_adapter.py','admit_staging'):'staging_admission',
    ('install.py','stage_release'):'release_copy',
    ('install.py','sync_release_inventory'):'release_verification',
    ('install.py','rename_new'):'release_publication',
}
INSTALLATION_STAGES=frozenset(_INSTALLATION_STAGES.values())|{'setup'}


def installation_diagnostic(error):
    """Project only local package traceback metadata and exact fixed reasons."""
    package=Path(__file__).absolute().parent
    frames=[];stage='setup';trace=error.__traceback__
    while trace is not None:
        code=trace.tb_frame.f_code
        path=Path(code.co_filename)
        if path.is_absolute() and path.parent==package and path.name in INSTALLATION_MODULES:
            frames.append({'module':path.name,'line':trace.tb_lineno})
            stage=_INSTALLATION_STAGES.get((path.name,code.co_name),stage)
        trace=trace.tb_next
    result={'stage':stage,'frames':frames[-6:]}
    if (isinstance(error,ValueError) and len(error.args)==1 and type(error.args[0]) is str
            and error.args[0] in INSTALLATION_ERROR_CODES):
        result['code']=error.args[0]
    return result


def installation_snapshot(system):
    """Read the protected journal without recovery, publication or plan export."""
    path=system.path(CONFIG/'install-transaction.json')
    result={'journal_present':path.exists() or path.is_symlink(),
            'pending_checkpoint_present':path.with_name(path.name+'.pending').exists()
                or path.with_name(path.name+'.pending').is_symlink()}
    if not result['journal_present']:
        return dict(result,status='absent')
    try:
        with checkpoint_observation(path,system) as state:
            result['status']='observed'
            phase=state.get('phase')
            if type(phase) is str and phase in INSTALLATION_PHASES:result['phase']=phase
            revision=state.get('journal_revision')
            if type(revision) is int and 0<=revision<2**63:result['revision']=revision
            pending=state.get('pending')
            operation=pending.get('operation') if type(pending) is dict else None
            if pending is None:result['pending_operation']=None
            elif type(operation) is str and operation in INSTALLATION_OPERATIONS:result['pending_operation']=operation
            result['resource_records_present']=next(iter(state.get('resources',[])),None) is not None
            staging=state.get('storage_staging')
            result['staging_state_present']=type(staging) is dict
            result['reservation_present']=type(staging) is dict and type(staging.get('plan')) is dict
    except (ValueError,OSError,KeyError,TypeError) as error:
        import host
        result={'journal_present':result['journal_present'],
                'pending_checkpoint_present':result['pending_checkpoint_present'],
                'status':'unavailable','error':host.cohort_diagnostic(error,root_controller=True)}
    return result


def account_comment(marker):
    """Encode the unchanged journal identity as one legal passwd GECOS field."""
    matched=ACCOUNT_MARKER.fullmatch(marker) if isinstance(marker,str) else None
    need(matched is not None,'installation_account_marker')
    return 'climax.v1.'+'.'.join(matched.groups())


def comment_marker(comment):
    """Only the complete canonical owned encoding can acknowledge an intent."""
    if not isinstance(comment,str) or not comment.startswith('climax.v1.'):return None
    parts=comment[len('climax.v1.'):].split('.')
    if len(parts)!=2:return None
    marker='climax:'+':'.join(parts)
    if ACCOUNT_MARKER.fullmatch(marker) is None or account_comment(marker)!=comment:return None
    return marker


def account_command_error(tool,error):
    """Bounded diagnostics for the three fixed, credential-free account tools.

    This is an error formatter, never an arbitrary command runner. Do not use it
    for native/provider commands whose input or diagnostics may contain secrets.
    """
    need(tool in ('groupadd','usermod','useradd'),'installation_account_tool')
    if isinstance(error,subprocess.CalledProcessError):status='exit='+str(error.returncode)
    elif isinstance(error,subprocess.TimeoutExpired):status='timeout; outcome unknown'
    else:status='os_error='+str(error.errno)
    detail=getattr(error,'stderr',None)
    if detail is None:detail=getattr(error,'strerror',None) or '(no diagnostic)'
    if isinstance(detail,bytes):detail=detail[:512].decode('utf-8','backslashreplace')
    detail=json.dumps(detail[:512],ensure_ascii=True)
    return ValueError('installation_account_command_failed: '+tool+' '+status+'; stderr='+detail+
        '; original account intent retained; inspect and resume that intent, do not recreate identities')


def absolute(value):
    value = Path(value)
    need(value.is_absolute() and str(value) == str(Path(os.path.normpath(value)))
         and not {'..', '.'} & set(value.parts) and '\x00' not in str(value), 'installation_path')
    return value


def system_atom(value):
    need(isinstance(value,str) and re.fullmatch(r'/[A-Za-z0-9_.:/-]+',value), 'service_path')
    return value


def command_launcher(plan):
    """Fixed unprivileged front door; the protected installed tuple selects code.

    Its facade redirects normal commands through the validated current binding.
    The projection changes in the same stopped cohort as the other root files;
    it is never another release selector, including mid-publication recovery.
    """
    need(DIGEST.fullmatch(plan['release_sha256']),'installation_release_path')
    entry=system_atom(str(RELEASES/plan['release_sha256']/'bin/climax'))
    return ('#!/bin/sh\n# Climax managed installed command; retained recovery entrypoint.\nexec '+entry+' "$@"\n').encode('ascii')


def validate_package(package, expected, *, purpose='production', qualification_sha256=None, probe_runtime=True):
    if os.geteuid() == 0 and purpose == 'production':
        # Runtime probes execute package binaries. Hold root-custodied code
        # through the probe, including when called directly with --artifact.
        with setup_preflight_stage('package'), installed_code_verification(package, expected) as manifest:
            return _validate_package(package, expected, manifest, purpose=purpose,
                                     qualification_sha256=qualification_sha256,probe_runtime=probe_runtime)
    with setup_preflight_stage('package'):
        manifest = verify_release(package, expected)
    return _validate_package(package, expected, manifest, purpose=purpose, qualification_sha256=qualification_sha256,probe_runtime=probe_runtime)


def _validate_package(package, expected, manifest, *, purpose, qualification_sha256=None, probe_runtime=True):
    # Private continuation of the caller's live verification scope, not a
    # public manifest/cached-validation bypass.
    from platform_contract import require_artifact, require_target_provenance, read_qualification
    with setup_preflight_stage('provenance'):
        evidence=read_qualification(package,expected,expected_sha256=qualification_sha256) if 'target_build' in manifest else None
        require_artifact(manifest,expected,purpose=purpose,host=False,qualification=evidence['record'] if evidence else None)
        if 'target_build' in manifest:require_target_provenance(package,manifest)
    with setup_preflight_stage('runtime_closure'):
        require_runtime_closure(package, manifest, probe=probe_runtime)
    return _installer_assets(manifest)


def _installer_assets(manifest):
    need(manifest.get('code_layout') == ROOT_READABLE, 'system_code_layout_required')
    python = manifest.get('runtime_python')
    need(isinstance(python,dict) and set(python) == {'path','sha256'}, 'private_python_required')
    rows = {row['path']:row for row in manifest['files']}
    need(python['path'] in rows and rows[python['path']]['sha256'] == python['sha256']
         and rows[python['path']]['mode'] == 0o555, 'private_python_binding')
    for name in ['install.py','collection.py','facade.py','bin/climax','activation.py','host.py','upgrade.py','release_closure.py',
                 'release_compatibility.py','bin/climax-authority','bin/climax-admin','setup.py','setup_questions.py',
                 'material_volume.py','local_cli.py','guided_connections.py','operator_service.py','provider_enrollment.py','guided_access.py']:
        need(name in rows, 'installer_asset_missing:' + name)
    need(manifest.get('installer')=={'schema':'climax.installer-assets/1','entrypoint':'bin/climax','native_bootstrap':True},'native_setup_producer_missing')
    return manifest


def evidence_arguments(package,expected,pinned):
    if pinned is None:return {}
    from platform_contract import read_qualification
    return {'qualification':read_qualification(package,expected,expected_sha256=pinned)['record']}


def account(name):
    need(isinstance(name,str) and NAMES.fullmatch(name), 'installation_account_name')
    value = pwd.getpwnam(name)
    need(value.pw_uid > 0 and value.pw_gid > 0, 'nonroot_account_required')
    return {'name':name,'uid':value.pw_uid,'gid':value.pw_gid}


def pending_account_publication(system):
    """Find a complete first account intent, without adopting partial or foreign bytes.

    The existing journal is temporarily inside a private sibling directory. Its
    recorded inode and transaction name bind that directory before publication.
    An interruption before any complete intent leaves only an unpublished orphan;
    it has no accounts or other effects and is preserved, never swept or adopted.
    """
    config=system.path(CONFIG);found=[]
    with system.directory(config.parent) as parent:
        names=sorted(name for name in os.listdir(parent) if name.startswith('.climax-accounts-'))
    for name in names:
        stage=config.parent/name
        try:
            transaction=name.removeprefix('.climax-accounts-')
            need(str(uuid.UUID(transaction))==transaction,'account_publication_name')
            with system.directory(stage) as held:
                info=os.fstat(held);system.assert_owner(info,0,0)
                need(stat.S_IMODE(info.st_mode) in [0o700,0o755],'account_publication_custody')
                entries=set(os.listdir(held))
                need(entries in [{'account-transaction.json'},{'account-transaction.json.pending'}],
                     'account_publication_inventory')
            path=stage/next(iter(entries));raw=file_bytes(path,system,uid=system.journal_uid,mode=0o600)
            value=json.loads(raw)
            need(canonical(value)==raw and value['schema']=='climax.account-transaction/1'
                 and value['transaction']==transaction and value['journal_revision']==1
                 and value['phase']=='creating' and value['pending'] is None and value['native_group'] is None
                 and value['accounts']=={'host':value['operator']}
                 and value['publication_directory']=={'device':info.st_dev,'inode':info.st_ino},
                 'account_publication_intent')
            need(set(value['intended'])=={'workload',*[row['role'] for row in value['connections'].values()]}
                 and value['intended']['workload']=={'name':'climax-workload'}
                 and all(NAMES.fullmatch(key) and row['provider'] in PROVIDERS and row['role']=='connection-'+key
                         and value['intended'][row['role']]=={'name':'climax-c-'+digest(key.encode())[:12]}
                         for key,row in value['connections'].items()),'account_publication_intent')
            need(DIGEST.fullmatch(value['release_sha256']) and value.get('purpose','production') in ['production','qualification'],
                 'account_publication_intent')
            if 'setup_intent' in value:
                import setup as guided
                need(value['setup_approval']==guided.initial_review(value['setup_intent'])['approval_token']
                     and value['setup_intent']['operator']==value['operator']
                     and value['setup_intent']['release_sha256']==value['release_sha256'], 'account_publication_intent')
            found.append((stage,value))
        except (OSError,ValueError,KeyError,TypeError):
            # Nothing outside a complete, exactly bound intent is a recovery
            # authority. Incomplete/foreign siblings remain untouched.
            continue
    need(len(found)<=1,'account_publication_ambiguous')
    return found[0] if found else None


def account_publication_state(system):
    """Read the sole account journal, including a fully written first intent."""
    config=system.path(CONFIG);journal=config/'account-transaction.json'
    if config.exists() or config.is_symlink():
        value=recover_checkpoint(journal,system)
        if 'publication_directory' in value:
            with system.directory(config) as held:
                info=os.fstat(held)
                need(value['publication_directory']=={'device':info.st_dev,'inode':info.st_ino},'account_publication_changed')
                os.fsync(held)
            # A completed rename with a failed parent barrier must be flushed
            # again before the first group/account command, including on retry.
            with system.directory(config.parent) as parent:os.fsync(parent)
        return value
    staged=pending_account_publication(system)
    return staged[1] if staged else None


def publish_account_journal(state,system,*,stage=None):
    """Atomically publish the first existing journal before any account effect."""
    config=system.path(CONFIG)
    need(not config.exists() and not config.is_symlink(),'installation_exists')
    if stage is None:
        stage=config.parent/('.climax-accounts-'+state['transaction'])
        with system.directory(config.parent) as parent:
            os.mkdir(stage.name,0o700,dir_fd=parent);os.fsync(parent)
        with system.directory(stage) as held:
            info=os.fstat(held);system.assert_owner(info,0,0)
            state['publication_directory']={'device':info.st_dev,'inode':info.st_ino}
        checkpoint(stage/'account-transaction.json',state,system)
    else:
        recovered=recover_checkpoint(stage/'account-transaction.json',system)
        need(recovered==state,'account_publication_changed')
    journal=stage/'account-transaction.json'
    sync_verified_file(journal,canonical(state),0o600,system)
    with system.directory(stage) as held,system.directory(config.parent) as parent:
        info=os.fstat(held);named=os.stat(stage.name,dir_fd=parent,follow_symlinks=False)
        need(state['publication_directory']=={'device':info.st_dev,'inode':info.st_ino}
             and (named.st_dev,named.st_ino)==(info.st_dev,info.st_ino)
             and set(os.listdir(held))=={'account-transaction.json'},'account_publication_changed')
        os.fchmod(held,0o755);os.fsync(held)
        rename_new(parent,stage.name,parent,config.name)
        os.fsync(parent)


def require_install_runtime(manifest):
    # Guided preflight and direct account/apply entry points can run separately.
    if 'installer_storage_contract' in manifest:
        from installer_storage import capacity_runtime
        capacity_runtime()


def provision_accounts(package, expected, operator_name, *, connections=(), system=None, resume=False, purpose='production', setup_intent=None, setup_approval=None):
    """Create separately admitted service identities, with exact interrupted replay."""
    system=system or System();pinned=setup_intent.get('qualification_sha256') if setup_intent else None
    manifest=validate_package(system.path(package),expected,purpose=purpose,**({'qualification_sha256':pinned} if pinned else {}))
    system.privileged(manifest,purpose=purpose,**evidence_arguments(system.path(package),expected,pinned))
    require_install_runtime(manifest)
    operator=account(operator_name);config=system.path(CONFIG);journal=config/'account-transaction.json'
    need((setup_intent is None)==(setup_approval is None),'setup_approval_required')
    if setup_intent is not None:
        import setup as guided
        need(setup_intent['operator']==operator and setup_intent['release_sha256']==expected
            and setup_intent['choices']['purpose']==purpose and setup_approval==guided.initial_review(setup_intent)['approval_token'],'setup_intent_changed')
    staged=pending_account_publication(system) if not config.exists() and not config.is_symlink() else None
    if resume or staged is not None:
        state=staged[1] if staged else account_publication_state(system)
        need(state is not None,'account_publication_not_started')
        need(state['schema']=='climax.account-transaction/1' and state['release_sha256']==expected
             and state['operator']==operator and state.get('purpose','production')==purpose,'installation_account_transaction')
        need(not connections,'account_resume_uses_original_slots')
        need(state.get('setup_intent')==setup_intent and state.get('setup_approval')==setup_approval,'setup_intent_changed')
        if staged:
            need(all(system.find_account(row['name']) is None for row in state['intended'].values()),'installation_account_exists')
            need(system.find_group('climax-api') is None,'installation_group_exists')
            publish_account_journal(state,system,stage=staged[0])
    else:
        transaction=str(uuid.uuid4());intended={'workload':{'name':'climax-workload'}}
        connection_rows={}
        for name,provider in connections:
            need(NAMES.fullmatch(name) and provider in PROVIDERS and name not in connection_rows,'connection_slot_identity')
            role='connection-'+name;intended[role]={'name':'climax-c-'+digest(name.encode())[:12]}
            connection_rows[name]={'provider':provider,'role':role}
        need(all(system.find_account(row['name']) is None for row in intended.values()),'installation_account_exists')
        need(system.find_group('climax-api') is None,'installation_group_exists')
        need(not config.exists() and not config.is_symlink(),'installation_exists')
        state={'schema':'climax.account-transaction/1','purpose':purpose,'transaction':transaction,'release_sha256':expected,
            'operator':operator,'intended':intended,'accounts':{'host':operator},'native_group':None,
            'connections':connection_rows,'pending':None,'phase':'creating'}
        if setup_intent is not None:state.update(setup_intent=setup_intent,setup_approval=setup_approval)
        publish_account_journal(state,system)
    if state['native_group'] is None:
        pending={'operation':'group','name':'climax-api'}
        if state['pending'] is None:state['pending']=pending;checkpoint(journal,state,system)
        need(state['pending']==pending,'installation_pending_mismatch')
        group=system.find_group('climax-api')
        if group is None:group=system.create_group('climax-api')
        need(group['name']=='climax-api' and type(group['gid']) is int and group['gid']>0
             and group['members']==[],'installation_group_custody')
        state['native_group']=group;state['pending']=None;checkpoint(journal,state,system)
    group=system.find_group('climax-api');need(group is not None and group['gid']==state['native_group']['gid'], 'installation_group_changed')
    expected_members=[operator['name']]
    if state['native_group']['members']!=expected_members:
        pending={'operation':'group_member','group':'climax-api','operator':operator}
        need(state['pending'] is None or state['pending']==pending,'installation_pending_mismatch')
        need(group['members'] in [[],expected_members],'installation_group_changed')
        state['pending']=pending;checkpoint(journal,state,system)
        if group['members']==[]:system.add_group_member('climax-api',operator['name'])
        group=system.find_group('climax-api')
        need(group['members']==expected_members and group['gid']==state['native_group']['gid'],'installation_group_membership')
        state['native_group']=group;state['pending']=None;checkpoint(journal,state,system)
    need(system.find_group('climax-api')==state['native_group'],'installation_group_changed')
    for role,row in sorted(state['intended'].items()):
        marker='climax:'+state['transaction']+':'+role
        current=system.find_account(row['name'])
        if role in state['accounts']:
            need(current is not None and current=={'account':state['accounts'][role],'marker':marker,
                 'home':'/nonexistent','shell':'/usr/sbin/nologin'},'installation_account_changed');continue
        pending={'operation':'account','role':role,'name':row['name'],'marker':marker}
        if state['pending'] is None:
            need(current is None,'installation_account_exists')
            state['pending']=pending;checkpoint(journal,state,system)
        need(state['pending']==pending,'installation_pending_mismatch')
        if current is None:system.create_account(row['name'],marker);current=system.find_account(row['name'])
        need(current is not None and current['marker']==marker and current['home']=='/nonexistent'
             and current['shell']=='/usr/sbin/nologin','installation_account_custody')
        state['accounts'][role]=current['account'];state['pending']=None;checkpoint(journal,state,system)
    need(state['accounts']['host']==operator and len({row['uid'] for row in state['accounts'].values()})==len(state['accounts']),
         'installation_account_alias')
    state['phase']='accounts_ready';checkpoint(journal,state,system)
    receipt={'schema':'climax.installer-accounts/1','purpose':purpose,'release_sha256':expected,'operator':operator,
        'accounts':state['accounts'],'native_group':state['native_group'],
        'connections':state['connections'],'transaction':state['transaction']}
    path=config/'accounts.json';raw=canonical(receipt)
    atomic_new_file(path,raw,0o644,system,token=state['transaction'])
    return {'accounts_provisioned':True,'recovered':resume,'receipt':str(CONFIG/'accounts.json'),'provider_resources_created':False}


def plan_install(package, expected, *, operator, host_user, workload_user, hostname, purpose='production', qualification_sha256=None, install_only=False):
    """Read-only plan after explicitly provisioned accounts; no native identity invention."""
    package = absolute(package)
    manifest = validate_package(package, expected,purpose=purpose,probe_runtime=False,**({'qualification_sha256':qualification_sha256} if qualification_sha256 is not None else {}))
    need(isinstance(hostname,str) and re.fullmatch(r'[A-Za-z0-9_.-]{1,253}',hostname), 'host_identity')
    roles = {name:account(value) for name,value in [('operator',operator),('host',host_user),('workload',workload_user)]}
    need(roles['host']==roles['operator'] and roles['workload']['uid']!=roles['host']['uid'], 'explicit_control_workload_users')
    need(set(os.getgrouplist(workload_user,roles['workload']['gid'])) == {roles['workload']['gid']}, 'workload_supplementary_groups')
    need(roles['workload']['gid'] not in {roles['host']['gid'],roles['operator']['gid']}, 'workload_control_group')
    group=System().find_group('climax-api')
    need(group is not None and group['gid'] not in {roles['workload']['gid'],roles['operator']['gid']}
         and group['members']==[roles['operator']['name']],'dedicated_native_group_required')
    release = RELEASES/expected
    plan = {'schema':'climax.system-install-plan/1','purpose':purpose,'transaction':str(uuid.uuid4()),
            'package':str(package),'release_sha256':expected,'release':str(release),
            'hostname':hostname,'accounts':roles,
            'native_group':group,
            'layout':{'configuration':str(CONFIG),'release_store':str(RELEASES),
                'host_root':'/var/lib/climax/host','authority_parent':'/var/lib/climax/authority-owner',
                'authority_root':'/var/lib/climax/authority-owner/native','workload_root':'/var/lib/climax/workloads/default',
                'desired_view':'/var/lib/climax/authority-owner/desired-connections.json',
                'launch_policy':'/etc/climax/connection-launch-policy.json'},
            'qualification':manifest.get('qualification'),'profile':manifest.get('profile'),
            'native_enrollment':'required_before_service_activation','services_activated':False}
    if install_only:plan['defer_execution']=True
    if qualification_sha256 is not None:plan['qualification_sha256']=qualification_sha256
    return {'plan':plan,'plan_sha256':digest(canonical(plan))}


class System:
    """Only real adapter constructed by CLI. All external effects are explicit."""
    def path(self, value):
        return absolute(value)

    def publish_anonymous_checkpoint(self, fd, parent, name):
        """Privileged anonymous-inode publication; no alternate-path fallback."""
        link=ctypes.CDLL(None,use_errno=True).linkat
        link.argtypes=[ctypes.c_int,ctypes.c_char_p,ctypes.c_int,ctypes.c_char_p,ctypes.c_int];link.restype=ctypes.c_int
        if link(fd,b'',parent,os.fsencode(name),0x1000)!=0:  # AT_EMPTY_PATH, no replacement
            code=ctypes.get_errno();raise OSError(code,os.strerror(code))

    def privileged(self, manifest, *, purpose='production', qualification=None):
        need(os.getuid() == os.geteuid() == 0, 'privileged_install_required')
        from platform_contract import require_artifact
        require_artifact(manifest,digest(canonical(manifest)),purpose=purpose,qualification=qualification)
        if 'runtime_host_contract' in manifest:
            # Admission evidence is measured in the stopped cohort. Fresh
            # planning also probes compatibility, without publishing a receipt.
            # Immutable package/ABI validation remains mandatory here.
            return
        for row in manifest['host_dependencies']:
            need(digest(Path(row['path']).read_bytes()) == row['sha256'], 'host_dependency_changed')

    def install_prerequisites(self,manifest):
        """Local management needs a compatible OS and protected OS identities."""
        _setup_prerequisite_need(os.getuid()==os.geteuid()==0,'privileged_install_required',
            'privileged_install_required: run the packaged installer with sudo')
        # Distribution labels are informational, not ABI or security evidence.
        # The actual CPU/GNU ABI, fixed OS facilities and package probes decide.
        from platform_contract import require_host
        require_host(manifest['platform'])
        require_install_runtime(manifest)
        for name in ['/bin/sh','/usr/sbin/nologin','/usr/sbin/groupadd','/usr/sbin/useradd','/usr/sbin/usermod','/usr/bin/setpriv']:
            prerequisite_executable(Path(name))
        return {'artifact_platform':manifest['platform'],'supported_host':True}

    def setup_prerequisites(self,manifest,choices,*,package,observe_only=False):
        self.install_prerequisites(manifest)
        release={}
        try:description=Path('/etc/os-release').read_text()
        except (OSError,UnicodeError):description=''
        for line in description[:8192].splitlines():
            key,separator,value=line.partition('=')
            value=value.strip('"')
            if separator and key in ('ID','VERSION_ID') and re.fullmatch('[A-Za-z0-9._-]{1,128}',value):release[key]=value
        _setup_prerequisite_need(Path('/run/systemd/system').is_dir() and Path('/proc/1/comm').read_text().strip()=='systemd','setup_systemd_required',
            'setup_systemd_required: boot a supported host with systemd as PID 1')
        for name in ['/usr/bin/systemctl','/usr/sbin/mke2fs','/usr/sbin/mkfs.ext4','/usr/sbin/e2fsck']:
            prerequisite_executable(Path(name))
        loop=Path('/dev/loop-control')
        _setup_prerequisite_need(loop.exists() and stat.S_ISCHR(loop.stat().st_mode) and loop.stat().st_uid==0
            and (os.major(loop.stat().st_rdev),os.minor(loop.stat().st_rdev))==(10,237),
             'setup_loop_required',
            'setup_loop_required: enable the supported Linux loop-device facility')
        _setup_prerequisite_need(Path('/sys/fs/ext4/features/verity').exists(),'setup_fsverity_required',
            'setup_fsverity_required: the running kernel must support ext4 fs-verity')
        import material_volume
        material_volume.require_initial_mount_namespace()
        material_volume.kernel_prerequisites()
        for name in ('mkfs.ext4','e2fsck'):
            with material_volume.filesystem_tool(name):pass
        _setup_prerequisite_need(choices['material_capacity_bytes']>=128*1024**2 and choices['material_capacity_bytes']<=16*1024**3
             and choices['material_capacity_bytes']%(1024**2)==0,'setup_material_capacity',
             'setup_material_capacity: choose whole MiB from 128 MiB through 16 GiB')
        from runtime_host import preflight, verify_contract
        with setup_preflight_stage('runtime_abi'):
            if observe_only:
                # Resolution runs the loader. Even its --list mode must wait
                # for the accepted, independently rechecked package at apply.
                verify_contract(absolute(package),manifest)
                abi={'compatible':None,'manifest_sha256':digest(canonical(manifest)),
                     'contract_sha256':manifest['runtime_host_contract']['sha256'],
                     'features':['core'],'admission':'requires_apply_probe'}
            else:
                abi=preflight(absolute(package),manifest,['core'])
        return {'supported_host':None if observe_only else True,'distribution':release,'runtime_abi':abi,
            'kernel_material_features':'available','service_manager':'systemd',
            'artifact_platform':manifest['platform'],'mount_and_native_admission':'verified_during_apply'}

    anchor = Path('/')
    journal_uid = 0
    root_uid = 0
    allowed_owners = frozenset({0})

    def owner(self, path, uid, gid):
        os.chown(path,uid,gid,follow_symlinks=False)

    def owner_fd(self, fd, uid, gid):
        os.fchown(fd,uid,gid)

    def assert_owner(self, info, uid, gid):
        need(info.st_uid==uid and info.st_gid==gid,'installer_owner_changed')

    def assert_uid(self, info, uid):
        need(info.st_uid==uid,'installer_owner_changed')

    def find_account(self, name):
        try:value=pwd.getpwnam(name)
        except KeyError:return None
        return {'account':account(name),'marker':comment_marker(value.pw_gecos),'home':value.pw_dir,'shell':value.pw_shell}

    @contextmanager
    def directory(self, path):
        """Hold every traversed directory; never follow a writable name as root."""
        path=absolute(path);protected_ancestor(path)
        need(path.is_relative_to(self.anchor),'installer_path_scope')
        held=[]
        try:
            fd=os.open(self.anchor,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW|os.O_CLOEXEC);held.append(fd)
            parts = path.relative_to(self.anchor).parts
            protected = (CONFIG, RELEASES, UNIT_DIR, PUBLIC_COMMAND, Path('/run/climax-installer'))
            # A directory is root-only when it lies above, at or below one of
            # these roots. Compare whole components, never string prefixes.
            roots = [root.parts[1:] for root in protected]
            for depth, name in enumerate(parts, 1):
                info=os.fstat(fd)
                need(stat.S_ISDIR(info.st_mode) and info.st_uid in self.allowed_owners
                     and not info.st_mode & 0o022,'installer_directory_custody')
                fd=os.open(name,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW|os.O_CLOEXEC,dir_fd=fd);held.append(fd)
                if any(parts[:min(depth,len(root))] == root[:depth] for root in roots):
                    need(os.fstat(fd).st_uid==self.root_uid,'installer_root_directory_custody')
            info=os.fstat(fd)
            need(stat.S_ISDIR(info.st_mode) and info.st_uid in self.allowed_owners
                 and not info.st_mode & 0o022,'installer_directory_custody')
            yield fd
        finally:
            for fd in reversed(held):os.close(fd)

    def broker_migration_guard(self, transaction=None):
        """Root projection of the existing installer journal; never a new owner.

        Other installer changes remain fenced until this exact migration has
        completed or qualified its pre-selection abort. Broken/partial records
        are recovery-required, not permission to proceed with another task.
        """
        path=self.path('/etc/climax-broker-migration-in-progress.json')
        try:path.lstat()
        except FileNotFoundError:return None
        raw=file_bytes(path,self,uid=self.root_uid,mode=0o444,limit=16384)
        value=json.loads(raw)
        need(type(value) is dict and set(value)=={'schema','transaction_id','state','intent','installer_lease'}
            and value['schema']=='climax.broker-migration-guard/1' and canonical(value)==raw,
            'broker_migration_guard_invalid')
        need(type(transaction) is str and transaction and value['transaction_id']==transaction,
             'broker_migration_recovery_required')
        return value

    def completion_install_guard(self,transaction=None):
        path=self.path('/etc/climax-completion-install-in-progress.json')
        try:path.lstat()
        except FileNotFoundError:return None
        raw=file_bytes(path,self,uid=self.root_uid,mode=0o444,limit=16384)
        value=json.loads(raw)
        need(type(value) is dict and set(value)=={'schema','transaction_id','plan','installer_lease'}
            and value['schema']=='climax.completion-install-guard/1' and canonical(value)==raw,
            'completion_install_guard_invalid')
        need(type(transaction) is str and transaction and value['transaction_id']==transaction,
            'completion_original_provisioning_required')
        return value

    @contextmanager
    def lease(self, *, migration=None):
        """One root-protected installer lock. No CLI-selected lock or sysroot."""
        need(os.getuid()==os.geteuid()==0,'privileged_install_required')
        root=Path('/run/climax-installer')
        with self.directory(root.parent) as parent:
            try:os.mkdir(root.name,0o700,dir_fd=parent)
            except FileExistsError:pass
        with self.directory(root) as parent:
            info=os.fstat(parent)
            need(info.st_uid==0 and stat.S_IMODE(info.st_mode)==0o700,'installer_lock_custody')
            fd=os.open('lock',os.O_RDWR|os.O_CREAT|os.O_NOFOLLOW|os.O_NONBLOCK|os.O_CLOEXEC,0o600,dir_fd=parent)
            try:
                info=os.fstat(fd)
                need(stat.S_ISREG(info.st_mode) and info.st_uid==0 and info.st_nlink==1
                     and stat.S_IMODE(info.st_mode)==0o600 and info.st_size==0,'installer_lock_custody')
                try:fcntl.flock(fd,fcntl.LOCK_EX|fcntl.LOCK_NB)
                except BlockingIOError:raise ValueError('installer_busy') from None
                original=(info.st_dev,info.st_ino)
                def check():
                    self.broker_migration_guard(migration)
                    self.completion_install_guard(migration or getattr(self,'completion_transaction',None))
                    named=os.stat('lock',dir_fd=parent,follow_symlinks=False);held=os.fstat(fd)
                    need((named.st_dev,named.st_ino)==(held.st_dev,held.st_ino)==original and held.st_nlink==named.st_nlink==1
                        and held.st_uid==named.st_uid==0 and stat.S_IMODE(held.st_mode)==stat.S_IMODE(named.st_mode)==0o600
                        and held.st_size==named.st_size==0,'installer_lock_custody')
                    current=root.lstat();directory=os.fstat(parent)
                    need((current.st_dev,current.st_ino)==(directory.st_dev,directory.st_ino),'installer_lock_custody')
                self.installer_lease_check=check;self.installer_lease_fd=fd;check();yield;check()
            finally:
                close_root_storage(self)
                self.installer_lease_check=None;self.installer_lease_fd=None;os.close(fd)


    @contextmanager
    def broker_migration_lease(self, transaction):
        """Persistent original migration OFD under the existing installer gate.

        The /run lock still serializes every installer action. Only this second,
        fixed root-custody inode is recorded in the immutable migration intent:
        reboot may recreate /run without replacing the original migration owner.
        Neither success nor interruption unlinks either lease inode.
        """
        need(type(transaction) is str and re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9_.:-]{0,127}',transaction),
             'broker_migration_transaction')
        with self.lease(migration=transaction):
            check_installer=self.installer_lease_check
            need(callable(check_installer),'installer_serialization_required')
            check_installer()
            directory=self.path(CONFIG)
            path=directory/'broker-migration-writer.lock'
            with self.directory(directory) as parent:
                original_parent=os.fstat(parent)
                need(original_parent.st_uid==self.root_uid and not original_parent.st_mode&0o022,
                     'broker_migration_lock_custody')
                guard=self.broker_migration_guard(transaction) or self.completion_install_guard(transaction)
                flags=os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK|os.O_CLOEXEC
                try:fd=os.open(path.name,flags,dir_fd=parent)
                except FileNotFoundError:
                    need(guard is None,'broker_migration_original_lease_missing')
                    fd=os.open(path.name,flags|os.O_CREAT|os.O_EXCL,0o600,dir_fd=parent)
                try:
                    def identity(info):
                        return dict(dev=info.st_dev,ino=info.st_ino,uid=info.st_uid,gid=info.st_gid,
                                    mode=info.st_mode,links=info.st_nlink,bytes=info.st_size)
                    original=identity(os.fstat(fd))
                    def check():
                        check_installer()
                        selected=self.broker_migration_guard(transaction) or self.completion_install_guard(transaction)
                        held=os.fstat(fd);named=os.stat(path.name,dir_fd=parent,follow_symlinks=False)
                        now=directory.lstat()
                        need(stat.S_ISREG(held.st_mode) and held.st_uid==self.root_uid
                            and held.st_nlink==1 and held.st_size==0 and stat.S_IMODE(held.st_mode)==0o600
                            and identity(held)==identity(named)==original
                            and (now.st_dev,now.st_ino,now.st_uid,now.st_gid,now.st_mode)==
                                (original_parent.st_dev,original_parent.st_ino,original_parent.st_uid,
                                 original_parent.st_gid,original_parent.st_mode),
                            'broker_migration_lock_changed')
                        if selected is not None:
                            need(selected['installer_lease']==original,'broker_migration_original_lease_changed')
                    check()
                    try:fcntl.flock(fd,fcntl.LOCK_EX|fcntl.LOCK_NB)
                    except BlockingIOError:raise ValueError('broker_migration_busy') from None
                    check();os.fsync(fd);os.fsync(parent);check()
                    yield fd,check
                    check()
                finally:os.close(fd)


    def require_workload_drained(self):
        import host
        host.require_workload_drained()

    def stop_package_workload(self):
        import host
        host.drain_workload_unit(lambda:self.service('stop','climax-host.service'))

    def service(self, action, name):
        allowed=action in ['stop','disable','daemon-reload','enable','start'] and (name is None or name in (*OWNED_UNITS,*MATERIAL_UNITS))
        need(allowed or (action=='reset-failed' and name=='climax-host.service'), 'installer_service_action')
        command=['/usr/bin/systemctl',action] + ([] if name is None else [name])
        import host
        with host.command_diagnostics('systemd',action):
            # The units have 45 seconds to stop. A transport timeout does
            # not cancel the job or authorize another stop transaction.
            budget = 55 if action == 'stop' else 30
            if action == 'start' and name in SERVICE_TEMPLATES:
                budget = 190 if name == 'climax-host.service' else 100
            env = {'PATH':'/usr/bin:/bin','LANG':'C','LC_ALL':'C'}
            try:
                subprocess.run(command,check=True,stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE,env=env,timeout=self._cohort_timeout(budget))
            except subprocess.TimeoutExpired:
                if action == 'start' and name == 'climax-host.service':
                    # An observer window is independent of the launcher's
                    # approved initial-ready policy. Keep observing this
                    # main process, without issuing another start.
                    self.host_startup_pending(timeout=self._cohort_timeout(10), unit=name, require_live=True)
                    return
                if action != 'stop' or name not in OWNED_UNITS:
                    raise
                job = subprocess.run(['/usr/bin/systemctl','show',name,'--property=Job','--value'],
                    stdin=subprocess.DEVNULL,capture_output=True,text=True,env=env,timeout=self._cohort_timeout(10))
                if job.returncode or job.stdout.strip() not in ('','0') or not self.inactive(name):
                    raise

    def disabled(self,name):
        need(name in OWNED_UNITS,'installer_service_action')
        result=subprocess.run(['/usr/bin/systemctl','is-enabled',name],stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,stderr=subprocess.PIPE,text=True,
            env={'PATH':'/usr/bin:/bin','LANG':'C','LC_ALL':'C'},timeout=self._cohort_timeout(10))
        return result.returncode==1 and result.stdout.strip()=='disabled'

    def _configuration_carrier_links(self, *, create=False):
        """Persistent Requires link to an intentionally absent native target.

        The missing dependency refuses transaction loading. Do not mask the
        dependency: systemd ignores masked .requires symlinks when loading them.
        Keep the original unit fragment and the old native child's no-drop-in
        custody contract intact. Existing foreign names are never overwritten.
        """
        self.installer_lease_check()
        guard=self.path(UNIT_DIR/CONFIGURATION_CARRIER_FENCE)
        with self.directory(guard.parent) as parent:
            try:os.stat(guard.name,dir_fd=parent,follow_symlinks=False)
            except FileNotFoundError:pass
            else:raise ValueError('original_change_carrier_fence_custody')
        directory=self.path(UNIT_DIR/(CONFIGURATION_CARRIER+'.requires'))
        with self.directory(directory.parent) as parent:
            if create:
                try:os.mkdir(directory.name,0o755,dir_fd=parent)
                except FileExistsError:pass
            info=os.stat(directory.name,dir_fd=parent,follow_symlinks=False)
            need(stat.S_ISDIR(info.st_mode) and info.st_uid==self.root_uid
                 and not info.st_mode&0o022,'original_change_carrier_fence_custody')
            if create:os.fsync(parent)
        for path,target in [(directory/guard.name,str(UNIT_DIR/guard.name))]:
            with self.directory(path.parent) as parent:
                if create:
                    try:os.symlink(target,path.name,dir_fd=parent)
                    except FileExistsError:pass
                info=os.stat(path.name,dir_fd=parent,follow_symlinks=False)
                need(stat.S_ISLNK(info.st_mode) and info.st_uid==self.root_uid and info.st_nlink==1
                     and os.readlink(path.name,dir_fd=parent)==target,
                     'original_change_carrier_fence_custody')
                # Symlink contents are published by the containing directory's
                # durability barrier; an interrupted invocation repeats it.
                if create:os.fsync(parent)
        self.installer_lease_check()

    def hold_configuration_carrier(self):
        """Persist start inhibition before resuming any original publication.

        The one native symlink is bounded maintenance control, like enable/
        disable links. It does not consume or reassign a database reservation.
        A lost acknowledgment reuses the exact links under the original lease.
        Stop cancels already-queued starts after the new graph is loaded.
        """
        self._configuration_carrier_links(create=True)
        try:self.configuration_carrier_held()
        except ValueError as error:
            if str(error) not in ('original_change_carrier_not_held','original_change_carrier_dependency'):raise
        else:
            # Adopt the exact already-loaded hold after interruption or a lost
            # systemd reply. Do not resubmit a completed native reload/stop.
            return
        if not self.disabled(CONFIGURATION_CARRIER):
            # disable itself reloads systemd. A lost reply may therefore have
            # completed both this preference and the new dependency graph.
            self.service('disable',CONFIGURATION_CARRIER)
        try:self._configuration_carrier_graph()
        except ValueError as error:
            if str(error)!='original_change_carrier_dependency':raise
            self.service('daemon-reload',None)
        self.service('stop',CONFIGURATION_CARRIER)
        self.configuration_carrier_held()

    def _configuration_carrier_graph(self):
        """Authenticate the loaded native fence separately from stop progress."""
        self._configuration_carrier_links()
        def show(name,fields,*,missing=False):
            result=subprocess.run(['/usr/bin/systemctl','show',name,'--property='+','.join(fields)],
                check=False,stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,stderr=subprocess.PIPE,
                text=True,env={'PATH':'/usr/bin:/bin','LANG':'C','LC_ALL':'C'},timeout=self._cohort_timeout(10))
            rows=dict(line.split('=',1) for line in result.stdout.splitlines() if '=' in line)
            need(result.returncode in ((0,1) if missing else (0,)) and set(rows)==set(fields),
                 'original_change_carrier_dependency')
            return rows
        rows=show(CONFIGURATION_CARRIER,['Job','LoadState','Requires','DropInPaths','FragmentPath','NeedDaemonReload'])
        need(rows['DropInPaths']=='' and rows['LoadState']=='loaded'
             and rows['FragmentPath']==str(UNIT_DIR/CONFIGURATION_CARRIER)
             and rows['NeedDaemonReload']=='no' and CONFIGURATION_CARRIER_FENCE in rows['Requires'].split(),
             'original_change_carrier_dependency')
        guard=show(CONFIGURATION_CARRIER_FENCE,['Job','LoadState','UnitFileState'],missing=True)
        need(guard=={'Job':'','LoadState':'not-found','UnitFileState':''},
             'original_change_carrier_dependency')
        self._configuration_carrier_links()
        return rows['Job']

    def configuration_carrier_held(self):
        """Prove persistent start inhibition, not absence of reverse edges.

        Deliberately retain the unresolved dependency across completion, process
        loss and reboot. Only separately reviewed founder-only reconciliation
        may retire this hold; recovery never enables the carrier implicitly.
        """
        job=self._configuration_carrier_graph()
        need(not job and self.disabled(CONFIGURATION_CARRIER) and self.inactive(CONFIGURATION_CARRIER),
             'original_change_carrier_not_held')
        self._configuration_carrier_links()

    def find_group(self, name):
        try:value=grp.getgrnam(name)
        except KeyError:return None
        return {'name':value.gr_name,'gid':value.gr_gid,'members':list(value.gr_mem)}

    def create_group(self, name):
        need(name=='climax-api','installation_group_name')
        try:
            subprocess.run(['/usr/sbin/groupadd','--system',name],check=True,stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE,stderr=subprocess.PIPE,env={'PATH':'/usr/sbin:/usr/bin:/bin','LANG':'C','LC_ALL':'C'},timeout=30)
        except (subprocess.CalledProcessError,subprocess.TimeoutExpired,OSError) as error:
            raise account_command_error('groupadd',error) from None
        return self.find_group(name)

    def add_group_member(self, group, name):
        need(group=='climax-api' and NAMES.fullmatch(name),'installation_group_name')
        # Explicit installer-selected account only. Primary group and all
        # unrelated memberships are preserved; existing shells are not modified.
        try:
            subprocess.run(['/usr/sbin/usermod','--append','--groups',group,name],check=True,
                stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,stderr=subprocess.PIPE,
                env={'PATH':'/usr/sbin:/usr/bin:/bin','LANG':'C','LC_ALL':'C'},timeout=30)
        except (subprocess.CalledProcessError,subprocess.TimeoutExpired,OSError) as error:
            raise account_command_error('usermod',error) from None

    def create_account(self, name, marker):
        need(NAMES.fullmatch(name),'installation_account_name');comment=account_comment(marker)
        try:
            subprocess.run(['/usr/sbin/useradd','--system','--user-group','--no-create-home',
                '--home-dir','/nonexistent','--shell','/usr/sbin/nologin','--comment',comment,name],
                check=True,stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,stderr=subprocess.PIPE,
                env={'PATH':'/usr/sbin:/usr/bin:/bin','LANG':'C','LC_ALL':'C'},timeout=30)
        except (subprocess.CalledProcessError,subprocess.TimeoutExpired,OSError) as error:
            raise account_command_error('useradd',error) from None
        value=pwd.getpwnam(name)
        need(value.pw_gecos==comment and value.pw_dir=='/nonexistent' and value.pw_shell=='/usr/sbin/nologin',
             'installation_account_custody')
        return account(name)

    def continuity_control(self, release, manifest, locator, action, original=None):
        need(action in ['observe','receipt','apply'],'continuity_control_action')
        if action=='observe':body={'command':'inspect','view':'session_continuity','principal':None,'after':None}
        else:
            need(isinstance(original,dict) and original.get('command')=='manage'
                and original.get('mutation')=={'operation':'enable_indexed_session_continuity'},'continuity_control_action')
            body={'command':'management_receipt','request_id':original['request_id']} if action=='receipt' else original
        role=locator['accounts']['operator'];python=release/manifest['runtime_python']['path']
        program=("import json,sys;from pathlib import Path;"
            "from arch_gpt.configuration import ControlClient;"
            "body=json.load(sys.stdin);result=ControlClient(Path(sys.argv[2])).request(body);"
            "print(json.dumps(result,sort_keys=True,separators=(',',':')))")
        import host
        with host.command_diagnostics('authority','continuity-'+action) as observation:
            result=subprocess.run([str(python),'-I','-B','-c',program,str(release),str(Path(locator['layout']['authority_parent'])/'operator.sock')],
                input=canonical(body),user=role['uid'],group=locator['native_group']['gid'],extra_groups=[],
                stdout=subprocess.PIPE,stderr=subprocess.PIPE,env={'PATH':'/usr/bin:/bin','LANG':'C','LC_ALL':'C'},timeout=20)
            observation.child_exit=result.returncode;observation.phase='response'
            need(result.returncode==0 and len(result.stdout)<=262144,'continuity_control_unconfirmed')
            value=json.loads(result.stdout)
            if action=='receipt':
                need(isinstance(value,dict) and 'result' in value,'continuity_receipt_invalid');return value['result']
            need(isinstance(value,dict),'continuity_control_invalid');return value

    def authority_query(self, release, locator, view, after=None):
        need(view in ['status','hosts','configuration'],'installer_authority_query')
        argv=[str(release/'bin/climax-admin'),str(Path(locator['layout']['authority_parent'])/'operator.sock')]
        argv+=['status'] if view=='status' else (['config-show'] if view=='configuration' else ['inspect','hosts','-']+([] if after is None else [after]))
        role=locator['accounts']['operator']
        import host
        with host.command_diagnostics('authority','authority-query') as observation:
            result=subprocess.run(argv,user=role['uid'],group=locator['native_group']['gid'],extra_groups=[],
                stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,stderr=subprocess.PIPE,
                env={'PATH':'/usr/bin:/bin','LANG':'C','LC_ALL':'C'},timeout=20)
            observation.child_exit=result.returncode;observation.phase='response'
            need(result.returncode==0 and len(result.stdout)<=262144,'native_authority_unavailable')
            value=json.loads(result.stdout);need(isinstance(value,dict),'native_authority_response');return value

    def validate_slot(self, release, manifest, locator, slot):
        # Run the actual installed consumer under the selected control UID. The
        # producer cannot publish a receipt its own consumer rejects.
        program="from arch_gpt.configuration import decode,validate_installed_connection_slot,native_digest;import json,os,sys;v=decode(sys.stdin.buffer.read(262145));r=validate_installed_connection_slot(v,v['connection'],v['provider'],v['broker']['target'],operator_uid=os.geteuid());print(json.dumps({'valid':True,'sha256':native_digest(r)}))"
        role=locator['accounts']['operator'];python=release/manifest['runtime_python']['path']
        import host
        with host.command_diagnostics('configuration','validate-slot') as observation:
            result=subprocess.run([str(python),'-I','-B','-c',program],input=canonical(slot),
                user=role['uid'],group=locator['native_group']['gid'],extra_groups=[],
                stdout=subprocess.PIPE,stderr=subprocess.PIPE,timeout=15,
                env={'PATH':'/usr/bin:/bin','LANG':'C','LC_ALL':'C','PYTHONDONTWRITEBYTECODE':'1'})
            observation.child_exit=result.returncode;observation.phase='response'
            need(result.returncode==0 and len(result.stdout)<=1024 and
                 json.loads(result.stdout)=={'valid':True,'sha256':digest(canonical(slot))},'connection_slot_consumer_rejected')

    def bootstrap(self, release, manifest, locator, arguments):
        need(arguments and arguments[0] in ['plan','initialize-owner','prepare-host','accept-host'],'native_bootstrap_action')
        role=locator['accounts']['operator'];python=release/manifest['runtime_python']['path']
        # No shell, dynamic module selection or captured custody output. The
        # native producer owns its explicit request IDs and interruption state.
        import host
        with host.command_diagnostics('owner','bootstrap') as observation:
            result=subprocess.run([str(python),'-I','-B','-m','arch_gpt.native_bootstrap',*arguments],
                user=role['uid'],group=locator['native_group']['gid'],extra_groups=[],
                env={'PATH':'/usr/bin:/bin','LANG':'C','LC_ALL':'C','PYTHONDONTWRITEBYTECODE':'1'})
            observation.child_exit=result.returncode;observation.phase='response'
            need(result.returncode==0,'native_bootstrap_incomplete')
            return {'native_bootstrap_command':arguments[0],'completed':True,'services_activated':False}

    def readiness_observer_can_start(self, release, locator):
        """Rendezvous before creating an ordinary-UID readiness observer.

        The launcher rejects other release processes while reconciling its
        previous cohort. Starting our observer during that boundary would make
        the installer itself prevent startup. Read existing protected files in
        the root controller until this launcher's cohort has been published.
        This is only a scheduling gate: the ordinary native query below still
        establishes readiness, and no process is exempted from reconciliation.
        """
        import host
        root=self.path(locator['layout']['host_root']);uid=locator['accounts']['host']['uid']
        def retained(path):
            raw=file_bytes(path,self,uid=uid,mode=0o600,limit=host.MAX_FRAME)
            value=json.loads(raw)
            need(isinstance(value,dict) and canonical(value)==raw,'activation_binding')
            return value
        record=retained(root/'installation.json')
        if record.get('schema')!='climax.installation/3':return True
        active=retained(root/'lifecycle/activation.json')
        need(record['release']==release.name==active['current']
            and record['activation_digest']==digest(canonical(active))
            and record['activation_epoch']==active['epoch'],'activation_binding')
        deployment=active.get('deployment',{})
        if active['mode']!='active' or 'climax-host.service' not in deployment.get('units',[]):return True
        try:
            cohort=retained(root/'run/cohort.json');proof=retained(root/'run/readiness.json')
        except FileNotFoundError:return False
        launcher=cohort.get('safe_update',{}).get('launcher');stamp=proof.get('observed_at_ms')
        if not (isinstance(launcher,dict) and set(launcher)=={'pid','uid','gid','start_ticks'}
                and all(type(value) is int for value in launcher.values())
                and launcher['pid']>0 and launcher['start_ticks']>=0
                and launcher['uid']==uid and launcher['gid']==locator['native_group']['gid']
                and proof.get('schema')==host.READINESS_OBSERVATION and proof.get('launcher')==launcher
                and proof.get('release_sha256')==record['release']
                and proof.get('activation_digest')==record['activation_digest']
                and type(stamp) is int and 0<=int(time.time()*1000)-stamp<=5000
                and host.alive(launcher)):
            return False
        need(retained(root/'installation.json')==record
            and retained(root/'lifecycle/activation.json')==active,'activation_binding')
        return True

    def setup_owner(self, release, manifest, locator, step, body, *, timeout=180):
        from setup import OWNER_STEPS
        need(step in OWNER_STEPS and isinstance(body,dict),'setup_native_step')
        need(type(timeout) in [int,float] and 0<timeout<=180,'setup_native_timeout')
        if step=='readiness' and not self.readiness_observer_can_start(release,locator):
            return {'management_available':False,'execution_ready':False,'readiness':'not_execution_ready'}
        if step=='connections-readiness':
            # This observer has a different native response schema. Wait in
            # root, then retain its actual response and remaining child budget.
            timeout=self.wait_readiness_observer(release,locator,deadline=time.monotonic()+timeout)
        return self._setup_owner_call(release,manifest,locator,step,body,timeout=timeout)

    def setup_observation(self, release, manifest, locator, step):
        """One immediate readonly operator child; never wait for or start services."""
        need(step in ('readiness','connections-readiness'),'setup_readonly_step')
        return self._setup_owner_call(release,manifest,locator,step,{},timeout=30)

    def _setup_owner_call(self, release, manifest, locator, step, body, *, timeout):
        from setup import OWNER_STEPS
        import host
        need(step in OWNER_STEPS and isinstance(body,dict),'setup_native_step')
        need(type(timeout) in [int,float] and 0<timeout<=180,'setup_native_timeout')
        role=locator['accounts']['operator'];python=release/manifest['runtime_python']['path']
        failure='setup_native_'+step.replace('-','_')+'_incomplete'
        try:
            result=subprocess.run([str(python),'-I','-B',str(release/'setup.py'),'--native-step',step],
                input=canonical(body),user=role['uid'],group=locator['native_group']['gid'],extra_groups=[],
                stdout=subprocess.PIPE,stderr=subprocess.PIPE,timeout=timeout,
                env={'PATH':'/usr/bin:/bin','LANG':'C','LC_ALL':'C','PYTHONDONTWRITEBYTECODE':'1'})
        except subprocess.TimeoutExpired as error:
            raise host.startup_failure(error,'owner','owner-step','read',timeout_seconds=timeout,label=failure) from error
        except OSError as error:
            raise host.startup_failure(error,'owner','owner-step','spawn',label=failure) from error
        if result.returncode:
            diagnostic=None
            if len(result.stderr)<=4096:
                lines=result.stderr.decode('ascii','replace').strip().splitlines()
                if lines and lines[-1].startswith('CLIMAX_STARTUP_ERROR='):
                    try:
                        envelope=json.loads(lines[-1].partition('=')[2])
                        need(isinstance(envelope,dict) and set(envelope)=={'schema','step','error'}
                            and envelope['schema']=='climax.setup-step-error/1' and envelope['step']==step,'setup_native_response')
                        diagnostic=host.validate_cohort_diagnostic(envelope['error'])
                    except (ValueError,KeyError,TypeError):diagnostic=None
            if diagnostic is None:
                # Pre-import/start failures cannot emit the structured record.
                # The legacy planning-only tail is accepted only for known
                # fixed labels, never arbitrary stderr or machine-shaped text.
                code=host.stderr_code(result.stderr) if step=='bootstrap-plan' else None
                diagnostic=host.cohort_diagnostic(ValueError(code or 'child_failed'))
            if 'context' in diagnostic:
                diagnostic={**diagnostic,'context':{**diagnostic['context'],'owner_exit':result.returncode}}
            else:diagnostic={**diagnostic,'context':dict(role='owner',action='owner-step',phase='response',child_exit=result.returncode)}
            raise host.StartupFailure(diagnostic,failure)
        try:
            need(len(result.stdout)<=262144,'child_output_limit')
            value=json.loads(result.stdout);need(isinstance(value,dict),'child_response_invalid')
        except (ValueError,TypeError,UnicodeError) as error:
            raise host.startup_failure(error,'owner','owner-step','response',child_exit=result.returncode,label=failure) from error
        return value

    def host_startup_pending(self, *, timeout, unit='climax-host.service', require_live=False):
        """Fail promptly on the fixed unit's terminal state; never admit a PID."""
        import host
        need(unit in ('climax-host.service','climax-authority.service'),'installer_service_action')
        need(type(require_live) is bool,'installer_service_action')
        fields=['LoadState','ActiveState','SubState','MainPID','ControlPID','ExecMainCode','ExecMainStatus']
        with host.command_diagnostics('systemd','readiness') as observation:
            result=subprocess.run(['/usr/bin/systemctl','show',unit,'--property='+','.join(fields)],
                stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,stderr=subprocess.PIPE,text=True,
                env={'PATH':'/usr/bin:/bin','LANG':'C','LC_ALL':'C'},timeout=min(10,timeout))
            observation.child_exit=result.returncode;observation.phase='response'
            need(result.returncode==0 and len(result.stdout)<=4096,'service_failed')
            observed={}
            for line in result.stdout.splitlines():
                key,separator,value=line.partition('=')
                need(separator and key not in observed,'service_failed');observed[key]=value
            need(set(observed)==set(fields) and observed['LoadState']=='loaded'
                and all(observed[key].isdecimal() and 0<=int(observed[key])<2**31 for key in ['MainPID','ControlPID'])
                and all(observed[key].isdecimal() and 0<=int(observed[key])<=255
                        for key in ['ExecMainCode','ExecMainStatus']),'service_failed')
            if observed['ActiveState']=='failed' or (observed['ActiveState']=='inactive'
                    and observed['MainPID']==observed['ControlPID']=='0'):
                # systemd reports waitid's code/status pair. Match the existing
                # subprocess returncode contract: negative means a signal. No
                # terminal wait observation means unknown, including code=0.
                code=int(observed['ExecMainCode']);status=int(observed['ExecMainStatus'])
                child_exit=(status if code==os.CLD_EXITED else
                    -status if code in (os.CLD_KILLED,os.CLD_DUMPED) and 0<status<signal.NSIG else None)
                raise host.startup_failure(ValueError('service_failed'),'host' if unit=='climax-host.service' else 'authority','start','exit',
                    child_exit=child_exit,label='setup_execution_not_ready')
            # Only the new caller-pending result needs affirmative live/starting
            # evidence. Existing connection observers retain terminal-only
            # polling. These PIDs are observations, never custody.
            if require_live:
                need(observed['ActiveState'] in ('active','activating','reloading')
                    and (int(observed['MainPID'])>0 or int(observed['ControlPID'])>0),'child_error_unavailable')

    def wait_readiness_observer(self, release, locator, *, deadline):
        """Root-only rendezvous within the caller's existing absolute deadline."""
        import host
        while True:
            remaining=deadline-time.monotonic()
            if remaining<=0:
                raise host.startup_failure(ValueError('startup_timeout'),'host','readiness','check',
                    label='setup_execution_not_ready')
            if self.readiness_observer_can_start(release,locator):
                remaining=deadline-time.monotonic()
                if remaining>0:return remaining
                continue
            remaining=deadline-time.monotonic()
            if remaining<=0:continue
            self.host_startup_pending(timeout=remaining)
            time.sleep(min(.25,max(0,deadline-time.monotonic())))

    def wait_startup_observation(self, release, locator, *, deadline):
        """Observe once, then optionally poll; expiry never stops the service.

        A final bounded unit query preserves a confirmed exit over caller expiry.
        This query has its own command bound and may finish after the wait budget.
        """
        while True:
            remaining=deadline-time.monotonic()
            self.host_startup_pending(timeout=min(10,remaining) if remaining>0 else 10,require_live=True)
            if self.readiness_observer_can_start(release,locator):
                return max(0,deadline-time.monotonic())
            remaining=deadline-time.monotonic()
            if remaining<=0:raise StartupObservationPending()
            time.sleep(min(.25,max(0,deadline-time.monotonic())))

    def start_cohort_services(self, release, locator, units):
        """Do not resume ordinary-UID callers until host reconciliation ends."""
        import host
        for name in units:
            started=time.monotonic();stage='enable';stage_started=started;budget_started=None;budget_ms=30000;budget_scope=None
            try:
                self.service('enable',name)
                stage='start';stage_started=budget_started=time.monotonic()
                self.service('start',name)
                if name=='climax-host.service':
                    # systemctl's command timeout is not a startup SLA. The
                    # caller's independently configured observation starts now.
                    # Legacy approved plans keep the original shared window.
                    stage='readiness_observer';stage_started=time.monotonic()
                    legacy=getattr(self,'_startup_observation_legacy',not hasattr(self,'startup_observation'))
                    if not legacy:budget_started=stage_started
                    budget_scope='legacy_start_and_observation' if legacy else 'caller_observation'
                    budget_ms=validate_startup_observation(getattr(self,'startup_observation',startup_observation_policy(30)))['wait_ms']
                    deadline=budget_started+budget_ms/1000
                    self.wait_startup_observation(release,locator,deadline=deadline)
            except (ValueError,OSError,subprocess.SubprocessError) as error:
                now=time.monotonic()
                # Monotonic durations only, bounded to exact JSON integers. No
                # argv, paths, provider output or inferred execution outcome.
                elapsed=lambda began:min(2**53-1,max(0,int((now-began)*1000)))
                observed=dict(unit=name,stage=stage,elapsed_ms=elapsed(started),
                    stage_elapsed_ms=elapsed(stage_started))
                if budget_started is not None:
                    observed.update(budget_ms=budget_ms,budget_elapsed_ms=elapsed(budget_started))
                if budget_scope is not None:observed['budget_scope']=budget_scope
                if isinstance(error,StartupObservationPending):observed['observation']='pending'
                diagnostic={**host.cohort_diagnostic(error),'service_start':observed}
                raise host.StartupFailure(diagnostic,'cohort_start_incomplete') from error

    def setup_authorize(self, release, manifest, locator, request_id, *, resume=False):
        need(re.fullmatch('[a-zA-Z0-9_-]{1,96}',request_id),'setup_request_id')
        role=locator['accounts']['operator'];python=release/manifest['runtime_python']['path']
        operation=['resume',request_id] if resume else ['authorize-profile','default','--request-id',request_id]
        import host
        with host.command_diagnostics('owner','authorize') as observation:
            result=subprocess.run([str(python),'-I','-B',str(release/'local_cli.py'),'access',*operation,
                '--json'],user=role['uid'],group=locator['native_group']['gid'],extra_groups=[],
                stdout=subprocess.PIPE,stderr=None,stdin=None,
                env={'PATH':'/usr/bin:/bin','LANG':'C','LC_ALL':'C','PYTHONDONTWRITEBYTECODE':'1'})
            observation.child_exit=result.returncode;observation.phase='response'
            need(len(result.stdout)<=262144,'setup_access_response')
            value=json.loads(result.stdout);need(isinstance(value,dict),'setup_access_response');return value

    def access_menu(self,release,manifest,locator,area):
        """Fixed ordinary-operator menu, never an arbitrary privileged command."""
        need(area in ['access','users','policy'],'operator_access_area')
        role=locator['accounts']['operator'];python=release/manifest['runtime_python']['path']
        import host
        with host.command_diagnostics('owner','access-menu') as observation:
            result=subprocess.run([str(python),'-I','-B',str(release/'guided_access.py'),area],
                user=role['uid'],group=locator['native_group']['gid'],extra_groups=[],
                stdin=None,stdout=None,stderr=None,
                env={'PATH':'/usr/bin:/bin','LANG':'C','LC_ALL':'C','PYTHONDONTWRITEBYTECODE':'1'})
            observation.child_exit=result.returncode;observation.phase='response'
            return result.returncode

    def setup_readiness(self, release, manifest, locator, *, execution, seconds=None):
        """Observe once or poll for the caller; never enforce service lifetime."""
        import host
        budget_ms=(validate_startup_observation(getattr(self,'startup_observation',startup_observation_policy(30)))['wait_ms']
            if seconds is None else startup_observation_policy(seconds)['wait_ms'])
        started=time.monotonic();deadline=started+budget_ms/1000;last=None;reason=None
        unit='climax-host.service' if execution else 'climax-authority.service'
        def check_unit(timeout):
            try:self.host_startup_pending(timeout=timeout,unit=unit,require_live=True)
            except (ValueError,OSError,subprocess.SubprocessError) as error:
                raise host.StartupFailure(startup_observation_diagnostic(error,unit,'readiness',started,
                    budget_ms=budget_ms),'setup_readiness_incomplete') from error
        def incomplete():
            # A confirmed terminal exit wins over a pending result. Preserve an
            # already observed native/owner error instead of replacing its cause
            # with a final health-query failure.
            if last is None:check_unit(10)
            failure='setup_execution_not_ready' if execution else 'setup_management_not_ready'
            diagnostic=startup_observation_diagnostic(last or ValueError('startup_timeout'),unit,'readiness',started,
                pending=last is None,budget_ms=budget_ms)
            if reason is not None:diagnostic['readiness']=reason
            raise host.StartupFailure(diagnostic,failure) from last
        while True:
            remaining=deadline-time.monotonic()
            if budget_ms>0 and remaining<=0:incomplete()
            check_unit(min(10,remaining) if remaining>0 else 10)
            remaining=deadline-time.monotonic()
            if budget_ms>0 and remaining<=0:incomplete()
            try:
                # Nonblocking means no polling, not an unbounded IPC. The one
                # snapshot retains the existing independently bounded command.
                value=self.setup_owner(release,manifest,locator,'readiness',{},timeout=min(180,remaining) if remaining>0 else 30)
                if value.get('management_available') is True and (not execution or value.get('execution_ready') is True):return value
                observed=value.get('readiness');reason=observed if observed in host.READINESS_REASONS else None
                last=None
            except (ValueError,OSError,subprocess.SubprocessError) as error:last=error;reason=None
            if time.monotonic()>=deadline:incomplete()
            time.sleep(min(.25,max(0,deadline-time.monotonic())))

    def materials(self, release, manifest, locator, arguments):
        command=material_arguments(arguments);role=locator['accounts']['operator'];group=locator['native_group']
        need(locator['accounts']['host']==role and role['uid']>0 and group['name']=='climax-api'
             and group['gid']>0 and group['members']==[role['name']],'installation_material_identity')
        python=release/manifest['runtime_python']['path']
        import host
        with host.command_diagnostics('owner','materials') as observation:
            result=subprocess.run([str(python),'-I','-B','-m','arch_gpt.configuration_cli',*command],
                user=role['uid'],group=group['gid'],extra_groups=[],
                env={'PATH':'/usr/bin:/bin','LANG':'C','LC_ALL':'C','PYTHONDONTWRITEBYTECODE':'1'})
            observation.child_exit=result.returncode;observation.phase='response'
            need(result.returncode==0,'material_command_incomplete')
            return {'material_command':arguments[0],'completed':True,'services_activated':False}

    def _postcommit_observation_seconds(self):
        # Independently reviewed observation of the exact committed selection.
        # Never inherit the publisher or startup/readiness window implicitly.
        policy=getattr(self,'_postcommit_observation',None)
        if policy is None:return 120
        value=validate_startup_observation(policy)
        need(value['wait_ms']>0,'postcommit_observation_policy')
        return value['wait_ms']/1000

    def control_command(self, release, manifest, locator, action, request=None):
        need(action in ['activation-status','activate'] and (request is None)==(action=='activation-status'),'installer_control_action')
        role=locator['accounts']['host'];python=release/manifest['runtime_python']['path']
        import host
        with host.command_diagnostics('host',action) as observation:
            result=subprocess.run([str(python),'-I','-B',str(release/'host.py'),action,
                '--root',locator['layout']['host_root'],'--hostname',locator['hostname'],
                '--manifest-sha',digest((release/'manifest.json').read_bytes()),*(['--activation-request',str(request)] if request is not None else [])],
                user=role['uid'],group=locator['native_group']['gid'],extra_groups=[],
                stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,stderr=subprocess.PIPE,
                env={'PATH':'/usr/bin:/bin','LANG':'C','LC_ALL':'C','PYTHONDONTWRITEBYTECODE':'1'},timeout=self._postcommit_observation_seconds() if action=='activation-status' else 120)
            observation.child_exit=result.returncode;observation.phase='response'
            need(result.returncode==0 and len(result.stdout)<=262144,'native_setup_not_ready')
            value=json.loads(result.stdout);need(isinstance(value,dict),'native_setup_not_ready');return value

    def current_status(self, release, manifest, locator, *, maintenance=False):
        """Protected current tuple/projections only; never inspect live native stores."""
        import host
        api=host.activation_api();role=locator['accounts']['host'];root=self.path(locator['layout']['host_root'])
        expected=digest((release/'manifest.json').read_bytes())
        reader=api.maintenance_deployment if maintenance else api.current_deployment
        with reader(root,expected,role['uid'],release.parent,control_gid=locator['native_group']['gid']) as guard:
            value=guard.activation
            receipt=json.loads(file_bytes(root/'lifecycle/transactions'/(value['transaction_id']+'.json'),self,uid=role['uid'],mode=0o600))
            request=api.validate_request(receipt['request'])
            need(receipt['result']['activation_digest']==api.sha(value) and request['current']==value['current']
                 and request['candidate']==value['candidate'] and request['fallback']==value['fallback'],'activation_receipt')
            guard.check()
            return dict(schema='climax.current-deployment/1',activation_digest=api.sha(value),current=value['current'],
                epoch=value['epoch'],mode=value['mode'],authority=request['authority'],domains=value['domains'],
                current_bound=True,readiness='not_observed',candidate=value['candidate'],fallback=value['fallback'],
                deployment=value.get('deployment'),runtime_host=value.get('runtime_host'))

    def candidate_service_plan(self, release, manifest, value, *, with_projections=False):
        """Execute the target's existing pure API, never import it in this parent.

        Callers hold installed_code_verification across this method and the
        target reader. Isolation/limits guard admitted code; they are no sandbox.
        """
        initial=value.get('initial_ready_observation') if isinstance(value,dict) else None
        if initial is not None:validate_initial_ready_observation(initial);require_initial_ready_reader(manifest)
        version=2 if initial is not None else 1
        need(isinstance(value,dict) and set(value)==({'schema','release_sha256','locator','configuration','slots','status','primary','retain_connections','tailscale_enabled'}|({'initial_ready_observation'} if version==2 else set()))
            and value['schema']=='climax.candidate-service-plan/'+str(version)
            and value['release_sha256']==digest((release/'manifest.json').read_bytes())
            and type(value['retain_connections']) is bool
            and (value['tailscale_enabled'] is None or type(value['tailscale_enabled']) is bool),'candidate_service_plan_request')
        raw=canonical(value);need(len(raw)<=SERVICE_PLAN_LIMIT,'candidate_service_plan_input_limit')
        program=("import json,sys,resource;from pathlib import Path;"
            "resource.setrlimit(resource.RLIMIT_FSIZE,(1048576,1048576));"
            "release=Path(sys.argv[1]);sys.path.insert(0,str(release));import install as target;"
            "raw=sys.stdin.buffer.read(1048577);assert len(raw)<=1048576;value=json.loads(raw);"
            "assert target.canonical(value)==raw;"
            "manifest=json.loads((release/'manifest.json').read_bytes());"
            "result=target.service_plan(release,manifest,value['locator'],value['configuration'],"
            "value['slots'],value['status'],value['primary'],"
            "retain_connections=value['retain_connections'],tailscale_enabled=value['tailscale_enabled'],"
            "**({'initial_ready_observation':value['initial_ready_observation']} if 'initial_ready_observation' in value else {}));"
            "assert set(result)=={'plan','plan_sha256'};"
            "out=dict(schema='climax.candidate-service-plan-result/'+('2' if 'initial_ready_observation' in value else '1'),request_sha256=target.digest(raw),**result);"
            + ("from arch_gpt.configuration import runtime_projection;"
            "from arch_gpt.connection_runtime import validate_desired_view;"
            "validate_desired_view(value['configuration']);"
            "out['connection_projections']={name:runtime_projection(row) for name,row in value['configuration']['connections'].items()};" if with_projections else "") +
            "encoded=target.canonical(out);assert len(encoded)<=1048576;sys.stdout.buffer.write(encoded)")
        with tempfile.TemporaryFile() as output:
            try:
                result=subprocess.run([str(release/manifest['runtime_python']['path']),'-I','-B','-c',program,str(release)],
                    input=raw,user=0,group=0,extra_groups=[],close_fds=True,
                    stdout=output,stderr=subprocess.DEVNULL,timeout=30,
                    env={'PATH':'/usr/bin:/bin','LANG':'C','LC_ALL':'C','PYTHONDONTWRITEBYTECODE':'1'})
            except (OSError,subprocess.TimeoutExpired) as exc:
                raise ValueError('candidate_service_plan_failed') from exc
            need(result.returncode==0,'candidate_service_plan_failed')
            need(os.fstat(output.fileno()).st_size<=SERVICE_PLAN_LIMIT,'candidate_service_plan_output_limit')
            output.seek(0);answer=output.read(SERVICE_PLAN_LIMIT+1)
        try:result=json.loads(answer)
        except (ValueError,UnicodeError) as exc:raise ValueError('candidate_service_plan_response') from exc
        need(canonical(result)==answer,'candidate_service_plan_response')
        return validate_candidate_service_plan(result,release,manifest,value,with_projections=with_projections)

    def validate_connection_projection(self, release, manifest, row, path):
        """Run the selected manager's strict reader without starting a provider."""
        program=("import json,sys;from pathlib import Path;"
            "from arch_gpt.configuration import runtime_projection,native_canonical;"
            "from arch_gpt.connection_runtime import read_managed_projection;"
            "row=json.loads(sys.stdin.buffer.read(262145));"
            "assert native_canonical(read_managed_projection(Path(sys.argv[1]),row['peer_uid'],row['settings']['native']['gid']))==native_canonical(runtime_projection(row))")
        result=subprocess.run([str(release/manifest['runtime_python']['path']),'-I','-B','-c',program,str(path)],
            input=canonical(row),user=0,group=0,extra_groups=[],close_fds=True,
            stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,timeout=self._cohort_timeout(30),
            env={'PATH':'/usr/bin:/bin','LANG':'C','LC_ALL':'C','PYTHONDONTWRITEBYTECODE':'1'})
        need(result.returncode==0,'connection_projection_consumer_rejected')

    @contextmanager
    def desired_configuration_pin(self, locator, raw):
        """Hold the actual desired FD/path/bytes through prepared publication."""
        from arch_gpt.connection_launch_policy import PinnedFile
        role=locator['accounts']['operator'];gid=locator['native_group']['gid']
        need(type(gid) is int and 0<=gid<=4294967295,'connection_configuration_group')
        pin=PinnedFile(self.path(locator['layout']['desired_view']),owner=role['uid'],modes=(0o600,),maximum=262144)
        try:
            def check():
                pin.check()
                need(pin.info.st_gid==gid and pin.raw==raw and canonical(json.loads(raw))==raw,'cohort_desired_custody')
            check();yield check;check()
        finally:pin.close()

    def validate_cohort_policy(self, release, manifest, locator, policy, configuration, *, configuration_only=False):
        """Root-only metadata custody validation; no secret reads or provider spawn."""
        if configuration_only:
            # The legacy target API accepts only path. Parent FD custody supplies
            # exact bytes and tuple; this child proves the actual reader accepts.
            program=("import json,sys;from pathlib import Path;"
                "from arch_gpt.connection_launch_policy import LaunchPolicy;"
                "value=json.loads(sys.stdin.buffer.read(1048577));policy=LaunchPolicy.__new__(LaunchPolicy);"
                "policy.value=value['policy'];"
                "assert policy.configuration(Path(policy.value['configuration']['path']))==value['configuration']")
            raw=canonical(dict(policy=policy,configuration=configuration))
            need(len(raw)<=SERVICE_PLAN_LIMIT,'cohort_configuration_consumer_limit')
            result=subprocess.run([str(release/manifest['runtime_python']['path']),'-I','-B','-c',program],
                input=raw,user=0,group=0,extra_groups=[],close_fds=True,
                stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,timeout=30,
                env={'PATH':'/usr/bin:/bin','LANG':'C','LC_ALL':'C','PYTHONDONTWRITEBYTECODE':'1'})
            need(result.returncode==0,'cohort_configuration_consumer_rejected');return
        raw=canonical(policy);path=self.path(CONFIG/('.cohort-policy-'+digest(raw)+'.json'))
        atomic_new_file(path,raw,0o644,self,token=digest(raw))
        from runtime_contract import runtime_share
        program=("import json,sys;from pathlib import Path;"
            "from arch_gpt.connection_launch_policy import LaunchPolicy,verify_release_clients;"
            "release=Path(sys.argv[2]);manifest=json.loads((release/'manifest.json').read_bytes());"
            f"runtime=release/'{runtime_share(manifest)}';policy=LaunchPolicy(Path(sys.argv[1]),runtime,sys.argv[3]);"
            "configuration=json.loads(sys.stdin.buffer.read(262145));"
            "\ntry:\n assert policy.configuration(Path(policy.value['configuration']['path']))==configuration\n verify_release_clients(policy.value,runtime,release,manifest)\n [policy.verify(name,row) for name,row in configuration['connections'].items()]\nfinally:policy.close()")
        python=release/manifest['runtime_python']['path']
        import host
        with host.command_diagnostics('configuration','validate-cohort-policy') as observation:
            result=subprocess.run([str(python),'-I','-B','-c',program,str(path),str(release),policy['release_sha256']],
                input=canonical(configuration),user=0,group=0,extra_groups=[],close_fds=True,
                stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,timeout=30,
                env={'PATH':'/usr/bin:/bin','LANG':'C','LC_ALL':'C','PYTHONDONTWRITEBYTECODE':'1'})
            observation.child_exit=result.returncode;observation.phase='response'
            need(result.returncode==0,'cohort_policy_consumer_rejected')
            sync_verified_file(path,raw,0o644,self)
            with self.directory(path.parent) as parent:os.unlink(path.name,dir_fd=parent);os.fsync(parent)

    def validate_verifiers(self, release, locator, configuration):
        """Pure native verifier parser, under control identity; no store/network."""
        import host
        with host.command_diagnostics('authority','check-tailscale-verifiers') as observation:
            result=subprocess.run([str(release/'bin/climax-authority'),'check-tailscale-verifiers'],
                input=canonical(configuration),user=locator['accounts']['host']['uid'],group=locator['native_group']['gid'],extra_groups=[],
                stdout=subprocess.PIPE,stderr=subprocess.PIPE,timeout=15,
                env={'PATH':'/usr/bin:/bin','LANG':'C','LC_ALL':'C'})
            observation.child_exit=result.returncode;observation.phase='response'
            need(result.returncode==0 and len(result.stdout)<=4096 and json.loads(result.stdout)==
                 dict(valid=True,configuration_sha256=digest(canonical(configuration))),'tailscale_verifiers_rejected')

    def _cohort_timeout(self, maximum):
        """Remaining time in the one root transaction, never a renewed budget."""
        deadline=getattr(self,'_cohort_deadline',None)
        if deadline is None:return maximum
        remaining=deadline-time.monotonic()
        need(remaining>0,'cohort_timeout')
        return min(maximum,remaining)

    def _cohort_observation_seconds(self):
        policy=getattr(self,'_publisher_observation',None)
        if policy is None:return 180
        value=validate_startup_observation(policy)
        need(value['wait_ms']>0,'publisher_observation_policy')
        return value['wait_ms']/1000

    def _cohort_child_exit(self,child):
        # Reporting cannot renew an expired transaction or replace its primary
        # timeout/EOF with another exception from the remaining-budget guard.
        try:
            code=child.poll()
            remaining=max(0,(getattr(self,'_cohort_deadline',None) or 0)-time.monotonic())
            if code is not None or remaining<=0:return code
            return child.wait(timeout=min(10,remaining))
        except (OSError,subprocess.SubprocessError):return None

    def _cohort_cleanup(self,stream,left,right,child):
        failure=None
        for resource in (stream,left,right):
            if resource is not None:
                try:resource.close()
                except Exception as error:
                    if failure is None:failure=error
        try:
            if child is not None and child.poll() is None:
                child.terminate()
                try:child.wait(timeout=5)
                except subprocess.TimeoutExpired:child.kill();child.wait(timeout=5)
        except Exception as error:
            if failure is None:failure=error
        if failure is not None:raise failure

    def _cohort_frame_write(self, channel, value):
        """Unbuffered frame write under the same absolute transaction budget."""
        import host
        need(getattr(self,'_cohort_deadline',None) is not None,'cohort_timeout')
        raw=host.canonical(value);need(0<len(raw)<=host.MAX_FRAME,'frame_limit')
        pending=memoryview(len(raw).to_bytes(4,'big')+raw)
        while pending:
            # A slowly progressing reader cannot renew the transaction by
            # accepting one short write at a time. No buffered flush remains.
            channel.settimeout(self._cohort_timeout(30))
            written=channel.send(pending)
            need(type(written) is int and 0<written<=len(pending),'frame_write_incomplete')
            pending=pending[written:]
        self._cohort_timeout(180)

    def cohort_transition(self, release, manifest, locator, request, exchange, *, migration=None):
        if 'administrative' in request.get('cohort',{}):
            need(migration is None,'activation_administrative_cohort')
            with self.admin_writer_lease(locator) as (writer_fd,held):
                def publish(phase,activation_digest):
                    held();exchange(phase,activation_digest);held()
                return self._cohort_transition(release,manifest,locator,request,publish,
                    action='activate-cohort',writer_fd=writer_fd)
        return self._cohort_transition(release,manifest,locator,request,exchange,action='activate-cohort',migration=migration)

    def corrective_native_fence(self, release, manifest, locator, old_intent_sha256,
                                original_request, coupled, stopped, *, verify_only=False, verify_prefix=None):
        """Transfer the still-pending native fence without an unfenced interval.

        The coordinator has already admitted the two approvals, funding, root
        prefix and package. The selected child consumes its existing replacement
        fence and owns every subsequent native publication, including the result.
        """
        import host
        from completion_storage import stopped_leases
        api=host.activation_api()
        for request in (original_request,coupled):api.validate_request(request)
        need(all('cohort' in request and 'runtime_host' in request for request in (original_request,coupled)),
             'original_change_native_changed')
        original_id=original_request['transaction_id'];successor_id=coupled['transaction_id']
        expected=dict(original_request,transaction_id=successor_id,runtime_host=coupled.get('runtime_host'),
                      cohort=dict(original_request['cohort'],sha256=coupled['cohort']['sha256']))
        need(original_id!=successor_id and coupled==expected
             and coupled['current']==release.name==digest(canonical(manifest))
             and coupled['expected_activation'] is not None
             and 'configuration' in coupled['cohort'] and 'administrative' not in coupled['cohort'],
             'original_change_native_changed')
        root=self.path(Path(locator['layout']['host_root']));lifecycle=root/'lifecycle'
        path=lifecycle/'transition.json';archive=lifecycle/'pending-intents'/(original_id+'.interrupted.json')
        uid=locator['accounts']['host']['uid'];gid=locator['native_group']['gid']
        def read(name):
            try:raw=file_bytes(name,self,uid=uid,mode=0o600,limit=host.MAX_FRAME)
            except FileNotFoundError:return None
            value=json.loads(raw)
            need(type(value) is dict and canonical(value)==raw,'original_change_native_changed')
            return value
        def input_digest(relative):
            # The unprivileged child hashes these same fixed inputs. Root
            # opens only a regular, single-link owner file, without following
            # a mutable name or reading a potentially unbounded log into RAM.
            from broker_migration_publication import _digest_fd
            name=root/relative
            with self.directory(name.parent) as parent:
                try:fd=os.open(name.name,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK|os.O_CLOEXEC,dir_fd=parent)
                except FileNotFoundError:return None
                try:
                    info=os.fstat(fd);self.assert_uid(info,uid)
                    need(stat.S_ISREG(info.st_mode) and info.st_nlink==1,'original_change_native_changed')
                    value=_digest_fd(fd,info.st_size);named=os.stat(name.name,dir_fd=parent,follow_symlinks=False)
                    need((info.st_dev,info.st_ino)==(named.st_dev,named.st_ino),'original_change_native_changed')
                    return value
                finally:os.close(fd)
        snapshot_paths=host.upgrade_api().SNAPSHOT_PATHS
        fence=api.replacement_fence(coupled)
        with stopped_leases(self,locator,stopped,include_lifecycle=True) as (_,_,held):
            with self.directory(archive.parent) as directory:
                info=os.fstat(directory);self.assert_owner(info,uid,gid)
                need(stat.S_IMODE(info.st_mode)==0o700,'original_change_native_changed')
            self.configuration_carrier_held()
            pending=read(path);preserved=read(archive)
            original=preserved if preserved is not None else pending
            need(type(original) is dict and digest(canonical(original))==old_intent_sha256
                 and all(type(original.get(key)) is dict for key in ('old','new','previous','activation','inputs','proofs'))
                 and type(original['previous'].get('epoch')) is int
                 and original.get('schema')=='climax.activation-transition/1'
                 and original.get('request')==original_request
                 and original['old'].get('release')==coupled['current']
                 and digest(canonical(original['old']))==coupled['expected_binding']
                 and digest(canonical(original['previous']))==coupled['expected_activation']
                 and original['activation'].get('previous')==coupled['expected_activation']
                 and original['activation'].get('epoch')==original['previous']['epoch']+1
                 and original['activation'].get('transaction_id')==original_id
                 and original['activation'].get('current')==coupled['current']
                 and original['activation'].get('runtime_host')==original_request['runtime_host']
                 and original['activation'].get('deployment')==dict(original_request['cohort']['deployment'],
                                                                cohort_sha256=original_request['cohort']['sha256'])
                 and original['new'].get('activation_epoch')==original['activation'].get('epoch')
                 and original['new'].get('activation_digest')==digest(canonical(original['activation']))
                 and original['new'].get('previous')==coupled['expected_binding']
                 and read(lifecycle/'transactions'/(original_id+'.json')) is None
                 and read(lifecycle/'abort.json') is None
                 and read(lifecycle/'aborted'/(successor_id+'.json')) is None,
                 'original_change_native_changed')
            cas=original_request['cohort']['configuration'];authority=original['proofs'].get('authority')
            need(type(authority) is dict and authority.get('control_revision')==cas['control_revision']
                 and authority.get('configuration')=={k:cas[k] for k in ('desired_revision','desired_sha256')}
                 and (not verify_only or pending==original),'original_change_native_changed')
            prior=read(lifecycle/'transactions'/(successor_id+'.json'))
            if pending==original or pending==fence:
                previous=original['previous']
                def predecessor():
                    held();self.configuration_carrier_held()
                    need({name:input_digest(name) for name in snapshot_paths}==original['inputs']
                         and read(root/'installation.json')==original['old'] and read(lifecycle/'activation.json')==previous
                         and read(lifecycle/'floor.json')==dict(schema='climax.activation-floor/1',
                            epoch=previous['epoch'],activation_digest=coupled['expected_activation'])
                         and read(lifecycle/'history'/(digest(canonical(original['activation']))+'.json')) is None
                         and read(lifecycle/'transactions'/(successor_id+'.json')) is None,'original_change_native_changed')
                predecessor()
                if verify_only:return
                if verify_prefix is not None:verify_prefix()
                # An already-published fence must have its durable predecessor.
                need(pending==original or preserved==original,'original_change_native_changed')
                atomic_new_file(archive,canonical(original),0o600,self,uid,gid,token=successor_id)
                replace_managed_file(path,canonical(original),canonical(fence),self,token=successor_id,
                                     check=predecessor,mode=0o600,uid=uid,gid=gid)
            else:
                # The old child may already be past any of its publication
                # boundaries. It verifies its own intent/receipt on re-entry.
                activation=corrective_native_activation(original,coupled)
                expected_new=dict(original['new'],activation_digest=digest(canonical(activation)))
                projected=dict(original,request=coupled,activation=activation,new=expected_new)
                records,result=api.publication_records(projected)
                need(preserved==original and (pending is not None or prior is not None)
                     and (pending is None or pending.get('schema')=='climax.activation-transition/1'
                          and pending.get('request')==coupled and pending.get('old')==original['old']
                          and pending.get('previous')==original['previous'] and pending.get('new')==expected_new
                          and pending.get('activation')==activation and pending.get('inputs')==original['inputs'])
                     and (prior is None or prior==dict(request=coupled,result=result)),'original_change_native_changed')
                if prior is not None:
                    need(all(read(root/relative)==value for _,relative,value in records[1:]),
                         'original_change_native_changed')
            held()

    def admin_policy_transition(self, release, manifest, locator, request, exchange, writer_fd):
        held=getattr(self,'_admin_writer',None)
        need(held is not None and held[0]==writer_fd,'admin_writer_required');held[1]()
        return self._cohort_transition(release,manifest,locator,request,exchange,
            action='admin-policy-cohort',writer_fd=writer_fd)

    @contextmanager
    def admin_writer_lease(self, locator):
        """Open existing native OFD; the authenticated child acquires EX later.

        Root retains this same description through helper initialization and
        both publication acknowledgements. No creation, unlock, or replacement.
        Only authenticated administrative publications receive this description.
        """
        need(callable(getattr(self,'installer_lease_check',None)),'installer_serialization_required')
        self.installer_lease_check();need(getattr(self,'_admin_writer',None) is None,'admin_writer_nested')
        root=self.path(Path(locator['layout']['host_root']));directory=root/'lifecycle';path=directory/'writer.lock'
        role=locator['accounts']['host'];gid=locator['native_group']['gid']
        def stamp(meta):return (meta.st_dev,meta.st_ino,meta.st_uid,meta.st_gid,meta.st_mode,meta.st_nlink,meta.st_size)
        with self.directory(directory):
            # transaction.json creation/removal can change directory size
            # and link count. Pin the owner, mode, device and inode. The
            # actual writer file still requires the entire original stamp.
            parents={p:stamp(p.lstat())[:5] for p in [root,directory]}
            fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_CLOEXEC|os.O_NONBLOCK)
            try:
                original=stamp(os.fstat(fd))
                def check():
                    self.installer_lease_check()
                    with self.directory(directory):
                        info=os.fstat(fd);self.assert_owner(info,role['uid'],gid)
                        need(stat.S_ISREG(info.st_mode) and stat.S_IMODE(info.st_mode)==0o600 and info.st_nlink==1 and info.st_size==0
                            and stamp(info)==stamp(path.lstat())==original
                            and all(stamp(p.lstat())[:5]==value for p,value in parents.items()),'admin_writer_changed')
                check();self._admin_writer=(fd,check)
                yield fd,check
                check()
            finally:self._admin_writer=None;os.close(fd)

    def admin_installation_transition(self, release, manifest, locator, request, exchange, writer_fd):
        held=getattr(self,'_admin_writer',None)
        need(held is not None and held[0]==writer_fd,'admin_writer_required');held[1]()
        return self._cohort_transition(release,manifest,locator,request,exchange,
            action='admin-disabled-install-cohort',writer_fd=writer_fd)

    def validate_admin_policy_update(self, old, new, operation):
        """Pure closed validator on the exact installed helper; no launch/state IO."""
        need(os.getuid()==os.geteuid()==0,'privileged_install_required')
        raw=canonical(dict(old_policy=old,new_policy=new,operation=operation))
        need(len(raw)<=2*1024*1024+1024,'admin_update_bounds')
        result=subprocess.run([str(ADMIN_HELPER),'--check-policy-update'],input=raw,
            stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,timeout=30,
            env={'PATH':'/usr/bin:/bin','LANG':'C','LC_ALL':'C'})
        need(result.returncode==0 and len(result.stdout)<=4096,'admin_update_policy_rejected')
        answer=json.loads(result.stdout)
        need(result.stdout==canonical(answer) and answer==dict(valid=True,
            old_sha256=digest(canonical(old)),new_sha256=digest(canonical(new)),operation=operation),
            'admin_update_policy_rejected')

    def validate_initial_admin_policy(self, release, manifest, policy):
        """Pure validator from the pinned current package before fixed install."""
        need(os.getuid()==os.geteuid()==os.getegid()==0,'privileged_install_required')
        asset=next((row for row in manifest['files'] if row['path']=='bin/climax-admin-launcher'),None)
        need(asset is not None,'admin_update_helper_unavailable')
        target=release/'bin/climax-admin-launcher'
        raw=file_bytes(target,self,mode=asset['mode'],limit=134217728)
        need(digest(raw)==asset['sha256'],'admin_update_helper_changed')
        request=canonical(dict(old_policy=policy,new_policy=policy,operation='disable'))
        result=subprocess.run([str(target),'--check-policy-update'],input=request,
            stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,timeout=30,
            env={'PATH':'/usr/bin:/bin','LANG':'C','LC_ALL':'C'})
        expected=canonical(dict(valid=True,old_sha256=digest(canonical(policy)),
            new_sha256=digest(canonical(policy)),operation='disable'))
        need(result.returncode==0 and result.stdout==expected,'admin_update_policy_rejected')
        need(file_bytes(target,self,mode=asset['mode'],limit=134217728)==raw,'admin_update_helper_changed')

    def initialize_admin_owner(self, policy_sha256, writer_fd, *, inspect):
        """Real-root fixed initializer using only the retained exact lease FD."""
        need(os.getuid()==os.geteuid()==os.getegid()==0 and type(writer_fd) is int and writer_fd>=3
            and type(inspect) is bool and isinstance(policy_sha256,str) and DIGEST.fullmatch(policy_sha256),
            'admin_initialize_arguments')
        action='--inspect-initialized-with-lease' if inspect else '--initialize-with-lease'
        result=subprocess.run([str(ADMIN_HELPER),action,policy_sha256,str(writer_fd)],pass_fds=(writer_fd,),
            stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,timeout=30,
            env={'PATH':'/usr/bin:/bin','LANG':'C','LC_ALL':'C'})
        need(result.returncode==0 and len(result.stdout)<=4096,'admin_initialize_correction_required')
        value=json.loads(result.stdout)
        need(result.stdout==canonical(value)+b'\n' and set(value)=={'schema','policy_sha256','enabled','floor','inspected'}
            and value['schema']=='climax.admin-initialized/1' and value['policy_sha256']==policy_sha256
            and value['enabled'] is False and value['inspected'] is inspect,'admin_initialize_correction_required')
        floor=value['floor']
        need(isinstance(floor,dict) and set(floor)=={'sequence','digest'} and type(floor['sequence']) is int
            and floor['sequence']==0 and isinstance(floor['digest'],str) and DIGEST.fullmatch(floor['digest']),
            'admin_initialize_correction_required')
        return value


    def _cohort_transition(self, release, manifest, locator, request, exchange, *, action, writer_fd=None, migration=None):
        """One fixed native child, private socketpair, bounded typed exchange."""
        import host
        need(action in ['activate-cohort','admin-policy-cohort','admin-disabled-install-cohort'],'cohort_action')
        administrative=action!='activate-cohort' or 'administrative' in request.get('cohort',{})
        need(administrative==(writer_fd is not None),'admin_writer_unexpected')
        if writer_fd is not None:
            held=getattr(self,'_admin_writer',None)
            need(held is not None and held[0]==writer_fd,'admin_writer_required');held[1]()
        need(migration is None or action=='activate-cohort','migration_cohort_required')
        handoff=migration.handoff() if migration is not None else None
        if migration is not None:
            need(migration.request==request,'migration_activation_original_request')
            migration.check()
        need(getattr(self,'_cohort_deadline',None) is None,'cohort_nested_transaction')
        role=locator['accounts']['host'];left,right=socket.socketpair(socket.AF_UNIX,socket.SOCK_STREAM)
        child=None;stream=None
        self._cohort_deadline=time.monotonic()+self._cohort_observation_seconds()
        try:
            python=release/manifest['runtime_python']['path']
            child=subprocess.Popen([str(python),'-I','-B',str(release/'host.py'),action,
                '--root',locator['layout']['host_root'],'--hostname',locator['hostname'],
                '--manifest-sha',request['current'],'--cohort-fd',str(right.fileno()),
                *(['--writer-lease-fd',str(writer_fd)] if writer_fd is not None else []),
                *(['--migration-intent',handoff['intent']] if handoff is not None else [])],
                user=role['uid'],group=locator['native_group']['gid'],extra_groups=[],
                pass_fds=(right.fileno(),)+((writer_fd,) if writer_fd is not None else ())+(handoff['fds'] if handoff is not None else ()),
                stdin=subprocess.DEVNULL,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,
                env={'PATH':'/usr/bin:/bin','LANG':'C','LC_ALL':'C','PYTHONDONTWRITEBYTECODE':'1',
                     **(handoff['env'] if handoff is not None else {})})
            right.close();stream=left.makefile('rwb',buffering=0)
            self._cohort_frame_write(left,dict(schema='climax.cohort-handoff/1',request=request))
            final=None
            for _ in range(64):
                try:frame=host.frame_read(stream,seconds=self._cohort_timeout(self._cohort_observation_seconds()))
                except ValueError as error:
                    if str(error) not in ['startup_eof','startup_timeout']:raise
                    code=self._cohort_child_exit(child)
                    failure=ValueError('cohort_child_failed: '+json.dumps(dict(stage='channel',
                        child_exit=code,error={'code':str(error)}),sort_keys=True,separators=(',',':')))
                    failure.climax_diagnostic=host.cohort_diagnostic(host.startup_failure(error,'host','activate-cohort','read',child_exit=code))
                    raise failure from error
                if frame.get('phase')=='failed':
                    need(set(frame)=={'schema','phase','transaction_id','cohort_sha256','stage','error'}
                        and frame['schema']=='climax.cohort-handoff/1' and frame['stage'] in ['package','transition']
                        and frame['transaction_id']==request['transaction_id'] and frame['cohort_sha256']==request['cohort']['sha256'],
                        'cohort_frame')
                    diagnostic=host.validate_cohort_diagnostic(frame['error'])
                    code=self._cohort_child_exit(child)
                    failure=ValueError('cohort_child_failed: '+json.dumps(dict(stage=frame['stage'],
                        child_exit=code,error=diagnostic),sort_keys=True,separators=(',',':')))
                    context=diagnostic.get('context',dict(role='host',action='activate-cohort',phase='check',child_exit=code))
                    if 'context' in diagnostic:context={**context,'owner_exit':code}
                    failure.climax_diagnostic=host.validate_cohort_diagnostic({**diagnostic,'context':context})
                    raise failure
                if frame.get('phase')=='complete':
                    need(set(frame)=={'schema','phase','result'} and frame['schema']=='climax.cohort-handoff/1','cohort_frame')
                    final=frame['result'];break
                need(set(frame)=={'schema','phase','transaction_id','cohort_sha256','activation_digest'}
                     and frame['schema']=='climax.cohort-handoff/1' and frame['phase'] in ['publish','verify']
                     and frame['transaction_id']==request['transaction_id'] and frame['cohort_sha256']==request['cohort']['sha256'],
                     'cohort_frame')
                # Child strings cannot select a privileged path or action.
                self._cohort_timeout(180)
                if writer_fd is not None:held[1]()
                if migration is not None:migration.check()
                exchange(frame['phase'],frame['activation_digest'])
                if migration is not None:migration.check()
                if writer_fd is not None:held[1]()
                self._cohort_timeout(180)
                self._cohort_frame_write(left,dict(frame,acknowledged=True))
            need(final is not None and child.wait(timeout=self._cohort_timeout(10))==0,'cohort_incomplete')
            return final
        finally:
            primary=__import__('sys').exc_info()[1]
            self._cohort_deadline=None
            try:self._cohort_cleanup(stream,left,right,child)
            except Exception:
                if primary is None:raise
                # Preserve the original bounded diagnostic; never expose raw
                # cleanup exception strings or mask an uncertain publication.
                primary.climax_cleanup={'code':'cohort_cleanup_failed'}

    def capture_runtime(self, release, manifest, locator, features, stopped):
        """Measure under the same existing control-owner launcher/writer locks.

        The child holds no root privilege and offers no action dispatch. It
        holds the existing locks while root performs the fixed read-only ABI
        measurement. The activation child subsequently reacquires these locks
        and validates this exact receipt before its native snapshot/publication.
        """
        import host
        from runtime_host import capture,capture_wait_seconds
        measurement_seconds=capture_wait_seconds(features)
        role=locator['accounts']['host'];left,right=socket.socketpair(socket.AF_UNIX,socket.SOCK_STREAM)
        child=None;stream=None;diagnostics=ExitStack()
        program=("import sys,socket;from pathlib import Path;sys.path.insert(0,sys.argv[1]);import host;"
            "root=Path(sys.argv[2]);channel=socket.socket(fileno=int(sys.argv[3]));stream=channel.makefile('rwb',buffering=0);"
            "api=host.activation_api()\n"
            "with host.launcher_lease(root),api.lease(root) as unchanged:\n"
            " host.require_stopped_owners(root,Path(sys.argv[1]));unchanged()\n"
            " host.frame_write(stream,{'phase':'locked'})\n"
            f" host.require(host.frame_read(stream,seconds={measurement_seconds})=={{'phase':'measured'}},'runtime_capture_handoff')\n"
            " unchanged();host.require_stopped_owners(root,Path(sys.argv[1]))\n"
            " host.frame_write(stream,{'phase':'verified'})\n")
        with diagnostics:
            try:
                stopped()
                child=subprocess.Popen([str(release/manifest['runtime_python']['path']),'-I','-B','-c',program,
                    str(release),locator['layout']['host_root'],str(right.fileno())],
                    user=role['uid'],group=locator['native_group']['gid'],extra_groups=[],pass_fds=(right.fileno(),),
                    stdin=subprocess.DEVNULL,stdout=subprocess.DEVNULL,stderr=subprocess.PIPE,
                    env={'PATH':'/usr/bin:/bin','LANG':'C','LC_ALL':'C','PYTHONDONTWRITEBYTECODE':'1'})
                phase=diagnostics.enter_context(host.child_diagnostics(child,'runtime-capture','runtime-capture'))
                phase.value='read'
                right.close();left.settimeout(180);stream=left.makefile('rwb',buffering=0)
                need(host.frame_read(stream,seconds=30)=={'phase':'locked'},'runtime_capture_handoff')
                phase.value='check';stopped();receipt=capture(release,manifest,features=features);stopped()
                phase.value='send';host.frame_write(stream,{'phase':'measured'});phase.value='read'
                need(host.frame_read(stream,seconds=30)=={'phase':'verified'} and child.wait(timeout=10)==0,'runtime_capture_handoff')
                stopped();return receipt
            finally:
                if stream is not None:stream.close()
                left.close();right.close()
                if child is not None and child.poll() is None:
                    child.terminate()
                    try:child.wait(timeout=5)
                    except subprocess.TimeoutExpired:child.kill();child.wait(timeout=5)

    def loaded_host(self, locator, expected_argv, unit_raw):
        import host
        observed=host._unit_tree_state('climax-host.service')
        pid=host.loaded_host_pid(observed,expected_argv,unit_raw,locator['accounts']['host']['uid'],locator['native_group']['gid'])
        host.require_host_launcher_group(observed)
        return pid

    def safe_update_reply(self, stream, seconds):
        """Read one fixed-protocol frame; reject its length before allocating it."""
        import select,struct
        pending=bytearray();wanted=4;deadline=time.monotonic()+seconds
        while len(pending)<wanted:
            remaining=deadline-time.monotonic()
            need(remaining>0 and select.select([stream],[],[],remaining)[0],'cohort_safe_update_timeout')
            data=os.read(stream.fileno(),wanted-len(pending));need(data,'cohort_safe_update_eof');pending.extend(data)
            if len(pending)==4 and wanted==4:
                length=struct.unpack('!I',pending)[0];need(0<length<=4096,'cohort_safe_update_frame');wanted=length+4
        return json.loads(pending[4:])

    @contextmanager
    def cohort_stop_guard(self, locator, units, *, current, transaction, cohort_sha256, expected_unit, previous=None, record_stop=lambda value:None):
        """Fence live native admission and prove idle before any systemctl stop.

        Root journals the irreversible stop dispatch first. A lost reply after
        that boundary is outcome-unknown: never release, kill or auto-restart.
        Existing offline inspection still proves durable quiescence afterward.
        """
        import host,select,struct
        host_offline=self.inactive('climax-host.service')
        if host_offline:
            # A host group has no execution owner. Other fixed services may be
            # stopped normally; the native handoff still rejects external writers.
            yield lambda:None;return
        release=self.path(RELEASES/current['release']);manifest=verify_installed_code(release,current['release'])
        root=self.path(locator['layout']['host_root']);role=locator['accounts']['host']
        argv=host.verified_host_unit_arguments(release,manifest,locator['layout']['host_root'],locator['hostname'],
            current['release'],expected_unit,role['uid'],locator['native_group']['gid'])
        unit=self.path(UNIT_DIR/'climax-host.service');endpoint=root/'run/update.sock';opened=[];connection=None;stream=None
        token=digest(canonical(dict(transaction=transaction,cohort_sha256=cohort_sha256,release_sha256=current['release'],activation_digest=current['activation_digest'])))
        dispatched=previous is not None and previous.get('phase') in ['stop_dispatched','stopped']
        need(previous is None or (previous.get('token')==token and set(previous)=={'phase','token','launcher'}),'cohort_stop_changed')
        fence_requested=False
        def stamp(m):return (m.st_dev,m.st_ino,m.st_uid,m.st_gid,m.st_mode,m.st_nlink,m.st_size,m.st_mtime_ns,m.st_ctime_ns)
        def pin(path,raw,mode):
            fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK|os.O_CLOEXEC);opened.append(fd);meta=os.fstat(fd)
            self.assert_owner(meta,0,0)
            need(stat.S_ISREG(meta.st_mode) and meta.st_nlink==1 and stat.S_IMODE(meta.st_mode)==mode
                and os.pread(fd,len(raw)+1,0)==raw and stamp(path.lstat())==stamp(meta),'cohort_host_image_changed')
            return path,fd,stamp(meta),raw
        try:
            with self.directory(unit.parent),self.directory(root/'run'):
                unit_pin=pin(unit,expected_unit,0o644)
                pid=self.loaded_host(locator,argv,expected_unit)
                assets={r['path']:r for r in manifest['files']};images=[]
                for name in [manifest['runtime_python']['path'],'host.py']:
                    row=assets[name];raw=file_bytes(release/name,self,mode=row['mode'],limit=row['bytes'])
                    need(digest(raw)==row['sha256'],'cohort_host_image_changed');images.append(pin(release/name,raw,row['mode']))
                launcher=host.peer(pid)
                need(launcher['uid']==role['uid'] and launcher['gid']==locator['native_group']['gid'],'cohort_host_peer_changed')
                if previous is not None:need(previous['launcher']==launcher,'cohort_stop_launcher_changed')
                pidfd=os.pidfd_open(pid,0);opened.append(pidfd)
                metadata=json.loads(file_bytes(root/'run/cohort.json',self,uid=role['uid'],mode=0o600,limit=262144))
                safe=metadata.get('safe_update')
                need(isinstance(safe,dict) and set(safe)=={'schema','launcher','owners'} and safe['schema']=='climax.safe-update/1'
                     and safe['launcher']==launcher and [r.get('domain') for r in safe['owners']]==['broker','supervisor']
                     and all(set(r)=={'domain','peer'} and set(r['peer'])=={'pid','uid','gid','start_ticks'} for r in safe['owners']),'cohort_safe_update_unavailable')
                endpoint_meta=endpoint.lstat();self.assert_owner(endpoint_meta,role['uid'],locator['native_group']['gid'])
                need(stat.S_ISSOCK(endpoint_meta.st_mode) and stat.S_IMODE(endpoint_meta.st_mode)==0o600
                     and {'name':'update.sock','inode':[endpoint_meta.st_dev,endpoint_meta.st_ino]} in metadata['sockets'],'cohort_update_socket_changed')
                endpoint_stamp=stamp(endpoint_meta)
                connection=socket.socket(socket.AF_UNIX,socket.SOCK_STREAM);connection.settimeout(10);connection.connect(str(endpoint))
                need(struct.unpack('3i',connection.getsockopt(socket.SOL_SOCKET,socket.SO_PEERCRED,12))==(pid,role['uid'],locator['native_group']['gid']),'cohort_host_peer_changed')
                stream=connection.makefile('rwb',buffering=0);deadline=time.monotonic()+60
                def check():
                    need(time.monotonic()<deadline and not select.select([pidfd],[],[],0)[0] and host.peer(pid)==launcher
                         and self.loaded_host(locator,argv,expected_unit)==pid and stamp(endpoint.lstat())==endpoint_stamp,'cohort_host_peer_changed')
                    actual=Path('/proc')/str(pid)
                    uids,gids=host._process_credentials(actual)
                    need(uids[1]==role['uid'] and gids[1]==locator['native_group']['gid'],'cohort_host_peer_changed')
                    need((actual/'cmdline').read_bytes()==b'\0'.join(os.fsencode(v) for v in argv)+b'\0','cohort_host_exec_changed')
                    executable=(actual/'exe').stat();need((executable.st_dev,executable.st_ino)==images[0][2][:2],'cohort_host_image_changed')
                    for path,fd,original,raw in [unit_pin,*images]:
                        need(stamp(path.lstat())==stamp(os.fstat(fd))==original and os.pread(fd,len(raw)+1,0)==raw,'cohort_host_image_changed')
                    need(struct.unpack('3i',connection.getsockopt(socket.SOL_SOCKET,socket.SO_PEERCRED,12))==(pid,role['uid'],locator['native_group']['gid']),'cohort_host_peer_changed')
                def request(action):
                    nonlocal fence_requested
                    check()
                    if action=='fence':fence_requested=True
                    message=dict(schema='climax.safe-update/1',action=action,token=token,release_sha256=current['release'],activation_digest=current['activation_digest'])
                    host.frame_write(stream,message);answer=self.safe_update_reply(stream,seconds=min(10,max(.01,deadline-time.monotonic())))
                    need(isinstance(answer,dict) and set(answer)==set(message)|{'status','launcher','peers'}
                        and all(answer[k]==v for k,v in message.items()) and answer['launcher']==launcher
                        and answer['status'] in ['fenced','busy','released','stopping','stopped','conflict','unavailable']
                        and isinstance(answer['peers'],list) and len(answer['peers'])==2,'cohort_safe_update_reply')
                    for row,owner in zip(answer['peers'],safe['owners']):
                        need(set(row)=={'domain','peer','fenced','quiescent','stop_acknowledged','exited'}
                            and row['domain']==owner['domain'] and row['peer']==owner['peer']
                            and all(type(row[k]) is bool for k in ['fenced','quiescent','stop_acknowledged','exited']),'cohort_safe_update_reply')
                    check();return answer
                response=request('status' if dispatched else 'fence')
                # A prior checkpoint can fail after native stop dispatch. The
                # same-token command retries only the unacknowledged owner;
                # the host never writes stop again to an acknowledged child.
                if dispatched and response['status']=='stopping':response=request('stop')
                if response['status']=='released':response=request('fence')
                if response['status']=='busy' and not dispatched:
                    # A busy status alone cannot prove the same peers thawed.
                    # Reconfirm the exact generation before reporting a safe retry.
                    fence_requested=False
                    try:
                        released=request('release')
                        need(released['status']=='released' and
                             all(not any(row[k] for k in ('fenced','stop_acknowledged','exited'))
                                 for row in released['peers']),'cohort_thaw_unknown')
                    except (ValueError,OSError) as error:raise ValueError('cohort_thaw_unknown') from error
                    raise ValueError('cohort_native_busy')
                if response['status']=='fenced':
                    need(all(row['fenced'] and row['quiescent'] and not row['exited'] and not row['stop_acknowledged'] for row in response['peers']),'cohort_safe_update_reply')
                    record_stop(dict(phase='stop_dispatched',token=token,launcher=launcher));dispatched=True
                    response=request('stop')
                for _ in range(64):
                    if response['status']!='stopping':break
                    time.sleep(.1);response=request('status')
                need(response['status']=='stopped' and all(all(row[k] for k in ['fenced','quiescent','stop_acknowledged','exited']) for row in response['peers']),
                     'cohort_stop_outcome_unknown' if dispatched else 'cohort_native_busy')
                record_stop(dict(phase='stopped',token=token,launcher=launcher))
                yield check
        finally:
            if stream is not None and fence_requested and not dispatched:
                # A controller lost before commit releases admission only. After
                # stop dispatch even a write failure is treated as unknown.
                try:
                    host.frame_write(stream,dict(schema='climax.safe-update/1',action='release',token=token,
                        release_sha256=current['release'],activation_digest=current['activation_digest']))
                except (OSError,ValueError):pass
            if stream is not None:stream.close()
            if connection is not None:connection.close()
            for fd in reversed(opened):os.close(fd)

    def missing_unit(self, name):
        need(name in (*OWNED_UNITS,*MATERIAL_UNITS),'installer_service_action')
        result=subprocess.run(['/usr/bin/systemctl','show',name,'--property=LoadState'],
            capture_output=True,text=True,timeout=self._cohort_timeout(10),env={'PATH':'/usr/bin:/bin','LANG':'C','LC_ALL':'C'})
        return result.returncode in [0,1] and result.stdout=='LoadState=not-found\n' and self.inactive(name,allow_missing=True)

    def unpublished_material_mount(self, state, *, restoring=False):
        """Recognize only systemd's view of our already verified RO mount.

        Mounting the installer-owned image creates a kernel-derived .mount
        unit before we publish its persistent file. This is not permission to
        adopt a configured/transient unit or any mount identified by its name.
        """
        import material_volume as volume
        name=MATERIAL_UNITS[1];path=self.path(UNIT_DIR/name)
        if path.exists() or path.is_symlink():return False
        resource=volume._record(state)
        pending_restore=restoring and resource['phase']=='retained' and resource['pending']=='reactivate'
        if pending_restore:
            saved=state.get('guided_reactivation',{});plan=saved.get('plan',{})
            material=plan.get('material',{})
            keys={'schema','image','image_identity','filesystem_uuid','capacity_bytes','mountpoint',
                  'mountpoint_identity','store','control','checkpoint','control_uid','control_gid'}
            need(state.get('phase')=='reactivating_retained' and saved.get('phase')=='material'
                and saved.get('approval')==digest(canonical(plan)) and set(material)==keys
                and all(resource[key]==material[key] for key in keys),'reactivation_material_intent_changed')
            # The explicit restore may have mounted successfully before its
            # completion checkpoint. Observe exact backing/loop/UUID/custody
            # without changing the old observation or authorizing admission.
            adapter=volume.LinuxSystem()
            observe=lambda:adapter.observe(resource,readonly=True)
        else:observe=lambda:volume.verify(state,readonly=True)
        before=observe()
        expected={'Id':name,'LoadState':'loaded','ActiveState':'active','SubState':'mounted',
            'SourcePath':'/proc/self/mountinfo','FragmentPath':'','DropInPaths':'','Transient':'no',
            'Where':volume.MOUNT,'Type':'ext4','ControlPID':'0'}
        result=subprocess.run(['/usr/bin/systemctl','show',name,'--all','--property='+','.join(expected)],
            capture_output=True,text=True,timeout=self._cohort_timeout(10),env={'PATH':'/usr/bin:/bin','LANG':'C','LC_ALL':'C'})
        if result.returncode!=0 or len(result.stdout)>16384:return False
        fields={}
        for line in result.stdout.splitlines():
            key,separator,value=line.partition('=')
            if not separator or key in fields:return False
            fields[key]=value
        return fields==expected and observe()==before and not path.exists() and not path.is_symlink()

    def inactive(self, name, *, allow_missing=False):
        need(name in (*OWNED_UNITS,*MATERIAL_UNITS),'installer_service_action')
        # Mount units have ControlPID but no service MainPID property.
        properties='LoadState,ActiveState,SubState,MainPID,ControlPID,ControlGroup,InvocationID,Delegate'
        if name==MATERIAL_UNITS[1]:properties=properties.replace('MainPID,','').replace(',Delegate','')
        result=subprocess.run(['/usr/bin/systemctl','show',name,'--property='+properties],
            capture_output=True,text=True,timeout=self._cohort_timeout(10),env={'PATH':'/usr/bin:/bin','LANG':'C','LC_ALL':'C'})
        def unchanged():
            again=subprocess.run(['/usr/bin/systemctl','show',name,'--property='+properties],
                capture_output=True,text=True,timeout=self._cohort_timeout(10),env={'PATH':'/usr/bin:/bin','LANG':'C','LC_ALL':'C'})
            return len(again.stdout)<=16384 and again.returncode==result.returncode and again.stdout==result.stdout
        if len(result.stdout)>16384:return False
        fields={}
        for line in result.stdout.splitlines():
            key,separator,value=line.partition('=')
            if not separator or key in fields:return False
            fields[key]=value
        if set(fields)!=set(properties.split(',')):return False
        if fields['ControlPID']!='0' or 'MainPID' in fields and fields['MainPID']!='0':return False
        if fields['InvocationID'] and not re.fullmatch('[0-9a-f]{32}',fields['InvocationID']):return False
        if fields['LoadState']=='not-found':
            return allow_missing and result.returncode in [0,1] and fields['ActiveState']=='inactive' and fields['SubState']=='dead' and not fields['ControlGroup'] and unchanged()
        if not (result.returncode==0 and fields['LoadState']=='loaded' and (fields['ActiveState'],fields['SubState']) in [('inactive','dead'),('failed','failed')]):return False
        if 'Delegate' in fields and fields['Delegate']!='no':
            import host
            try:
                if name!='climax-host.service' or not host._root_task_delegation(host._unit_tree_state(name)):return False
            except (OSError,ValueError):return False
        group=fields['ControlGroup']
        if not group:return unchanged()  # systemd has released the fully stopped group.
        if not re.fullmatch(r'/[A-Za-z0-9_.:/@\x2d]+',group) or '..' in Path(group).parts:return False
        root=Path('/sys/fs/cgroup')/group.lstrip('/')
        try:
            if not root.exists():return unchanged()
            if root.is_symlink() or not root.is_dir():return False
            identities={};pending=[root];entries=0
            def empty(path):
                import host
                try:return not host._group_member_text(path).strip()
                except (OSError,ValueError):return False
            while pending:
                current=pending.pop()
                if len(identities)>=1024 or current.is_symlink() or not current.is_dir():return False
                meta=current.lstat()
                if meta.st_uid!=0 or meta.st_mode&0o022:return False
                identities[current]=(meta.st_dev,meta.st_ino)
                if not empty(current):return False
                with os.scandir(current) as children:
                    for child in children:
                        entries+=1
                        if entries>131072 or child.is_symlink():return False
                        if child.is_dir(follow_symlinks=False):
                            pending.append(current/child.name)
                            if len(pending)+len(identities)>1024:return False
            for current,identity in identities.items():
                meta=current.lstat()
                if (meta.st_dev,meta.st_ino)!=identity or meta.st_uid!=0 or meta.st_mode&0o022 or not empty(current):return False
            return unchanged()
        except OSError:return False


OWNED_UNITS = ('climax-authority.service','climax-host.service','climax-connections.service')
MATERIAL_UNITS = ('climax-material-source.service','var-lib-climax-materials.mount','climax-material-verified.service')


@contextmanager
def prerequisite_executable_fd(path):
    """Pin a fixed root-custodied OS executable and every traversed alias.

    Component lookup uses held directory FDs. A link is pinned without being
    followed, checked for root ownership, then read through that same FD.
    All named bindings and held metadata are checked again after the caller's
    read-only probe or fixed invocation. No PATH search or executable override.
    """
    path=absolute(path);code='setup_prerequisite_custody: '+str(path)
    held=[];bindings=[];current=Path('/');pending=list(path.parts[1:]);links=0
    identity=lambda m:(m.st_dev,m.st_ino,m.st_mode,m.st_uid,m.st_gid,m.st_nlink,
                        m.st_size,m.st_mtime_ns,m.st_ctime_ns)
    def pin(name,parent=None):
        fd=os.open(name,os.O_PATH|os.O_NOFOLLOW|os.O_CLOEXEC,dir_fd=parent)
        held.append(fd);info=os.fstat(fd)
        bindings.append((parent,name,fd,identity(info)))
        return fd,info
    try:
        root,info=pin('/');directories={current:root};parent=root
        while pending:
            info=os.fstat(parent)
            need(stat.S_ISDIR(info.st_mode) and info.st_uid==0 and not info.st_mode&0o022,code)
            part=pending.pop(0)
            if part in ('','.'):continue
            if part=='..':current=current.parent;parent=directories[current];continue
            candidate=current/part;fd,info=pin(part,parent)
            need(info.st_uid==0,code)
            if stat.S_ISLNK(info.st_mode):
                links+=1;need(links<=40,code)
                target=os.readlink('',dir_fd=fd)
                if target.startswith('/'):current=Path('/');parent=root
                pending=target.split('/')+pending
                continue
            need(not info.st_mode&0o022,code)
            if pending:
                need(stat.S_ISDIR(info.st_mode),code)
                current=candidate;parent=fd;directories[current]=fd
            else:
                need(stat.S_ISREG(info.st_mode) and info.st_mode&0o111,code)
                executable=os.open(f'/proc/self/fd/{fd}',os.O_RDONLY|os.O_CLOEXEC|os.O_NONBLOCK)
                held.append(executable);before=identity(info)
                need(identity(os.fstat(executable))==before,code)
                yield candidate,executable
                need(identity(os.fstat(executable))==before,code)
                for owner,name,pinned,expected in bindings:
                    need(identity(os.fstat(pinned))==expected
                         and identity(os.stat(name,dir_fd=owner,follow_symlinks=False))==expected,code)
                return
        need(False,code)
    except FileNotFoundError:
        raise _setup_prerequisite_error('setup_prerequisite_missing: '+str(path),'setup_prerequisite_missing') from None
    except ValueError as error:
        if str(error)==code:
            error._climax_setup_preflight=_SetupPreflightDiagnostic('guest_prerequisites','setup_prerequisite_custody')
        raise
    finally:
        for fd in reversed(held):os.close(fd)


def prerequisite_executable(path):
    """Read-only custody check shared with the fixed filesystem-tool consumer."""
    with prerequisite_executable_fd(path) as (resolved,_):return resolved


def protected_ancestor(path):
    for parent in [path,*path.parents]:
        try:
            info = parent.lstat()
        except FileNotFoundError:
            continue
        need(stat.S_ISDIR(info.st_mode) and not info.st_mode & 0o022, 'installer_ancestor')


def sync(path):
    fd=os.open(path,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
    try:os.fsync(fd)
    finally:os.close(fd)


def file_bytes(path, system, *, uid=0, mode=None, limit=16*1024*1024):
    """Read one regular held descriptor; reject FIFO, aliases and changing bytes."""
    with system.directory(path.parent) as parent:
        fd=os.open(path.name,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK|os.O_CLOEXEC,dir_fd=parent)
        try:
            before=os.fstat(fd);system.assert_uid(before,uid)
            need(stat.S_ISREG(before.st_mode) and before.st_nlink==1
                 and (mode is None or stat.S_IMODE(before.st_mode)==mode) and before.st_size<=limit,
                 'installer_file_custody')
            with os.fdopen(fd,'rb',closefd=False) as file:raw=file.read(limit+1)
            after=os.fstat(fd)
            need(len(raw)==before.st_size and all(getattr(before,k)==getattr(after,k) for k in
                 ['st_dev','st_ino','st_size','st_mtime_ns','st_ctime_ns']), 'installer_file_changed')
            return raw
        finally:os.close(fd)


def sync_verified_file(path, raw, mode, system, uid=0, gid=0):
    """Repeat content and name barriers on the exact held, verified inode.

    Matching visible bytes are not evidence that an earlier fsync completed.
    Every publication/recovery reuse goes through this same primitive before
    rename or a completion checkpoint. It never repairs an existing final file.
    """
    return _verify_held_file(path,raw,mode,system,uid,gid,sync=True)


def _verify_held_file(path,raw,mode,system,uid=0,gid=0,*,sync):
    with _held_file(path, len(raw), mode, system, uid, gid, sync=sync) as (file, info):
        need(file.read(len(raw)+1)==raw,'installation_file_changed')
    return {'device':info.st_dev,'inode':info.st_ino,'sha256':digest(raw),'bytes':len(raw)}


@contextmanager
def _held_file(path, size, mode, system, uid, gid, *, sync):
    """Check content and, on success, flush the very same inode and parent."""
    with system.directory(path.parent) as parent:
        fd=os.open(path.name,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK|os.O_CLOEXEC,dir_fd=parent)
        try:
            before=os.fstat(fd);system.assert_owner(before,uid,gid)
            need(stat.S_ISREG(before.st_mode) and before.st_nlink==1
                 and before.st_size==size and stat.S_IMODE(before.st_mode)==mode,'installer_file_custody')
            with os.fdopen(fd, 'rb', closefd=False) as file:
                yield file, before
            if sync:os.fsync(fd)
            after=os.fstat(fd);named=os.stat(path.name,dir_fd=parent,follow_symlinks=False)
            need(all(getattr(before,key)==getattr(after,key) for key in
                 ['st_dev','st_ino','st_size','st_mtime_ns','st_ctime_ns'])
                 and (named.st_dev,named.st_ino,named.st_nlink)==(after.st_dev,after.st_ino,1),'installer_file_changed')
            if sync:os.fsync(parent)
        finally:os.close(fd)


def new_file(path, raw, mode, system, uid=0, gid=0):
    with system.directory(path.parent) as parent:
        fd=os.open(path.name,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW|os.O_CLOEXEC,0o600,dir_fd=parent)
        try:
            with os.fdopen(fd,'wb',closefd=False) as file:file.write(raw);file.flush()
            system.owner_fd(fd,uid,gid);os.fchmod(fd,mode);os.fsync(fd)
            info=os.fstat(fd)
            need(stat.S_ISREG(info.st_mode) and info.st_nlink==1,'installer_file_custody')
            os.fsync(parent)
        finally:os.close(fd)


def rename_new(source, name, destination, target):
    """One Linux no-replace rename; all file and directory barriers stay explicit."""
    rename=ctypes.CDLL(None,use_errno=True).renameat2
    rename.argtypes=[ctypes.c_int,ctypes.c_char_p,ctypes.c_int,ctypes.c_char_p,ctypes.c_uint];rename.restype=ctypes.c_int
    result=rename(source,os.fsencode(name),destination,os.fsencode(target),1)
    if result!=0:
        code=ctypes.get_errno()
        if code==errno.EEXIST:raise ValueError('installation_destination_appeared')
        raise OSError(code,os.strerror(code))


def atomic_new_file(path, raw, mode, system, uid=0, gid=0, *, token):
    """Publish one new file from a root-private, same-filesystem staging area.

    Partial generated bytes can be repaired only inside this transaction's
    root-owned staging directory. Existing destination files are never repaired,
    replaced, or adopted unless their complete intended identity already matches.
    """
    need(re.fullmatch(r'[a-zA-Z0-9_-]{1,96}',token),'installer_publication_token')
    complete_destination=False
    with system.directory(path.parent) as parent:
        device=os.fstat(parent).st_dev
        if path.exists() or path.is_symlink():
            info=os.stat(path.name,dir_fd=parent,follow_symlinks=False);system.assert_owner(info,uid,gid)
            need(stat.S_ISREG(info.st_mode) and info.st_nlink==1 and stat.S_IMODE(info.st_mode)==mode
                 and file_bytes(path,system,uid=uid,mode=mode,limit=len(raw)+1)==raw,'installation_file_changed')
            # A prior rename may have completed while this exact directory's
            # fsync failed. Repeating the destination barrier is mandatory
            # before any durable completion acknowledgement.
            sync_verified_file(path,raw,mode,system,uid,gid);complete_destination=True
    ancestor=path.parent
    while True:
        with system.directory(ancestor) as fd:
            info=os.fstat(fd)
            if info.st_uid==system.root_uid:
                need(info.st_dev==device,'installer_publication_filesystem');break
        need(ancestor!=ancestor.parent,'installer_publication_custody');ancestor=ancestor.parent
    stage=ancestor/('.climax-publish-'+token)
    def cleanup_empty():
        if not stage.exists() and not stage.is_symlink():
            with system.directory(ancestor) as parent:os.fsync(parent)
            return
        with system.directory(stage) as held:
            info=os.fstat(held);system.assert_owner(info,0,0)
            need(stat.S_IMODE(info.st_mode)==0o700,'installer_publication_custody')
            os.fsync(held) # repeat a possibly interrupted source-directory barrier
            with system.directory(ancestor) as parent:
                try:os.rmdir(stage.name,dir_fd=parent);os.fsync(parent)
                except OSError as exc:
                    if exc.errno not in [errno.ENOTEMPTY,errno.EEXIST]:raise
    if complete_destination:cleanup_empty();return
    with system.directory(ancestor) as parent:
        try:os.mkdir(stage.name,0o700,dir_fd=parent)
        except FileExistsError:pass
        os.fsync(parent)
    with system.directory(stage) as fd:
        info=os.fstat(fd);system.assert_owner(info,0,0)
        need(stat.S_IMODE(info.st_mode)==0o700,'installer_publication_custody')
    temporary=stage/(digest(str(path).encode())+'-'+digest(raw)+'.pending')
    if temporary.exists() or temporary.is_symlink():
        with system.directory(stage) as fd:
            info=os.stat(temporary.name,dir_fd=fd,follow_symlinks=False)
            need(stat.S_ISREG(info.st_mode) and info.st_nlink==1,'installer_publication_custody')
            # The root-private transaction directory was never reachable by the
            # target UID, including after a completed chown of this temporary.
            complete=stat.S_IMODE(info.st_mode)==mode
            if complete:
                try:complete=file_bytes(temporary,system,uid=uid,mode=mode,limit=len(raw)+1)==raw
                except ValueError:complete=False
            if not complete:os.unlink(temporary.name,dir_fd=fd);os.fsync(fd)
    if not temporary.exists():new_file(temporary,raw,mode,system,uid,gid)
    sync_verified_file(temporary,raw,mode,system,uid,gid)
    with system.directory(stage) as source,system.directory(path.parent) as destination:
        rename_new(source,temporary.name,destination,path.name)
        os.fsync(destination);os.fsync(source)
    cleanup_empty() # only this verified empty transaction directory; never recursive


def checkpoint(path, value, system):
    from installer_state_adapter import SelectedState,checkpoint_selected
    if type(value) is SelectedState:
        need(path==system.path(CONFIG/'install-transaction.json'),'installer_storage_root_only')
        need(file_bytes(path,system,uid=system.journal_uid,mode=0o600)==value.selector_raw,
             'installer_storage_selection_changed')
        need(root_storage_writer(path,system,value.selector_raw) is value.store,'installer_storage_scope_changed')
        import installer_checkpoint
        intent=installer_checkpoint.prepare(path,value,system)
        try:
            checkpoint_selected(value)
        except BaseException:
            # A confirmed rollback can retire only this checkpoint's scratch
            # reserve. Uncertain storage/journal state retains the exact intent.
            try:installer_checkpoint.finish(path,value,system,intent)
            except (ValueError,OSError):pass
            raise
        installer_checkpoint.finish(path,value,system,intent)
        return
    need(not root_storage_selected(path,system),'installer_storage_state_required')
    pending=path.with_name(path.name+'.pending')
    need(not pending.exists() and not pending.is_symlink(),'installer_checkpoint_pending')
    value['journal_revision']=value.get('journal_revision',0)+1
    if path.exists() or path.is_symlink():new_file(pending,canonical(value),0o600,system)
    else:
        # The first journal has no authoritative predecessor to recover from.
        # Never leave a named, truncated first intent. Anonymous bytes become
        # reachable only after their complete content/ownership barrier.
        with system.directory(path.parent) as parent:
            fd=os.open('.',os.O_TMPFILE|os.O_RDWR|os.O_CLOEXEC,0o600,dir_fd=parent)
            try:
                raw=canonical(value)
                with os.fdopen(fd,'wb',closefd=False) as file:file.write(raw);file.flush()
                system.owner_fd(fd,0,0);os.fchmod(fd,0o600);os.fsync(fd)
                system.publish_anonymous_checkpoint(fd,parent,pending.name)
                info=os.fstat(fd);named=os.stat(pending.name,dir_fd=parent,follow_symlinks=False)
                need((info.st_dev,info.st_ino,info.st_nlink)==(named.st_dev,named.st_ino,1),'installer_checkpoint_changed')
                os.fsync(fd);os.fsync(parent)
            finally:os.close(fd)
    with system.directory(path.parent) as parent:
        os.replace(pending.name,path.name,src_dir_fd=parent,dst_dir_fd=parent);os.fsync(parent)


def recover_checkpoint(path, system, *, admit_replayed_state=None):
    """Finish a fully written checkpoint, repeating every interrupted barrier."""
    if path==system.path(CONFIG/'install-transaction.json') and (path.exists() or path.is_symlink()):
        raw=file_bytes(path,system,uid=system.journal_uid,mode=0o600)
        if root_storage_selected(path,system,raw):
            pending=path.with_name(path.name+'.pending')
            if pending.exists() or pending.is_symlink():
                import installer_checkpoint
                close_root_storage(system)
                installer_checkpoint.recover(path,system,raw,admit_replayed_state=admit_replayed_state)
            from installer_state_adapter import selected_state
            return selected_state(root_storage_writer(path,system,raw),raw,writable=True)
    pending=path.with_name(path.name+'.pending')
    def current():
        raw=file_bytes(path,system,uid=system.journal_uid,mode=0o600)
        value=json.loads(raw);need(canonical(value)==raw,'canonical_configuration_required')
        sync_verified_file(path,raw,0o600,system)
        return value
    if not pending.exists() and not pending.is_symlink():return current()
    raw=file_bytes(pending,system,uid=system.journal_uid,mode=0o600)
    try:
        value=json.loads(raw)
        need(isinstance(value,dict) and canonical(value)==raw and type(value.get('journal_revision')) is int,
             'installer_checkpoint_invalid')
        old=current() if path.exists() else None
        if old is not None:
            need(value['schema']==old['schema'] and value['journal_revision']==old['journal_revision']+1,
                 'installer_checkpoint_invalid')
            for key in ['transaction','release_sha256','plan_sha256']:
                if key in old:need(value.get(key)==old[key],'installer_checkpoint_invalid')
    except (ValueError,KeyError,TypeError):
        need(path.exists(),'installer_first_checkpoint_incomplete')
        with system.directory(path.parent) as parent:
            os.rename(pending.name,pending.name+'.incomplete.'+str(uuid.uuid4()),src_dir_fd=parent,dst_dir_fd=parent);os.fsync(parent)
        return current()
    sync_verified_file(pending,raw,0o600,system)
    with system.directory(path.parent) as parent:
        os.replace(pending.name,path.name,src_dir_fd=parent,dst_dir_fd=parent);os.fsync(parent)
    return value


@contextmanager
def checkpoint_observation(path, system):
    """Read only a settled journal; pending publication requires explicit resume.

    Unlike recover_checkpoint this never flushes, repairs, renames or publishes.
    Its held current name and pending absence remain checked through use.
    """
    from release_closure import _ReadonlyCustody
    with _ReadonlyCustody(system.anchor) as custody:
        owners={system.root_uid};pending=path.with_name(path.name+'.pending')
        need(custody.absent(pending,owners),'installer_checkpoint_pending')
        raw=custody.read(path,uid=system.journal_uid,mode=0o600,limit=16*1024*1024,owners=owners)
        if root_storage_selected(path,system,raw):
            from installer_storage import Store
            from installer_storage_migration import DATABASE
            from installer_state_adapter import selected_state
            with Store.open_readonly(path.with_name(DATABASE),owner_uid=system.journal_uid) as store:
                yield selected_state(store,raw)
            return
        try:value=json.loads(raw)
        except (ValueError,UnicodeError):raise ValueError('installer_checkpoint_invalid') from None
        need(isinstance(value,dict) and canonical(value)==raw,'canonical_configuration_required')
        yield value


def _plan(plan, expected):
    need(digest(canonical(plan)) == expected and plan.get('schema') == 'climax.system-install-plan/1', 'installation_plan_identity')
    need(plan.get('purpose','production') in ['production','qualification'],'installation_purpose')
    need(str(uuid.UUID(plan['transaction'])) == plan['transaction'], 'installation_transaction')
    need(DIGEST.fullmatch(plan['release_sha256']) and plan['release'] == str(RELEASES/plan['release_sha256']), 'installation_release_path')
    expected_layout={'configuration':str(CONFIG),'release_store':str(RELEASES),'host_root':'/var/lib/climax/host',
        'authority_parent':'/var/lib/climax/authority-owner','authority_root':'/var/lib/climax/authority-owner/native',
        'workload_root':'/var/lib/climax/workloads/default','desired_view':'/var/lib/climax/authority-owner/desired-connections.json',
        'launch_policy':'/etc/climax/connection-launch-policy.json'}
    need(plan['layout']==expected_layout and set(plan['accounts'])=={'operator','host','workload'},'installation_layout')
    need(plan['accounts']['host']==plan['accounts']['operator'] and plan['accounts']['workload']['uid']!=plan['accounts']['host']['uid'], 'explicit_control_workload_users')
    need(set(plan['native_group'])=={'name','gid','members'} and plan['native_group']['name']=='climax-api'
         and type(plan['native_group']['gid']) is int and plan['native_group']['gid']>0
         and plan['native_group']['members']==[plan['accounts']['operator']['name']], 'dedicated_native_group_required')
    return plan


def sync_release_inventory(root, manifest, expected, system, *, staging=False):
    """Flush only the exact admitted file/directory inventory, bottom-up."""
    verified=verify_release(root,expected);need(verified==manifest,'release_copy_manifest')
    # The inventory above also rules out extra entries. Bind each durability
    # barrier to the content read from its held descriptor, including on resume.
    for row in manifest['files']:
        with _held_file(root/row['path'], row['bytes'], row['mode'], system, 0, 0, sync=True) as (file, _):
            need(hashlib.file_digest(file, 'sha256').hexdigest() == row['sha256'], 'release_copy_changed')
    sync_verified_file(root/'manifest.json', _canonical(manifest), 0o444, system)
    for directory in package_directories(root):
        with system.directory(directory) as fd:
            info=os.fstat(fd);system.assert_owner(info,0,0)
            if staging and directory == root:
                # Keep the unpublished tree private until its content passes.
                os.fchmod(fd, 0o755)
            else:
                need(info.st_mode & 0o055 == 0o055,'system_code_directory_mode')
            os.fsync(fd)
    with system.directory(root.parent) as parent:os.fsync(parent)


def stage_release(package, release, expected, manifest, system, *, staging=None, resume=False, capacity_device=None):
    """Resume only unpublished admitted bytes; all barriers precede publication."""
    staging=staging or release.with_name('.staging-'+expected)
    need(staging.parent==release.parent,'release_staging_filesystem')
    if release.exists() or release.is_symlink():
        need(resume and not staging.exists(),'release_already_present')
        sync_release_inventory(release,manifest,expected,system);return
    with system.directory(staging.parent) as parent:
        need(capacity_device is None or os.fstat(parent).st_dev==capacity_device,'capacity_filesystem_changed')
        if not staging.exists():os.mkdir(staging.name,0o700,dir_fd=parent)
        else:need(resume and not staging.is_symlink(),'release_staging_exists')
        os.fsync(parent)
    with system.directory(staging) as fd:
        system.assert_owner(os.fstat(fd),0,0)
        need(stat.S_IMODE(os.fstat(fd).st_mode) in [0o700,0o755],'release_staging_mode')
        os.fchmod(fd,0o700);os.fsync(fd)
    rows=manifest['files']+[{'path':'manifest.json','mode':0o444,'sha256':expected,'bytes':(package/'manifest.json').stat().st_size}]
    expected_files={row['path'] for row in rows};expected_dirs={'.'}
    for name in expected_files:expected_dirs.update(str(parent) for parent in Path(name).parents)
    for path in map(Path, package_entries(staging)):
        relative=str(path.relative_to(staging))
        need(not path.is_symlink() and (relative in expected_dirs if path.is_dir() else relative in expected_files),'release_staging_foreign_file')
    # Prepare each admitted directory once per invocation, parent before child.
    # Shared file ancestors need no repeated chmod/barrier; file publication and
    # the final bottom-up inventory sweep still flush every changed directory.
    for relative in sorted(expected_dirs-{'.'},key=lambda name:(len(Path(name).parts),name)):
        directory=staging/relative
        with system.directory(directory.parent) as fd:
            need(capacity_device is None or os.fstat(fd).st_dev==capacity_device,'capacity_filesystem_changed')
            try:os.mkdir(directory.name,0o755,dir_fd=fd)
            except FileExistsError:pass
            os.fsync(fd)
        with system.directory(directory) as fd:
            system.assert_owner(os.fstat(fd),0,0)
            need(capacity_device is None or os.fstat(fd).st_dev==capacity_device,'capacity_filesystem_changed')
            # Only this admitted unpublished tree is normalized, including
            # a retained mkdir after interruption. Caller umask is not policy.
            os.fchmod(fd,0o755);os.fsync(fd)
    for row in rows:
        source=package/row['path'];target=staging/row['path']
        fd=os.open(source,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
        try:
            before=os.fstat(fd)
            need(stat.S_ISREG(before.st_mode) and before.st_nlink==1 and before.st_size==row['bytes'],'release_copy_source')
            with os.fdopen(fd,'rb',closefd=False) as file:raw=file.read(row['bytes']+1)
            after=os.fstat(fd)
            need(len(raw)==row['bytes'] and digest(raw)==row['sha256'] and all(getattr(before,k)==getattr(after,k)
                 for k in ['st_dev','st_ino','st_mtime_ns','st_ctime_ns']), 'release_copy_changed')
        finally:os.close(fd)
        if target.exists() or target.is_symlink():
            with system.directory(target.parent) as parent_fd:
                fd=os.open(target.name,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK,dir_fd=parent_fd)
                try:
                    info=os.fstat(fd);system.assert_owner(info,0,0)
                    need(stat.S_ISREG(info.st_mode) and info.st_nlink==1 and stat.S_IMODE(info.st_mode) in [0o600,row['mode']],'release_staging_foreign_file')
                    complete=info.st_size==len(raw) and file_bytes(target,system,uid=system.journal_uid,limit=len(raw))==raw
                    if complete:os.fchmod(fd,row['mode'])
                finally:os.close(fd)
                if not complete:os.unlink(target.name,dir_fd=parent_fd);os.fsync(parent_fd)
            if complete:
                del raw
                continue
        if capacity_device is not None:
            with system.directory(target.parent) as parent:
                need(os.fstat(parent).st_dev==capacity_device,'capacity_filesystem_changed')
        new_file(target,raw,row['mode'],system)
        del raw
    # The entire tree, including already complete files, is verified and
    # synced below before the single no-replace publication.
    sync_release_inventory(staging,manifest,expected,system,staging=True)
    with system.directory(release.parent) as parent:
        need(not release.exists() and not release.is_symlink(),'release_already_present')
        rename_new(parent,staging.name,parent,release.name);os.fsync(parent)


def resource_directory(state,journal,system,path,uid,gid,mode,*,capacity_phase=None):
    def save(step):
        if capacity_phase is not None:state.capacity_step=capacity_phase+'-'+step
        checkpoint(journal,state,system)
    done=resource_path_index(state)
    path=str(path);actual=system.path(path)
    if path in done:
        row=done[path]
        with system.directory(actual) as fd:
            info=os.fstat(fd);system.assert_owner(info,uid,gid)
            need((info.st_dev,info.st_ino,stat.S_IMODE(info.st_mode))==(row['device'],row['inode'],mode),'installation_resource_changed')
            os.fsync(fd)
        with system.directory(actual.parent) as parent:os.fsync(parent)
        return
    pending=state['pending']
    if pending is None:
        need(not actual.exists() and not actual.is_symlink(),'installation_resource_exists')
        pending={'operation':'mkdir','path':path,'uid':uid,'gid':gid,'mode':mode,'device':None,'inode':None}
        state['pending']=pending;save('pending')
    need(pending['operation']=='mkdir' and pending['path']==path and
         (pending['uid'],pending['gid'],pending['mode'])==(uid,gid,mode),'installation_pending_mismatch')
    with system.directory(actual.parent) as parent:
        if not actual.exists():
            need(pending['inode'] is None,'installation_resource_missing')
            os.mkdir(actual.name,0o700,dir_fd=parent)
        os.fsync(parent)
    with system.directory(actual) as fd:
        info=os.fstat(fd)
        if pending['inode'] is None:
            system.assert_owner(info,0,0)
            need(stat.S_IMODE(info.st_mode)==0o700 and not os.listdir(fd),'installation_unrecorded_resource')
            os.fsync(fd)
            pending.update(device=info.st_dev,inode=info.st_ino);save('inode')
        need((info.st_dev,info.st_ino)==(pending['device'],pending['inode']),'installation_resource_changed')
        system.owner_fd(fd,uid,gid);os.fchmod(fd,mode);os.fsync(fd)
        row={'kind':'directory','path':path,'uid':uid,'gid':gid,'mode':mode,'device':info.st_dev,'inode':info.st_ino}
    state['resources'].append(row);done[path]=row;state['pending']=None;save('complete')

def execution_directories(state,journal,system):
    plan=state['plan'];layout=plan['layout'];roles=plan['accounts']
    root='/var/lib/climax/workloads'
    if resource_at_path(state,root) or not system.path(root).exists() or (state['pending'] or {}).get('path')==root:
        resource_directory(state,journal,system,root,0,0,0o755)
    else:
        with system.directory(system.path(root)) as fd:system.assert_owner(os.fstat(fd),0,0)
    resource_directory(state,journal,system,layout['authority_parent'],roles['operator']['uid'],plan['native_group']['gid'],0o700)
    resource_directory(state,journal,system,layout['host_root'],roles['host']['uid'],roles['host']['gid'],0o700)
    for name in ['config','state','run','workspace','systemd']:
        resource_directory(state,journal,system,str(Path(layout['host_root'])/name),roles['host']['uid'],roles['host']['gid'],0o700)
    resource_directory(state,journal,system,layout['workload_root'],roles['workload']['uid'],roles['workload']['gid'],0o700)


def install(plan, expected_plan_sha256, system=None, *, resume=False):
    """Stage reviewed code and owned directories; activation remains native-gated."""
    system=system or System();_plan(plan,expected_plan_sha256)
    require_no_admin_rebind(system,Path(plan['layout']['host_root']))
    package=system.path(plan['package']);manifest=validate_package(package,plan['release_sha256'],purpose=plan.get('purpose','production'),**({'qualification_sha256':plan['qualification_sha256']} if plan.get('qualification_sha256') else {}))
    system.privileged(manifest,purpose=plan.get('purpose','production'),**evidence_arguments(package,plan['release_sha256'],plan.get('qualification_sha256')))
    require_install_runtime(manifest)
    system.allowed_owners=frozenset(set(system.allowed_owners)|{v['uid'] for v in plan['accounts'].values()})
    need(socket.gethostname()==plan['hostname'],'wrong_host')
    need(system.find_group('climax-api')==plan['native_group'],'installation_group_changed')
    for value in plan['accounts'].values():need(account(value['name'])==value,'installation_account_changed')
    config=system.path(CONFIG);protected_ancestor(config.parent);journal=config/'install-transaction.json'
    from installer_state_adapter import require_storage_contract
    fresh_capable='installer_storage_contract' in manifest
    if fresh_capable:require_storage_contract(manifest)
    initial={'schema':'climax.install-transaction/1','plan':plan,'plan_sha256':expected_plan_sha256,
             'phase':'preparing','resources':[],'pending':None,'services_activated':False}
    def account_provenance():
        receipt=load(config/'accounts.json');account_state=load(config/'account-transaction.json')
        need(receipt['schema']=='climax.installer-accounts/1' and receipt['release_sha256']==plan['release_sha256']
             and receipt.get('purpose','production')==plan.get('purpose','production') and receipt['operator']==plan['accounts']['operator'] and receipt['native_group']==plan['native_group'] and account_state['phase']=='accounts_ready'
             and all(receipt['accounts'][role]==plan['accounts'][role] for role in ['host','workload']), 'installation_accounts_changed')
    def fresh_native_absent():
        host_root=system.path(plan['layout']['host_root'])
        for marker in (host_root/'installation.json',host_root/'state/bootstrap.json',host_root/'lifecycle/activation.json',
                       system.path(plan['layout']['authority_root'])):
            need(not marker.exists() and not marker.is_symlink(),'fresh_existing_native_state')
    def bind_initial_plan():
        account_journal=config/'account-transaction.json'
        account_state=recover_checkpoint(account_journal,system)
        planned={'plan':plan,'plan_sha256':expected_plan_sha256}
        prior=account_state.get('install_plan')
        need(prior is None or prior==planned,'installation_plan_identity')
        if prior is None:
            account_state['install_plan']=planned;checkpoint(account_journal,account_state,system)
    fresh_reconciled=False
    if resume:
        legacy_pending=journal.with_name(journal.name+'.pending')
        if fresh_capable and (legacy_pending.exists() or legacy_pending.is_symlink()):
            from installer_storage_migration import FRESH_PREPARE
            need(not (config/FRESH_PREPARE).exists() and not (config/(FRESH_PREPARE+'.pending')).exists(),'fresh_legacy_pending')
        if fresh_capable and not journal.exists() and not journal.is_symlink() and not legacy_pending.exists() and not legacy_pending.is_symlink():
            from installer_storage_migration import FRESH_PREPARE,fresh_artifacts,initialize_fresh
            need(config.is_dir() and not config.is_symlink(),'installation_resume_intent_required')
            names={path.name for path in config.iterdir()};accounts={'accounts.json','account-transaction.json'}
            need(names==accounts or (config/FRESH_PREPARE).exists() or (config/(FRESH_PREPARE+'.pending')).exists(),'installation_resume_intent_required')
            need(names<=accounts|set(fresh_artifacts(initial,plan['release_sha256'])),'installation_exists')
            need(accounts<=names,'installation_accounts_changed');account_provenance();fresh_native_absent();bind_initial_plan()
            initialize_fresh(journal,initial,plan['release_sha256'],system.installer_lease_check,owner_uid=system.journal_uid,
                             publish_anonymous=system.publish_anonymous_checkpoint)
            fresh_reconciled=True
        state=recover_checkpoint(journal,system)
        from installer_state_adapter import SelectedState
        if fresh_capable and not fresh_reconciled and type(state) is SelectedState and state.engine_revision==1:
            # A process may have exited after selector rename but before its
            # parent-directory barrier. Reconcile that exact genesis publisher
            # before any installer filesystem effect, not merely parse it.
            from installer_storage_migration import FRESH_PREPARE,initialize_fresh
            if (config/FRESH_PREPARE).exists():
                need({'accounts.json','account-transaction.json'}<={path.name for path in config.iterdir()},'installation_accounts_changed')
                account_provenance();fresh_native_absent();bind_initial_plan()
                close_root_storage(system)
                initialize_fresh(journal,initial,plan['release_sha256'],system.installer_lease_check,owner_uid=system.journal_uid,
                             publish_anonymous=system.publish_anonymous_checkpoint)
                state=recover_checkpoint(journal,system)
        need(state['plan']==plan and state['plan_sha256']==expected_plan_sha256,'installation_plan_identity')
        need(state['phase'] in ['preparing','awaiting_native_enrollment'],'installation_resume_phase')
    else:
        if config.exists():
            need(not config.is_symlink() and {p.name for p in config.iterdir()}=={'accounts.json','account-transaction.json'},'installation_exists')
            account_provenance()
        else:
            need(not fresh_capable,'fresh_accounts_required')
            with system.directory(config.parent) as parent:os.mkdir(config.name,0o755,dir_fd=parent);os.fsync(parent)
        if fresh_capable:
            from installer_storage_migration import initialize_fresh
            fresh_native_absent();bind_initial_plan()
            initialize_fresh(journal,initial,plan['release_sha256'],system.installer_lease_check,owner_uid=system.journal_uid,
                             publish_anonymous=system.publish_anonymous_checkpoint)
            state=recover_checkpoint(journal,system)
        else:
            state=initial;checkpoint(journal,state,system)
    done=resource_path_index(state)
    for name in ['/opt/climax','/opt/climax/releases','/var/lib/climax',
                 '/usr','/usr/local','/usr/local/bin']:
        actual=system.path(name)
        if name in done or not actual.exists() or state['pending'] and state['pending'].get('path')==name:
            resource_directory(state,journal,system,name,0,0,0o755)
        else:
            with system.directory(actual) as fd:system.assert_owner(os.fstat(fd),0,0)
    layout=plan['layout'];roles=plan['accounts']
    # Native material/control producers run with the dedicated API group, not
    # the login account's primary group. Their private parent custody is exact.
    if plan.get('defer_execution'):
        resource_directory(state,journal,system,layout['host_root'],roles['host']['uid'],roles['host']['gid'],0o700)
    else:execution_directories(state,journal,system)
    if plan['release'] not in done:
        staging=str(RELEASES/('.staging-'+plan['transaction']))
        if state['pending'] is None:
            need(not system.path(plan['release']).exists() and not system.path(staging).exists(),'release_already_present')
            state['pending']={'operation':'copy_release','path':plan['release'],'staging':staging};checkpoint(journal,state,system)
        need(state['pending']=={'operation':'copy_release','path':plan['release'],'staging':staging},'installation_pending_mismatch')
        from installer_state_adapter import admit_staging,finish_staging
        staging_device=admit_staging(system,state,None,package,system.path(plan['release']),manifest,initial_plan=plan)
        stage_release(package,system.path(plan['release']),plan['release_sha256'],manifest,system,staging=system.path(staging),resume=resume,capacity_device=staging_device)
        finish_staging(system,state)
        state['resources'].append({'kind':'release','path':plan['release'],'sha256':plan['release_sha256']});state['pending']=None;checkpoint(journal,state,system)
    else:sync_release_inventory(system.path(plan['release']),manifest,plan['release_sha256'],system)
    staged={'schema':'climax.installation-staged/1','purpose':plan.get('purpose','production'),'hostname':plan['hostname'],'release':plan['release_sha256'],
        'revision':0,'durable_release':plan['release_sha256'],'durable_contract':'climax.production-owner/1',
        'bootstrap_sha256':None,'previous':None,'release_store':str(RELEASES)}
    if plan.get('qualification_sha256'):staged['qualification_sha256']=plan['qualification_sha256']
    def publish(path,value,mode,uid=0,gid=0):
        raw=value if isinstance(value,bytes) else canonical(value);actual=system.path(path)
        row=resource_at_path(state,str(path))
        if actual.exists():
            with system.directory(actual.parent) as parent:
                info=os.stat(actual.name,dir_fd=parent,follow_symlinks=False);system.assert_owner(info,uid,gid)
                need(stat.S_ISREG(info.st_mode) and info.st_nlink==1 and stat.S_IMODE(info.st_mode)==mode,'installation_file_changed')
            need(file_bytes(actual,system,uid=uid,mode=mode,limit=len(raw)+1)==raw and (row is not None or state['pending']=={'operation':'write_file','path':str(path),'sha256':digest(raw)}), 'installation_file_changed')
            atomic_new_file(actual,raw,mode,system,uid,gid,token=plan['transaction'])
        else:
            need(row is None,'installation_resource_missing')
            state['pending']={'operation':'write_file','path':str(path),'sha256':digest(raw)};checkpoint(journal,state,system)
            atomic_new_file(actual,raw,mode,system,uid,gid,token=plan['transaction'])
        if row is None:
            state['resources'].append({'kind':'file','path':str(path),'sha256':digest(raw),'uid':uid,'gid':gid,'mode':mode})
            state['pending']=None;checkpoint(journal,state,system)
    if plan.get('qualification_sha256'):
        from platform_contract import read_qualification
        evidence=read_qualification(package,plan['release_sha256'],expected_sha256=plan['qualification_sha256'])
        publish(str(RELEASES/(plan['release_sha256']+'.qualification.json')),evidence['record'],0o444)
    publish(str(Path(layout['host_root'])/'installation.json'),staged,0o600,roles['host']['uid'],roles['host']['gid'])
    locator={'schema':'climax.installation-locator/1','purpose':plan.get('purpose','production'),'release':plan['release'],'release_sha256':plan['release_sha256'],
             'hostname':plan['hostname'],'accounts':roles,'native_group':plan['native_group'],'layout':layout,'services_activated':False}
    if plan.get('qualification_sha256'):locator['qualification_sha256']=plan['qualification_sha256']
    publish(str(CONFIG/'installation.json'),locator,0o644)
    publish(str(CONFIG/'install-plan.json'),{'schema':'climax.installed-plan/1','plan':plan,'plan_sha256':expected_plan_sha256},0o644)
    publish(str(PUBLIC_COMMAND),command_launcher(plan),0o755)
    state['phase']='awaiting_native_enrollment';checkpoint(journal,state,system)
    return {'installed':True,'recovered':resume,'services_activated':False,'native_enrollment_required':True,'plan_sha256':expected_plan_sha256}


def recover_install(system=None):
    system=system or System();journal=system.path(CONFIG/'install-transaction.json')
    if not journal.exists() and not journal.is_symlink() and not journal.with_name(journal.name+'.pending').exists():
        # Guided setup already persists this exact first plan in its existing
        # accounts journal. Fresh SQLite initialization may precede selector
        # publication, so no root journal exists from which to reload it yet.
        from installer_storage_migration import FRESH_PREPARE
        config=system.path(CONFIG)
        need((config/FRESH_PREPARE).exists() or (config/(FRESH_PREPARE+'.pending')).exists(),'installation_resume_intent_required')
        account_state=account_publication_state(system)
        need(type(account_state) is dict and account_state.get('phase')=='accounts_ready'
             and type(account_state.get('install_plan')) is dict,'installation_resume_intent_required')
        planned=account_state['install_plan']
        need(set(planned)=={'plan','plan_sha256'},'installation_plan_identity')
        _plan(planned['plan'],planned['plan_sha256'])
        require_no_admin_rebind(system,Path(planned['plan']['layout']['host_root']))
        return install(planned['plan'],planned['plan_sha256'],system,resume=True)
    # Guard before even checkpoint recovery; adjunct lifecycle is not deletion
    # inventory and requires a separately supported rebind/retention operation.
    guard_admin_install_state(system,journal)
    # Only root-protected installer state can select the original plan/package.
    state=recover_checkpoint(journal,system)
    return install(state['plan'],state['plan_sha256'],system,resume=True)


def uninstall_retain(system=None, *, activation_request=None):
    """Stop only owned units and retain every native/recovery/code/account domain."""
    system=system or System();config=system.path(CONFIG)
    if activation_request is None:guard_admin_install_state(system,config/'install-transaction.json')
    state=recover_checkpoint(config/'install-transaction.json',system);plan=state['plan'];_plan(plan,state['plan_sha256'])
    need(state.get('setup',{}).get('phase')!='installed','staged_uninstall_requires_guided_review')
    need(state.get('service_refresh',{}).get('phase','complete')=='complete','service_refresh_recovery_required')
    need(state['pending'] is None or state['pending'].get('operation')=='remove_unit','installation_recovery_required')
    if state['phase']=='uninstalled_retained':
        for row in resource_rows(state,'unit'):
            if row['kind']=='unit':
                path=system.path(row['path'])
                need(not path.exists() and not path.is_symlink() and system.inactive(path.name,allow_missing=True),'owned_unit_reappeared')
        if 'material_volume' in state:
            import material_volume
            def stopped():need(all(system.inactive(name,allow_missing=True) for name in OWNED_UNITS),'cohort_owner_live_or_unknown')
            material_volume.retain(state,lambda:checkpoint(config/'install-transaction.json',state,system),quiescent=stopped)
        return {'uninstalled':True,'data_retained':True,'recovery_code_retained':True,'accounts_retained':True,'provider_resources_unchanged':True}
    # Authenticate the actual selected release, not the original install artifact.
    # The native execution fence must precede every stop, including legacy entry.
    system.allowed_owners=frozenset(set(system.allowed_owners)|{v['uid'] for v in plan['accounts'].values()})
    native_root=system.path(plan['layout']['host_root']);role=plan['accounts']['host']
    binding=json.loads(file_bytes(native_root/'installation.json',system,uid=role['uid'],mode=0o600))
    staged=binding['schema']=='climax.installation-staged/1'
    if staged:
        package=system.path(plan['release']);manifest=validate_package(package,plan['release_sha256'],purpose=plan.get('purpose','production'),**({'qualification_sha256':plan['qualification_sha256']} if plan.get('qualification_sha256') else {}))
        system.privileged(manifest,purpose=plan.get('purpose','production'),**evidence_arguments(package,plan['release_sha256'],plan.get('qualification_sha256')))
        need(activation_request is None,'uninstall_staged_request')
    else:
        locator,record,release,current=installed_inputs(system)
        if activation_request is not None:
            switch_release(Path(locator['layout']['release_store'])/record['release'],absolute(activation_request),system,retain=True)
            state=recover_checkpoint(config/'install-transaction.json',system)
            locator,record,release,current=installed_inputs(system)
        active=json.loads(file_bytes(native_root/'lifecycle/activation.json',system,uid=role['uid'],mode=0o600))
        floor=json.loads(file_bytes(native_root/'lifecycle/floor.json',system,uid=role['uid'],mode=0o600))
        need(active['mode'] in ['recovery_only','initializing'] and record['release']==active['current']
            and record['activation_digest']==digest(canonical(active)) and record['activation_epoch']==active['epoch']
            and floor==dict(schema='climax.activation-floor/1',epoch=active['epoch'],activation_digest=record['activation_digest']),
            'uninstall_recovery_fence_required: run sudo climax uninstall')
        if active['mode']=='recovery_only':
            # General recovery admission deliberately permits unsettled native
            # history. Only the completed, digest-bound root handoff has also
            # proved the held quiescence required for removing availability.
            cohort=state.get('cohort_switch',{})
            need(cohort.get('phase')=='complete' and cohort.get('activation_digest')==record['activation_digest']
                and cohort.get('request',{}).get('mode')=='recovery_only'
                and cohort.get('request',{}).get('current')==record['release'],
                'uninstall_native_quiescence_required: run sudo climax uninstall')
    units=[row for row in resource_rows(state,'unit')];removed=set(state.get('removed_units',[]));missing_pending=set()
    for row in units:
        path=system.path(row['path']);need(path.parent==system.path(UNIT_DIR) and path.name in (*OWNED_UNITS,*MATERIAL_UNITS),'owned_unit_changed')
        if row['path'] in removed:need(not path.exists() and not path.is_symlink(),'owned_unit_reappeared');continue
        if not path.exists():
            need(not path.is_symlink() and state['pending']=={'operation':'remove_unit','path':row['path'],'sha256':row['sha256']},'owned_unit_missing')
            missing_pending.add(row['path']);continue
        need(digest(file_bytes(path,system,uid=system.journal_uid,mode=0o644))==row['sha256'],'owned_unit_changed')
    state['phase']='uninstalling_retain';checkpoint(config/'install-transaction.json',state,system)
    stop_order={name:index for index,name in enumerate([*reversed(OWNED_UNITS),*reversed(MATERIAL_UNITS)])}
    for row in sorted(units,key=lambda row:stop_order[Path(row['path']).name]):
        if row['path'] in removed:continue
        name=Path(row['path']).name
        if name in MATERIAL_UNITS:continue
        if row['path'] in missing_pending:
            need(system.inactive(name,allow_missing=True),'service_stop_inconclusive');continue
        system.service('stop',name);need(system.inactive(name),'service_stop_inconclusive')
        if name=='climax-host.service' and not staged:
            # A verified cgroup drain can leave the loaded service in failed
            # state. Clear that status before removing its unit definition.
            system.service('reset-failed',name)
            need(system.inactive(name),'service_stop_inconclusive')
    # Verify the stopped native fence while the immutable material store remains
    # mounted. Only then may the auxiliary mount units stop and detach it.
    if not staged:
        status=system.control_command(release,current,locator,'activation-status')
        need(status.get('mode') in ['recovery_only','initializing'] and status.get('launch_ready') is False,'uninstall_recovery_fence_required')
    for row in sorted(units,key=lambda row:stop_order[Path(row['path']).name]):
        name=Path(row['path']).name
        if name not in MATERIAL_UNITS or row['path'] in removed:continue
        if row['path'] not in missing_pending:system.service('stop',name)
        need(system.inactive(name,allow_missing=row['path'] in missing_pending),'service_stop_inconclusive')
    for row in units:
        if row['path'] in removed:continue
        name=Path(row['path']).name;path=system.path(row['path'])
        if row['path'] not in missing_pending:
            system.service('disable',name)
            state['pending']={'operation':'remove_unit','path':row['path'],'sha256':row['sha256']};checkpoint(config/'install-transaction.json',state,system)
        else:need(system.inactive(name,allow_missing=True),'service_stop_inconclusive')
        if path.exists():
            need(digest(file_bytes(path,system,uid=system.journal_uid,mode=0o644))==row['sha256'],'owned_unit_changed')
            with system.directory(path.parent) as parent:os.unlink(path.name,dir_fd=parent);os.fsync(parent)
        else:
            need(row['path'] in missing_pending and not path.is_symlink(),'owned_unit_missing')
            with system.directory(path.parent) as parent:os.fsync(parent)
        removed.add(row['path']);state['removed_units']=sorted(removed);state['pending']=None;checkpoint(config/'install-transaction.json',state,system)
    if units:system.service('daemon-reload',None)
    if 'material_volume' in state:
        import material_volume
        def quiescent():need(all(system.inactive(name,allow_missing=True) for name in OWNED_UNITS),'cohort_owner_live_or_unknown')
        material_volume.retain(state,lambda:checkpoint(config/'install-transaction.json',state,system),quiescent=quiescent)
    state['phase']='uninstalled_retained';state['services_activated']=False
    checkpoint(config/'install-transaction.json',state,system)
    return {'uninstalled':True,'data_retained':True,'recovery_code_retained':True,'accounts_retained':True,'provider_resources_unchanged':True}


def installed_profile_source(h, root, release, *, profile_index, shell, timeout_ms, validity):
    """Collect real installed native bounds; Authority still validates commitment.

    Invoke as the existing native control owner. The root installer may arrange
    that fixed UID transition; it never imports caller-provided executable code.
    """
    root=Path(root);release=Path(release);api=h.upgrade_api()
    with h.launcher_lease(root):
        outer=h.load(root/'config/enrollment.json');enrollment=api.historical_enrollment(outer)
        effective=api.effective_enrollment(outer)
        if enrollment['schema'] in ['climax.host-enrollment/1','climax.host-enrollment/2']:
            import native_setup
            profiles=native_setup.installed_profiles(h,enrollment)
        else:
            need(enrollment['schema'] in ['climax.packaged-native-host/1','climax.packaged-native-host/2'],
                 'installed_profile_enrollment')
            with api.native_admin(root,release) as (state,_):
                policy=state['native_policy']
                need(policy is not None and not policy['quarantine'] and policy['selected'] is not None,
                     'installed_native_profile_required')
                profiles=copy.deepcopy(policy['maximum'])
        need(type(profile_index) is int and 0<=profile_index<len(profiles),'installed_profile_index')
        selected=profiles[profile_index];identity=selected['identity']
        need(all(identity[key]==enrollment['identity'][key] for key in
                 ['host_ref','host_generation','workspace','run_as','profile','broker']), 'installed_profile_identity')
        executable=[row for row in effective['executables'] if row['path']==str(shell)]
        need(len(executable)==1 and set(executable[0])=={'path','sha256','material'}, 'installed_shell_material')
        path=Path(shell);need(path.is_absolute() and path.resolve()==path and not path.is_symlink(), 'installed_shell_path')
        need(digest(path.read_bytes())==executable[0]['sha256'],'installed_shell_changed')
        workspace=Path(effective.get('workload',{}).get('target',{}).get('workspace',{}).get('path',effective['workspace']))
        info=workspace.stat()
        need(workspace.resolve()==workspace and stat.S_ISDIR(info.st_mode) and
             digest(f'{info.st_dev}:{info.st_ino}'.encode())==identity['workspace']['root_identity'], 'installed_workspace_changed')
        need(type(timeout_ms) is int and timeout_ms>0 and isinstance(validity,dict),'installed_profile_parameters')
        target={'host_ref':identity['host_ref'],'host_generation':identity['host_generation'],
                'broker_ref':identity['broker']['ref'],'broker_generation':identity['broker']['generation']}
        release_sha=digest((release/'manifest.json').read_bytes());record=h.load(root/'installation.json')
        h.verified_release_files(release,release_sha,purpose=record.get('purpose','production'),
            **({'qualification':h.installed_qualification(root,record)} if record.get('qualification_sha256') else {}))
        return {'schema':'climax.installed-profile-source/1','release_sha256':release_sha,
            'enrollment_sha256':digest(canonical(enrollment)),'enrollment_path':str(root/'config/enrollment.json'),
            'enrollment':enrollment,'profiles':profiles,'profile_index':profile_index,'profile':selected,
            'target':target,'workspace':str(workspace),'shell':copy.deepcopy(executable[0]),
            'timeout_ms':timeout_ms,'validity':copy.deepcopy(validity)}


def launch_policy(configuration, *, release_sha256, runtime_root, desired_view, operator, native_gid, slots, manifest=None, release=None, runtime_host=None):
    """Bind configured routes to separately provisioned accounts and path roots."""
    need(configuration.get('schema')=='climax.configuration/3','connection_configuration_version')
    need(DIGEST.fullmatch(release_sha256),'manifest_digest')
    need(type(native_gid) is int and 0 <= native_gid <= 4294967295,'connection_configuration_group')
    need(isinstance(manifest,dict) and release is not None,'connection_manifest_required')
    assets={row['path']:row for row in manifest['files']}
    instances={};seen=set()
    for identity,row in configuration['connections'].items():
        slot=slots[identity]
        need(set(slot)=={'provider','account','credential_root','audit_root','projection'},'connection_slot')
        user=account(slot['account']);settings=row['settings'];native=settings['native'];provider=row['transport']
        need(provider in PROVIDERS and provider==slot['provider'] and user['uid']==row['peer_uid']
             and user['uid'] not in {operator['uid'],native['uid']} and user['uid'] not in seen,'connection_slot_identity')
        need(row['configuration_ref']==slot['projection'],'connection_slot_projection');seen.add(user['uid'])
        boundary=settings['boundary'];connection=settings['connection']
        need(not {'client','client_sha256','tunnel_client','tunnel_client_sha256'} & set(boundary),'desired_executable_override')
        if provider=='openai_tunnel':
            asset='runtime/openai/tunnel-client-runtime'
            need(asset in assets and assets[asset]['mode']==0o555,'service_client_not_packaged')
            client={'path':str(release/asset),'sha256':assets[asset]['sha256']}
            openai=settings['authentication']['carriers']['chatgpt'];listen=endpoint=local_api=None
        elif provider=='cloudflare_tunnel':
            asset='runtime/cloudflared'
            need(asset in assets and assets[asset]['mode']==0o555,'service_client_not_packaged')
            client={'path':str(release/asset),'sha256':assets[asset]['sha256']};openai=local_api=None
            listen=connection['listen'];endpoint=connection['endpoint']
        else:
            client=openai=None;local_api=settings['authentication']['local_api'];listen=connection['listen'];endpoint=connection['endpoint']
        instances[identity]={'provider':provider,'uid':user['uid'],'gid':user['gid'],'groups':[native['gid']],
            'projection':slot['projection'],'native':{key:native[key] for key in ['socket','uid','gid','application','application_generation']},
            'brokers':copy.deepcopy(settings['brokers']),'credential_root':slot['credential_root'],'audit_root':slot['audit_root'],
            'listen':copy.deepcopy(listen),'endpoint':endpoint,'openai':copy.deepcopy(openai),'client':client,'local_api':copy.deepcopy(local_api),
            'native_roots':{'authority':str(Path(native['socket']).parent),
                'brokers':{host:str(Path(value['socket']).parent) for host,value in settings['brokers'].items()}}}
    result={'schema':'climax.connection-launch-policy/1','release_sha256':release_sha256,'runtime_root':str(absolute(runtime_root)),
            'configuration':{'path':str(absolute(desired_view)),'uid':operator['uid'],'gid':native_gid},'instances':instances}
    if runtime_host is not None:result['runtime_host']=copy.deepcopy(runtime_host)
    return result


def staged_dispatch_record(locator,record):
    """The root locator selects staged code throughout multi-file publication."""
    if record.get('schema')!='climax.installation-staged/1':return record
    identity=locator['release_sha256']
    need(DIGEST.fullmatch(identity) and locator['release']==str(RELEASES/identity),'installation_binding')
    selected=dict(record,release=identity)
    selected.pop('qualification_sha256',None)
    if 'qualification_sha256' in locator:selected['qualification_sha256']=locator['qualification_sha256']
    return selected


@contextmanager
def installed_inputs_scope(system, *, setup_writer=False, dispatch=False, repair_reader=None):
    """Invocation-local selected-artifact custody; never a reusable admission.

    Callers may calculate a review while this exact artifact remains under the
    existing before/after custody checks. Mutable installation bytes are checked
    again before the result leaves the scope; effectful paths retain their own
    fresh native admission and stopped-cohort validation.
    """
    locator_path=system.path(CONFIG/'installation.json')
    locator_raw=file_bytes(locator_path,system,uid=system.journal_uid,mode=0o644)
    locator=json.loads(locator_raw)
    need(locator['schema']=='climax.installation-locator/1','installation_locator')
    roles=locator['accounts'];need(roles['host']==roles['operator'],'explicit_control_workload_users')
    need(system.find_group('climax-api')==locator['native_group'],'installation_group_changed')
    system.allowed_owners=frozenset(set(system.allowed_owners)|{v['uid'] for v in roles.values()})
    record_path=system.path(Path(locator['layout']['host_root'])/'installation.json')
    record_raw=file_bytes(record_path,system,uid=roles['host']['uid'],mode=0o600)
    record=json.loads(record_raw)
    if dispatch:record=staged_dispatch_record(locator,record)
    need(record.get('purpose','production')==locator.get('purpose','production'),'installation_purpose_changed')
    need(record['release_store']==locator['layout']['release_store']==str(RELEASES) and record['hostname']==locator['hostname'],'installation_binding')
    release=system.path(RELEASES/record['release'])
    # Ordinary command dispatch rechecks immutable bytes, ABI metadata, custody
    # and mutable installation authority. Executable qualification probes belong
    # to install/update and host admission; never rerun them for each menu step.
    # No verification boolean, authorization or cross-process state is cached.
    def check_binding():
        need(file_bytes(locator_path,system,uid=system.journal_uid,mode=0o644)==locator_raw
            and file_bytes(record_path,system,uid=roles['host']['uid'],mode=0o600)==record_raw,
            'installation_binding_changed')

    def check_host(manifest):
        system.privileged(manifest,purpose=record.get('purpose','production'),
            **evidence_arguments(release,record['release'],record.get('qualification_sha256')))

    with ExitStack() as stack:
        if setup_writer:
            code=stack.enter_context(installed_code_scope(release,record['release']))
            manifest=code.check(release,record['release'])
        else:
            manifest=stack.enter_context(installed_code_verification(release,record['release']))
        # Only a verified package repair may inspect the prior registry. Bind
        # subsequent reads to that same original. Never reuse it for dispatch,
        # enrollment, candidate admission or executable probes.
        from platform_contract import predecessor_registry, require_predecessor, read_qualification
        original=record['release']
        prior=(repair_reader is not None and repair_reader!=original
               or getattr(system,'_repair_predecessor',None)==original)
        if prior and not dispatch and not setup_writer and predecessor_registry(manifest):
            need(os.getuid()==os.geteuid()==0,'privileged_install_required')
            evidence=read_qualification(release,original,expected_sha256=record.get('qualification_sha256'))
            require_predecessor(release,manifest,original,purpose=record.get('purpose','production'),qualification=evidence)
            require_runtime_closure(release,manifest,probe=False,predecessor=True)
            _installer_assets(manifest)
        else:
            _validate_package(release,original,manifest,purpose=record.get('purpose','production'),probe_runtime=False,
                **({'qualification_sha256':record['qualification_sha256']} if record.get('qualification_sha256') else {}))
            check_host(manifest)
        if setup_writer:
            def current_writer():
                # Only immutable bytes share this root process's proof.
                # Mutable authority and the owner child remain independent.
                verified=code.check(release,record['release'])
                check_binding()
                need(system.find_group('climax-api')==locator['native_group'],'installation_group_changed')
                if 'target_build' in verified and record.get('qualification_sha256') is None:
                    # An adjacent receipt can appear outside the code tree. It
                    # must validate even when it confers no pinned approval.
                    evidence = read_qualification(release, original)
                    if evidence is not None:
                        from platform_contract import require_qualification_artifact
                        require_qualification_artifact(evidence['record'], verified, original)
                check_host(verified)
                return json.loads(locator_raw),json.loads(record_raw),release,verified
            yield current_writer
        else:
            yield locator,record,release,manifest
        check_binding()


def installed_inputs(system,*,dispatch=False):
    with installed_inputs_scope(system,**({'dispatch':True} if dispatch else {})) as inputs:
        return inputs


@contextmanager
def installed_observation_scope(system):
    """Exact readonly status custody, independent in every PID/UID invocation.

    Root-installed bytes are trusted here, not remeasured. Full validation in
    installed_inputs_scope and every deployment/start/effect path is unchanged.
    No installer lease is created and no verification/admission token escapes.
    """
    from release_closure import _ReadonlyCustody, _installed_manifest_observation
    from platform_contract import require_runtime_manifest, _qualified_shape
    with _ReadonlyCustody(system.anchor) as custody:
        root_owners={system.root_uid}
        raw=custody.read(system.path(CONFIG/'installation.json'),uid=system.journal_uid,
            mode=0o644,limit=1024*1024,owners=root_owners)
        locator=json.loads(raw)
        need(canonical(locator)==raw and locator.get('schema')=='climax.installation-locator/1','installation_locator')
        roles=locator['accounts'];need(roles['host']==roles['operator'],'explicit_control_workload_users')
        need(os.getuid()==os.geteuid() and os.geteuid() in (0,roles['host']['uid']),'native_control_owner_required')
        need(system.find_group('climax-api')==locator['native_group'],'installation_group_changed')
        owners={system.root_uid,roles['host']['uid']}
        record_raw=custody.read(system.path(Path(locator['layout']['host_root'])/'installation.json'),
            uid=roles['host']['uid'],mode=0o600,limit=1024*1024,owners=owners)
        record=json.loads(record_raw)
        need(canonical(record)==record_raw,'canonical_configuration_required')
        record=staged_dispatch_record(locator,record)
        need(record.get('purpose','production')==locator.get('purpose','production'),'installation_purpose_changed')
        need(record['release_store']==locator['layout']['release_store']==str(RELEASES)
             and record['hostname']==locator['hostname'],'installation_binding')
        need(isinstance(record['release'],str) and DIGEST.fullmatch(record['release']),'manifest_digest')
        release=system.path(RELEASES/record['release'])
        manifest=_installed_manifest_observation(custody,release,record['release'],root_uid=system.root_uid)
        evidence=None
        if record.get('qualification_sha256'):
            raw=custody.read(release.parent/(record['release']+'.qualification.json'),uid=system.root_uid,
                mode=0o444,limit=1024*1024,owners=root_owners)
            evidence=json.loads(raw)
            need(canonical(evidence)==raw and digest(raw)==record['qualification_sha256'],'qualification_changed')
            _qualified_shape(evidence)
            need(evidence['current']==record['release'],'qualification_selection')
        require_runtime_manifest(manifest,record['release'],purpose=record.get('purpose','production'),qualification=evidence)
        yield locator,record,release,manifest
        need(system.find_group('climax-api')==locator['native_group'],'installation_group_changed')


@contextmanager
def privileged_observation_scope(system):
    """Retain configure-status's root-only entry without creating a lock file."""
    need(os.getuid()==os.geteuid()==0,'privileged_install_required')
    with installed_observation_scope(system) as inputs:yield inputs


def retained_snapshot(system,state,*,restoring=False):
    """The exact completed retain receipt, not general recovery admission.

    Reads code, native tuple and installer custody without requiring a live
    authority, current OS-library equality or mounted executable materials.
    Native store/history and quiescence are rechecked by the later held active
    transition. This cannot authorize dispatch or a general service start.
    """
    _plan(state['plan'],state['plan_sha256'])
    need(state['phase'] in (['uninstalled_retained','reactivating_retained'] if restoring else ['uninstalled_retained'])
        and state['pending'] is None,'retained_installation_required')
    locator,record,release,manifest=installed_inputs(system)
    need(locator['accounts']==state['plan']['accounts'] and locator['layout']==state['plan']['layout']
        and locator['native_group']==state['plan']['native_group'],'installation_binding')
    for role in locator['accounts'].values():need(account(role['name'])==role,'installation_accounts_changed')
    for row in resource_rows(state,'directory'):
        if row['path']=='/var/lib/climax/materials':continue  # verified by the material-volume owner
        path=system.path(row['path'])
        # Only observe the recorded leaf. A native-owned inspection directory
        # can live beneath protected configuration and must never be traversed here.
        with system.directory(path.parent) as parent:
            info=os.stat(path.name,dir_fd=parent,follow_symlinks=False)
            system.assert_owner(info,row['uid'],row['gid'])
            need(stat.S_ISDIR(info.st_mode) and not info.st_mode & 0o022
                and (info.st_dev,info.st_ino,stat.S_IMODE(info.st_mode))==(row['device'],row['inode'],row['mode']),
                'reactivation_directory_changed')
    root=system.path(locator['layout']['host_root']);uid=locator['accounts']['host']['uid']
    need(not any((root/'lifecycle'/name).exists() or (root/'lifecycle'/name).is_symlink()
        for name in ['transition.json','transition.json.pending']),'activation_resume_required')
    active=json.loads(file_bytes(root/'lifecycle/activation.json',system,uid=uid,mode=0o600))
    floor=json.loads(file_bytes(root/'lifecycle/floor.json',system,uid=uid,mode=0o600))
    cohort=state.get('cohort_switch',{})
    need(cohort.get('phase')=='complete' and cohort.get('operation')=='retain'
        and active['mode']=='recovery_only' and cohort['request']['mode']=='recovery_only'
        and record['release']==active['current']==cohort['request']['current']
        and record['activation_digest']==digest(canonical(active))==cohort.get('activation_digest')
        and record['activation_epoch']==active['epoch']
        and floor==dict(schema='climax.activation-floor/1',epoch=active['epoch'],activation_digest=record['activation_digest']),
        'reactivation_retained_fence_changed')
    receipt=json.loads(file_bytes(root/'lifecycle/transactions'/(cohort['transaction']+'.json'),system,uid=uid,mode=0o600))
    import host
    request=host.activation_api().validate_request(receipt['request'])
    need(request['transaction_id']==cohort['transaction'] and request['current']==record['release']
        and request['mode']=='recovery_only' and receipt['result']['activation_digest']==record['activation_digest']
        and request.get('cohort',{}).get('sha256')==cohort['cohort_sha256'],'reactivation_retained_receipt_changed')
    rows=cohort.get('files');need(isinstance(rows,list) and bool(rows)
        and digest(canonical(cohort_description(rows,record['release'],cohort['transaction'])))==cohort['cohort_sha256'],
        'reactivation_retained_projection_changed')
    owned={r['path']:r for r in resource_rows(state,'unit')}
    units=[r for r in rows if r['kind']=='unit']
    need(len(units)==len(owned) and {r['path'] for r in units}==set(owned)==set(state.get('removed_units',[])),
        'reactivation_owned_units_changed')
    for row in rows:
        path=system.path(row['path'])
        if row['kind']=='unit':
            need(path.parent==system.path(UNIT_DIR) and path.name in (*OWNED_UNITS,*MATERIAL_UNITS)
                and row['after_hex'] is not None and row['after_sha256']==owned[row['path']]['sha256']
                and digest(payload_bytes(row['after_hex']))==row['after_sha256']
                and (row['mode'],row['uid'],row['gid'])==(0o644,0,0),'reactivation_owned_units_changed')
            if path.exists() or path.is_symlink():
                saved=state.get('guided_reactivation',{})
                need(restoring and saved.get('approval')==digest(canonical(saved.get('plan')))
                    and saved.get('phase') in ['material','units','cohort']
                    and file_bytes(path,system,mode=0o644)==payload_bytes(row['after_hex']),'reactivation_foreign_unit')
            else:
                saved=state.get('guided_reactivation',{})
                mounting=(restoring and saved.get('approval')==digest(canonical(saved.get('plan')))
                    and saved.get('phase') in ['material','units','cohort'])
                need(system.missing_unit(path.name) or mounting and path.name==MATERIAL_UNITS[1]
                    and system.unpublished_material_mount(state,restoring=True),'reactivation_foreign_unit')
        elif row['kind']=='connection_projection':
            verify_connection_projection(row,system,final=True)
        elif row['after_hex'] is None:
            need(not path.exists() and not path.is_symlink(),'reactivation_projection_changed')
        else:
            need(file_bytes(path,system,uid=row['uid'],mode=row['mode'])==payload_bytes(row['after_hex']),
                'reactivation_projection_changed')
    need(all(system.inactive(name,allow_missing=True) for name in (OWNED_UNITS if restoring else (*OWNED_UNITS,*MATERIAL_UNITS))),
        'reactivation_owner_live_or_unknown')
    status=dict(schema='climax.current-deployment/1',current_bound=True,current=record['release'],
        activation_digest=record['activation_digest'],epoch=active['epoch'],mode='recovery_only',authority=request['authority'],
        domains=active.get('domains',cohort['status']['domains']),deployment=active.get('deployment',cohort['status'].get('deployment')),
        runtime_host=active.get('runtime_host',cohort['status'].get('runtime_host')),
        candidate=request['candidate'],fallback=request['fallback'])
    # A saved public review carries ordinary JSON even when the selected
    # installer database supplies unit bytes through a scoped BLOB reader.
    review_units=copy.deepcopy(units)
    for row in review_units:
        for key in ('before_hex','after_hex'):
            if row[key] is not None:row[key]=payload_bytes(row[key]).hex()
    return dict(record=record,status=status,units=review_units,
        cohort_sha256=cohort['cohort_sha256'],retention_transaction=cohort['transaction'])


def restore_retained_units(state,snapshot,system):
    """Republish only exact formerly owned unit bytes; never start a service."""
    journal=system.path(CONFIG/'install-transaction.json');saved=state['guided_reactivation']
    need(saved['phase']=='units' and saved['approval']==digest(canonical(saved['plan'])),'reactivation_approval_required')
    actual=retained_snapshot(system,state,restoring=True)
    need(actual==snapshot,'reactivation_retained_state_changed')
    for row in snapshot['units']:
        path=system.path(row['path']);raw=payload_bytes(row['after_hex'])
        atomic_new_file(path,raw,0o644,system,token=saved['plan']['request']['transaction_id'])
        if row['path'] not in saved.setdefault('restored_units',[]):
            saved['restored_units'].append(row['path']);checkpoint(journal,state,system)
    system.service('daemon-reload',None)
    retained_snapshot(system,state,restoring=True)


def material_arguments(arguments):
    """Translate one fixed product material command, never a module or shell."""
    need(isinstance(arguments,list) and arguments and all(isinstance(v,str) and '\x00' not in v for v in arguments),'installation_material_arguments')
    verb=arguments[0];rest=arguments[1:]
    need(verb in ['init','plan','prepare','activate','inspect','recover','retain','workload-plan'],'installation_material_action')
    if verb=='workload-plan':
        need(not any(word.split('=',1)[0] in ['--installed','--socket'] for word in rest),'installation_material_override')
        return ['workload-plan','--installed',*rest]
    positions=[n for n,word in enumerate(rest) if word.split('=',1)[0]=='--checkpoint']
    need(len(positions)==1,'installation_material_checkpoint')
    n=positions[0];word=rest[n]
    if '=' in word:checkpoint_path=word.split('=',1)[1];rest=rest[:n]+rest[n+1:]
    else:
        need(n+1<len(rest),'installation_material_checkpoint');checkpoint_path=rest[n+1];rest=rest[:n]+rest[n+2:]
    absolute(checkpoint_path)
    return ['materials','--checkpoint',checkpoint_path,verb,*rest]


def materials(arguments,system=None):
    material_arguments(arguments) # reject arbitrary dispatch before filesystem work
    system=system or System();locator,record,release,manifest=installed_inputs(system)
    needed='runtime/python/lib/python3.13/site-packages/arch_gpt/configuration_cli.py'
    need(any(row['path']==needed for row in manifest['files']),'material_cli_missing')
    return system.materials(release,manifest,locator,arguments)


def bootstrap_review_arguments(arguments, system, locator, record):
    """Persist one public review attempt/deadline before any native producer call.

    A different explicit review-output path starts a new reviewed attempt. Its
    consent SHA must be approved separately; existing attempts never renew.
    """
    operation=arguments[0]
    required={'--plan','--approve-plan-sha256','--output'}
    if operation=='accept-host':required|={'--review','--approve-review-sha256','--confirm-host'}
    values={};tokens=list(arguments[1:]);index=0
    while index<len(tokens):
        word=tokens[index];key,separator,value=word.partition('=')
        need(key in required and key not in values,'bootstrap_review_arguments')
        if not separator:
            index+=1;need(index<len(tokens),'bootstrap_review_arguments');value=tokens[index]
        need(isinstance(value,str) and value and '\x00' not in value,'bootstrap_review_arguments')
        values[key]=value;index+=1
    need(set(values)==required,'bootstrap_review_arguments')
    for key in ['--plan','--output']+(['--review'] if operation=='accept-host' else []):absolute(values[key])
    for key in ['--approve-plan-sha256']+(['--approve-review-sha256'] if operation=='accept-host' else []):
        need(DIGEST.fullmatch(values[key]),'bootstrap_review_approval')
    role=locator['accounts']['operator'];plan_path=system.path(values['--plan'])
    plan_raw=file_bytes(plan_path,system,uid=role['uid'],mode=0o600,limit=262144)
    need(digest(plan_raw)==values['--approve-plan-sha256'] and canonical(json.loads(plan_raw))==plan_raw,
         'bootstrap_review_approval')
    journal=system.path(CONFIG/'install-transaction.json');state=recover_checkpoint(journal,system)
    _plan(state['plan'],state['plan_sha256'])
    need(state['plan']['accounts']==locator['accounts'] and state['plan']['layout']==locator['layout']
         and state['plan']['native_group']==locator['native_group'] and state['pending'] is None,'installation_recovery_required')
    reviews=state.setdefault('bootstrap_reviews',{})
    need(isinstance(reviews,dict),'bootstrap_review_history')
    review_path=values['--output'] if operation=='prepare-host' else values['--review']
    binding={'release_sha256':record['release'],'plan':values['--plan'],
             'approved_plan_sha256':values['--approve-plan-sha256'],'review':review_path}
    saved=reviews.get(review_path)
    if operation=='prepare-host':
        if saved is None:
            output=system.path(review_path)
            need(not output.exists() and not output.is_symlink(),'bootstrap_fresh_review_path_required')
            now=int(time.time()*1000)
            # Older journals have only their path index. Check those entries
            # once on upgrade. A retry always keeps the original deadline.
            current=state.get('bootstrap_current')
            if current is not None:need(current in reviews,'bootstrap_review_history')
            prior=(reviews[current],) if current is not None else reviews.values()
            need(all(type(row.get('challenge_expires_ms')) is int and
                     row['challenge_expires_ms']<=now for row in prior),'bootstrap_current_review_required')
            saved={'binding':binding,'review_attempt':uuid.uuid4().hex,'challenge_expires_ms':now+240000}
            state['bootstrap_current']=review_path
            reviews[review_path]=saved;checkpoint(journal,state,system)
        else:need(saved['binding']==binding,'bootstrap_review_changed')
    else:
        need(saved is not None and saved['binding']==binding,'bootstrap_prepared_review_required')
        raw=file_bytes(system.path(review_path),system,uid=role['uid'],mode=0o600,limit=262144);review=json.loads(raw)
        need(canonical(review)==raw and digest(raw)==values['--approve-review-sha256']
             and review.get('schema')=='climax.host-bootstrap-review/1'
             and review.get('plan_sha256')==values['--approve-plan-sha256']
             and isinstance(review.get('target'),dict) and review['target'].get('host_ref')==values['--confirm-host']
             and review.get('review_attempt')==saved['review_attempt']
             and review.get('challenge_expires_ms')==saved['challenge_expires_ms'], 'bootstrap_review_approval')
        acceptance={key.removeprefix('--').replace('-','_'):value for key,value in values.items()}
        if 'acceptance' in saved:need(saved['acceptance']==acceptance,'bootstrap_acceptance_changed')
        else:
            output=system.path(values['--output'])
            need(not output.exists() and not output.is_symlink(),'bootstrap_fresh_result_path_required')
            saved['acceptance']=acceptance;checkpoint(journal,state,system)
    need(re.fullmatch(r'[0-9a-f]{32}',saved['review_attempt']) and type(saved['challenge_expires_ms']) is int
         and 0<saved['challenge_expires_ms']<=9007199254740991,'bootstrap_review_history')
    # Never infer whether an expired challenge was consumed. Native exact request
    # replay resolves that state, using this same immutable reviewed deadline.
    suffix=['--challenge-expires-ms',str(saved['challenge_expires_ms'])]
    if operation=='prepare-host':suffix+=['--review-attempt',saved['review_attempt']]
    return [*arguments,*suffix]


def bootstrap(arguments,system=None):
    need(isinstance(arguments,list) and arguments and arguments[0] in ['plan','initialize-owner','prepare-host','accept-host']
         and all(isinstance(value,str) and '\x00' not in value for value in arguments),'native_bootstrap_action')
    system=system or System();locator,record,release,manifest=installed_inputs(system)
    needed='runtime/python/lib/python3.13/site-packages/arch_gpt/native_bootstrap.py'
    need(any(row['path']==needed for row in manifest['files']),'native_setup_producer_missing')
    if arguments[0] in ['prepare-host','accept-host'] and arguments[1:] not in [['--help'],['-h']]:
        arguments=bootstrap_review_arguments(arguments,system,locator,record)
    return system.bootstrap(release,manifest,locator,arguments)


def registered_target(system, release, locator, host_ref, expected_native_revision=None):
    """Resolve the real non-revoked target from one authenticated native revision."""
    before=system.authority_query(release,locator,'status');selected=None;after=None
    need(expected_native_revision is None or before.get('revision')==expected_native_revision,'native_authority_changed')
    cursors=set()
    while True:
        page=system.authority_query(release,locator,'hosts',after)
        need(page['revision']==before['revision'],'native_authority_changed')
        for row in page['items']:
            if row['id']==host_ref:
                need(selected is None,'registered_host_ambiguous');selected=row['value']
        after=page['next']
        if after is None:break
        need(isinstance(after,str) and after and after not in cursors and page['items'],'native_authority_cursor')
        cursors.add(after)
    need(selected is not None and not selected['revoked'],'registered_host_required')
    target=selected['registration']['enrollment']['target']
    need(target['host_ref']==host_ref and system.authority_query(release,locator,'status')==before,'native_authority_changed')
    return copy.deepcopy(target)


def setup_connection(connection, *, provider, expected_accounts, expected_binding, expected_activation,
                     expected_native_revision, application, application_generation, admission, project_id, host_ref, system=None, review_setup_sha256=None):
    """Explicit root setup for one real backend identity; no native grant or credential.

    Reuses the per-slot journal and account creation custody rules. The original
    installation/account provenance is immutable; a root-approved receipt CAS
    appends only the named account/slot mapping. It is not a code-update action.
    """
    system=system or System();need(NAMES.fullmatch(connection) and provider in PROVIDERS,'connection_slot_identity')
    need(callable(getattr(system,'installer_lease_check',None)),'installer_serialization_required');system.installer_lease_check()
    need(all(isinstance(v,str) and DIGEST.fullmatch(v) for v in [expected_accounts,expected_binding,expected_activation])
         and type(expected_native_revision) is int and expected_native_revision>=0,'connection_setup_approval')
    locator,record,release,manifest=installed_inputs(system);config=system.path(CONFIG)
    status=system.current_status(release,manifest,locator)
    need(digest(canonical(record))==expected_binding and status['activation_digest']==expected_activation,'connection_setup_stale_binding')
    original=json.loads(file_bytes(config/'install-plan.json',system,mode=0o644))
    _plan(original['plan'],original['plan_sha256'])
    plan=original['plan'];need(plan['accounts']==locator['accounts'] and plan['native_group']==locator['native_group']
        and plan['layout']==locator['layout'],'installation_binding')
    before=file_bytes(config/'accounts.json',system,mode=0o644)
    request=dict(connection=connection,provider=provider,expected_accounts=expected_accounts,expected_binding=expected_binding,
        expected_activation=expected_activation,expected_native_revision=expected_native_revision,application=application,
        application_generation=application_generation,admission=admission,project_id=project_id,host_ref=host_ref)
    journal=config/('slot-transaction-'+connection+'.json')
    # An interrupted account append must finish before another named setup can
    # change its receipt preimage. This is the existing journal, under one lock.
    pending_paths=set(config.glob('slot-transaction-*.json'))|{path.with_suffix('') for path in config.glob('slot-transaction-*.json.pending')}
    for other in sorted(pending_paths):
        if other==journal:continue
        pending_setup=recover_checkpoint(other,system)
        need('setup' not in pending_setup or pending_setup['phase']=='slot_ready','connection_setup_incomplete:'+other.name)
    def prior_review(setup,sha):
        reviews=setup.get('reviews',[])
        if 'review_index' not in setup:
            return any(digest(canonical(old))==sha for old in reviews)
        offset=setup['review_index'].get(sha)
        return type(offset) is int and 0<=offset<len(reviews) and digest(canonical(reviews[offset]))==sha
    def review_required(setup):
        return 'connection_setup_review_required: rerun setup-connection '+connection+' with current approvals and --review-setup-sha256 '+digest(canonical(setup['request']))
    if journal.exists() or journal.with_name(journal.name+'.pending').exists():
        state=recover_checkpoint(journal,system);setup=state.get('setup')
        need(isinstance(setup,dict),'connection_setup_changed')
        if state['phase']=='slot_ready':
            # A lost outer-controller acknowledgment cannot turn a completed
            # resource publication into another account/slot effect. Reconcile
            # its exact owned outputs; later unrelated native revisions are not
            # the precondition of a new mutation because there is none here.
            need(state['pending'] is None and setup['account'] is not None and setup['after_hex'] is not None,'connection_setup_incomplete')
            mutable={'expected_accounts','expected_binding','expected_activation','expected_native_revision'}
            need({k:v for k,v in setup['request'].items() if k not in mutable}=={k:v for k,v in request.items() if k not in mutable},'connection_setup_identity_changed')
            if setup['request']!=request:
                need(review_setup_sha256==digest(canonical(setup['request'])) and digest(before)==expected_accounts,review_required(setup))
            else:need(review_setup_sha256 is None or review_setup_sha256==digest(canonical(setup['request']))
                or prior_review(setup,review_setup_sha256),review_required(setup))
            target=registered_target(system,release,locator,host_ref)
            need(target==setup['target'],'connection_setup_identity_changed')
            receipt=json.loads(before);previous=json.loads(payload_bytes(setup['after_hex']))
            need(set(receipt)==set(previous) and all(receipt[k]==v for k,v in previous.items() if k not in ['accounts','connections'])
                and all(receipt['accounts'].get(k)==v for k,v in previous['accounts'].items())
                and all(receipt['connections'].get(k)==v for k,v in previous['connections'].items()),'connection_accounts_changed')
            marker='climax:'+state['transaction']+':slot-'+digest(connection.encode())[:16]
            need(system.find_account(setup['name'])==dict(account=setup['account'],marker=marker,home='/nonexistent',shell='/usr/sbin/nologin'),'installation_account_changed')
            slot=installed_connection_slot(receipt,plan,connection,application=application,application_generation=application_generation,
                admission=admission,project_id=project_id,target=target)
            need(state.get('intent')=={'slot':slot,'release_sha256':slot['release_sha256']},'connection_slot_changed')
            base=str(Path(slot['configuration_ref']).parent);backend=slot['backend'];control=slot['native']['uid'];gid=slot['native']['gid']
            directories={'/etc/climax/connections':(0,0,0o755),'/var/lib/climax/ipc':(0,0,0o755),
                '/var/lib/climax/ipc/authority':(control,gid,0o750),'/var/lib/climax/ipc/host':(control,gid,0o750),
                '/var/lib/climax/connections':(0,0,0o755),base:(backend['uid'],gid,0o750),
                slot['credential_root']:(backend['uid'],backend['gid'],0o700),str(Path(slot['audit_path']).parent):(backend['uid'],backend['gid'],0o700)}
            paths=[row['path'] for row in state['resources']]
            need(len(paths)==len(set(paths)) and {base,slot['credential_root'],str(Path(slot['audit_path']).parent)}<=set(paths)<=set(directories),'connection_resource_changed')
            for row in state['resources']:
                need(row['kind']=='directory' and (row['uid'],row['gid'],row['mode'])==directories[row['path']],'connection_resource_changed')
                with system.directory(system.path(row['path'])) as fd:
                    info=os.fstat(fd);system.assert_owner(info,row['uid'],row['gid'])
                    need((info.st_dev,info.st_ino,stat.S_IMODE(info.st_mode))==(row['device'],row['inode'],row['mode']),'connection_resource_changed')
            raw=canonical(slot);path=CONFIG/'connections'/(connection+'.json')
            need(file_bytes(system.path(path),system,mode=0o644)==raw,'connection_slot_changed')
            system.validate_slot(release,manifest,locator,slot);system.installer_lease_check()
            need(file_bytes(config/'accounts.json',system,mode=0o644)==before
                and json.loads(file_bytes(system.path(Path(locator['layout']['host_root'])/'installation.json'),system,uid=locator['accounts']['host']['uid'],mode=0o600))==record,'connection_setup_stale_binding')
            return dict(slot=str(path),slot_sha256=digest(raw),native_admission_created=False,provider_resources_created=False,
                backend_account=setup['account'],native_configuration_required=True,setup_request_sha256=digest(canonical(setup['request'])))
        try:target=registered_target(system,release,locator,host_ref,expected_native_revision)
        except ValueError as error:raise ValueError(str(error)+'; '+review_required(setup)) from error
        need(before in [payload_bytes(setup['before_hex']),payload_bytes(setup['after_hex']) if setup['after_hex'] is not None else b''],'connection_accounts_changed')
        if setup['request']!=request:
            need(review_setup_sha256==digest(canonical(setup['request'])),review_required(setup))
            mutable={'expected_accounts','expected_binding','expected_activation','expected_native_revision'}
            need(state['phase']!='slot_ready' and {k:v for k,v in setup['request'].items() if k not in mutable}==
                 {k:v for k,v in request.items() if k not in mutable} and setup['target']==target,'connection_setup_identity_changed')
            need(digest(before)==expected_accounts,'connection_accounts_changed')
            reviews=setup.setdefault('reviews',[])
            if 'review_index' not in setup:
                setup['review_index']={digest(canonical(r)):n for n,r in enumerate(reviews)}
            setup['review_index'][review_setup_sha256]=len(reviews)
            reviews.append(copy.deepcopy(setup['request']));setup['request']=request
            checkpoint(journal,state,system)
        else:
            need(review_setup_sha256 is None or review_setup_sha256==digest(canonical(request))
                 or prior_review(setup,review_setup_sha256),review_required(setup))
        need(setup['target']==target,'connection_setup_identity_changed')
        need(before in [payload_bytes(setup['before_hex']),payload_bytes(setup['after_hex']) if setup['after_hex'] is not None else b''],'connection_accounts_changed')
    else:
        need(review_setup_sha256 is None,'connection_setup_review_unknown')
        target=registered_target(system,release,locator,host_ref,expected_native_revision)
        need(digest(before)==expected_accounts,'connection_accounts_changed')
        receipt=json.loads(before)
        need(receipt['schema']=='climax.installer-accounts/1' and receipt['release_sha256']==plan['release_sha256']
            and receipt['operator']==plan['accounts']['operator'] and receipt['native_group']==plan['native_group']
            and all(receipt['accounts'][key]==plan['accounts'][key] for key in ['host','workload'])
            and connection not in receipt['connections'],'connection_accounts_changed')
        name='climax-c-'+digest(connection.encode())[:12]
        need(system.find_account(name) is None,'installation_account_exists')
        # Validate every explicit slot field before an OS identity is created.
        proposed=dict(receipt,accounts=dict(receipt['accounts']),connections=dict(receipt['connections']))
        role='connection-'+connection;proposed['accounts'][role]=dict(name=name,uid=1,gid=1)
        proposed['connections'][connection]=dict(provider=provider,role=role)
        installed_connection_slot(proposed,plan,connection,application=application,application_generation=application_generation,
            admission=admission,project_id=project_id,target=target)
        setup=dict(request=request,target=target,before_hex=before.hex(),after_hex=None,name=name,role=role,account=None,reviews=[])
        state=dict(schema='climax.slot-transaction/1',transaction=str(uuid.uuid4()),setup=setup,resources=[],pending=None,phase='account_setup')
        checkpoint(journal,state,system)
    def native_unchanged():
        system.installer_lease_check()
        current=system.authority_query(release,locator,'status')
        need(current.get('revision')==expected_native_revision,review_required(setup))
        binding=json.loads(file_bytes(system.path(Path(locator['layout']['host_root'])/'installation.json'),system,
                                     uid=locator['accounts']['host']['uid'],mode=0o600))
        need(binding==record,'connection_setup_stale_binding')
    native_unchanged()
    if setup['account'] is None:
        marker='climax:'+state['transaction']+':slot-'+digest(connection.encode())[:16]
        pending=dict(operation='account',role=setup['role'],name=setup['name'],marker=marker)
        observed=system.find_account(setup['name'])
        if state['pending'] is None:
            need(observed is None,'installation_account_exists');state['pending']=pending;checkpoint(journal,state,system)
        need(state['pending']==pending,'installation_pending_mismatch')
        system.installer_lease_check()
        if observed is None:system.create_account(setup['name'],marker);observed=system.find_account(setup['name'])
        need(observed is not None and observed['marker']==marker and observed['home']=='/nonexistent'
             and observed['shell']=='/usr/sbin/nologin','installation_account_custody')
        receipt=json.loads(payload_bytes(setup['before_hex']));account_row=observed['account']
        need(account_row['name']==setup['name'] and account_row['uid']>0 and account_row['gid']>0
             and account_row['uid'] not in {a['uid'] for a in receipt['accounts'].values()},'installation_account_alias')
        setup['account']=account_row
        receipt['accounts'][setup['role']]=account_row;receipt['connections'][connection]=dict(provider=provider,role=setup['role'])
        setup['after_hex']=canonical(receipt).hex();state['pending']=None;checkpoint(journal,state,system)
    else:
        observed=system.find_account(setup['name']);marker='climax:'+state['transaction']+':slot-'+digest(connection.encode())[:16]
        need(observed==dict(account=setup['account'],marker=marker,home='/nonexistent',shell='/usr/sbin/nologin'),'installation_account_changed')
    replace_managed_file(config/'accounts.json',payload_bytes(setup['before_hex']),payload_bytes(setup['after_hex']),system,
        token=state['transaction'],check=native_unchanged)
    if state['phase']=='account_setup':state['phase']='accounts_ready';checkpoint(journal,state,system)
    try:
        result=publish_slot(connection,application=application,application_generation=application_generation,admission=admission,
            project_id=project_id,host_ref=host_ref,system=system,expected_native_revision=expected_native_revision)
    except ValueError as error:
        raise ValueError(str(error)+'; '+review_required(setup)) from error
    return dict(result,backend_account=setup['account'],native_configuration_required=True,setup_request_sha256=digest(canonical(setup['request'])))


def publish_slot(connection, *, application, application_generation, admission, project_id, host_ref, system=None, expected_native_revision=None):
    system=system or System();need(NAMES.fullmatch(connection),'connection_slot_identity')
    locator,record,release,manifest=installed_inputs(system);config=system.path(CONFIG)
    receipt=json.loads(file_bytes(config/'accounts.json',system,uid=system.journal_uid,mode=0o644))
    original=json.loads(file_bytes(config/'install-plan.json',system,uid=system.journal_uid,mode=0o644))
    _plan(original['plan'],original['plan_sha256'])
    need(original['plan']['accounts']==locator['accounts'] and original['plan']['native_group']==locator['native_group']
         and original['plan']['layout']==locator['layout'],'installation_binding')
    target=registered_target(system,release,locator,host_ref,expected_native_revision)
    slot=installed_connection_slot(receipt,original['plan'],connection,application=application,
        application_generation=application_generation,admission=admission,project_id=project_id,target=target)
    need(account(slot['backend']['name'])==slot['backend'],'installation_account_changed')
    system.validate_slot(release,manifest,locator,slot)
    system.allowed_owners=frozenset(set(system.allowed_owners)|{slot['backend']['uid']})
    journal=config/('slot-transaction-'+connection+'.json');intent={'slot':slot,'release_sha256':slot['release_sha256']}
    if journal.exists() or journal.with_name(journal.name+'.pending').exists():
        state=recover_checkpoint(journal,system)
        if 'intent' not in state:
            need(state.get('phase')=='accounts_ready' and state.get('setup',{}).get('account')==slot['backend'] and state['pending'] is None,'connection_setup_incomplete')
            state['intent']=intent;state['phase']='preparing';checkpoint(journal,state,system)
        need(state['intent']==intent,'connection_slot_changed')
    else:
        state={'schema':'climax.slot-transaction/1','transaction':str(uuid.uuid4()),'intent':intent,'resources':[],'pending':None,'phase':'preparing'}
        checkpoint(journal,state,system)
    control=slot['native']['uid'];group=slot['native']['gid'];backend=slot['backend'];base=str(Path(slot['configuration_ref']).parent)
    directories=[('/etc/climax/connections',0,0,0o755),('/var/lib/climax/ipc',0,0,0o755),
        ('/var/lib/climax/ipc/authority',control,group,0o750),('/var/lib/climax/ipc/host',control,group,0o750),
        ('/var/lib/climax/connections',0,0,0o755),(base,backend['uid'],group,0o750),
        (slot['credential_root'],backend['uid'],backend['gid'],0o700),
        (str(Path(slot['audit_path']).parent),backend['uid'],backend['gid'],0o700)]
    for name,uid,gid,mode in directories:
        actual=system.path(name);known=resource_at_path(state,name) is not None
        if actual.exists() and not known and state['pending'] is None:
            # Shared endpoint parents from a prior slot are checked, never owned
            # by this slot or changed. Unique backend roots cannot be adopted.
            need(name in {row[0] for row in directories[:5]},'connection_resource_exists')
            with system.directory(actual) as fd:
                info=os.fstat(fd);system.assert_owner(info,uid,gid);need(stat.S_IMODE(info.st_mode)==mode,'connection_resource_changed')
        else:resource_directory(state,journal,system,name,uid,gid,mode)
    destination=config/'connections'/(connection+'.json');raw=canonical(slot)
    if destination.exists():need(file_bytes(destination,system,uid=system.journal_uid,mode=0o644)==raw,'connection_slot_changed')
    atomic_new_file(destination,raw,0o644,system,token=state['transaction'])
    state['phase']='slot_ready';checkpoint(journal,state,system)
    return {'slot':str(CONFIG/'connections'/(connection+'.json')),'slot_sha256':digest(raw),'native_admission_created':False,'provider_resources_created':False}


def installed_connection_slot(receipt, plan, connection, *, application, application_generation,
                              admission, project_id, target):
    """Root receipt for a proposed OS slot. Creates no native admission/grant."""
    need(receipt['schema']=='climax.installer-accounts/1' and receipt['operator']==plan['accounts']['operator']
         and receipt['release_sha256']==plan['release_sha256'] and receipt['native_group']==plan['native_group'],
         'installation_accounts_changed')
    need(NAMES.fullmatch(connection) and connection in receipt['connections'],'connection_slot_identity')
    entry=receipt['connections'][connection];backend=receipt['accounts'][entry['role']]
    for value in [admission,project_id]:need(isinstance(value,str) and re.fullmatch('[A-Za-z0-9][A-Za-z0-9._:/+-]{0,127}',value),'connection_slot_proposal')
    need(isinstance(application,str) and re.fullmatch('[A-Za-z0-9][A-Za-z0-9._-]{0,127}',application),'connection_slot_application')
    need(type(application_generation) is int and 1<=application_generation<=9007199254740991,'connection_slot_generation')
    need(set(target)=={'host_ref','host_generation','broker_ref','broker_generation'},'connection_slot_target')
    control=receipt['operator'];base='/var/lib/climax/connections/'+connection
    return {'schema':'climax.installed-connection-slot/1','release_sha256':plan['release_sha256'],
        'connection':connection,'provider':entry['provider'],'operator_uid':control['uid'],'backend':backend,
        'native':{'socket':'/var/lib/climax/ipc/authority/'+connection+'.sock','uid':control['uid'],
                  'gid':plan['native_group']['gid'],'application':application,'application_generation':application_generation},
        'admission':admission,'configuration_ref':base+'/projection.json','audit_path':base+'/audit/events.jsonl',
        'credential_root':base+'/credentials','broker':{'socket':'/var/lib/climax/ipc/host/native.sock','uid':control['uid'],
                  'project_id':project_id,'target':copy.deepcopy(target)},
        'launch_policy':{'path':str(CONFIG/'connection-launch-policy.json'),'instance':connection}}


def service_plan(package, manifest, locator, configuration, slots, status, primary, *, retain_connections=False, tailscale_enabled=None, initial_ready_observation=None):
    """Compose services only from exact native-ready status and installed slots."""
    sha=digest((package/'manifest.json').read_bytes());layout=locator['layout'];roles=locator['accounts']
    need(((status.get('schema')=='climax.activation-status/1' and status.get('launch_ready') is True)
          or (status.get('schema')=='climax.current-deployment/1' and status.get('current_bound') is True))
         and status.get('mode')=='active' and status.get('current')==sha and isinstance(status.get('domains',{}).get('authority'),dict)
         and status['domains']['authority'].get('owner') is not None,
         'native_setup_not_ready')
    authority=status.get('authority')
    need(isinstance(authority,dict) and authority.get('root')==layout['authority_root']
         and isinstance(authority.get('data'),str) and absolute(authority['data'])==Path(authority['data']), 'authority_service_binding')
    need(set(configuration['connections'])==set(slots) and
        ((not slots and primary is None) or (bool(slots) and primary in slots)),'service_primary_slot')
    policy_slots={}
    for identity,row in configuration['connections'].items():
        slot=slots[identity];settings=row['settings'];native=settings['native'];broker=slot['broker'];target=broker['target']
        need(slot['schema']=='climax.installed-connection-slot/1' and DIGEST.fullmatch(slot['release_sha256'])
             and slot['connection']==identity and slot['provider']==row['transport'] and slot['operator_uid']==roles['operator']['uid']
             and slot['backend']['uid']==row['peer_uid'] and slot['configuration_ref']==row['configuration_ref']
             and slot['native']=={key:native[key] for key in slot['native']}
             and slot['launch_policy']=={'path':layout['launch_policy'],'instance':identity},'service_slot_changed')
        expected_broker={target['host_ref']:{'socket':broker['socket'],'uid':broker['uid'],'project_id':broker['project_id'],
             'host_generation':target['host_generation'],'owner':{'broker_ref':target['broker_ref'],'broker_generation':target['broker_generation']}}}
        need(settings['brokers']==expected_broker and settings['boundary']['audit_path']==slot['audit_path'], 'service_slot_changed')
        policy_slots[identity]={'provider':slot['provider'],'account':slot['backend']['name'],
            'credential_root':slot['credential_root'],'audit_root':str(Path(slot['audit_path']).parent),'projection':slot['configuration_ref']}
    # The isolated predecessor planner has only this pure API and its manifest.
    product = 'climax' if any(row['path']=='product-version.json' for row in manifest['files']) else 'arch-gpt'
    policy=launch_policy(configuration,release_sha256=sha,runtime_root=package/'runtime/python/share'/product,
                         desired_view=layout['desired_view'],operator=roles['operator'],slots=policy_slots,manifest=manifest,release=package,
                         native_gid=locator['native_group']['gid'],runtime_host=status.get('runtime_host'))
    rows={row['path']:row for row in manifest['files']}
    for name,row in policy['instances'].items():
        if row['provider']=='tailscale':continue
        path='runtime/cloudflared' if row['provider']=='cloudflare_tunnel' else 'runtime/openai/tunnel-client-runtime'
        current={'path':str(package/path),'sha256':rows[path]['sha256']}
        need(row['client']==current,'service_client_not_packaged')
    first=slots[primary] if primary is not None else None;owner=Path(layout['authority_parent'])
    bindings={'RELEASE':str(package),'PYTHON':str(package/manifest['runtime_python']['path']),
        'OPERATOR_UID':roles['operator']['uid'],'NATIVE_GID':locator['native_group']['gid'],
        'AUTHORITY_ROOT':layout['authority_root'],'OPERATOR_SOCKET':str(owner/'operator.sock'),
        'APPLICATION_SOCKET':first['native']['socket'] if first else None,'BACKEND_UID':first['backend']['uid'] if first else None,
        'APPLICATION':first['native']['application'] if first else None,'CLOCK_UNCERTAINTY':0,'HOST_CONFIG':str(owner/'host-channel.json'),
        'TAILSCALE_CONFIG':str(owner/'tailscale-verifiers.json') if (any(row['transport']=='tailscale' for row in configuration['connections'].values()) if tailscale_enabled is None else tailscale_enabled) else None,
        'AUTHORITY_DATA':authority['data'] if authority['data']!=str(Path(layout['authority_root'])/'data') else None,
        'APPLICATION_LISTENERS':None,'AUTHORITY_ACTIVATION':str(Path(layout['host_root'])/'lifecycle/activation.json'),
        'HOST_UID':roles['host']['uid'],'HOST_ROOT':layout['host_root'],'HOSTNAME':locator['hostname'],
        'RELEASE_SHA':sha,'LAUNCH_POLICY':layout['launch_policy'],'DESIRED_VIEW':layout['desired_view']}
    if initial_ready_observation is not None:
        validate_initial_ready_observation(initial_ready_observation);require_initial_ready_reader(manifest)
    units=render_services(package,bindings,native_only=first is None,include_connections=bool(slots) or retain_connections,
        initial_ready_observation=initial_ready_observation)
    plan={'schema':'climax.service-publication-plan/1','release_sha256':sha,'activation_digest':status['activation_digest'],
          'launch_policy':policy,'units':{name:raw.decode() for name,raw in units.items()},'bindings':bindings}
    if initial_ready_observation is not None:
        plan.update(schema='climax.service-publication-plan/2',initial_ready_observation=copy.deepcopy(initial_ready_observation))
    return {'plan':plan,'plan_sha256':digest(canonical(plan))}


# Protocol 1 fixes projection semantics, including the literal unit templates.
# A target implementation can change without changing these authority bindings.
SERVICE_PLAN_LIMIT=1048576
LEGACY_INITIAL_READY_SHA='ec2d186a22fa02f01e484b5b6e04a987e6633368747c086ad07903b7ce8ac39d'
LEGACY_SERVICE_TEMPLATES={
    'climax-authority.service':'1e9cad9c41af3125571b838519088658fa882051dd4b69625ed7dfa8de7dfdc5',
    'climax-host.service':'179d8081ac31a69402780cce08b125fc5ebff7f53faf01cf51f069ef7a71c55c',
    'climax-connections.service':'9ed3acfdde60c4bbf62455f5d5c44e3fc2ec90be36e1fb79916f00b96b835318'}
PREVIOUS_INITIAL_READY_SHA='e1a58ec120cfd42d0fe757419dcc8f21b6935fe82f1087e7cc0927fb46160b03'
INITIAL_READY_TEMPLATE_SHA='441feafb9b6d1c9bdade8a837240fab5d2e620ed2d33760f4c7ff0092ab47519'
SERVICE_TEMPLATES={
    'climax-authority.service':'d9c152de71589baf0eef2cceb5acd98321c2bd4f8693c0e428baa1b6f7eca160',
    'climax-host.service':'1a597bb06beb38c8e19c7c2f6ea308e9976691cdf15137df424846e152e13e35',
    'climax-connections.service':'24c6acc271c02b1e3664d19c713e8a84514d64b7a918c933fee51b9dbd3a38eb'}
PREVIOUS_SERVICE_TEMPLATES={
    'climax-authority.service':'0fa410e9667713482ddc1f06cca3e2e124f0b18d56ab6c44e7d4d49d218adf6f',
    'climax-host.service':'f502a1f8fc0a760436e182c58984145dbc5250517715c61cef356297a77340a2',
    'climax-connections.service':'235506e295d575ee155319511b24ac2c476f710702d54766c7f55c281f922639'}


def service_plan_input(package,manifest,locator,configuration,slots,status,primary,*,retain_connections=False,tailscale_enabled=None,initial_ready_observation=None):
    value=dict(schema='climax.candidate-service-plan/1',release_sha256=digest((package/'manifest.json').read_bytes()),
        locator=locator,configuration=configuration,slots=slots,status=status,primary=primary,
        retain_connections=retain_connections,tailscale_enabled=tailscale_enabled)
    if initial_ready_observation is not None:
        validate_initial_ready_observation(initial_ready_observation);require_initial_ready_reader(manifest)
        value.update(schema='climax.candidate-service-plan/2',initial_ready_observation=copy.deepcopy(initial_ready_observation))
    need(len(canonical(value))<=SERVICE_PLAN_LIMIT,'candidate_service_plan_input_limit')
    return value


def validate_candidate_service_plan(result,package,manifest,value,*,with_projections=False):
    initial=value.get('initial_ready_observation');version=2 if initial is not None else 1
    if initial is not None:validate_initial_ready_observation(initial);require_initial_ready_reader(manifest)
    need(isinstance(result,dict) and set(result)==({'schema','request_sha256','plan','plan_sha256'}|({'connection_projections'} if with_projections else set()))
        and result['schema']=='climax.candidate-service-plan-result/'+str(version)
        and result['request_sha256']==digest(canonical(value)),'candidate_service_plan_response')
    plan=result['plan']
    need(isinstance(plan,dict) and set(plan)==({'schema','release_sha256','activation_digest','launch_policy','units','bindings'}|({'initial_ready_observation'} if version==2 else set()))
        and plan['schema']=='climax.service-publication-plan/'+str(version) and plan['release_sha256']==value['release_sha256']
        and result['plan_sha256']==digest(canonical(plan)),'candidate_service_plan_response')
    # An interrupted historical publication retains its entire template set.
    # Never mix predecessor and notification units in a single plan.
    templates = {name:digest((package/'services'/(name+'.in')).read_bytes()) for name in SERVICE_TEMPLATES}
    families = ((SERVICE_TEMPLATES, INITIAL_READY_TEMPLATE_SHA),
                (PREVIOUS_SERVICE_TEMPLATES, PREVIOUS_INITIAL_READY_SHA),
                (LEGACY_SERVICE_TEMPLATES, LEGACY_INITIAL_READY_SHA))
    initial_sha = next((sha for family, sha in families if templates == family), None)
    need(initial_sha is not None, 'candidate_service_plan_templates')
    if version==2:
        need(digest((package/'services/climax-host-initial-ready.service.in').read_bytes())==initial_sha,'candidate_service_plan_templates')
    expected=service_plan(package,manifest,value['locator'],value['configuration'],value['slots'],value['status'],value['primary'],
        retain_connections=value['retain_connections'],tailscale_enabled=value['tailscale_enabled'],initial_ready_observation=initial)['plan']
    locator=value['locator'];gid=locator['native_group']['gid']
    need(type(gid) is int and 0<=gid<=4294967295,'connection_configuration_group')
    # This is a fixed validation contract, not replacement of target output.
    expected['launch_policy']['configuration']=dict(path=locator['layout']['desired_view'],uid=locator['accounts']['operator']['uid'],gid=gid)
    need(canonical(plan)==canonical(expected),'candidate_service_plan_invariants')
    if with_projections:
        images=result['connection_projections']
        need(isinstance(images,dict) and set(images)==set(value['configuration']['connections']),'candidate_projection_response')
        for name,row in value['configuration']['connections'].items():
            expected=dict(schema='climax.connection-projection/3',settings=row['settings'],instance=row['instance'])
            need(canonical(images[name])==canonical(expected) and len(canonical(images[name]))<=262144,'candidate_projection_response')
        return plan,images
    return plan


def same_cohort_authority(old,new,locator):
    def projection(value):
        value=copy.deepcopy(value);value.pop('release_sha256');value.pop('runtime_root');value.pop('runtime_host',None)
        for instance in value['instances'].values():instance.pop('client')
        return value
    before=projection(old);after=projection(new);role=locator['accounts']['operator']
    legacy=dict(path=locator['layout']['desired_view'],uid=role['uid'],gid=role['gid'])
    current=dict(legacy,gid=locator['native_group']['gid'])
    if canonical(before['configuration'])==canonical(legacy) and canonical(after['configuration'])==canonical(current):
        before['configuration']=current
    return canonical(before)==canonical(after)


def cohort_slots(system,state,configuration,package,manifest,locator,*,readonly=False,observations=None):
    resources=resource_index(state);slots={}
    for name in sorted(configuration['connections']):
        need(NAMES.fullmatch(name) is not None,'connection_slot')
        path=CONFIG/'connections'/(name+'.json');raw=file_bytes(system.path(path),system,mode=0o644)
        slot=json.loads(raw);need(DIGEST.fullmatch(slot['release_sha256']),'cohort_slot_provenance')
        owned=resources.get(('installed_slot',str(path)))
        if owned is None:
            path_journal=system.path(CONFIG/('slot-transaction-'+name+'.json'))
            if readonly:
                need(observations is not None,'cohort_slot_observation_required')
                journal=observations.enter_context(checkpoint_observation(path_journal,system))
            else:journal=recover_checkpoint(path_journal,system)
            need(journal['phase']=='slot_ready' and journal['pending'] is None
                 and journal['intent']=={'slot':slot,'release_sha256':slot['release_sha256']},'cohort_slot_ownership')
        else:need(owned['sha256']==digest(raw),'managed_file_changed')
        system.validate_slot(package,manifest,locator,slot);slots[name]=slot
    return slots


def validate_cohort_projection(saved,state,locator,configuration,raw,slots):
    """Authenticate captured projection rows before using them as pure inputs."""
    from installer_state_adapter import latest_connection_files
    files=latest_connection_files(state,saved,configuration,raw)
    need(files is not saved['files'] or saved['configuration_sha256']==digest(raw),'cohort_configuration_changed')
    verifier_rows=[r for r in saved['files'] if r['kind']=='tailscale_verifiers']
    need(len(verifier_rows)<=1,'cohort_incomplete')
    transport_kinds=[row['kind'] for row in saved['files'] if row['kind'] in ['clients','operator_endpoint','native_execution','continuity_native']]
    allowed=cohort_paths(locator,configuration['connections'],saved['publication']['units'],verifier_rows[0]['gid'] if verifier_rows else None,material='material_volume' in state,transports=transport_kinds,
        projections=slots if any(r['kind']=='connection_projection' for r in saved['files']) or saved['phase']!='complete' else None)
    need({r['path'] for r in saved['files']}==set(allowed) and len(saved['files'])==len(allowed),'cohort_incomplete')
    for row in saved['files']:
        need(set(row)=={'kind','path','mode','uid','gid','before_hex','after_hex','before_sha256','after_sha256'}
            and all(type(row[k]) is int for k in ['mode','uid','gid']),'cohort_projection_changed')
        need((row['kind'],row['mode'],row['uid'],row['gid'])==allowed[row['path']]
             and (row['before_hex'] is None and row['before_sha256'] is None or row['before_hex'] is not None and digest(payload_bytes(row['before_hex']))==row['before_sha256'])
             and (row['after_hex'] is None and row['after_sha256'] is None and row['kind']=='native_execution' or row['after_hex'] is not None and digest(payload_bytes(row['after_hex']))==row['after_sha256']),'cohort_projection_changed')
    need(digest(canonical(cohort_description(saved['files'],saved['request']['current'],saved['transaction'])))==saved['cohort_sha256'],'cohort_projection_changed')
    from arch_gpt.configuration import decode
    for row in files:
        if row['kind']=='connection_projection':
            name=Path(row['path']).parent.name;desired=configuration['connections'][name]
            need(canonical(decode(payload_bytes(row['after_hex'])))==canonical(dict(schema='climax.connection-projection/3',
                settings=desired['settings'],instance=desired['instance'])),'cohort_projection_changed')
    continuity=(saved.get('reconfigure') or {}).get('continuity')
    protocol_rows=[row for row in saved['files'] if row['kind']=='continuity_native']
    need(bool(protocol_rows)==(continuity is not None),'continuity_projection_changed')
    if continuity is not None:
        validate_continuity_change(continuity)
        need(len(protocol_rows)==1 and payload_bytes(protocol_rows[0]['before_hex'])==payload_bytes(continuity['before_hex'])
            and payload_bytes(protocol_rows[0]['after_hex'])==payload_bytes(continuity['after_hex']),'continuity_projection_changed')
    rows={row['path']:row for row in saved['files']}
    for name,text in saved['publication']['units'].items():
        need(payload_bytes(rows[str(UNIT_DIR/name)]['after_hex'])==text.encode(),'cohort_projection_changed')



def validate_selected_recovery_dependencies(state,saved,locator,configuration,slots,manifest,*,finalized=False):
    """Fail closed on managed execution references outside the approved pair.

    This is logical inventory admission, not garbage collection. Before-images,
    slot release hashes, original-operation history and all physical roots remain
    untouched. The ordinary projection validators authenticate these inputs.
    """
    guided=state.get('guided_update',{});plan=guided.get('plan',{})
    if plan.get('request')!=saved['request']:return
    version=plan.get('schema')
    if version in ('climax.guided-update/7',PRESERVATION_FORMAT):
        from setup import validate_update_plan
        validate_update_plan(plan);require_guided_update_reader(manifest,version)
    if version in ('climax.guided-update/3','climax.guided-update/4','climax.guided-update/5','climax.guided-update/6','climax.guided-update/7',PRESERVATION_FORMAT):
        validate_startup_observation(plan.get('startup_observation'))
        if version in ('climax.guided-update/4','climax.guided-update/5') or version in ('climax.guided-update/6','climax.guided-update/7',PRESERVATION_FORMAT) and 'publisher_observation' in plan:
            need(validate_startup_observation(plan.get('publisher_observation'))['wait_ms']>0,
                'publisher_observation_policy')
        if version=='climax.guided-update/5' or version in ('climax.guided-update/6','climax.guided-update/7',PRESERVATION_FORMAT) and 'postcommit_observation' in plan:
            need(validate_startup_observation(plan.get('postcommit_observation'))['wait_ms']>0,
                'postcommit_observation_policy')
        if version=='climax.guided-update/6' or version in ('climax.guided-update/7',PRESERVATION_FORMAT) and 'initial_ready_observation' in plan:
            validate_initial_ready_observation(plan.get('initial_ready_observation'));require_initial_ready_reader(manifest)
        need(guided.get('approval')==digest(canonical(plan)),'retention_approval_changed')
    if version=='climax.guided-update/1' or version in ('climax.guided-update/3','climax.guided-update/4','climax.guided-update/5','climax.guided-update/6','climax.guided-update/7',PRESERVATION_FORMAT) and 'retention' not in plan:
        need('retention' not in plan,'retention_selection_changed');return
    retention=plan.get('retention');before=retention.get('before') if isinstance(retention,dict) else None
    need(version in ('climax.guided-update/2','climax.guided-update/3','climax.guided-update/4','climax.guided-update/5','climax.guided-update/6','climax.guided-update/7',PRESERVATION_FORMAT) and isinstance(retention,dict)
        and set(retention)=={'mode','before'} and retention['mode']=='selected-recovery'
        and isinstance(before,list) and all(isinstance(item,str) and DIGEST.fullmatch(item) for item in before)
        and before==sorted(set(before)),'retention_selection_changed')
    need(guided.get('approval')==digest(canonical(plan)),'retention_approval_changed')
    request=saved['request'];selected=sorted({request['candidate']}|({request['fallback']} if request['fallback'] else set()))
    need(request['retained']==selected,'retention_selection_changed')
    # /2 installations still resolve original release helpers. Do not infer that
    # immutable provenance is sufficient for these legacy executable bindings.
    need(saved['old'].get('schema')=='climax.installation/3','retention_legacy_dependency_requires_preservation')
    store=locator['layout']['release_store']
    need(store==str(RELEASES),'retention_release_store_unknown')
    def inspect(value,source):
        if isinstance(value,dict):
            for key,item in value.items():inspect(item,source+'.'+str(key))
        elif isinstance(value,list):
            for index,item in enumerate(value):inspect(item,source+'['+str(index)+']')
        elif isinstance(value,str):
            # JSON has already been decoded. Unit/command after-images are fixed
            # producer output, not an arbitrary shell-language dependency graph.
            for match in re.finditer(re.escape(store)+r'(?=/|$)',value):
                tail=value[match.end():]
                root=re.match(r'/([0-9a-f]{64})(?=/|[\s\"\']|$)',tail)
                need(root is not None,'retention_dependency_unknown:'+source)
                need(root[1] in selected,'retention_dependency_required:'+source+':'+store+'/'+root[1])
                fragment=re.split(r'[\s\"\']',tail,maxsplit=1)[0]
                need(not any(part in ['.','..'] for part in fragment.split('/')),
                    'retention_dependency_unknown:'+source)
    for row in saved['files']:
        inspect(row['path'],'destination')
        if row['after_hex'] is None or row['kind']=='workload_helper':continue
        raw=payload_bytes(row['after_hex'])
        try:text=raw.decode('utf-8')
        except UnicodeError:raise ValueError('retention_dependency_unknown:'+row['path'])
        if row['kind'] in ['unit','file']:inspect(text,row['path'])
        else:
            try:value=json.loads(text)
            except ValueError:raise ValueError('retention_dependency_unknown:'+row['path'])
            inspect(value,row['path'])
    inspect(configuration,'desired_configuration');inspect(slots,'installed_slots')
    if 'runtime_host_contract' in manifest:
        runtime=saved.get('runtime_host')
        need(not finalized or runtime is not None,'retention_runtime_dependency_missing')
        if runtime is not None:inspect(runtime,'stopped_runtime')
    else:
        dependencies=manifest.get('host_dependencies')
        need(isinstance(dependencies,list) and all(isinstance(row,dict) and isinstance(row.get('path'),str)
            for row in dependencies),'retention_legacy_dependency_unknown')
        inspect(dependencies,'manifest_host_dependencies')


def preflight_service_target(system,state,locator,status,release,expected,*,retained=None,reconfigure=None,prepared=None):
    """Pure compatibility gate, also usable before retained mounts/unit restore.

    The approved retained snapshot supplies removed authority-unit bytes; full
    prepare_cohort still checks restored destination preimages later.
    """
    raw=file_bytes(system.path(locator['layout']['desired_view']),system,uid=locator['accounts']['operator']['uid'],mode=0o600,limit=262144)
    configuration=json.loads(raw)
    with system.desired_configuration_pin(locator,raw) as check_desired, ExitStack() as observations:
        with installed_code_verification(release,expected) as manifest:
            from installer_state_adapter import SelectedState,require_storage_contract
            if type(state) is SelectedState:require_storage_contract(manifest)
            slots=cohort_slots(system,state,configuration,release,manifest,locator,readonly=True,observations=observations)
            unit_raw=None
            if retained is not None:
                rows=[r for r in retained['units'] if r['path']==str(UNIT_DIR/'climax-authority.service')]
                need(len(rows)==1,'reactivation_owned_units_changed');unit_raw=payload_bytes(rows[0]['after_hex'])
            if prepared is None:
                _,tailscale,_=prepare_verifiers(system,state,locator,release,manifest,configuration,reconfigure,unit_raw=unit_raw)
                retain_connections=resource_get(state,'unit',str(UNIT_DIR/'climax-connections.service')) is not None
            else:
                # A forward retry may already have published verifier/unit
                # after-images. Reconstruct pure proposed inputs from the exact
                # authenticated journal, never demand old live preimages again.
                validate_cohort_projection(prepared,state,locator,configuration,raw,slots)
                path=str(Path(locator['layout']['authority_parent'])/'tailscale-verifiers.json')
                selected=prepared['publication']['bindings']['TAILSCALE_CONFIG']
                need(selected in [None,path],'cohort_projection_changed');tailscale=selected is not None
                units=prepared['publication']['units'];authority=units['climax-authority.service'].encode()
                need(tailscale==((' --tailscale-config '+path+' ').encode() in authority),'cohort_projection_changed')
                rows=[r for r in prepared['files'] if r['kind']=='tailscale_verifiers']
                need(not tailscale or len(rows)==1,'cohort_projection_changed')
                if rows:
                    after=payload_bytes(rows[0]['after_hex']);value=json.loads(after)
                    need(canonical(value)==after,'cohort_projection_changed');system.validate_verifiers(release,locator,value)
                retain_connections='climax-connections.service' in units
            value=service_plan_input(release,manifest,locator,configuration,slots,
                dict(status,current=expected,activation_digest=None,mode='active'),state['service_publication']['primary'] if reconfigure is None else reconfigure['primary'],
                retain_connections=retain_connections,tailscale_enabled=tailscale,initial_ready_observation=initial_ready_for_services(system,state,prepared))
            if retained is None:
                plan=system.candidate_service_plan(release,manifest,value)
            else:
                plan,images=system.candidate_service_plan(release,manifest,value,with_projections=True)
                known=resource_index(state)
                from arch_gpt.configuration import decode
                for name,slot in slots.items():
                    path=slot['configuration_ref'];uid=slot['backend']['uid'];gid=slot['native']['gid']
                    raw_image=read_connection_projection(system.path(path),system,uid,gid)
                    owned=known.get(('connection_projection',path))
                    need((owned is None or digest(raw_image)==owned['sha256']) and canonical(decode(raw_image))==canonical(images[name]),
                        'connection_projection_retention_changed')
                    system.validate_connection_projection(release,manifest,configuration['connections'][name],system.path(path))
                    need(read_connection_projection(system.path(path),system,uid,gid)==raw_image,'connection_projection_changed')
            system.validate_cohort_policy(release,manifest,locator,plan['launch_policy'],configuration,configuration_only=True)
        check_desired()
    return plan


def publish_services(primary=None, system=None, *, start=False):
    """Explicit installation-selected root action; never an ordinary CLI spawn."""
    system=system or System();config=system.path(CONFIG)
    state=recover_checkpoint(config/'install-transaction.json',system);plan=state['plan'];_plan(plan,state['plan_sha256'])
    need(state.get('service_refresh',{}).get('phase','complete')=='complete','service_refresh_recovery_required')
    need(not state.get('services_start_requested',False) and state['phase']!='services_start_requested',
        'stopped_cohort_reconfiguration_required')
    need(all(system.inactive(name,allow_missing=True) for name in OWNED_UNITS),'stopped_cohort_reconfiguration_required')
    locator=json.loads(file_bytes(config/'installation.json',system,uid=system.journal_uid,mode=0o644))
    require_no_admin_rebind(system,Path(locator['layout']['host_root']))
    roles=locator['accounts'];system.allowed_owners=frozenset(set(system.allowed_owners)|{r['uid'] for r in roles.values()})
    record=json.loads(file_bytes(system.path(Path(locator['layout']['host_root'])/'installation.json'),system,
                                uid=roles['host']['uid'],mode=0o600))
    need(record.get('schema')=='climax.installation/3' and record['release_store']==str(RELEASES),'native_setup_not_ready')
    package=system.path(RELEASES/record['release']);manifest=validate_package(package,record['release'],purpose=record.get('purpose','production'));system.privileged(manifest,purpose=record.get('purpose','production'))
    verify_installed_code(package,record['release'])
    status=system.control_command(package,manifest,locator,'activation-status')
    configuration_raw=file_bytes(system.path(locator['layout']['desired_view']),system,uid=roles['operator']['uid'],mode=0o600,limit=262144)
    configuration=json.loads(configuration_raw)
    need(configuration.get('schema')=='climax.configuration/3' and isinstance(configuration.get('connections'),dict)
         and all(NAMES.fullmatch(name) for name in configuration['connections']),'connection_configuration_version')
    with system.desired_configuration_pin(locator,configuration_raw) as check_desired, installed_code_verification(package,record['release']):
        slots=cohort_slots(system,state,configuration,package,manifest,locator)
        value=service_plan_input(package,manifest,locator,configuration,slots,status,primary,initial_ready_observation=initial_ready_for_services(system,state))
        publication,images=system.candidate_service_plan(package,manifest,value,with_projections=True)
        def stopped():
            check_desired()
            need(all(system.inactive(name,allow_missing=True) for name in OWNED_UNITS),'stopped_cohort_reconfiguration_required')
            need(system.control_command(package,manifest,locator,'activation-status')==status,'activation_changed_before_service_start')
        captured=state.get('initial_connection_publication')
        if captured is None:
            need(not configuration['connections'] or state['pending'] is None and not next(resource_rows(state,'unit'),None) is not None,
                'legacy_prepared_cohort_requires_original_producer')
            files=prepare_connection_projections(system,state,locator,configuration,slots,images,package,manifest,
                token=plan['transaction'],allow_missing=True)
            captured=dict(configuration_sha256=digest(configuration_raw),release=record['release'],primary=primary,files=files)
            state['initial_connection_publication']=captured;stopped();checkpoint(config/'install-transaction.json',state,system)
        need(captured['configuration_sha256']==digest(configuration_raw) and captured['release']==record['release']
            and captured['primary']==primary,'connection_projection_intent_changed')
        expected=cohort_paths(locator,slots,projections=slots)
        need({row['path'] for row in captured['files']}=={slot['configuration_ref'] for slot in slots.values()}
            and len(captured['files'])==len(slots),'connection_projection_intent_changed')
        for row in captured['files']:
            name=Path(row['path']).parent.name
            need((row['kind'],row['mode'],row['uid'],row['gid'])==expected[row['path']]
                and payload_bytes(row['after_hex'])==canonical(images[name])
                and row['after_sha256']==digest(payload_bytes(row['after_hex']))
                and (row['before_hex'] is None and row['before_sha256'] is None or row['before_hex'] is not None
                    and digest(payload_bytes(row['before_hex']))==row['before_sha256']),'connection_projection_intent_changed')
            verify_connection_projection(row,system)
            publish_connection_projection(row,system,token=plan['transaction'],check=stopped)
            owned=resource_get(state,'connection_projection',row['path'])
            if owned is None:owned={'kind':'connection_projection','path':row['path']};state['resources'].append(owned)
            owned.update(sha256=row['after_sha256'],mode=row['mode'],uid=row['uid'],gid=row['gid'])
            checkpoint(config/'install-transaction.json',state,system)
        validate_final_connection_projections(system,package,manifest,configuration,captured['files'])
        stopped()
        if primary is None:
            omitted='climax-connections.service'
            need(not system.path(UNIT_DIR/omitted).exists() and not system.path(UNIT_DIR/omitted).is_symlink()
                 and system.missing_unit(omitted),'service_unowned_unit')
        # Parent directories and secret references are validated by the exact same
        # installed allowlist consumer before any privileged service publication.
        from arch_gpt.connection_launch_policy import LaunchPolicy,verify_release_clients
        policy_path=system.path(locator['layout']['launch_policy']);raw=canonical(publication['launch_policy'])
        pending_policy=policy_path.with_name('.connection-launch-policy.'+digest(raw)+'.pending')
        atomic_new_file(pending_policy,raw,0o644,system,token=plan['transaction'])
        from runtime_contract import runtime_share
        runtime_root=package/runtime_share(manifest)
        admitted=LaunchPolicy(pending_policy,runtime_root,record['release'])
        try:
            verify_release_clients(admitted.value,runtime_root,package,manifest)
            for name,row in configuration['connections'].items():admitted.verify(name,row)
        finally:admitted.close()
        if policy_path.exists():
            need(file_bytes(policy_path,system,uid=system.journal_uid,mode=0o644)==raw,'managed_policy_update_required')
            with system.directory(policy_path.parent) as parent:os.unlink(pending_policy.name,dir_fd=parent);os.fsync(parent)
        else:
            intent={'operation':'publish_policy','path':locator['layout']['launch_policy'],'sha256':digest(raw)}
            need(state['pending'] is None or state['pending']==intent,'installation_recovery_required')
            state['pending']=intent;checkpoint(config/'install-transaction.json',state,system)
            with system.directory(policy_path.parent) as parent:
                os.rename(pending_policy.name,policy_path.name,src_dir_fd=parent,dst_dir_fd=parent);os.fsync(parent)
        if state['pending']=={'operation':'publish_policy','path':locator['layout']['launch_policy'],'sha256':digest(raw)}:
            state['resources'].append({'kind':'launch_policy','path':locator['layout']['launch_policy'],'sha256':digest(raw)})
            state['pending']=None;checkpoint(config/'install-transaction.json',state,system)
        for field in ['HOST_CONFIG','TAILSCALE_CONFIG']:
            name=publication['bindings'][field]
            if name is not None:file_bytes(system.path(name),system,uid=roles['operator']['uid'],mode=0o600,limit=262144)
        for name,text in publication['units'].items():
            path=system.path(UNIT_DIR/name);raw=text.encode();old=resource_get(state,'unit',str(UNIT_DIR/name))
            intent={'operation':'publish_unit','path':str(UNIT_DIR/name),'sha256':digest(raw)}
            if old is not None:
                need(path.exists() and old['sha256']==digest(raw) and
                     file_bytes(path,system,uid=system.journal_uid,mode=0o644)==raw,'managed_unit_update_required')
                # A retry can be holding a later unit's publication intent. Earlier
                # completed units must not clear that intent before it is reconciled.
                continue
            need(state['pending'] is None or state['pending']==intent,'installation_recovery_required')
            if state['pending'] is None:
                need(not path.exists() and not path.is_symlink(),'managed_unit_exists')
                state['pending']=intent;checkpoint(config/'install-transaction.json',state,system)
            atomic_new_file(path,raw,0o644,system,token=plan['transaction'])
            state['resources'].append({'kind':'unit','path':str(UNIT_DIR/name),'sha256':digest(raw)})
            state['pending']=None;checkpoint(config/'install-transaction.json',state,system)
        system.service('daemon-reload',None)
        need(system.control_command(package,manifest,locator,'activation-status')==status,'activation_changed_before_service_start')
        stopped();validate_final_connection_projections(system,package,manifest,configuration,captured['files'])
        # Persist the complete stopped publication before any uncertain start.
        # A failed first enable/start must remain recoverable through the existing
        # stopped-cohort transaction, which requires this ownership/phase record.
        state['phase']='services_published';state['services_activated']=False
        state['services_start_requested']=False
        state['service_publication']={'release_sha256':record['release'],'activation_digest':status['activation_digest'],'primary':primary,**published_initial_ready(publication)}
        checkpoint(config/'install-transaction.json',state,system)
        if start:
            # An uncertain start is never treated as a never-started initial cohort.
            state['phase']='services_start_requested';state['services_start_requested']=True
            checkpoint(config/'install-transaction.json',state,system)
            for name in publication['units']:system.service('enable',name);system.service('start',name)
        return {'services_published':True,'services_activated':False,'services_start_requested':start,'readiness':'not_observed','providers':sorted({r['transport'] for r in configuration['connections'].values()})}

def replace_managed_file(path, before, after, system, *, token, check, mode=0o644, uid=0, gid=0):
    """Replace only a journal-admitted exact old file, or acknowledge exact new.

    Both names live beneath protected root-owned parents and the installer lease.
    Reuse the common held-inode barriers, including after rename-before-ack.
    No generated partial bytes are repaired at an existing managed destination.
    """
    actual=file_bytes(path,system,uid=uid,mode=mode)
    need(actual in [before,after],'managed_file_changed')
    temporary=path.with_name('.climax-refresh-'+token+'-'+digest(after))
    if actual!=after:
        atomic_new_file(temporary,after,mode,system,uid,gid,token=token)
        new=sync_verified_file(temporary,after,mode,system,uid,gid)
        old=sync_verified_file(path,before,mode,system,uid,gid)
        check()
        with system.directory(path.parent) as parent:
            for name,identity in [(path.name,old),(temporary.name,new)]:
                info=os.stat(name,dir_fd=parent,follow_symlinks=False)
                need((info.st_dev,info.st_ino,info.st_nlink)==(identity['device'],identity['inode'],1),'managed_file_changed')
            # Repeat the byte check after the native inspection, which may take
            # time. The root-only ancestry and common installer lease protect
            # these names; this is not coordination with arbitrary root edits.
            need(file_bytes(path,system,uid=uid,mode=mode)==before,'managed_file_changed')
            os.replace(temporary.name,path.name,src_dir_fd=parent,dst_dir_fd=parent);os.fsync(parent)
    sync_verified_file(path,after,mode,system,uid,gid)
    if temporary.exists() or temporary.is_symlink():
        sync_verified_file(temporary,after,mode,system,uid,gid)
        with system.directory(path.parent) as parent:os.unlink(temporary.name,dir_fd=parent);os.fsync(parent)


def refresh_services(*args,**kwargs):
    raise ValueError('stopped_cohort_switch_required')


WORKLOAD_POLICY = CONFIG/'workload-launcher.json'
WORKLOAD_HELPER = Path('/usr/libexec/climax/climax-workload-launcher')


def cohort_description(rows, release, transaction):
    return dict(schema='climax.root-cohort/1',transaction_id=transaction,release_sha256=release,
        files=[{k:row[k] for k in ['kind','path','mode','uid','gid','before_sha256','after_sha256']} for row in rows])


def cohort_paths(locator, names, units=None, verifier_gid=None, *, material=False, transports=(), projections=None):
    # All destinations are selected by installed product constants. Never accept
    # a path, owner, mode or command supplied by the unprivileged child.
    need(locator['layout']['launch_policy']==str(CONFIG/'connection-launch-policy.json'),'cohort_fixed_policy')
    need(units is None or set(units) in [{OWNED_UNITS[0]},set(OWNED_UNITS[:2]),set(OWNED_UNITS)],'cohort_fixed_units')
    result={str(CONFIG/'connection-launch-policy.json'):('launch_policy',0o644,0,0),
        str(WORKLOAD_POLICY):('workload_policy',0o640,0,locator['native_group']['gid']),
        str(WORKLOAD_HELPER):('workload_helper',0o4755,0,0),
        str(PUBLIC_COMMAND):('file',0o755,0,0)}
    result.update({str(UNIT_DIR/name):('unit',0o644,0,0) for name in (units if units is not None else (OWNED_UNITS if names else OWNED_UNITS[:2]))})
    if verifier_gid is not None:
        need(type(verifier_gid) is int and verifier_gid>=0,'cohort_verifier_group')
        result[str(Path(locator['layout']['authority_parent'])/'tailscale-verifiers.json')]=('tailscale_verifiers',0o600,locator['accounts']['host']['uid'],verifier_gid)
    if units is not None and set(units)=={OWNED_UNITS[0]}:result.pop(str(CONFIG/'connection-launch-policy.json'))
    if material:result.update({str(UNIT_DIR/name):('unit',0o644,0,0) for name in MATERIAL_UNITS})
    paths={'clients':'clients.json','operator_endpoint':'operator-execution.json','native_execution':'native-execution.json','continuity_native':'native.json'}
    need(set(transports)<=set(paths),'cohort_transport_projection')
    result.update({str(Path(locator['layout']['host_root'])/'config'/paths[k]):(k,0o600,locator['accounts']['host']['uid'],locator['native_group']['gid']) for k in transports})
    need(all(NAMES.fullmatch(name) for name in names),'connection_slot_identity')
    if projections is not None:
        need(set(projections)==set(names),'connection_projection_slots')
        for name,slot in projections.items():
            path='/var/lib/climax/connections/'+name+'/projection.json'
            need(slot['configuration_ref']==path and slot['connection']==name
                and slot['native']['gid']==locator['native_group']['gid'],'connection_projection_slot')
            result[path]=('connection_projection',0o640,slot['backend']['uid'],slot['native']['gid'])
    return result


# Backend-owned generated entries have a different contract from root-owned
# managed files: authorized name replacement, never preservation of backend edits.
CONNECTION_ROOT=Path('/var/lib/climax/connections')
PROJECTION_FIELDS=('st_dev','st_ino','st_uid','st_gid','st_mode','st_nlink','st_size','st_mtime_ns','st_ctime_ns')


def projection_stamp(info):
    return tuple(getattr(info,key) for key in PROJECTION_FIELDS)


@contextmanager
def connection_projection_parents(path,system,uid,gid):
    """Hold every no-follow ancestor and exact backend parent/name binding."""
    base=system.path(CONNECTION_ROOT)
    need(path.name=='projection.json' and path.parent.parent==base
        and NAMES.fullmatch(path.parent.name),'connection_projection_path')
    held=[];proof=[]
    try:
        fd=os.open(system.anchor,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW|os.O_CLOEXEC);held.append(fd)
        root=os.fstat(fd);system.assert_owner(root,0,0)
        need(not root.st_mode & 0o022,'connection_projection_parent')
        for name in path.parent.relative_to(system.anchor).parts:
            parent=fd
            fd=os.open(name,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW|os.O_CLOEXEC,dir_fd=parent);held.append(fd)
            info=os.fstat(fd)
            backend=len(held)==len(path.parent.relative_to(system.anchor).parts)+1
            if backend:
                system.assert_owner(info,uid,gid)
                need(stat.S_IMODE(info.st_mode)==0o750,'connection_projection_parent')
            else:
                system.assert_owner(info,0,0)
                need(not info.st_mode & 0o022,'connection_projection_parent')
            proof.append((parent,name,fd,(info.st_dev,info.st_ino,info.st_uid,info.st_gid,info.st_mode)))
        def check():
            current=os.stat(system.anchor,follow_symlinks=False)
            need((current.st_dev,current.st_ino,current.st_uid,current.st_gid,current.st_mode)==
                (root.st_dev,root.st_ino,root.st_uid,root.st_gid,root.st_mode),'connection_projection_parent_changed')
            for parent,name,child,identity in proof:
                current=os.fstat(child);named=os.stat(name,dir_fd=parent,follow_symlinks=False)
                need((current.st_dev,current.st_ino,current.st_uid,current.st_gid,current.st_mode)==identity
                    and (named.st_dev,named.st_ino,named.st_uid,named.st_gid,named.st_mode)==identity,'connection_projection_parent_changed')
        check();yield fd,held[-2],check;check()
    finally:
        for fd in reversed(held):os.close(fd)


@contextmanager
def connection_projection_file(parent,name,system,uid,gid,*,missing=False,check_exit=True):
    """Exact regular, single-link 0640 FD/name/bytes; no existing inode repair."""
    try:fd=os.open(name,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK|os.O_CLOEXEC,dir_fd=parent)
    except FileNotFoundError:
        need(missing,'connection_projection_missing')
        def check_absent():
            try:os.stat(name,dir_fd=parent,follow_symlinks=False)
            except FileNotFoundError:return
            raise ValueError('connection_projection_changed')
        check_absent();yield None,None,check_absent
        if check_exit:check_absent()
        return
    try:
        before=os.fstat(fd);system.assert_owner(before,uid,gid)
        need(stat.S_ISREG(before.st_mode) and before.st_nlink==1 and stat.S_IMODE(before.st_mode)==0o640
            and before.st_size<=262144,'connection_projection_custody')
        raw=os.pread(fd,262145,0)
        def check():
            after=os.fstat(fd);named=os.stat(name,dir_fd=parent,follow_symlinks=False)
            need(len(raw)==before.st_size and projection_stamp(before)==projection_stamp(after)==projection_stamp(named)
                and os.pread(fd,262145,0)==raw,'connection_projection_changed')
        check();yield fd,raw,check
        if check_exit:check()
    finally:os.close(fd)


def read_connection_projection(path,system,uid,gid,*,missing=False):
    with connection_projection_parents(path,system,uid,gid) as (parent,_,parents):
        with connection_projection_file(parent,path.name,system,uid,gid,missing=missing) as (_,raw,check):
            parents();check();return raw


@contextmanager
def connection_projection_stage(base,system,*,create=False):
    name='.climax-projections'
    if create:
        try:os.mkdir(name,0o700,dir_fd=base)
        except FileExistsError:pass
        os.fsync(base)
    fd=os.open(name,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW|os.O_CLOEXEC,dir_fd=base)
    try:
        original=os.fstat(fd);system.assert_owner(original,0,0)
        need(stat.S_IMODE(original.st_mode)==0o700 and original.st_dev==os.fstat(base).st_dev,'connection_projection_staging')
        def check():
            held=os.fstat(fd);named=os.stat(name,dir_fd=base,follow_symlinks=False)
            need((held.st_dev,held.st_ino,held.st_uid,held.st_gid,held.st_mode)==
                (original.st_dev,original.st_ino,original.st_uid,original.st_gid,original.st_mode)==
                (named.st_dev,named.st_ino,named.st_uid,named.st_gid,named.st_mode),'connection_projection_staging')
        check();yield fd,check;check()
    finally:os.close(fd)


def connection_projection_pending(path,raw,token):
    need(re.fullmatch(r'[a-zA-Z0-9_-]{1,96}',token),'installer_publication_token')
    return token+'-'+digest(str(path).encode())+'-'+digest(raw)+'.pending'


def stage_connection_projection(path,raw,system,uid,gid,*,token):
    """Private generated staging only; partial files never reach the backend."""
    name=connection_projection_pending(path,raw,token)
    with connection_projection_parents(path,system,uid,gid) as (destination,base,parents):
        with connection_projection_stage(base,system,create=True) as (source,stage):
            need(os.fstat(source).st_dev==os.fstat(destination).st_dev,'connection_projection_filesystem')
            try:
                fd=os.open(name,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK|os.O_CLOEXEC,dir_fd=source)
            except FileNotFoundError:fd=None
            if fd is not None:
                try:
                    info=os.fstat(fd);named=os.stat(name,dir_fd=source,follow_symlinks=False)
                    need(stat.S_ISREG(info.st_mode) and info.st_nlink==1
                        and projection_stamp(info)==projection_stamp(named),'connection_projection_staging')
                    # Only our generated private pending name is recoverable.
                    # Refuse foreign metadata even beneath this private parent.
                    need(stat.S_IMODE(info.st_mode) in [0o600,0o640],'connection_projection_staging')
                    try:system.assert_owner(info,uid,gid)
                    except ValueError:
                        system.assert_owner(info,0,0)
                        need(stat.S_IMODE(info.st_mode)==0o600,'connection_projection_staging')
                    # Never change permissions or ownership on an existing inode.
                    complete=False
                    try:
                        system.assert_owner(info,uid,gid)
                        complete=stat.S_IMODE(info.st_mode)==0o640 and info.st_size==len(raw) and os.pread(fd,len(raw)+1,0)==raw
                    except ValueError:pass
                    if not complete:
                        parents();stage()
                        need(projection_stamp(os.fstat(fd))==projection_stamp(os.stat(name,dir_fd=source,follow_symlinks=False)),
                            'connection_projection_staging')
                        os.unlink(name,dir_fd=source);os.fsync(source)
                finally:os.close(fd)
            else:complete=False
            if not complete:
                fd=os.open(name,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW|os.O_CLOEXEC,0o600,dir_fd=source)
                try:
                    with os.fdopen(fd,'wb',closefd=False) as file:file.write(raw);file.flush()
                    system.owner_fd(fd,uid,gid);os.fchmod(fd,0o640);os.fsync(fd)
                finally:os.close(fd)
            with connection_projection_file(source,name,system,uid,gid) as (fd,actual,check):
                need(actual==raw,'connection_projection_changed');os.fsync(fd);check();parents();stage();os.fsync(source)
    return path.parent.parent/'.climax-projections'/name


def verify_connection_projection(row,system,*,final=False,sync=False):
    path=system.path(row['path']);before=payload_bytes(row['before_hex']) if row['before_hex'] is not None else None
    after=payload_bytes(row['after_hex'])
    with connection_projection_parents(path,system,row['uid'],row['gid']) as (parent,base,parents):
        with connection_projection_file(parent,path.name,system,row['uid'],row['gid'],missing=not final and before is None) as (fd,raw,check):
            need(raw==after if final else raw in [before,after],'connection_projection_changed')
            if sync:
                need(final and fd is not None,'connection_projection_missing')
                with connection_projection_stage(base,system) as (source,stage):
                    need(os.fstat(source).st_dev==os.fstat(parent).st_dev,'connection_projection_filesystem')
                    os.fsync(fd);check();parents();stage();os.fsync(parent);os.fsync(source)
            check();parents()


def publish_connection_projection(row,system,*,token,check):
    """Replace this generated name; this deliberately is not an inode CAS."""
    path=system.path(row['path']);before=payload_bytes(row['before_hex']) if row['before_hex'] is not None else None
    after=payload_bytes(row['after_hex']);uid=row['uid'];gid=row['gid']
    name=connection_projection_pending(path,after,token)
    check()
    with connection_projection_parents(path,system,uid,gid) as (destination,base,parents):
        with connection_projection_stage(base,system) as (source,stage):
            need(os.fstat(source).st_dev==os.fstat(destination).st_dev,'connection_projection_filesystem')
            # Keep the observed destination FD alive up to replacement. The
            # generated-entry contract does not claim rename has inode-CAS.
            with ExitStack() as held:
                old,actual,old_check=held.enter_context(connection_projection_file(destination,path.name,system,uid,gid,missing=before is None,check_exit=False))
                need(actual in [before,after],'connection_projection_changed')
                if actual!=after:
                    fresh,raw,new_check=held.enter_context(connection_projection_file(source,name,system,uid,gid,check_exit=False))
                    need(raw==after,'connection_projection_changed')
                    os.fsync(fresh);check();parents();stage();old_check();new_check()
                    os.replace(name,path.name,src_dir_fd=source,dst_dir_fd=destination)
                    os.fsync(destination);os.fsync(source)
                else:
                    os.fsync(old);old_check();parents();stage();os.fsync(destination);os.fsync(source)
                    try:os.stat(name,dir_fd=source,follow_symlinks=False)
                    except FileNotFoundError:pass
                    else:
                        with connection_projection_file(source,name,system,uid,gid,check_exit=False) as (_,raw,pending_check):
                            need(raw==after,'connection_projection_changed');pending_check();parents();stage()
                            os.unlink(name,dir_fd=source);os.fsync(source)
            parents();stage()
    verify_connection_projection(row,system,final=True,sync=True)
    check()


def prepare_connection_projections(system,state,locator,configuration,slots,images,release,manifest,*,token,allow_missing=False,repair_missing=False,retain=False):
    known=resource_index(state);files=[]
    allowed=cohort_paths(locator,slots,projections=slots)
    from arch_gpt.configuration import decode
    for name,row in configuration['connections'].items():
        slot=slots[name];path=slot['configuration_ref'];kind,mode,uid,gid=allowed[path]
        after=canonical(images[name]);before=read_connection_projection(system.path(path),system,uid,gid,missing=allow_missing)
        owned=known.get((kind,path))
        need(before is not None or owned is None or repair_missing,'connection_projection_missing')
        if before is not None:
            if owned is not None:need(digest(before)==owned['sha256'],'connection_projection_owned_changed')
            else:need(canonical(decode(before))==canonical(images[name]),'connection_projection_legacy_changed')
        if retain:
            need(before is not None and canonical(decode(before))==canonical(images[name]),'connection_projection_retention_changed')
            after=before
        prepared=dict(kind=kind,path=path,mode=mode,uid=uid,gid=gid,before_hex=before.hex() if before is not None else None,
            after_hex=after.hex(),before_sha256=digest(before) if before is not None else None,after_sha256=digest(after))
        staged=stage_connection_projection(system.path(path),after,system,uid,gid,token=token)
        system.validate_connection_projection(release,manifest,row,staged)
        files.append(prepared)
    return files


def validate_final_connection_projections(system,release,manifest,configuration,files,*,code=None):
    selected=[row for row in files if row['kind']=='connection_projection']
    if not selected:return
    # The target reader executes only inside this exact checked owner scope.
    # A caller without a live scope still performs full fresh admission.
    expected=digest(canonical(manifest))
    with (installed_code_scope(release,expected) if code is None else nullcontext(code)) as verified:
        need(verified.check(release,expected)==manifest,'installed_code_changed')
        for saved in selected:
            need(verified.check(release,expected)==manifest,'installed_code_changed')
            verify_connection_projection(saved,system,final=True)
            name=Path(saved['path']).parent.name
            system.validate_connection_projection(release,manifest,configuration['connections'][name],system.path(saved['path']))
            verify_connection_projection(saved,system,final=True)
            need(verified.check(release,expected)==manifest,'installed_code_changed')


def prepare_verifiers(system,state,locator,package,manifest,configuration,reconfigure,*,unit_raw=None):
    """Only the explicitly reviewed named verifier may change; omission preserves."""
    path=Path(locator['layout']['authority_parent'])/'tailscale-verifiers.json';actual=system.path(path)
    old_unit=system.path(UNIT_DIR/'climax-authority.service')
    if unit_raw is None:unit_raw=file_bytes(old_unit,system,mode=0o644)
    owned=resource_get(state,'unit',str(UNIT_DIR/'climax-authority.service'))
    need(owned is not None and owned['sha256']==digest(unit_raw),'cohort_file_not_owned')
    enabled=(' --tailscale-config '+str(path)+' ').encode() in unit_raw
    review=reconfigure.get('verifier') if reconfigure is not None else None
    remembered=state.get('tailscale_verifiers')
    if review is None and not enabled and remembered is None:return None,False,None
    before=None;old_instances={};gid=locator['native_group']['gid'];uid=locator['accounts']['host']['uid']
    if actual.exists() or actual.is_symlink():
        before=file_bytes(actual,system,uid=uid,mode=0o600,limit=262144);meta=actual.lstat();gid=meta.st_gid
        old=json.loads(before);need(canonical(old)==before and old.get('schema')=='climax.tailscale-verifiers/1' and set(old)=={'schema','instances'}
            and isinstance(old['instances'],dict),'tailscale_verifiers_changed');old_instances=old['instances']
        if remembered is not None:need(remembered==dict(sha256=digest(before),gid=gid),'tailscale_verifiers_changed')
    else:need(not enabled and remembered is None,'tailscale_verifiers_changed')
    if review is None:after=before
    else:
        need(set(review)=={'schema','connection','expected_previous_sha256','configuration','configuration_sha256','control_revision','desired_revision','desired_sha256'}
            and review['schema']=='climax.tailscale-verifier-review/1' and NAMES.fullmatch(review['connection'])
            and all(review[k]==reconfigure[k] for k in ['control_revision','desired_revision','desired_sha256'])
            and review['expected_previous_sha256']==(digest(before) if before is not None else None),'tailscale_verifier_review_changed')
        proposed=review['configuration'];need(isinstance(proposed,dict) and set(proposed)=={'schema','instances'}
            and proposed['schema']=='climax.tailscale-verifiers/1' and isinstance(proposed['instances'],dict),'tailscale_verifier_review_changed')
        name=review['connection'];new_instances=proposed['instances']
        need({k:v for k,v in old_instances.items() if k!=name}=={k:v for k,v in new_instances.items() if k!=name}
            and (name in old_instances or name in new_instances),'tailscale_verifier_scope')
        if name in new_instances:
            slot=json.loads(file_bytes(system.path(CONFIG/'connections'/(name+'.json')),system,mode=0o644))
            system.validate_slot(package,manifest,locator,slot)
            need(slot['connection']==name and slot['provider']=='tailscale' and new_instances[name].get('application')==slot['native']['application'],'tailscale_verifier_slot')
        after=canonical(proposed);need(digest(after)==review['configuration_sha256'],'tailscale_verifier_review_changed');enabled=bool(new_instances)
    need(after is not None,'tailscale_verifiers_changed');system.validate_verifiers(package,locator,json.loads(after))
    # GID on an admitted private file is preserved exactly; a new file uses API GID.
    return ('tailscale_verifiers',str(path),after,before),enabled,gid


def prepare_cohort(system,state,locator,record,package,manifest,configuration,status,request,*,reconfigure=None,retain=False):
    previous=state['service_publication'];primary=previous['primary'] if reconfigure is None else reconfigure['primary'];resources=resource_index(state)
    need(previous['release_sha256']==record['release'] and previous['activation_digest']==record['activation_digest'],'cohort_previous_publication')
    slots={};targets=[]
    if ('file',str(PUBLIC_COMMAND)) in resources:
        before=file_bytes(system.path(PUBLIC_COMMAND),system,mode=0o755)
        need(before==command_launcher({'release_sha256':record['release']}),'cohort_command_changed')
        targets.append(('file',str(PUBLIC_COMMAND),command_launcher({'release_sha256':request['current']}),before))
    else:need('setup' not in state,'cohort_command_missing')
    slots=cohort_slots(system,state,configuration,package,manifest,locator)
    # Only code pins move. Native authorities, listeners, desired configuration,
    # grants and exact workload target/profile remain byte-for-byte unchanged.
    # This is the proposed service projection, not a native admission claim.
    # A retained recovery-only installation must pass the same later held
    # active transition before any restored service may start.
    next_status=dict(status,current=request['current'],activation_digest=None,mode='active')
    verifier,tailscale_enabled,verifier_gid=prepare_verifiers(system,state,locator,package,manifest,configuration,reconfigure)
    if verifier is not None:targets.append(verifier)
    value=service_plan_input(package,manifest,locator,configuration,slots,next_status,primary,
        retain_connections=('unit',str(UNIT_DIR/'climax-connections.service')) in resources,tailscale_enabled=tailscale_enabled,
        initial_ready_observation=initial_ready_for_services(system,state))
    publication,images=system.candidate_service_plan(package,manifest,value,with_projections=True)
    management=status.get('deployment',{}).get('stage')=='management' if isinstance(status.get('deployment'),dict) else False
    management=management and not configuration['connections'] and reconfigure is None
    if management:publication['units']={name:text for name,text in publication['units'].items() if name=='climax-authority.service'}
    if 'material_volume' in state:publication['units']={name:material_dependency(text).decode() for name,text in publication['units'].items()}
    policy_path=locator['layout']['launch_policy'];policy_actual=system.path(policy_path)
    old_policy=file_bytes(policy_actual,system,mode=0o644) if policy_actual.exists() or policy_actual.is_symlink() else None
    need(old_policy is not None or isinstance(status.get('deployment'),dict) and status['deployment']['stage']=='management','cohort_file_not_owned')
    need(old_policy is None or json.loads(old_policy)['release_sha256']==record['release'],'cohort_policy_release')
    need(old_policy is None or json.loads(old_policy).get('runtime_host')==status.get('runtime_host'),'cohort_runtime_projection_changed')
    if reconfigure is None and old_policy is not None:
        need(same_cohort_authority(json.loads(old_policy),publication['launch_policy'],locator),'configuration_requires_reconfigure')
    if not management:targets.append(('launch_policy',policy_path,canonical(publication['launch_policy']),old_policy))
    targets.extend(('unit',str(UNIT_DIR/name),raw.encode(),None) for name,raw in publication['units'].items())
    if 'material_volume' in state:
        targets.extend(('unit',str(UNIT_DIR/name),raw.encode(),None) for name,raw in setup_material_units(package,manifest).items())
    rows={r['path']:r for r in manifest['files']}
    before=file_bytes(system.path(WORKLOAD_POLICY),system,mode=0o640)
    policy=json.loads(before)
    need(canonical(policy)==before and set(policy)=={'schema','generation','release_sha256','profile_sha256','launcher_sha256','supervisors','targets','host_runtime'},'cohort_workload_changed')
    need(policy.get('schema')=='climax.workload-launcher-policy/2' and policy.get('release_sha256')==record['release'],'cohort_workload_baseline')
    from platform_contract import profile_row
    profiles=[profile_row(manifest)]
    need(len(profiles)==1 and profiles[0]['sha256']==policy['profile_sha256'],'cohort_profile_change_requires_authority')
    for name in ['bin/climax-workload-launcher','bin/climax-supervisor-service']:
        need(name in rows and rows[name]['mode']==0o555,'cohort_workload_asset')
    need(policy['supervisors']==[dict(uid=locator['accounts']['host']['uid'],gid=locator['native_group']['gid'],
        image_sha256=policy['supervisors'][0]['image_sha256'])],'cohort_supervisor_identity')
    old_manifest=verify_installed_code(system.path(RELEASES/record['release']),record['release'])
    old_assets={r['path']:r for r in old_manifest['files']}
    enrollment=json.loads(file_bytes(system.path(Path(locator['layout']['host_root'])/'config/enrollment.json'),system,
        uid=locator['accounts']['host']['uid'],mode=0o600))
    import host
    enrollment=host.upgrade_api().effective_enrollment(enrollment)
    need(enrollment.get('workload')==dict(schema='climax.workload-context/2',profile_sha256=policy['profile_sha256'],target=policy['targets'][0])
        and len(policy['targets'])==1 and policy['generation']==enrollment['identity']['profile']['generation']
        and policy['launcher_sha256']==old_assets['bin/climax-workload-launcher']['sha256']
        and policy['supervisors'][0]['image_sha256']==old_assets['bin/climax-supervisor-service']['sha256']
        and policy['host_runtime']==(host.activation_api().runtime_projection(status['runtime_host']) if status.get('runtime_host') is not None else old_manifest['host_dependencies']),'cohort_workload_authority_changed')
    next_policy=dict(policy,release_sha256=request['current'],launcher_sha256=rows['bin/climax-workload-launcher']['sha256'],
        supervisors=[dict(policy['supervisors'][0],image_sha256=rows['bin/climax-supervisor-service']['sha256'])],host_runtime=policy['host_runtime'] if 'runtime_host_contract' in manifest else manifest['host_dependencies'])
    targets.append(('workload_policy',str(WORKLOAD_POLICY),canonical(next_policy),before))
    helper=file_bytes(system.path(WORKLOAD_HELPER),system,mode=0o4755)
    need(digest(helper)==policy['launcher_sha256'],'cohort_helper_changed')
    next_helper=(package/'bin/climax-workload-launcher').read_bytes()
    need(digest(next_helper)==rows['bin/climax-workload-launcher']['sha256'],'cohort_helper_changed')
    targets.append(('workload_helper',str(WORKLOAD_HELPER),next_helper,helper))
    transports=[]
    if 'setup' in state:
        control=locator['accounts']['host'];gid=locator['native_group']['gid'];base=Path(locator['layout']['host_root'])/'config'
        for kind,name in [('clients','clients.json'),('operator_endpoint','operator-execution.json')]:
            path=str(base/name)
            if (kind,path) in resources:
                before=file_bytes(system.path(path),system,uid=control['uid'],mode=0o600)
                if kind=='clients':need(json.loads(before)==[],'cohort_clients_changed')
                else:operator_endpoint(json.loads(before),locator)
                after=before
                if kind=='operator_endpoint' and reconfigure is not None and 'local_execution' in reconfigure:
                    after=canonical(operator_endpoint_value(locator,reconfigure['local_execution']))
                transports.append(kind);targets.append((kind,path,after,before))
            elif kind=='operator_endpoint' and reconfigure is not None and reconfigure.get('local_execution') is True:
                transports.append(kind);targets.append((kind,path,canonical(operator_endpoint_value(locator,True)),None))
        path=str(base/'native-execution.json');before=None
        if ('native_execution',path) in resources:before=file_bytes(system.path(path),system,uid=control['uid'],mode=0o600)
        peers=sorted({slot['backend']['uid'] for slot in slots.values()})
        if peers or before is not None:
            need(all(slot['broker']['socket']=='/var/lib/climax/ipc/host/native.sock' and slot['broker']['uid']==control['uid'] for slot in slots.values()),'cohort_native_endpoint')
            after=canonical({'socket':'/var/lib/climax/ipc/host/native.sock','peer_uids':peers,'gid':gid}) if peers else None
            transports.append('native_execution');targets.append(('native_execution',path,after,before))
    continuity=(reconfigure or {}).get('continuity')
    if continuity is not None:
        validate_continuity_change(continuity)
        role=locator['accounts']['host'];root=Path(locator['layout']['host_root'])
        need(digest(file_bytes(system.path(root/'config/enrollment.json'),system,uid=role['uid'],mode=0o600))==continuity['enrollment_sha256'],'continuity_enrollment_changed')
        enrollment=host.upgrade_api().effective_enrollment(json.loads(file_bytes(system.path(root/'config/enrollment.json'),system,uid=role['uid'],mode=0o600)))
        need(continuity['routes']==continuity_routes(configuration,enrollment['identity'],role),'continuity_routes_changed')
        need(continuity['broker_owner']=={k:enrollment['components']['broker'][v] for k,v in [('broker_ref','ref'),('broker_generation','generation'),('store_uuid','store_uuid'),('store_generation','store_generation')]},'continuity_peer_changed')
        need(request['fallback'] is None,'continuity_fallback_unqualified')
        before=file_bytes(system.path(root/'config/native.json'),system,uid=role['uid'],mode=0o600)
        need(before==payload_bytes(continuity['before_hex']),'continuity_native_changed')
        transports.append('continuity_native');targets.append(('continuity_native',str(root/'config/native.json'),payload_bytes(continuity['after_hex']),before))
    allowed=cohort_paths(locator,slots,publication['units'],verifier_gid,material='material_volume' in state,transports=transports,projections=slots)
    files=prepare_connection_projections(system,state,locator,configuration,slots,images,package,manifest,
        token=request['transaction_id'],allow_missing=reconfigure is not None,repair_missing=reconfigure is not None,retain=retain)
    for kind,path,after,before in targets:
        _,mode,uid,gid=allowed[path]
        management_expansion=isinstance(status.get('deployment'),dict) and status['deployment']['stage']=='management' and reconfigure is not None
        create=(kind,path) not in resources and (kind=='unit' and path in [str(UNIT_DIR/'climax-connections.service'),str(UNIT_DIR/'climax-host.service')] or kind in ['launch_policy','native_execution','operator_endpoint'])
        create_verifier=kind=='tailscale_verifiers' and before is None
        if create_verifier:
            need(reconfigure is not None and reconfigure.get('verifier') is not None,'cohort_file_not_owned')
        elif create:
            need(reconfigure is not None and not system.path(path).exists() and not system.path(path).is_symlink()
                 and (kind!='unit' or system.missing_unit(Path(path).name))
                 and (path!=str(UNIT_DIR/'climax-host.service') or management_expansion)
                 and (kind!='operator_endpoint' or reconfigure.get('local_execution') is True),'cohort_file_not_owned')
        else:
            if before is None:before=file_bytes(system.path(path),system,uid=uid,mode=mode)
            if kind not in ['workload_policy','workload_helper','tailscale_verifiers','continuity_native']:
                need((kind,path) in resources and resources[(kind,path)]['sha256']==digest(before),'cohort_file_not_owned')
        # Workload installer is separately authorized. Verify its exact old
        # current manifest image and immutable stable context before adoption.
        files.append(dict(kind=kind,path=path,mode=mode,uid=uid,gid=gid,before_hex=before.hex() if before is not None else None,after_hex=after.hex() if after is not None else None,
            before_sha256=digest(before) if before is not None else None,after_sha256=digest(after) if after is not None else None))
    need(len(files)==len(allowed) and {r['path'] for r in files}==set(allowed),'cohort_incomplete')
    return files,publication


def operator_endpoint_value(locator,enabled):
    need(type(enabled) is bool,'local_execution_choice')
    return {'schema':'climax.operator-execution-endpoint/2',
        'socket':str(Path(locator['layout']['host_root'])/'run/operator.sock'),
        'uid':locator['accounts']['host']['uid'],'submit_enabled':enabled}


def operator_endpoint(value,locator):
    """An availability setting only; native principal authorization still applies."""
    old={'schema':'climax.operator-execution-endpoint/1',
        'socket':str(Path(locator['layout']['host_root'])/'run/operator.sock'),'uid':locator['accounts']['host']['uid']}
    need(value==old or isinstance(value,dict) and type(value.get('submit_enabled')) is bool
        and value==operator_endpoint_value(locator,value['submit_enabled']),'cohort_operator_changed')
    return value.get('submit_enabled',True)


def remove_managed_projection(path,before,system,*,uid,mode,check):
    check()
    with system.directory(path.parent) as parent:
        try:fd=os.open(path.name,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK,dir_fd=parent)
        except FileNotFoundError:
            need(not path.is_symlink(),'managed_file_changed');os.fsync(parent);check();return
        try:
            info=os.fstat(fd);system.assert_uid(info,uid)
            need(stat.S_ISREG(info.st_mode) and info.st_nlink==1 and stat.S_IMODE(info.st_mode)==mode
                and os.pread(fd,len(before)+1,0)==before,'managed_file_changed')
            check();named=os.stat(path.name,dir_fd=parent,follow_symlinks=False)
            need((named.st_dev,named.st_ino)==(info.st_dev,info.st_ino),'managed_file_changed')
            os.unlink(path.name,dir_fd=parent);os.fsync(parent);check()
        finally:os.close(fd)


def verify_publication_prefix(system,saved):
    paths=[row['path'] for row in saved['files']]
    need(len(paths)==len(set(paths)) and saved['completed']==paths[:len(saved['completed'])],
         'cohort_publication_prefix')
    # A durable row receipt requires its exact after-image, even on publish
    # replay. Before-images are permitted only for the unfinished suffix.
    for row in saved['files'][:len(saved['completed'])]:
        if row['kind']=='connection_projection':
            verify_connection_projection(row,system,final=True)
        elif row['after_hex'] is None:
            need(not system.path(row['path']).exists() and not system.path(row['path']).is_symlink(),
                 'managed_file_changed')
        else:
            need(file_bytes(system.path(row['path']),system,uid=row['uid'],mode=row['mode'])
                 ==payload_bytes(row['after_hex']),'managed_file_changed')
    return paths


def reload_interrupted_units(system,saved,stopped,inspect):
    # A unit rename may survive a crash before its row receipt or the final
    # daemon-reload. The native stopped-owner check requires a current manager
    # view before it can even ask the publisher to resume.
    if saved['phase']!='publishing' or saved.get('activation_digest') is not None:return
    stopped();inspect()
    verify_publication_prefix(system,saved)
    for row in saved['files'][:len(saved['completed'])+1]:
        if row['kind']!='unit' or row['before_hex']==row['after_hex']:continue
        path=system.path(row['path'])
        if row['before_hex'] is None and not path.exists():continue
        if file_bytes(path,system,uid=row['uid'],mode=row['mode'])!=payload_bytes(row['after_hex']):continue
        system.service('daemon-reload',None)
        stopped();inspect()
        return


def cohort_exchange(system,state,journal,locator,saved,coupled,stopped,inspect):
    """The one existing fixed root publisher for every selected cohort stage.

    Callers have already reconstructed the closed destination/metadata set from
    their typed product stage. Child frames choose only publish or verify and
    the exact native intent digest; they never choose paths, bytes or commands.
    """
    role=locator['accounts']['host']
    def exchange(phase,activation_digest):
        need(phase in ['publish','verify'] and DIGEST.fullmatch(activation_digest),'cohort_frame')
        stopped();inspect()
        paths=verify_publication_prefix(system,saved)
        recorded=saved.get('activation_digest')
        need(recorded is None or recorded==activation_digest and saved['completed']==paths,
             'cohort_activation_checkpoint')
        need(phase!='verify' or saved['completed']==paths,
             'cohort_activation_checkpoint')
        from installer_state_adapter import SelectedState,durable_checkpoint_matches
        def commit_phase(name):
            if type(state) is SelectedState:
                need(state.capacity_step is None,'cohort_checkpoint_nested')
                state.capacity_step=name
            try:checkpoint(journal,state,system)
            finally:
                if type(state) is SelectedState:state.capacity_step=None
        native_root=system.path(locator['layout']['host_root'])
        intent_path=native_root/'lifecycle/transition.json'
        if intent_path.exists():
            native=json.loads(file_bytes(intent_path,system,uid=role['uid'],mode=0o600))
            need(native.get('schema')=='climax.activation-transition/1' and native['request']==coupled
                and native['old']==saved['old'] and digest(canonical(native['activation']))==activation_digest
                and native['new']['release']==saved['request']['current'],'cohort_native_intent_changed')
            current=json.loads(file_bytes(native_root/'installation.json',system,uid=role['uid'],mode=0o600))
            need(current in [native['old'],native['new']],'cohort_native_binding_changed')
            if saved.get('configuration_cas') is not None:
                proof=native.get('proofs',{}).get('authority',{})
                need(proof.get('control_revision')==saved['configuration_cas']['control_revision'] and proof.get('configuration')==
                    dict(desired_revision=saved['configuration_cas']['desired_revision'],desired_sha256=saved['configuration_cas']['desired_sha256']),'native_configuration_changed')
        else:
            need(phase=='verify','cohort_native_fence_required')
            current=json.loads(file_bytes(native_root/'installation.json',system,uid=role['uid'],mode=0o600))
            active=json.loads(file_bytes(native_root/'lifecycle/activation.json',system,uid=role['uid'],mode=0o600))
            floor=json.loads(file_bytes(native_root/'lifecycle/floor.json',system,uid=role['uid'],mode=0o600))
            need(current['activation_digest']==activation_digest==digest(canonical(active)) and active['current']==saved['request']['current']
                and current['activation_epoch']==active['epoch'] and floor==dict(schema='climax.activation-floor/1',epoch=active['epoch'],activation_digest=activation_digest),'cohort_native_binding_changed')
        if phase=='publish':
            # The native canonical intent is already durable. Mark publication
            # forward-only before the first root-file replacement.
            if saved['phase']!='complete':
                saved['phase']='publishing'
                if type(state) is not SelectedState or not durable_checkpoint_matches(state):
                    # An existing digest cannot authorize an unrelated metadata
                    # write against the smaller publishing reservation.
                    if type(state) is SelectedState:
                        need(recorded is None,'cohort_activation_checkpoint')
                    commit_phase('publishing')
            for row in saved['files']:
                if (saved.get('corrects') and row['path'] in saved['completed']
                        and row['before_sha256']==row['after_sha256']):
                    # Already verified above; the final batch still performs
                    # every file and parent barrier before the native reply.
                    continue
                from installer_state_adapter import consume_projection
                consume_projection(system,state,row['path'])
                if row['kind']=='connection_projection':
                    publish_connection_projection(row,system,token=saved['transaction'],check=stopped)
                elif row['after_hex'] is None:
                    need(row['kind']=='native_execution' and row['path']==str(Path(locator['layout']['host_root'])/'config/native-execution.json'),'cohort_removal_denied')
                    remove_managed_projection(system.path(row['path']),payload_bytes(row['before_hex']),system,uid=row['uid'],mode=row['mode'],check=stopped)
                elif row['before_hex'] is None:
                    stopped();atomic_new_file(system.path(row['path']),payload_bytes(row['after_hex']),row['mode'],system,
                        row['uid'],row['gid'],token=saved['transaction'])
                else:
                    replace_managed_file(system.path(row['path']),payload_bytes(row['before_hex']),payload_bytes(row['after_hex']),
                        system,token=saved['transaction'],check=stopped,mode=row['mode'],uid=row['uid'],gid=row['gid'])
                if row['path'] not in saved['completed']:
                    saved['completed'].append(row['path'])
                    commit_phase('file-'+hashlib.sha256(row['path'].encode()).hexdigest())
            # Retain the exact owned collection unit file for future re-add,
            # but remove its boot enablement while the old cohort is stopped.
            # It is not a selected owner when desired connections are empty.
            deployment=coupled.get('cohort',{}).get('deployment')
            if deployment is not None and 'climax-connections.service' not in deployment['units'] and any(
                    row['kind']=='unit' and row['path']==str(UNIT_DIR/'climax-connections.service') for row in saved['files']):
                system.service('disable','climax-connections.service')
            system.service('daemon-reload',None)
        inspect(final=True)
        deployment=coupled.get('cohort',{}).get('deployment')
        if deployment is not None and 'climax-connections.service' not in deployment['units'] and any(
                row['kind']=='unit' and row['path']==str(UNIT_DIR/'climax-connections.service') for row in saved['files']):
            need(system.disabled('climax-connections.service'),'cohort_retained_unit_not_disabled')
        # Repeat every file and parent barrier, even after an ack was lost.
        for row in saved['files']:
            if row['kind']=='connection_projection':verify_connection_projection(row,system,final=True,sync=True)
            elif row['after_hex'] is not None:sync_verified_file(system.path(row['path']),payload_bytes(row['after_hex']),row['mode'],system,row['uid'],row['gid'])
            else:
                with system.directory(system.path(row['path']).parent) as parent:os.fsync(parent)
        stopped()
        # Native verification repeats before/after each atomic file barrier.
        # Skip only an EXACT already-durable current logical state; every
        # custody/native/fsync check above still ran. Changed phase, receipt,
        # root metadata, resource or history state always checkpoints.
        saved['activation_digest']=activation_digest
        if type(state) is not SelectedState or not durable_checkpoint_matches(state):
            commit_phase('activation-'+phase)
    return exchange


ADMIN_POLICY = CONFIG/'admin-launcher.json'
ADMIN_HELPER = Path('/usr/libexec/climax/climax-admin-launcher')
ADMIN_OWNER = Path('/var/lib/climax/admin')
ADMIN_STORE_FILES = ('state','journal.key','floor.json','.floor.json.pending','.floor.json.replacement')


def admin_cohort_paths(locator):
    root=Path(locator['layout']['host_root'])
    return (
        ('admin_selector',root/'config/administrative.json',0o600,locator['accounts']['host']['uid'],locator['native_group']['gid']),
        ('admin_helper',ADMIN_HELPER,0o4755,0,0),
        ('admin_policy',ADMIN_POLICY,0o640,0,locator['native_group']['gid']),
    )


def admin_cohort_read(system, spec):
    _,path,mode,uid,gid=spec
    path=system.path(path)
    try:info=path.lstat()
    except FileNotFoundError:return None
    system.assert_owner(info,uid,gid)
    return file_bytes(path,system,uid=uid,mode=mode,limit=134217728 if mode==0o4755 else 1024*1024)


def admin_selector(policy):
    return canonical(dict(schema='climax.administrative-selection/1',policy_sha256=digest(canonical(policy))))


def admin_successor_policy(policy,request,manifest,runtime):
    from runtime_host import administrative_projection
    assets={row['path']:row for row in manifest['files']}
    successor=copy.deepcopy(policy)
    successor['release']=dict(manifest_path=str(RELEASES/request['current']/'manifest.json'),sha256=request['current'])
    successor['activation']['sha256']=request['expected_activation']
    successor['launcher_sha256']=assets['bin/climax-admin-launcher']['sha256']
    successor['broker_peer']['image_sha256']=assets['bin/climax-broker-service']['sha256']
    # installation.helper is the historical native owner, including
    # generation and original build digest. Only executable pins move.
    if runtime is not None:successor['host_runtime']=administrative_projection(manifest,runtime)
    return successor


def inspect_admin_cohort(system,state,locator,record,old_manifest,candidate,manifest,request,operation,*,supported):
    """Recognize only an exactly owned optional adjunct before any stop or write."""
    from completion_storage import load_release_profile,select_profile
    from runtime_host import ADMIN,administrative_projection,verify_contract
    specs=admin_cohort_paths(locator)
    before=tuple(admin_cohort_read(system,spec) for spec in specs)
    owned=[resource_get(state,kind,str(path)) for kind,path,*_ in specs]
    for field in ('administrative_installation','administrative_policy_update'):
        need(state.get(field,{}).get('phase','complete')=='complete','admin_update_installation_busy')
    retained=state.get('retained_administrative')
    if all(raw is None for raw in before):
        need(all(row is None for row in owned),'admin_maintenance_unowned')
        if retained is None:
            need(resource_get(state,'directory',str(ADMIN_OWNER)) is None
                 and not system.path(ADMIN_OWNER).exists() and not system.path(ADMIN_OWNER).is_symlink(),
                 'admin_maintenance_unowned')
            return None
        need(operation=='reactivate','admin_maintenance_restoration_required')
        policy=retained
        with system.directory(system.path(ADMIN_OWNER)):
            pins=[admin_store_pin(system,system.path(ADMIN_OWNER)/name,name) for name in ADMIN_STORE_FILES]
            need(all(pins[:3]) and not any(pins[3:]),'admin_maintenance_unowned')
    else:
        need(retained is None and all(raw is not None for raw in before)
             and all(row is not None and row['sha256']==digest(raw) for row,raw in zip(owned,before)),
             'admin_maintenance_unowned')
        policy=json.loads(before[2])
        old_assets={row['path']:row for row in old_manifest['files']}
        need(canonical(policy)==before[2] and before[0]==admin_selector(policy)
             and digest(before[1])==policy['launcher_sha256']==old_assets.get(ADMIN,{}).get('sha256')
             and policy['broker_peer']['image_sha256']==old_assets.get('bin/climax-broker-service',{}).get('sha256'),
             'admin_maintenance_old_binding')
        root=Path(locator['layout']['host_root'])
        active_raw=file_bytes(system.path(root/'lifecycle/activation.json'),system,uid=specs[0][3],mode=0o600)
        active=json.loads(active_raw)
        receipt=active.get('runtime_host')
        # Older selected policy bytes pinned the exact manifest dependency
        # list even when ordinary owners already used a target-local receipt.
        old_runtime=(administrative_projection(old_manifest,receipt) if receipt is not None
            and any(row.get('image')==ADMIN for row in receipt.get('resolutions',[])) else old_manifest['host_dependencies'])
        need(canonical(active)==active_raw and digest(active_raw)==record['activation_digest']
             and policy['activation']==dict(path=str(root/'lifecycle/activation.json'),sha256=record['activation_digest'],uid=specs[0][3])
             and policy['release']==dict(manifest_path=str(RELEASES/record['release']/'manifest.json'),sha256=record['release'])
             and policy['host_runtime']==old_runtime,
             'admin_maintenance_old_binding')
    need(supported and (request['fallback'] is None or operation=='configuration'),'admin_maintenance_requires_guided_cohort')
    owner=resource_get(state,'directory',str(ADMIN_OWNER));owner_path=system.path(ADMIN_OWNER)
    need(owner is not None and admin_store_pin(system,owner_path,'state')==[owner['device'],owner['inode']],
         'admin_maintenance_unowned')
    need(policy['state_root']==str(ADMIN_OWNER/'state') and policy['floor_path']==str(ADMIN_OWNER/'floor.json')
         and policy['journal_key_path']==str(ADMIN_OWNER/'journal.key'),'admin_maintenance_layout')
    root=Path(locator['layout']['host_root']);uid=specs[0][3];gid=specs[0][4]
    import host
    enrollment=host.upgrade_api().effective_enrollment(json.loads(file_bytes(system.path(root/'config/enrollment.json'),system,uid=uid,mode=0o600)))
    installation=policy['installation']
    need((policy['broker_peer']['uid'],policy['broker_peer']['gid'])==(uid,gid)
         and installation['broker']==enrollment['components']['broker']
         and all(installation['identity'][name]==enrollment['identity'][name] for name in ('host_ref','host_generation')),
         'admin_maintenance_authority_changed')
    assets={row['path']:row['sha256'] for row in manifest['files']}
    need(policy['schema']=='climax.admin-launcher-policy/2' and policy['enabled']==installation['enabled']
         and assets.get('linux-host-root-profile.json')==installation['identity']['profile']['policy_digest']
         and ADMIN in assets and manifest['platform']==old_manifest['platform']
         and 'runtime_host_contract' in manifest
         and ADMIN in verify_contract(candidate,manifest)['features']['core']['roots'],
         'admin_maintenance_profile_incompatible')
    if operation!='retain':
        need('broker.admin-reservation/1' in request['enabled_writes'].get('broker',[]),
             'admin_maintenance_execution_cohort_required')
        select_profile(load_release_profile(candidate,manifest,administrative=True),{'broker','supervisor','admin'})
    return dict(previous=policy,selected=retained is None,successor=None,
                store=state.get('retained_admin_store') if retained is not None else None,
                helper_mode=old_assets[ADMIN]['mode'] if retained is None else None)


def admin_store_pin(system,path,name):
    try:info=path.lstat()
    except FileNotFoundError:return None
    system.assert_owner(info,0,0)
    mode=stat.S_IFDIR|0o700 if name=='state' else stat.S_IFREG|0o600
    need(info.st_mode==mode and (name=='state' or info.st_nlink==1),'admin_maintenance_store_custody')
    return [info.st_dev,info.st_ino]


def admin_cohort_publication(system,locator,saved,release,manifest,activation_digest,*,final=False):
    plan=saved['administrative'];old=plan['previous'];new=plan['successor']
    def payloads(policy,package,mode):
        if policy is None:return (None,None,None)
        raw=file_bytes(package/'bin/climax-admin-launcher',system,mode=mode,limit=134217728)
        need(digest(raw)==policy['launcher_sha256'],'admin_maintenance_helper_changed')
        return admin_selector(policy),raw,canonical(policy)
    if plan['selected'] and not final:
        previous_release=system.path(RELEASES/saved['old']['release'])
        before=payloads(old,previous_release,plan['helper_mode'])
    else:before=(None,None,None)
    if activation_digest is None:
        after=before
    elif new is not None:
        new=copy.deepcopy(new);new['activation']['sha256']=activation_digest
        helper=next(row for row in manifest['files'] if row['path']=='bin/climax-admin-launcher')
        need(helper['sha256']==new['launcher_sha256'],'admin_maintenance_helper_changed')
        after=payloads(new,release,helper['mode'])
    else:after=(None,None,None)
    return list(zip(admin_cohort_paths(locator),before,after))


def inspect_admin_publication(system,rows,*,final):
    for spec,before,after in rows:
        actual=admin_cohort_read(system,spec)
        need(actual==after if final else actual in (before,after),'admin_maintenance_publication_changed')


def publish_admin_cohort(system,state,saved,locator,release,manifest,phase,activation_digest,stopped):
    from completion_storage import verify_admin_successor
    rows=admin_cohort_publication(system,locator,saved,release,manifest,activation_digest)
    inspect_admin_publication(system,rows,final=phase=='verify')
    verify_admin_successor(system,saved,stopped)
    if phase=='publish':
        # For removal, stop selecting the adjunct first. For installation,
        # publish the selector only after the policy and helper are durable.
        ordered=rows if saved['operation']=='retain' else [rows[2],rows[1],rows[0]]
        for ((kind,path,mode,uid,gid),before,after) in ordered:
            path=system.path(path);stopped()
            if after is None:remove_managed_projection(path,before,system,uid=uid,mode=mode,check=stopped)
            elif before is None:atomic_new_file(path,after,mode,system,uid,gid,token=saved['transaction'])
            else:replace_managed_file(path,before,after,system,token=saved['transaction'],
                                     check=stopped,mode=mode,uid=uid,gid=gid)
    inspect_admin_publication(system,rows,final=True)
    for (_,path,mode,uid,gid),_,after in rows:
        path=system.path(path)
        if after is not None:sync_verified_file(path,after,mode,system,uid,gid)
        else:
            with system.directory(path.parent) as parent:os.fsync(parent)
    stopped()


def finish_admin_cohort(system,state,saved,locator,release,manifest):
    rows=admin_cohort_publication(system,locator,saved,release,manifest,saved['activation_digest'],final=True)
    inspect_admin_publication(system,rows,final=True)
    for (kind,path,*_),_,after in rows:
        owned=resource_get(state,kind,str(path))
        if after is None:
            need(owned is not None,'admin_maintenance_unowned');state['resources'].remove(owned)
        elif owned is None:state['resources'].append(dict(kind=kind,path=str(path),sha256=digest(after)))
        else:owned['sha256']=digest(after)
    if saved['operation']=='retain':
        state['retained_administrative']=saved['administrative']['previous']
        state['retained_admin_store']=copy.deepcopy(saved['administrative']['store'])
    elif saved['operation']=='reactivate':
        state.pop('retained_administrative')
        state.pop('retained_admin_store')


def require_no_admin_rebind(system, root):
    """Presence, not successful parsing, blocks ordinary activation writers."""
    for path in [system.path(ADMIN_POLICY),system.path(Path(root)/'config/administrative.json'),system.path(ADMIN_HELPER)]:
        try:path.lstat()
        except FileNotFoundError:continue
        except OSError as error:raise ValueError('admin_rebind_required') from error
        raise ValueError('admin_rebind_required')


def guard_admin_install_state(system,journal):
    path=journal if journal.exists() or journal.is_symlink() else journal.with_name(journal.name+'.pending')
    state=root_state_unrecovered(path,system)
    _plan(state['plan'],state['plan_sha256'])
    require_no_admin_rebind(system,Path(state['plan']['layout']['host_root']))


def validate_admin_update_review(raw, expected_sha256):
    need(isinstance(expected_sha256,str) and DIGEST.fullmatch(expected_sha256)
        and len(raw)<=2*1024*1024 and digest(raw)==expected_sha256,'admin_update_review_changed')
    value=json.loads(raw)
    need(canonical(value)==raw and isinstance(value,dict) and set(value)=={
        'schema','transaction_id','operation','expected','policy','policy_sha256','selector','selector_sha256'}
        and value['schema']=='climax.admin-policy-update-review/1','admin_update_review')
    need(isinstance(value['transaction_id'],str) and re.fullmatch(r'[A-Za-z0-9._-]{1,128}',value['transaction_id'])
        and value['transaction_id'] not in ['.','..'] and value['operation'] in ['enable','disable','narrow'],
        'admin_update_review')
    expected=value['expected']
    need(isinstance(expected,dict) and set(expected)=={'binding_sha256','activation_sha256','activation_epoch',
        'release_sha256','policy_sha256','selector_sha256','installer_revision'},'admin_update_expected')
    for key in ['binding_sha256','activation_sha256','release_sha256','policy_sha256','selector_sha256']:
        need(isinstance(expected[key],str) and DIGEST.fullmatch(expected[key]),'admin_update_expected')
    need(type(expected['activation_epoch']) is int and 0<expected['activation_epoch']<=9007199254740991
        and type(expected['installer_revision']) is int and 0<=expected['installer_revision']<=9007199254740991,
        'admin_update_expected')
    policy=value['policy'];selected=value['selector'];policy_raw=canonical(policy)
    need(isinstance(policy,dict) and len(policy_raw)<=1024*1024 and digest(policy_raw)==value['policy_sha256']
        and selected==dict(schema='climax.administrative-selection/1',policy_sha256=value['policy_sha256'])
        and digest(canonical(selected))==value['selector_sha256'],'admin_update_review')
    return value


# Permanent bounded uniqueness in the existing installer journal. No pruning or
# ID recycling: capacity exhaustion requires a separately reviewed migration.
ADMIN_POLICY_HISTORY_LIMIT = 256


def admin_policy_commit_receipt(review, review_sha256):
    return dict(schema='climax.admin-policy-commit-receipt/1',transaction_id=review['transaction_id'],
        review_sha256=review_sha256,operation=review['operation'],policy_sha256=review['policy_sha256'],
        selector_sha256=review['selector_sha256'],activation_digest=review['expected']['activation_sha256'],
        release_sha256=review['expected']['release_sha256'],enabled=review['policy']['enabled'],grants_created=False)


def admin_policy_history(state):
    value=state.get('administrative_policy_history');latest=state.get('administrative_policy_update')
    if value is None:
        # An older latest-only record cannot establish forgotten ID uniqueness.
        # Never seed a partial history and pretend it is complete.
        need(latest is None,'admin_update_history_required')
        return dict(schema='climax.admin-policy-history/1',entries={})
    need(isinstance(value,dict) and set(value)=={'schema','entries'}
        and value['schema']=='climax.admin-policy-history/1' and isinstance(value['entries'],dict)
        and len(value['entries'])<=ADMIN_POLICY_HISTORY_LIMIT,'admin_update_history_changed')
    entries=value['entries'];pending=[]
    for transaction,row in entries.items():
        need(isinstance(transaction,str) and re.fullmatch(r'[A-Za-z0-9._-]{1,128}',transaction)
            and transaction not in ['.','..'] and isinstance(row,dict) and set(row)=={'review_sha256','receipt'}
            and isinstance(row['review_sha256'],str) and DIGEST.fullmatch(row['review_sha256']),
            'admin_update_history_changed')
        receipt=row['receipt']
        if receipt is None:pending.append(transaction);continue
        need(isinstance(receipt,dict) and set(receipt)=={'schema','transaction_id','review_sha256','operation',
            'policy_sha256','selector_sha256','activation_digest','release_sha256','enabled','grants_created'}
            and receipt['schema']=='climax.admin-policy-commit-receipt/1'
            and receipt['transaction_id']==transaction and receipt['review_sha256']==row['review_sha256']
            and receipt['operation'] in ['enable','disable','narrow'] and type(receipt['enabled']) is bool
            and receipt['grants_created'] is False,'admin_update_history_changed')
        for key in ['policy_sha256','selector_sha256','activation_digest','release_sha256']:
            need(isinstance(receipt[key],str) and DIGEST.fullmatch(receipt[key]),'admin_update_history_changed')
    if latest is None:need(not entries,'admin_update_history_changed')
    else:
        transaction=latest['review']['transaction_id'];row=entries.get(transaction)
        need(row is not None and row['review_sha256']==latest['review_sha256']
            and digest(canonical(latest['review']))==row['review_sha256'],'admin_update_history_changed')
        if latest['phase']=='complete':
            need(not pending and row['receipt']==admin_policy_commit_receipt(latest['review'],latest['review_sha256']),
                'admin_update_history_changed')
        else:
            need(latest['phase'] in ['prepared','publishing'] and pending==[transaction]
                and row['receipt'] is None,'admin_update_history_changed')
    return value


def admin_policy_history_replay(state, review, review_sha256, *, start):
    history=admin_policy_history(state);row=history['entries'].get(review['transaction_id'])
    if row is None:
        need(len(history['entries'])<ADMIN_POLICY_HISTORY_LIMIT,'admin_update_history_full')
        return None
    need(row['review_sha256']==review_sha256,'admin_update_transaction_reused')
    if row['receipt'] is None:return None
    need(row['receipt']==admin_policy_commit_receipt(review,review_sha256),'admin_update_history_changed')
    # An immutable old commit says nothing about current selection or readiness.
    # In particular --start cannot turn a historical retry into fresh admission.
    return dict(historical_receipt=True,current_state_verified=False,execution_admission=False,
        services_start_requested=False,requested_start_not_performed=start,receipt=copy.deepcopy(row['receipt']))


def reserve_admin_policy_history(state, review, review_sha256):
    history=admin_policy_history(state);entries=history['entries'];transaction=review['transaction_id']
    need(transaction not in entries,'admin_update_transaction_reused')
    need(len(entries)<ADMIN_POLICY_HISTORY_LIMIT,'admin_update_history_full')
    entries[transaction]=dict(review_sha256=review_sha256,receipt=None)
    state['administrative_policy_history']=history


def complete_admin_policy_history(state, review, review_sha256):
    row=admin_policy_history(state)['entries'][review['transaction_id']]
    need(row['review_sha256']==review_sha256 and row['receipt'] is None,'admin_update_history_changed')
    row['receipt']=admin_policy_commit_receipt(review,review_sha256)


def admin_package_stop(system, root, uid, gid, fence, units, inspect, state, saved, transaction):
    """Use the same cooperative drain as code changes, then persist the native fence."""
    system.installer_lease_check()
    inspect()
    def record_stop(value):
        saved['safe_stop']=value
        checkpoint(system.path(CONFIG/'install-transaction.json'),state,system)
    unit=next(row for row in saved['units'] if row['name']=='climax-host.service')
    with system.cohort_stop_guard(saved['locator'],[(name,False) for name in units],
            current=saved['old'],transaction=transaction,cohort_sha256=saved['cohort_sha256'],
            expected_unit=payload_bytes(unit['raw_hex']),previous=saved.get('safe_stop'),
            record_stop=record_stop) as check_launcher:
        inspect()
        raw=canonical(fence)
        path=system.path(root/'lifecycle/transition.json')
        atomic_new_file(path,raw,0o600,system,uid,gid,token=digest(raw))
        for name in reversed(units):
            if name=='climax-host.service':check_launcher()
            system.service('stop',name)
        system.require_workload_drained()


def update_admin_policy(review_path, review_sha256, system=None, *, start=False):
    """Explicit same-tuple enable/disable/narrow; no grant, bootstrap or rebind.

    The installer records the exact review before fencing and draining the
    owned workloads. Root retains the writer.lock open-file description while
    the native child verifies both custody locks and the reviewed policy.
    """
    system=system or System();need(type(start) is bool,'admin_update_start')
    need(callable(getattr(system,'installer_lease_check',None)),'installer_serialization_required')
    system.installer_lease_check()
    with installed_inputs_scope(system) as (locator,record,release,manifest):
        role=locator['accounts']['host'];root=Path(locator['layout']['host_root']);uid=role['uid'];gid=locator['native_group']['gid']
        journal=system.path(CONFIG/'install-transaction.json')
        raw=file_bytes(review_path,system,uid=uid,mode=0o600,limit=2*1024*1024)
        review=validate_admin_update_review(raw,review_sha256);expected=review['expected'];transaction=review['transaction_id']
        # Consult already-durable immutable receipts before checkpoint recovery,
        # stale current-state CAS, helper validation, stop, or start. Historical
        # replay never reconciles a different in-progress transaction.
        observed=root_state_unrecovered(journal,system)
        historical=admin_policy_history_replay(observed,review,review_sha256,start=start)
        if historical is not None:return historical
        state=recover_checkpoint(journal,system)
        historical=admin_policy_history_replay(state,review,review_sha256,start=start)
        if historical is not None:return historical
        need(state['pending'] is None and state['phase'] in ['services_published','services_start_requested']
            and ('setup' not in state or state['setup']['phase']=='complete'),'admin_update_installation_busy')
        for key in ['cohort_switch','administrative_installation']:
            previous=state.get(key)
            need(previous is None or previous.get('phase') in ['complete','aborted'],'admin_update_installation_busy')
        previous=state.get('administrative_policy_update')
        resuming=previous is not None and previous['review']==review
        need(previous is None or resuming or previous['phase']=='complete','admin_update_original_review_required')
        if previous is not None and not resuming:
            need(previous['review']['transaction_id']!=transaction,'admin_update_transaction_reused')
        need(record['release']==expected['release_sha256'] and digest(canonical(record))==expected['binding_sha256']
            and record['activation_digest']==expected['activation_sha256']
            and record['activation_epoch']==expected['activation_epoch'],'admin_update_expected_changed')
        selected_path=root/'config/administrative.json'
        specs=[('admin_policy',str(ADMIN_POLICY),0o640,0,gid),('admin_selector',str(selected_path),0o600,uid,gid)]
        owned=resource_index(state)
        # Exact installed helper is the only semantic policy validator. Neither
        # caller-supplied policy data nor a child string can select its image.
        assets={r['path']:r for r in manifest['files']};helper=assets.get('bin/climax-admin-launcher')
        need(helper is not None,'admin_update_helper_unavailable')
        helper_raw=file_bytes(system.path(ADMIN_HELPER),system,mode=0o4755,limit=134217728)
        need(digest(helper_raw)==helper['sha256'],'admin_update_helper_changed')
        sync_verified_file(system.path(ADMIN_HELPER),helper_raw,0o4755,system,0,0)
        locator_raw=canonical(locator);record_raw=canonical(record)
        import host
        stop_fence=host.activation_api().replacement_fence(dict(transaction_id=transaction,current=record['release'],
            expected_binding=expected['binding_sha256'],expected_activation=expected['activation_sha256']))
        def tuple_check():
            system.installer_lease_check()
            need(file_bytes(system.path(CONFIG/'installation.json'),system,mode=0o644)==locator_raw
                and file_bytes(system.path(root/'installation.json'),system,uid=uid,mode=0o600)==record_raw,
                'admin_update_expected_changed')
            active_raw=file_bytes(system.path(root/'lifecycle/activation.json'),system,uid=uid,mode=0o600)
            active=json.loads(active_raw);floor=json.loads(file_bytes(system.path(root/'lifecycle/floor.json'),system,uid=uid,mode=0o600))
            need(canonical(active)==active_raw and digest(active_raw)==expected['activation_sha256']
                and active.get('mode')=='active' and active['current']==expected['release_sha256']
                and active['epoch']==expected['activation_epoch'] and active['root']==str(root)
                and floor==dict(schema='climax.activation-floor/1',epoch=expected['activation_epoch'],activation_digest=expected['activation_sha256']),
                'admin_update_expected_changed')
            abort=system.path(root/'lifecycle/abort.json')
            pending=system.path(root/'lifecycle/transition.json')
            need(not abort.exists() and not abort.is_symlink(),'admin_update_activation_pending')
            if pending.exists() or pending.is_symlink():
                need(resuming and file_bytes(pending,system,uid=uid,mode=0o600)==canonical(stop_fence),
                     'admin_update_activation_pending')
            need(file_bytes(system.path(ADMIN_HELPER),system,mode=0o4755,limit=134217728)==helper_raw,'admin_update_helper_changed')
        tuple_check()
        if not resuming:
            need(state.get('journal_revision')==expected['installer_revision'],'admin_update_stale_installer_revision')
            files=[]
            for (kind,path,mode,owner,group),after in zip(specs,[canonical(review['policy']),canonical(review['selector'])]):
                before=file_bytes(system.path(path),system,uid=owner,mode=mode,limit=1024*1024)
                need(canonical(json.loads(before))==before,'canonical_configuration_required')
                expected_old=expected['policy_sha256' if kind=='admin_policy' else 'selector_sha256']
                need(digest(before)==expected_old and (kind,path) in owned
                    and owned[(kind,path)]['sha256']==expected_old,'admin_update_unowned_or_changed')
                sync_verified_file(system.path(path),before,mode,system,owner,group)
                files.append(dict(kind=kind,path=path,mode=mode,uid=owner,gid=group,before_hex=before.hex(),after_hex=after.hex(),
                    before_sha256=digest(before),after_sha256=digest(after)))
            old=json.loads(payload_bytes(files[0]['before_hex']));old_selector=json.loads(payload_bytes(files[1]['before_hex']))
            need(old_selector==dict(schema='climax.administrative-selection/1',policy_sha256=expected['policy_sha256']),
                'admin_update_selector_changed')
            need(old.get('activation')==dict(path=str(root/'lifecycle/activation.json'),sha256=expected['activation_sha256'],uid=uid)
                and old.get('release')==dict(manifest_path=str(RELEASES/record['release']/'manifest.json'),sha256=record['release'])
                and old.get('launcher_sha256')==helper['sha256']
                and old.get('broker_peer',{}).get('uid')==uid and old['broker_peer'].get('gid')==gid,
                'admin_update_policy_binding')
            system.validate_admin_policy_update(old,review['policy'],review['operation'])
            status=system.current_status(release,manifest,locator,**({'maintenance':True} if 'runtime_host_contract' in manifest else {}))
            need(status['current_bound'] is True and status['activation_digest']==expected['activation_sha256']
                and status['current']==expected['release_sha256'],'admin_update_expected_changed')
            units=status.get('deployment',{}).get('units')
            need(isinstance(units,list) and len(units)==len(set(units)) and 'climax-host.service' in units
                and set(units)<=set(OWNED_UNITS),'admin_update_execution_cohort_required')
            unit_rows=[]
            for name in OWNED_UNITS:
                if name not in units:continue
                path=str(UNIT_DIR/name);unit=file_bytes(system.path(path),system,mode=0o644)
                need(('unit',path) in owned and owned[('unit',path)]['sha256']==digest(unit),'admin_update_unit_changed')
                unit_rows.append(dict(name=name,raw_hex=unit.hex()))
            saved=dict(review=review,review_sha256=review_sha256,phase='prepared',old=record,locator=locator,files=files,
                units=unit_rows,completed=[],cohort_sha256=digest(canonical(cohort_description(files,record['release'],transaction))))
            reserve_admin_policy_history(state,review,review_sha256)
            state['administrative_policy_update']=saved
            # Recover_checkpoint's protected reader is bounded at 16 MiB. Leave
            # ample space for the fixed progress/stop records before any stop.
            need(checkpoint_fits(state,15*1024*1024),'admin_update_journal_bounds')
            checkpoint(journal,state,system)
        else:saved=previous
        need(saved['review_sha256']==review_sha256 and saved['old']==record and saved['locator']==locator,'admin_update_resume_changed')
        need([(r['kind'],r['path'],r['mode'],r['uid'],r['gid']) for r in saved['files']]==specs,'admin_update_fixed_rows')
        need(saved['cohort_sha256']==digest(canonical(cohort_description(saved['files'],record['release'],transaction))),
            'admin_update_resume_changed')
        need([r['before_sha256'] for r in saved['files']]==[expected['policy_sha256'],expected['selector_sha256']]
            and [r['after_sha256'] for r in saved['files']]==[review['policy_sha256'],review['selector_sha256']],'admin_update_resume_changed')
        old=json.loads(payload_bytes(saved['files'][0]['before_hex']))
        system.validate_admin_policy_update(old,review['policy'],review['operation'])
        units=[row['name'] for row in saved['units']]
        def inspect(*,final=False):
            tuple_check()
            for row,after in zip(saved['files'],[canonical(review['policy']),canonical(review['selector'])]):
                need(payload_bytes(row['after_hex'])==after and digest(after)==row['after_sha256']
                    and digest(payload_bytes(row['before_hex']))==row['before_sha256'],'admin_update_resume_changed')
                actual=file_bytes(system.path(row['path']),system,uid=row['uid'],mode=row['mode'],limit=1024*1024)
                need(actual==after if final else actual in [payload_bytes(row['before_hex']),after],'admin_update_file_changed')
                sync_verified_file(system.path(row['path']),actual,row['mode'],system,row['uid'],row['gid'])
            for row in saved['units']:
                need(row['name'] in OWNED_UNITS and file_bytes(system.path(UNIT_DIR/row['name']),system,mode=0o644)==payload_bytes(row['raw_hex']),
                    'admin_update_unit_changed')
        def stopped():
            inspect();need(all(system.inactive(name) for name in units),'admin_update_owner_live')
            system.require_workload_drained()
        def outcome():
            return dict(administrative_policy_updated=True,operation=review['operation'],policy_sha256=review['policy_sha256'],
                activation_digest=expected['activation_sha256'],activation_unchanged=True,grants_created=False,
                services_start_requested=start,readiness='not_observed')
        # Completed IDs have already returned an immutable historical receipt.
        need(saved['phase'] in ['prepared','publishing'],'admin_update_resume_changed')
        resuming=True  # The exact approved root journal now owns the fence.
        admin_package_stop(system,root,uid,gid,stop_fence,units,inspect,state,saved,transaction)
        stopped()
        request=dict(schema='climax.admin-policy-handoff/1',transaction_id=transaction,current=record['release'],
            expected_binding=expected['binding_sha256'],expected_activation=expected['activation_sha256'],
            expected_epoch=expected['activation_epoch'],selector_sha256=review['selector_sha256'],
            cohort=dict(schema='climax.root-cohort/1',sha256=saved['cohort_sha256']),purpose=record.get('purpose','production'),
            qualification=dict(record=evidence_arguments(release,record['release'],record.get('qualification_sha256')).get('qualification')))
        with system.admin_writer_lease(locator) as (writer_fd,writer_unchanged):
            def pinned_stopped():writer_unchanged();stopped()
            def exchange(phase,activation_digest):
                need(activation_digest==expected['activation_sha256'],'admin_update_activation_changed');pinned_stopped()
                if phase=='publish':
                    # This validation is repeated after acknowledged owner drain
                    # and exclusive admission, against the exact journaled pair.
                    system.validate_admin_policy_update(old,review['policy'],review['operation'])
                    pinned_stopped()
                    saved['phase']='publishing';checkpoint(journal,state,system)
                    for row in saved['files']:
                        replace_managed_file(system.path(row['path']),payload_bytes(row['before_hex']),payload_bytes(row['after_hex']),system,
                            token=review_sha256,check=pinned_stopped,mode=row['mode'],uid=row['uid'],gid=row['gid'])
                        if row['path'] not in saved['completed']:saved['completed'].append(row['path'])
                        checkpoint(journal,state,system)
                else:
                    need(phase=='verify' and saved['phase']=='publishing','admin_update_handoff')
                    inspect(final=True)
                    need(set(saved['completed'])=={r['path'] for r in saved['files']},'admin_update_completion')
                    for row in saved['files']:owned[(row['kind'],row['path'])]['sha256']=row['after_sha256']
                    complete_admin_policy_history(state,review,review_sha256)
                    inspect(final=True)
            result=system.admin_policy_transition(release,manifest,locator,request,exchange,writer_fd)
            need(result==dict(schema='climax.admin-policy-update-result/1',transaction_id=transaction,release=record['release'],
                activation_digest=expected['activation_sha256'],selector_sha256=review['selector_sha256'])
                and saved['phase']=='publishing','admin_update_completion')
            inspect(final=True);pinned_stopped()
        saved['phase']='complete';checkpoint(journal,state,system)
        if start:system.start_cohort_services(release,locator,units)
        return outcome()


def validate_admin_install_review(raw, expected_sha256):
    need(isinstance(expected_sha256,str) and DIGEST.fullmatch(expected_sha256)
        and len(raw)<=2*1024*1024 and digest(raw)==expected_sha256,'admin_install_review_changed')
    value=json.loads(raw)
    need(canonical(value)==raw and isinstance(value,dict) and set(value)=={
        'schema','transaction_id','expected','policy','policy_sha256','selector','selector_sha256'}
        and value['schema']=='climax.admin-disabled-install-review/1','admin_install_review')
    need(isinstance(value['transaction_id'],str) and re.fullmatch(r'[A-Za-z0-9._-]{1,128}',value['transaction_id'])
        and value['transaction_id'] not in ['.','..'],'admin_install_review')
    expected=value['expected']
    need(isinstance(expected,dict) and set(expected)=={'binding_sha256','activation_sha256','activation_epoch',
        'release_sha256','installer_revision'},'admin_update_expected')
    for key in ['binding_sha256','activation_sha256','release_sha256']:
        need(isinstance(expected[key],str) and DIGEST.fullmatch(expected[key]),'admin_update_expected')
    need(type(expected['activation_epoch']) is int and 0<expected['activation_epoch']<=9007199254740991
        and type(expected['installer_revision']) is int and 0<=expected['installer_revision']<=9007199254740991,
        'admin_update_expected')
    policy=value['policy'];selected=value['selector'];policy_raw=canonical(policy)
    need(isinstance(policy,dict) and len(policy_raw)<=1024*1024 and digest(policy_raw)==value['policy_sha256']
        and policy.get('enabled') is False and policy.get('installation',{}).get('enabled') is False
        and selected==dict(schema='climax.administrative-selection/1',policy_sha256=value['policy_sha256'])
        and digest(canonical(selected))==value['selector_sha256'],'admin_install_review')
    need(policy.get('state_root')=='/var/lib/climax/admin/state'
        and policy.get('journal_key_path')=='/var/lib/climax/admin/journal.key'
        and policy.get('floor_path')=='/var/lib/climax/admin/floor.json','admin_install_fixed_paths')
    return value


def install_disabled_admin(review_path, review_sha256, system=None, *, start=False):
    """First disabled adjunct only, within the existing installer coordinator.

    The existing activation tuple stays unchanged. Explicit root journal intent
    precedes each package-owned creation. A lost initialization acknowledgement
    permits only exact read-only empty-genesis inspection; partial state is never
    reset, repaired or adopted. This does not enable a profile or create a grant.
    """
    system=system or System();need(type(start) is bool,'admin_update_start')
    need(callable(getattr(system,'installer_lease_check',None)),'installer_serialization_required')
    system.installer_lease_check()
    with installed_inputs_scope(system) as (locator,record,release,manifest):
        root=Path(locator['layout']['host_root']);uid=locator['accounts']['host']['uid'];gid=locator['native_group']['gid']
        journal=system.path(CONFIG/'install-transaction.json');state=recover_checkpoint(journal,system)
        raw=file_bytes(review_path,system,uid=uid,mode=0o600,limit=2*1024*1024)
        review=validate_admin_install_review(raw,review_sha256);expected=review['expected'];transaction=review['transaction_id']
        saved=state.get('administrative_installation');resuming=saved is not None
        need(saved is None or saved['review']==review and saved['review_sha256']==review_sha256,'admin_install_original_review_required')
        pending=state.get('pending')
        pending_paths={'/var/lib/climax/admin'}
        funding=state.get('completion_lifecycle')
        if funding is not None and funding.get('owner')=='admin' and funding.get('owner_transaction')==transaction:
            pending_paths.update(row['path'] for row in funding['layout']['directories'])
        need((pending is None or resuming and pending.get('operation')=='mkdir' and pending.get('path') in pending_paths)
            and state['phase'] in ['services_published','services_start_requested']
            and ('setup' not in state or state['setup']['phase']=='complete'),'admin_update_installation_busy')
        for key in ['cohort_switch','administrative_policy_update']:
            previous=state.get(key);need(previous is None or previous.get('phase') in ['complete','aborted'],'admin_update_installation_busy')
        need(record['release']==expected['release_sha256'] and digest(canonical(record))==expected['binding_sha256']
            and record['activation_digest']==expected['activation_sha256']
            and record['activation_epoch']==expected['activation_epoch'],'admin_update_expected_changed')
        if 'storage_defaults' in manifest:
            import completion_storage
            completion_storage.select_profile(completion_storage.load_release_profile(release,manifest,administrative=True),
                                              {'broker','supervisor','admin'})
        assets={r['path']:r for r in manifest['files']}
        need('bin/climax-admin-launcher' in assets and 'linux-host-root-profile.json' in assets,'admin_update_helper_unavailable')
        helper_raw=file_bytes(release/'bin/climax-admin-launcher',system,mode=assets['bin/climax-admin-launcher']['mode'],limit=134217728)
        need(digest(helper_raw)==assets['bin/climax-admin-launcher']['sha256'],'admin_update_helper_changed')
        policy=review['policy'];selector=root/'config/administrative.json';owner_root=Path('/var/lib/climax/admin')
        import host
        enrollment_raw=file_bytes(system.path(root/'config/enrollment.json'),system,uid=uid,mode=0o600,limit=1024*1024)
        enrollment_outer=json.loads(enrollment_raw)
        need(canonical(enrollment_outer)==enrollment_raw,'canonical_configuration_required')
        enrollment=host.upgrade_api().effective_enrollment(enrollment_outer)
        need(policy['installation'].get('broker')==enrollment['components']['broker']
            and all(policy['installation']['identity'].get(key)==enrollment['identity'][key]
                    for key in ['host_ref','host_generation']),'admin_install_enrollment_binding')
        from runtime_host import administrative_projection
        active_raw=file_bytes(system.path(root/'lifecycle/activation.json'),system,uid=uid,mode=0o600)
        active=json.loads(active_raw)
        need(canonical(active)==active_raw and digest(active_raw)==expected['activation_sha256'],
             'admin_update_expected_changed')
        need(policy.get('activation')==dict(path=str(root/'lifecycle/activation.json'),sha256=expected['activation_sha256'],uid=uid)
            and policy.get('release')==dict(manifest_path=str(RELEASES/record['release']/'manifest.json'),sha256=record['release'])
            and policy.get('launcher_sha256')==assets['bin/climax-admin-launcher']['sha256']
            and policy.get('host_runtime')==administrative_projection(manifest,active.get('runtime_host'))
            and policy.get('broker_peer')==dict(uid=uid,gid=gid,image_sha256=assets['bin/climax-broker-service']['sha256'])
            and policy['installation']['identity']['profile']['policy_digest']==assets['linux-host-root-profile.json']['sha256'],
            'admin_update_policy_binding')
        # The packaged helper is independently measured under installed artifact
        # custody. Pure validation works before its fixed privileged copy exists.
        system.validate_initial_admin_policy(release,manifest,policy)
        locator_raw=canonical(locator);record_raw=canonical(record)
        # The disabled policy is the first visible adjunct: even a crash before
        # helper installation trips the ordinary either-file rebind guard.
        specs=[('admin_policy',str(ADMIN_POLICY),0o640,0,gid,canonical(policy)),
               ('admin_helper',str(ADMIN_HELPER),0o4755,0,0,helper_raw),
               ('admin_selector',str(selector),0o600,uid,gid,canonical(review['selector']))]
        import host
        stop_fence=host.activation_api().replacement_fence(dict(transaction_id=transaction,current=record['release'],
            expected_binding=expected['binding_sha256'],expected_activation=expected['activation_sha256']))
        def tuple_check():
            system.installer_lease_check()
            need(file_bytes(system.path(root/'config/enrollment.json'),system,uid=uid,mode=0o600,limit=1024*1024)==enrollment_raw,
                'admin_install_enrollment_changed')
            need(file_bytes(system.path(CONFIG/'installation.json'),system,mode=0o644)==locator_raw
                and file_bytes(system.path(root/'installation.json'),system,uid=uid,mode=0o600)==record_raw,
                'admin_update_expected_changed')
            active_raw=file_bytes(system.path(root/'lifecycle/activation.json'),system,uid=uid,mode=0o600)
            active=json.loads(active_raw);floor=json.loads(file_bytes(system.path(root/'lifecycle/floor.json'),system,uid=uid,mode=0o600))
            need(canonical(active)==active_raw and digest(active_raw)==expected['activation_sha256']
                and active.get('mode')=='active' and active['current']==expected['release_sha256']
                and active['epoch']==expected['activation_epoch'] and active['root']==str(root)
                and floor==dict(schema='climax.activation-floor/1',epoch=expected['activation_epoch'],activation_digest=expected['activation_sha256']),
                'admin_update_expected_changed')
            abort=system.path(root/'lifecycle/abort.json')
            pending=system.path(root/'lifecycle/transition.json')
            need(not abort.exists() and not abort.is_symlink(),'admin_update_activation_pending')
            if pending.exists() or pending.is_symlink():
                need(resuming and file_bytes(pending,system,uid=uid,mode=0o600)==canonical(stop_fence),
                     'admin_update_activation_pending')
        def absent(path):
            try:system.path(path).lstat()
            except FileNotFoundError:return
            except OSError as error:raise ValueError('admin_install_absence_uncertain') from error
            raise ValueError('admin_install_existing_object')
        tuple_check()
        if not resuming:
            need(state.get('journal_revision')==expected['installer_revision'],'admin_update_stale_installer_revision')
            need(not any(next(resource_rows(state,kind),None) is not None for kind in ('admin_helper','admin_policy','admin_selector')),
                'admin_install_existing_object')
            for path in [ADMIN_HELPER,ADMIN_POLICY,selector,owner_root]:absent(path)
            status=system.current_status(release,manifest,locator,**({'maintenance':True} if 'runtime_host_contract' in manifest else {}))
            need(status['current_bound'] is True and status['activation_digest']==expected['activation_sha256']
                and status['current']==expected['release_sha256'],'admin_update_expected_changed')
            units=status.get('deployment',{}).get('units')
            need(isinstance(units,list) and len(units)==len(set(units)) and 'climax-host.service' in units
                and set(units)<=set(OWNED_UNITS),'admin_update_execution_cohort_required')
            owned=resource_index(state);unit_rows=[]
            for name in OWNED_UNITS:
                if name not in units:continue
                path=str(UNIT_DIR/name);unit=file_bytes(system.path(path),system,mode=0o644)
                need(('unit',path) in owned and owned[('unit',path)]['sha256']==digest(unit),'admin_update_unit_changed')
                unit_rows.append(dict(name=name,raw_hex=unit.hex()))
            files=[dict(kind=k,path=p,mode=m,uid=u,gid=g,before_sha256=None,after_sha256=digest(raw)) for k,p,m,u,g,raw in specs]
            saved=dict(review=review,review_sha256=review_sha256,phase='prepared',old=record,locator=locator,
                files=files,units=unit_rows,completed=[],initialization=None,enrollment_sha256=digest(enrollment_raw),
                cohort_sha256=digest(canonical(cohort_description(files,record['release'],transaction))))
            state['administrative_installation']=saved
            need(checkpoint_fits(state,15*1024*1024),'admin_install_journal_bounds')
            checkpoint(journal,state,system)
        need(saved['enrollment_sha256']==digest(enrollment_raw) and saved['old']==record and saved['locator']==locator and saved['files']==[
            dict(kind=k,path=p,mode=m,uid=u,gid=g,before_sha256=None,after_sha256=digest(raw)) for k,p,m,u,g,raw in specs]
            and saved['cohort_sha256']==digest(canonical(cohort_description(saved['files'],record['release'],transaction))),
            'admin_install_resume_changed')
        units=[row['name'] for row in saved['units']]
        def inspect(*,final=False):
            tuple_check()
            for kind,path,mode,owner,group,after in specs:
                target=system.path(path)
                try:target.lstat()
                except FileNotFoundError:
                    need(not final and path not in saved['completed'],'admin_install_owned_missing');continue
                need(saved['phase']!='prepared','admin_install_existing_object')
                need(file_bytes(target,system,uid=owner,mode=mode,limit=len(after)+1)==after,'admin_install_owned_changed')
                sync_verified_file(target,after,mode,system,owner,group)
            for row in saved['units']:
                need(row['name'] in OWNED_UNITS and file_bytes(system.path(UNIT_DIR/row['name']),system,mode=0o644)==payload_bytes(row['raw_hex']),
                    'admin_update_unit_changed')
        def stopped():
            inspect();need(all(system.inactive(name) for name in units),'admin_update_owner_live')
            system.require_workload_drained()
        def outcome():
            return dict(administrative_installed=True,enabled=False,policy_sha256=review['policy_sha256'],
                activation_digest=expected['activation_sha256'],activation_unchanged=True,grants_created=False,
                services_start_requested=start,readiness='not_observed')
        if saved['phase']=='complete':
            need('storage_defaults' not in manifest or saved.get('completion_runtime') is not None,
                 'completion_admin_original_runtime')
            inspect(final=True)
            if start:system.start_cohort_services(release,locator,units)
            return outcome()
        need(saved['phase'] in ['prepared','publishing'],'admin_install_resume_changed')
        resuming=True  # The exact approved root journal now owns the fence.
        admin_package_stop(system,root,uid,gid,stop_fence,units,inspect,state,saved,transaction)
        stopped()
        request=dict(schema='climax.admin-disabled-install-handoff/1',transaction_id=transaction,current=record['release'],
            expected_binding=expected['binding_sha256'],expected_activation=expected['activation_sha256'],
            expected_epoch=expected['activation_epoch'],selector_sha256=review['selector_sha256'],
            cohort=dict(schema='climax.root-cohort/1',sha256=saved['cohort_sha256']),purpose=record.get('purpose','production'),
            qualification=dict(record=evidence_arguments(release,record['release'],record.get('qualification_sha256')).get('qualification')))
        with system.admin_writer_lease(locator) as (writer_fd,writer_unchanged):
            def check():writer_unchanged();stopped()
            def exchange(phase,activation_digest):
                need(activation_digest==expected['activation_sha256'],'admin_update_activation_changed');check()
                if phase=='publish':
                    system.validate_initial_admin_policy(release,manifest,policy);check()
                    saved['phase']='publishing';checkpoint(journal,state,system)
                    for kind,path,mode,owner,group,after in specs[:2]:
                        check();atomic_new_file(system.path(path),after,mode,system,owner,group,token=review_sha256)
                        if path not in saved['completed']:saved['completed'].append(path)
                        checkpoint(journal,state,system)
                    resource_directory(state,journal,system,owner_root,0,0,0o700)
                    # Bind the empty parent *before* dispatch. Mere absence
                    # after an unknown outcome does not prove non-creation.
                    with system.directory(system.path(owner_root)) as parent:
                        def empty_origin():
                            info=os.fstat(parent)
                            return [info.st_dev,info.st_ino,str(info.st_ctime_ns),str(info.st_mtime_ns)]
                        initial=saved['initialization']
                        if initial is None:
                            need(not os.listdir(parent),'admin_install_existing_object')
                            initial={'phase':'attempted','empty_origin':empty_origin()}
                            saved['initialization']=initial
                            checkpoint(journal,state,system)
                        need(initial['phase'] in ['attempted','complete'],'admin_install_resume_changed')
                        check()
                        untouched=(initial['phase']=='attempted' and initial.get('empty_origin')==empty_origin()
                                   and not os.listdir(parent))
                        receipt=system.initialize_admin_owner(review['policy_sha256'],writer_fd,inspect=not untouched)
                    need(receipt['policy_sha256']==review['policy_sha256'] and receipt['enabled'] is False,
                        'admin_initialize_correction_required')
                    floor=receipt['floor'];need(floor.get('sequence')==0,'admin_initialize_correction_required')
                    if saved['initialization']['phase']=='complete':
                        need(saved['initialization']['floor']==floor,'admin_initialize_correction_required')
                    saved['initialization']={'phase':'complete','floor':floor};checkpoint(journal,state,system)
                    check()
                    if 'storage_defaults' in manifest:
                        completion_storage.fund_disabled_admin(system,state,saved,locator,record,release,manifest,receipt,check)
                    check()
                    kind,path,mode,owner,group,after=specs[2]
                    atomic_new_file(system.path(path),after,mode,system,owner,group,token=review_sha256)
                    if path not in saved['completed']:saved['completed'].append(path)
                    checkpoint(journal,state,system)
                else:
                    need(phase=='verify' and saved['phase']=='publishing','admin_install_handoff')
                    inspect(final=True);check()
                    receipt=system.initialize_admin_owner(review['policy_sha256'],writer_fd,inspect=True)
                    need(saved['initialization']=={'phase':'complete','floor':receipt['floor']}
                        and set(saved['completed'])=={r['path'] for r in saved['files']},'admin_install_completion')
                    owned=resource_index(state)
                    for row in saved['files']:
                        existing=owned.get((row['kind'],row['path']))
                        resource={'kind':row['kind'],'path':row['path'],'sha256':row['after_sha256']}
                        need(existing is None or existing==resource,'admin_install_owned_changed')
                        if existing is None:state['resources'].append(resource)
                    inspect(final=True);check()
            result=system.admin_installation_transition(release,manifest,locator,request,exchange,writer_fd)
            need(result==dict(schema='climax.admin-disabled-install-result/1',transaction_id=transaction,release=record['release'],
                activation_digest=expected['activation_sha256'],selector_sha256=review['selector_sha256'])
                and saved['phase']=='publishing','admin_install_completion')
            inspect(final=True);check()
        saved['phase']='complete';checkpoint(journal,state,system)
        if start:system.start_cohort_services(release,locator,units)
        return outcome()


def project_cohort_runtime(saved,receipt):
    """Bind the launch and workload projections and the full root description."""
    from runtime_host import projection
    saved['runtime_host']=receipt
    policy=saved['publication']['launch_policy'];policy['runtime_host']=copy.deepcopy(receipt)
    for row in saved['files']:
        if row['kind']=='workload_policy':
            workload=json.loads(payload_bytes(row['after_hex']))
            workload['host_runtime']=projection(receipt)
            raw=canonical(workload)
        elif row['kind']=='launch_policy':
            raw=canonical(policy)
        else:continue
        row['after_hex']=raw.hex();row['after_sha256']=digest(raw)
    saved['cohort_sha256']=digest(canonical(cohort_description(
        saved['files'],saved['request']['current'],saved['transaction'])))


def corrective_cohort_projection(system,state,original,new_request,manifest,configuration_raw,receipt,*,observe_only=False):
    """Derive a separate same-release publication from a fully published prefix.

    The caller holds the installer and stopped-owner leases. Authenticate all old
    destinations before using their published bytes as the new preconditions.
    Only the new owner receives this projection. Its receipt comes from current
    stopped measurement, never from an edit to the historical request.
    """
    import completion_storage as completion
    from runtime_host import _capacity_measurement,validate
    import host
    host.activation_api().validate_request(new_request)
    def verify(path,raw,mode,system,uid=0,gid=0):
        if observe_only:return _verify_held_file(path,raw,mode,system,uid,gid,sync=False)
        return sync_verified_file(path,raw,mode,system,uid,gid)
    transaction=new_request['transaction_id'];previous=original['request']
    need(new_request==dict(previous,transaction_id=transaction) and transaction!=original['transaction']
         and previous['transaction_id']==original['transaction'] and original['operation']=='configuration'
         and new_request['current']==new_request['candidate']==original['old']['release']==digest(canonical(manifest)),
         'original_change_transaction_changed')
    locator=original['locator'];release=system.path(RELEASES/new_request['current'])
    rows=original['files'];configuration=json.loads(configuration_raw)
    need(original['phase']=='publishing' and original['completed']==[row['path'] for row in rows]
         and DIGEST.fullmatch(original.get('activation_digest') or ''),'cohort_publication_prefix')
    units=original['publication']['units'];change=original['reconfigure']
    old_request=cohort_native_request(state,original,previous,configuration,units,manifest,reconfigure=change)
    validate(release,manifest,receipt,features=old_request['cohort']['deployment']['features'])
    with ExitStack() as stack:
        slots=cohort_slots(system,state,configuration,release,manifest,locator,readonly=True,observations=stack)
        validate_cohort_projection(original,state,locator,configuration,configuration_raw,slots)
        for row in rows:
            path=system.path(row['path'])
            if row['kind']=='connection_projection':
                verify_connection_projection(row,system,final=True,sync=not observe_only)
            elif row['after_hex'] is None:
                need(not path.exists() and not path.is_symlink(),'managed_file_changed')
                if not observe_only:
                    with system.directory(path.parent) as parent:os.fsync(parent)
            else:verify(path,payload_bytes(row['after_hex']),row['mode'],system,row['uid'],row['gid'])
        # The initial policy provisioning is prepared and its proposed
        # selector and certificate are already visible. The Book, stores,
        # qualification, plan and ready proof all remain owned by Provision.
        funding=state['completion_lifecycle'];handoff=original['completion_runtime']
        need(funding['phase']=='prepared' and funding['owner']=='cohort'
             and funding['owner_transaction']==original['transaction'] and funding['target_sha256']==new_request['current']
             and completion._prepared_handoff(funding,stack,runtime_host=original['runtime_host'],manifest=manifest)==handoff,
             'original_change_funding_changed')
        _,prior,certificate=completion._handoff_documents(handoff,original['activation_digest'])
        selector=system.path(completion.RUNTIME)
        verify(selector,prior,0o444,system)
        verify(system.path(certificate[0]),certificate[1],0o444,system)
        prepared=copy.deepcopy(handoff)
        prepared.update(before_hex=prior.hex(),identity=completion.identity(selector.lstat()))
        prepared['successor']['host_runtime']=completion.runtime_dependencies({'runtime_host':receipt},manifest,new_request['current'])
    saved={key:copy.deepcopy(original[key]) for key in (
        'package','old','status','locator','operation','reconfigure','configuration_sha256',
        'configuration_cas','enrollment_sha256','publication','files')}
    saved.update(corrects=original['transaction'],transaction=transaction,request=copy.deepcopy(new_request),
                 phase='prepared',completion_runtime=prepared,runtime_capacity=_capacity_measurement(receipt))
    for row in saved['files']:
        row['before_hex']=row['after_hex'];row['before_sha256']=row['after_sha256']
    # Each unchanged row is a verified input to this new owner. Group it in
    # the durable prefix so no write obligation is created for those bytes.
    project_cohort_runtime(saved,receipt)
    saved['files'].sort(key=lambda row:row['before_sha256']!=row['after_sha256'])
    saved['completed']=[row['path'] for row in saved['files'] if row['before_sha256']==row['after_sha256']]
    saved['cohort_sha256']=digest(canonical(cohort_description(saved['files'],new_request['current'],transaction)))
    coupled=cohort_native_request(state,saved,new_request,configuration,units,manifest,reconfigure=change)
    host.activation_api().validate_request(coupled)
    return saved,coupled


def corrective_native_activation(original_intent, coupled):
    """Expected old-child publication; the original history and grant floors stay bound."""
    original=original_intent['activation']
    return dict(original,transaction_id=coupled['transaction_id'],runtime_host=coupled['runtime_host'],
                deployment=dict(original['deployment'],cohort_sha256=coupled['cohort']['sha256']))


def cohort_native_request(state,saved,request,configuration,units,manifest,*,reconfigure=None,recovery_code=None):
    """Pure exact request projection shared by publisher and resume observation."""
    coupled=dict(request,cohort=dict(schema='climax.root-cohort/1',sha256=saved['cohort_sha256']))
    if 'setup' in state or 'runtime_host_contract' in manifest:
        features=sorted({'core'}|{{'openai_tunnel':'openai','cloudflare_tunnel':'cloudflare','tailscale':'tailscale'}[row['transport']] for row in configuration['connections'].values()})
        coupled['cohort']['deployment']={'schema':'climax.deployment-cohort/1','stage':'management' if set(units)=={'climax-authority.service'} else 'execution','units':sorted(units),'features':features}
        if saved.get('runtime_host') is not None:coupled['runtime_host']=saved['runtime_host']
    if reconfigure is not None:
        coupled['cohort']['configuration']={k:reconfigure[k] for k in ['control_revision','desired_revision','desired_sha256']}
    if recovery_code is not None:
        coupled['cohort']['configuration']=copy.deepcopy(recovery_code['configuration'])
    if 'administrative' in saved and 'completion_runtime' in saved:
        coupled['cohort']['administrative']=admin_cohort_commitment(saved)
    return coupled


def admin_cohort_commitment(saved):
    plan=saved['administrative']
    return dict(before=digest(canonical(plan['previous'])) if plan['selected'] else None,
                successor=digest(canonical(plan['successor'])) if plan['successor'] is not None else None,
                funding=digest(canonical(saved['completion_runtime'].get('provision',saved['completion_runtime']))))


def verify_cohort_candidate(system, candidate, request, evidence):
    """Authenticate candidate bytes and enforce this host's admission policy."""
    purpose = request.get('purpose', 'production')
    qualified = evidence and evidence.get('schema') == 'climax.native-release-qualification/1'
    manifest = validate_package(candidate, request['current'], purpose=purpose,
        **({'qualification_sha256': request['qualification']['sha256']} if qualified else {}))
    system.privileged(manifest, purpose=purpose, **({'qualification': evidence} if qualified else {}))
    return manifest


def stage_cohort_candidate(system, candidate, release, request, manifest, evidence, *, capacity_device=None):
    token = request['transaction_id']
    stage_release(candidate, release, request['current'], manifest, system,
        staging=release.with_name('.cohort-' + token), resume=True, capacity_device=capacity_device)
    if evidence and evidence.get('schema') == 'climax.native-release-qualification/1':
        atomic_new_file(release.with_suffix('.qualification.json'), canonical(evidence), 0o444, system, token=token)
    verify_installed_code(release, request['current'])


def require_adoption_drain(system,manifest,roles):
    """A predecessor lacking all-owner live drain proof must already be idle.

    An installer never arranges an exceptional stop. Require the selected unit
    and its entire cgroup to be empty, then repeat under the activation fence.
    """
    if ('climax-host.service' in roles and
            (manifest.get('guided_update_contract') or {}).get('schema')!=GUIDED_UPDATE_READER['schema']):
        need(system.inactive('climax-host.service',allow_missing=True),'predecessor_idle_fence_required')
        system.require_workload_drained()


def classify_lifecycle(plan, *, operation, predecessor, candidate, requirements, roles, original=None):
    """Pure decision over immutable approval inputs. No error selects a stronger operation."""
    def identity(value):
        if isinstance(value,dict):return digest(canonical(value))
        need(isinstance(value,str) and DIGEST.fullmatch(value),'lifecycle_release')
        return value
    current=identity(candidate)
    previous=None if predecessor is None else identity(predecessor)
    request=plan.get('request',{})
    need(isinstance(request,dict) and operation in
         ('install','staged','update','repair','reactivate','retain','configuration','timeout'),
         'lifecycle_operation')
    need(isinstance(roles,(tuple,list)) and all(isinstance(name,str) and name for name in roles)
         and len(roles)==len(set(roles)),'lifecycle_roles')
    selection=dict(operation=operation,previous=previous,current=current,roles=sorted(roles),
                   original=copy.deepcopy(original),requirements=copy.deepcopy(requirements))
    return _lifecycle_decision(plan,selection)


def _lifecycle_decision(plan,selection):
    operation=selection['operation'];roles=selection['roles'];request=plan.get('request',{})
    current=selection['current'];previous=selection['previous'];required=selection['requirements']
    need(plan.get('previous_release',previous)==previous and
         all(isinstance(v,str) and DIGEST.fullmatch(v) for v in (current,previous) if v is not None)
         and current is not None,'lifecycle_release')
    need(roles==sorted(set(roles)),'lifecycle_roles')
    fallback=None
    if operation in ('install','staged'):
        need(required is None and (previous is None)==(operation=='install')
             and set(roles)<={'management','execution'} and 'management' in roles
             and plan.get('release_sha256',request.get('current'))==current,'lifecycle_installation')
        resources=['package','installation','command']
        if operation=='install':resources+=['accounts','management']
        if 'execution' in roles:resources+=['execution']
        preservation='create_missing' if operation=='install' else 'preserve_staged'
        stopped=[];writers=['installer']
    else:
        from release_compatibility import validate_requirements
        validate_requirements(required)
        need(previous is not None,'lifecycle_predecessor')
        if operation=='timeout':
            name=plan.get('connection')
            need(current==previous and isinstance(name,str) and NAMES.fullmatch(name)
                 and roles==['connections'] and selection['original'] is not None,'lifecycle_timeout')
            preservation='projection_only';writers=['authority','installer']
            resources=['connection:'+name,'desired_view'];stopped=[]
        else:
            need(operation in ('update','repair','retain','reactivate','configuration')
                 and request.get('current')==current==request.get('candidate')
                 and request.get('mode')==('recovery_only' if operation=='retain' else 'active')
                 and (operation not in ('retain','configuration') or current==previous)
                 and set(roles)<=set(OWNED_UNITS+MATERIAL_UNITS),'lifecycle_selection')
            fallback=request.get('fallback')
            need(fallback is None or isinstance(fallback,str) and DIGEST.fullmatch(fallback),'lifecycle_fallback')
            domains=required['domains']
            need(set(request.get('enabled_writes',{}))==set(request.get('required_recovery',{}))==set(domains)
                 and all(set(row['enabled_writes'])<=set(request['enabled_writes'][key])
                         and set(row['recovery'])<=set(request['required_recovery'][key])
                         for key,row in domains.items()),'lifecycle_capabilities')
            resources=['activation','units','projections']
            if current!=previous:resources+=['package','command']
            if operation=='configuration':resources+=sorted(plan.get('change',{}))
            writers=['installer','activation','completion']
            stopped=[] if operation=='reactivate' else sorted(set(roles)&set(OWNED_UNITS))
            preservation='preserve_owners'
    # New revisions, settings and approvals are separate from executable
    # identity. Persist the exact request binding inside the existing plan.
    bound={key:plan[key] for key in ('request','change','binding','connection','action','identity_seed',
           'choices','release_sha256','installation','predecessor') if key in plan}
    return dict(selection=selection,request_sha256=digest(canonical(bound)),preservation=preservation,
                resources=sorted(set(resources)),writers=writers,stopped=stopped,
                fallback=fallback,loss=[])


def reclassify_lifecycle(plan):
    prior=plan.get('lifecycle')
    need(type(prior) is dict and type(prior.get('selection')) is dict,'lifecycle_selection')
    selection=prior['selection']
    need(set(selection)=={'operation','previous','current','roles','original','requirements'},
         'lifecycle_selection')
    return _lifecycle_decision(plan,selection)


def validate_lifecycle(plan):
    decision=reclassify_lifecycle(plan)
    need(canonical(decision)==canonical(plan['lifecycle']),'lifecycle_approval_changed')
    return decision


def switch_release(package,request_path,system=None,*,start=False,reconfigure=None,retain=False,reactivate=False,reviewed_request=None):
    return _switch_release(package,request_path,system,start=start,reconfigure=reconfigure,retain=retain,
                           reactivate=reactivate,reviewed_request=reviewed_request)


def _switch_release(package,request_path,system=None,*,start=False,reconfigure=None,retain=False,reactivate=False,recovery_code=None,storage=None,corrective_approval=None,external_approval=None,reviewed_request=None):
    """One stopped-cohort transaction; activation alone owns the writer fence.

    All calls that touch accounts/services/native processes have explicit System
    adapters. Source tests replace those adapters, never execute real effects.
    """
    system=system or System()
    # The host account owns the request file. A guided caller already has
    # the approved bytes in memory. Bind them before any checkpoint recovery
    # so a changed transaction cannot fall through to the advanced CLI path.
    approved_request=None
    if recovery_code is not None:
        reviewed_request=recovery_code['code']['request']
    if external_approval is not None:
        expected_manifest,sidecar=external_approval
        need(isinstance(expected_manifest,str) and DIGEST.fullmatch(expected_manifest)
             and (sidecar is None or DIGEST.fullmatch(sidecar)),'release_independent_digest_required')
    if reviewed_request is not None or external_approval is not None or storage is not None:
        locator=json.loads(file_bytes(system.path(CONFIG/'installation.json'),system,mode=0o644))
        uid=locator['accounts']['host']['uid']
        system.allowed_owners=system.allowed_owners|{uid}
        raw=file_bytes(request_path,system,uid=uid,mode=0o600,limit=262144)
        if reviewed_request is not None:
            need(raw==canonical(reviewed_request),'lifecycle_approval_changed')
        approved_request=json.loads(raw)
    if storage is not None:
        # The migration CLI approves the root plan, not the Host request file.
        # Bind its cohort before recovery as well as at the native handoff.
        storage['plan'].check()
        migration_plan=storage['plan'].value
        need(approved_request['transaction_id']==migration_plan['transaction_id']
             and approved_request['current']==approved_request['candidate']==migration_plan['qualification']['release_sha256']
             and approved_request['fallback'] is None
             and approved_request['expected_binding']==migration_plan['expected']['binding_sha256']
             and approved_request['expected_activation']==migration_plan['expected']['activation_sha256'],
             'migration_original_cohort')
    if external_approval is not None:
        need(approved_request['current']==approved_request['candidate']==expected_manifest
             and approved_request['qualification']['sha256']==(sidecar or digest(canonical({}))),
             'release_approval_mismatch')
    journal=system.path(CONFIG/'install-transaction.json');state=recover_checkpoint(journal,system)
    pending=state.get('guided_configuration',{})
    need(pending.get('choices',{}).get('action')!='timeout' or pending.get('phase')=='complete',
         'connection_original_resume_required')
    need(storage is None or not start and reconfigure is None and not retain and not reactivate and recovery_code is None,
         'migration_cohort_scope')
    linked=corrective_approval is not None
    if linked:
        from setup import _correction_commitment
        link=state.get('corrective_transaction');subject=state.get('cohort_switch',{})
        need(request_path is None and not start and not retain and not reactivate and storage is None and recovery_code is None
             and type(link) is dict and link['approval']==corrective_approval==_correction_commitment(link)
             and subject.get('corrects')==link['original']['transaction'] and subject['transaction']==link['transaction']
             and reconfigure==subject['reconfigure'],'original_change_approval_changed')
    if not linked and state.get('storage_completion',{}).get('released'):
        from installer_state_adapter import finish_completion,_completion_subject
        finish_completion(system,state,_completion_subject(state,state['storage_completion']['transaction']))
        state.pop('storage_completion')
    locator=json.loads(file_bytes(system.path(CONFIG/'installation.json'),system,mode=0o644))
    _plan(state['plan'],state['plan_sha256'])
    need('setup' not in state or state['setup']['phase']=='complete','guided_setup_resume_required')
    need(locator['accounts']==state['plan']['accounts'] and locator['native_group']==state['plan']['native_group']
        and locator['layout']==state['plan']['layout'] and locator['hostname']==state['plan']['hostname'],'installation_binding')
    role=locator['accounts']['host'];system.allowed_owners=frozenset(set(system.allowed_owners)|{role['uid']})
    request=subject['request'] if linked else json.loads(file_bytes(request_path,system,uid=role['uid'],mode=0o600,limit=262144))
    if storage is not None:
        storage['plan'].check()
    need(approved_request is None or canonical(request)==canonical(approved_request),
         'migration_original_cohort' if storage is not None else
         'lifecycle_approval_changed' if reviewed_request is not None else 'release_approval_mismatch')
    need(linked or not state.get('cohort_switch',{}).get('corrects')
         or state['cohort_switch']['request']!=request,'original_change_approval_changed')
    import host
    host.activation_api().validate_request(request)
    need(type(retain) is bool and (not retain or not start and reconfigure is None),'cohort_retention_request')
    need(type(reactivate) is bool and (not reactivate or not retain and reconfigure is None),'cohort_reactivation_request')
    need('cohort' not in request and request.get('mode')==('recovery_only' if retain else 'active'),'cohort_activation_request')
    need(request['current']==request['candidate'],'cohort_candidate_selection')
    operation='reactivate' if reactivate else 'retain' if retain else 'code_update' if reconfigure is None else 'configuration'
    if reactivate:
        original=state.get('guided_reactivation',{})
        need(original.get('phase') in ['cohort','complete'] and original.get('plan',{}).get('request')==request
            and original.get('approval')==digest(canonical(original['plan'])),'reactivation_approval_required')
        from completion_storage import RUNTIME as completion_runtime_path,present as completion_present
        need(original['plan'].get('schema')=='climax.guided-reactivation/2'
            or completion_present(system.path(completion_runtime_path)),'reactivation_completion_review_required')
    if reconfigure is not None:
        need(set(reconfigure)-{'verifier','local_execution','continuity'}=={'primary','desired_sha256','desired_revision','control_revision'}
             and ('local_execution' not in reconfigure or type(reconfigure['local_execution']) is bool)
             and (reconfigure['primary'] is None or NAMES.fullmatch(reconfigure['primary']))
             and DIGEST.fullmatch(reconfigure['desired_sha256'])
             and all(type(reconfigure[k]) is int and reconfigure[k]>=0 for k in ['desired_revision','control_revision']),'cohort_configuration_approval')
    if reconfigure is not None and 'continuity' in reconfigure:
        validate_continuity_change(reconfigure['continuity'])
        need(request['fallback'] is None,'continuity_fallback_unqualified')
    for path in system.path(CONFIG).glob('slot-transaction-*.json'):
        slot_state=recover_checkpoint(path,system)
        need('setup' not in slot_state or slot_state['phase']=='slot_ready','connection_setup_incomplete')
    if recovery_code is None:
        slot=None;saved=state.get('cohort_switch')
    else:
        need(not start and reconfigure is None and not retain and not reactivate,'code_recovery_code_scope')
        from continuity_recovery import code_slot
        slot=code_slot(state,request,package,recovery_code);saved=slot.get('cohort')
    resuming=saved is not None and saved['request']==request
    if resuming and 'replacement_stores' in saved:
        # A move may have crossed the old destructive boundary. Never
        # generate a second owner or discard either side on uncertain replay.
        need(saved['phase']=='complete','legacy_replacement_reconciliation_required')
    need(saved is None or not (saved.get('reconfigure') or {}).get('continuity') or saved.get('continuity_phase')=='complete' or saved.get('phase')=='aborted' or resuming,'continuity_original_resume_required')
    need(not resuming or (saved.get('operation','code_update')==operation and saved.get('reconfigure')==reconfigure),'cohort_operation_changed')
    if resuming and saved.get('files') is not None and saved['phase']!='complete':
        expected={'/var/lib/climax/connections/'+name+'/projection.json'
            for name in saved['publication']['launch_policy']['instances']}
        actual={row['path'] for row in saved['files'] if row['kind']=='connection_projection'}
        need(actual==expected,'legacy_prepared_cohort_requires_original_producer')
    staged=system.path(RELEASES/request['current'])
    candidate=staged if (resuming or reactivate) and staged.exists() else system.path(package)
    ordinary=request.get('purpose','production')=='production' and request['qualification']['sha256']==digest(canonical({}))
    if not ordinary and ('setup' in state or system.path(request['qualification']['path']).exists()):
        qualification_raw=file_bytes(system.path(request['qualification']['path']),system,uid=role['uid'],mode=0o600,limit=1024*1024)
        need(digest(qualification_raw)==request['qualification']['sha256'],'activation_qualification_identity')
        evidence=json.loads(qualification_raw)
    else:
        evidence=None
    # The release rename precedes the adjacent historical evidence file.
    # Only this cut may resume from the pinned input. Never replace an
    # existing (even broken) sidecar or recover from another package path.
    if (resuming and saved['phase']=='staging' and candidate==staged and evidence
            and evidence.get('schema')=='climax.native-release-qualification/1'
            and not os.path.lexists(staged.with_suffix('.qualification.json'))):
        need(saved['package']==str(package),'cohort_resume_changed')
        candidate=system.path(package)
    if external_approval is not None:
        from platform_contract import read_qualification
        adjacent=read_qualification(candidate,expected_manifest,expected_sha256=sidecar)
        need(not adjacent or sidecar is not None,'release_evidence_digest_required')
    manifest=verify_cohort_candidate(system,candidate,request,evidence)
    guided_key={'code_update':'guided_update','retain':'guided_retention',
                'configuration':'guided_reconfiguration','reactivate':'guided_reactivation'}[operation]
    intent=state.get(guided_key) or {}
    plan=intent.get('plan',{})
    decision=None
    if plan.get('request')==request and 'lifecycle' in plan:
        need(intent.get('approval')==digest(canonical(plan)),'lifecycle_approval_changed')
        decision=validate_lifecycle(plan)
        selected=decision['selection']
        expected=('update','repair') if operation=='code_update' else (operation,)
        need(selected['operation'] in expected and decision['preservation']=='preserve_owners'
             and selected['current']==digest(canonical(manifest)) and not decision['loss']
             and plan.get('change')==reconfigure,'lifecycle_approval_changed')
        require_guided_update_reader(manifest,PRESERVATION_FORMAT)
        if request['fallback'] is not None:
            with installed_code_verification(system.path(RELEASES/request['fallback']),request['fallback']) as other:
                require_guided_update_reader(other,PRESERVATION_FORMAT)
        if resuming:
            need(saved['old']['release']==selected['previous'] and
                 saved.get('lifecycle_sha256')==digest(canonical(decision)),'lifecycle_approval_changed')
    elif resuming and 'lifecycle_sha256' in saved and not linked:
        raise ValueError('lifecycle_approval_changed')
    accepted=evidence is not None and evidence.get('schema')=='climax.native-release-qualification/1'
    from installer_state_adapter import SelectedState,require_storage_contract
    if storage is not None:
        from installer_state_adapter import require_storage_command_contract
        require_storage_command_contract(manifest)
    if type(state) is SelectedState:
        require_journal_reader(state,manifest)
        require_storage_contract(manifest)
        if request['fallback'] is not None and request['fallback']!=request['current']:
            with installed_code_verification(system.path(RELEASES/request['fallback']),request['fallback']) as fallback_manifest:
                require_journal_reader(state,fallback_manifest)
                require_storage_contract(fallback_manifest)
    need(not resuming or saved['phase']!='aborted','cohort_transaction_aborted')
    if not resuming:
        need(saved is None or saved['phase'] in ['complete','aborted'],'cohort_resume_required')
        need(state['pending'] is None and state['phase'] in (['reactivating_retained'] if reactivate else ['services_published','services_start_requested']),'cohort_services_required')
        locator,record,current,current_manifest=installed_inputs(system)
        if decision is not None:
            root=system.path(locator['layout']['host_root'])
            active_raw=file_bytes(root/'lifecycle/activation.json',system,uid=role['uid'],mode=0o600)
            active=json.loads(active_raw)
            need(selected['previous']==record['release']==digest(canonical(current_manifest))
                 and selected['roles']==sorted(Path(row['path']).name for row in resource_rows(state,'unit'))
                 and active_raw==canonical(active) and digest(active_raw)==request['expected_activation']
                 and selected['requirements']==active['requirements'],'lifecycle_predecessor_changed')
            if selected['operation'] in ('repair','reactivate'):
                require_adoption_drain(system,current_manifest,selected['roles'])
            from release_compatibility import require_current,require_pair
            proposed=copy.deepcopy(active['requirements'])
            for name,row in proposed['domains'].items():row['enabled_writes']=request['enabled_writes'][name]
            policy=json.loads((candidate/'compatibility.json').read_bytes())
            require_current(json.loads((current/'compatibility.json').read_bytes()),active['requirements'])
            require_current(policy,proposed)
            if request['fallback'] is not None:
                fallback=system.path(RELEASES/request['fallback'])
                with installed_code_verification(fallback,request['fallback']):
                    require_pair(policy,json.loads((fallback/'compatibility.json').read_bytes()),proposed)
        need(not retain or request['current']==record['release'],'cohort_retention_release_changed')
        need(digest(canonical(record))==request['expected_binding'],'activation_stale_binding')
        status=retained_snapshot(system,state,restoring=True)['status'] if reactivate else system.current_status(current,current_manifest,locator,**({'maintenance':True} if 'runtime_host_contract' in current_manifest else {}))
        if reconfigure is not None:
            need(request['current']==record['release'],'reconfigure_current_release_required')
            observed=system.authority_query(current,locator,'configuration');desired_native=observed.get('configuration')
            need(observed.get('revision')==reconfigure['control_revision'] and isinstance(desired_native,dict)
                and desired_native['desired_revision']==reconfigure['desired_revision']
                and digest(canonical(desired_native['desired']))==reconfigure['desired_sha256'],'native_configuration_changed')
        need(status['activation_digest']==request['expected_activation'] and status['current_bound'] is True,'activation_stale_epoch')
        saved=dict(request=request,operation=operation,reconfigure=reconfigure,phase='staging',old=record,status=status,locator=locator,files=None,
            transaction=request['transaction_id'],package=str(package),completed=[])
        if decision is not None:saved['lifecycle_sha256']=digest(canonical(decision))
        guided=state.get('guided_update',{}).get('plan',{})
        retention=state.get('guided_retention',{}).get('plan',{})
        admin_supported=(storage is None and recovery_code is None and (reactivate or reconfigure is not None
            or retain and retention.get('request')==request
            or operation=='code_update' and guided.get('schema') in ('climax.guided-update/7',PRESERVATION_FORMAT) and guided.get('request')==request))
        administrative=inspect_admin_cohort(system,state,locator,record,current_manifest,candidate,manifest,
                                           request,operation,supported=admin_supported)
        if administrative is not None:saved['administrative']=administrative
        if slot is None:
            if state.get('cohort_switch',{}).get('recovery_code') is not None:
                from continuity_recovery import archive_completed
                archive_completed(state)
            state['cohort_switch']=saved
        else:slot['cohort']=saved
        need(checkpoint_fits(state,16*1024*1024-32),'cohort_projection_limit')
        checkpoint(journal,state,system)
    need(saved['package']==str(package) and saved['locator']==locator,'cohort_resume_changed')
    administrative=saved.get('administrative')
    if administrative is None:
        require_no_admin_rebind(system,Path(locator['layout']['host_root']))
    migration=None
    if storage is not None:
        from broker_migration_controller import Controller
        migration=Controller(system,state,saved,journal,storage['plan'],storage['fd'])
    else:
        need(saved.get('broker_migration') is None,'migration_original_controller_required')
    need(request['fallback'] is None or request['fallback']==saved['old']['release']
        or request['current']==saved['old']['release'] and request['fallback']==saved['status'].get('fallback'),'cohort_fallback_not_previous')
    release=system.path(RELEASES/request['current'])
    from installer_state_adapter import admit_staging,finish_staging
    if linked:
        need(resuming and candidate==release,'original_change_reader_incompatible')
        verify_installed_code(release,request['current'])
    else:
        staging_device=admit_staging(system,state,saved,candidate,release,manifest,canonical(evidence) if accepted else None)
        stage_cohort_candidate(system,candidate,release,request,manifest,evidence,capacity_device=staging_device)
        finish_staging(system,state)
    if migration is not None:
        migration.bind_progress()
    desired=system.path(locator['layout']['desired_view'])
    configuration_raw=file_bytes(desired,system,uid=role['uid'],mode=0o600,limit=262144);configuration=json.loads(configuration_raw)
    need(configuration['schema']=='climax.configuration/3','connection_configuration_version')
    from installer_state_adapter import latest_connection_files
    effective_files=latest_connection_files(state,saved,configuration,configuration_raw) if saved['phase']=='complete' else None
    if effective_files is not None and effective_files is not saved['files']:
        latest=state['connection_publication']
        observed=system.authority_query(release,locator,'configuration')['configuration']
        need(observed['desired_revision']==latest['desired_revision'] and
             digest(canonical(observed['desired']))==latest['desired_sha256']==digest(configuration_raw),
             'native_configuration_changed')
    else:
        need(reconfigure is None or digest(configuration_raw)==reconfigure['desired_sha256'],'native_configuration_changed')
    if saved['phase']!='complete':
        with system.desired_configuration_pin(locator,configuration_raw) as check_desired:
            with installed_code_verification(release,request['current']):
                if saved['files'] is None:
                    files,publication=prepare_cohort(system,state,locator,saved['old'],release,manifest,configuration,saved['status'],request,reconfigure=reconfigure,retain=retain)
                else:publication=saved['publication']
                # Portable releases lack a current-host receipt until stopped,
                # but the actual desired FD tuple must be accepted on every try.
                system.validate_cohort_policy(release,manifest,locator,publication['launch_policy'],configuration,configuration_only=True)
                if saved['files'] is None and 'runtime_host_contract' not in manifest:
                    system.validate_cohort_policy(release,manifest,locator,publication['launch_policy'],configuration)
                if request['fallback'] is not None and request['fallback']!=request['current']:
                    retained=state.get('guided_reactivation',{}).get('plan',{}).get('retained') if reactivate else None
                    proposed=saved if saved['files'] is not None else dict(saved,files=files,publication=publication,
                        configuration_sha256=digest(configuration_raw),
                        cohort_sha256=digest(canonical(cohort_description(files,request['current'],saved['transaction']))))
                    preflight_service_target(system,state,locator,saved['status'],system.path(RELEASES/request['fallback']),
                        request['fallback'],retained=retained,reconfigure=reconfigure,prepared=proposed)
            # Code custody is checked before publication; the desired FD remains
            # pinned through the checkpoint and no target code executes here.
            check_desired()
            if saved['files'] is None:
                saved.update(files=files,publication=publication,configuration_sha256=digest(configuration_raw),
                    enrollment_sha256=digest(file_bytes(system.path(Path(locator['layout']['host_root'])/'config/enrollment.json'),system,uid=role['uid'],mode=0o600)),phase='prepared')
                description=cohort_description(files,request['current'],saved['transaction']);saved['cohort_sha256']=digest(canonical(description))
                need(checkpoint_fits(state,16*1024*1024),'cohort_projection_limit')
                saved['stop_scope_sha256']=saved['cohort_sha256'];check_desired();checkpoint(journal,state,system)
    if recovery_code is not None:
        from continuity_recovery import validate_projection,native_configuration_hash
        validate_projection(saved,recovery_code,configuration_raw)
        need(native_configuration_hash(system,locator)==recovery_code['native_config_sha256'],'code_recovery_configuration_changed')
    if effective_files is None:effective_files=saved['files']
    slots=cohort_slots(system,state,configuration,release,manifest,locator)
    validate_cohort_projection(saved,state,locator,configuration,configuration_raw,slots)
    validate_selected_recovery_dependencies(state,saved,locator,configuration,slots,manifest)
    managed_units=tuple(name for name in OWNED_UNITS if name in saved['publication']['units'])
    units=tuple(name for name in managed_units if name!='climax-connections.service' or configuration['connections'])
    omitted=set(OWNED_UNITS)-set(managed_units)
    created={Path(row['path']).name for row in saved['files'] if row['before_hex'] is None and row['kind']=='unit'}
    need(all(row['before_hex'] is not None or row['kind'] in ['unit','launch_policy','native_execution'] or
        (row['kind']=='operator_endpoint' and reconfigure is not None and reconfigure.get('local_execution') is True) or
        (row['kind']=='tailscale_verifiers' and reconfigure is not None and reconfigure.get('verifier') is not None) or
        (row['kind']=='connection_projection' and reconfigure is not None) for row in saved['files']),'cohort_creation_denied')
    expanding=isinstance(saved['status'].get('deployment'),dict) and saved['status']['deployment']['stage']=='management'
    need(not created or (reconfigure is not None and created<=({'climax-connections.service','climax-host.service'} if expanding else {'climax-connections.service'})),'cohort_creation_denied')
    host_projection=next((row for row in saved['files'] if row['path']==str(UNIT_DIR/'climax-host.service')),None)
    old_host=host_projection is not None and host_projection['before_hex'] is not None
    guided=state.get('guided_update',{}).get('plan',{})
    retention=state.get('guided_retention',{}).get('plan',{})
    # All ordinary operations, including retained reattachment, use the
    # original owners. Only the explicit migration controller may convert.
    if decision is not None and not reactivate and saved['phase']!='complete':
        need(set(decision['stopped'])==set(managed_units)-created,'lifecycle_roles_changed')
    if administrative is not None:
        need('climax-host.service' in managed_units and storage is None and not linked,
             'admin_maintenance_execution_cohort_required')
    code_scope=None
    def stopped():
        if code_scope is not None:need(code_scope.check(release,request['current'])==manifest,'installed_code_changed')
        need(all(system.inactive(name,allow_missing=name in created) for name in managed_units),'cohort_owner_live_or_unknown')
        if old_host or reactivate or linked:system.require_workload_drained()
        if linked:system.configuration_carrier_held()
        need(all(not system.path(UNIT_DIR/name).exists() and not system.path(UNIT_DIR/name).is_symlink()
             and system.missing_unit(name) for name in omitted),'cohort_unowned_unit')
        need(file_bytes(system.path(CONFIG/'installation.json'),system,mode=0o644)==canonical(locator)
            and file_bytes(desired,system,uid=role['uid'],mode=0o600,limit=262144)==configuration_raw
            and digest(file_bytes(system.path(Path(locator['layout']['host_root'])/'config/enrollment.json'),system,uid=role['uid'],mode=0o600))==saved['enrollment_sha256'],'cohort_configuration_changed')
    def inspect(final=False):
        if administrative is not None:
            finished=saved['phase']=='complete'
            rows=admin_cohort_publication(system,locator,saved,release,manifest,saved.get('activation_digest'),final=finished)
            inspect_admin_publication(system,rows,final=finished)
        for row in effective_files:
            if row['kind']=='connection_projection':
                verify_connection_projection(row,system,final=final);continue
            before=payload_bytes(row['before_hex']) if row['before_hex'] is not None else None;after=payload_bytes(row['after_hex']) if row['after_hex'] is not None else None
            if after is None and not system.path(row['path']).exists():
                need(not system.path(row['path']).is_symlink(),'managed_file_changed');continue
            if not final and before is None and not system.path(row['path']).exists():
                need(not system.path(row['path']).is_symlink(),'managed_file_changed');continue
            raw=file_bytes(system.path(row['path']),system,uid=row['uid'],mode=row['mode'])
            need(raw==after if final else raw in [before,after],'managed_file_changed')
        if final:
            validate_selected_recovery_dependencies(state,saved,locator,configuration,slots,manifest,finalized=True)
            validate_final_connection_projections(system,release,manifest,configuration,effective_files,code=code_scope)
    coupled=cohort_native_request(state,saved,request,configuration,units,manifest,reconfigure=reconfigure,recovery_code=recovery_code)
    if 'configuration' in coupled['cohort']:saved['configuration_cas']=coupled['cohort']['configuration']
    exchange=cohort_exchange(system,state,journal,locator,saved,coupled,stopped,inspect)
    if linked:
        need(digest(canonical(coupled))==link['plan']['request_sha256'],'original_change_native_changed')
        publish=exchange
        def exchange(phase,activation_digest):
            need(activation_digest==link['plan']['activation_sha256'],'original_change_native_changed')
            publish(phase,activation_digest)
    from completion_storage import RUNTIME as completion_runtime_path,present as completion_present
    retained_plan=state.get('guided_reactivation',{}).get('plan',{})
    prepare_completion=(storage is None and recovery_code is None and (
        administrative is not None or 'completion_runtime' in saved or completion_present(system.path(completion_runtime_path)) or
        guided.get('schema') in ('climax.guided-update/7',PRESERVATION_FORMAT) and guided.get('request')==request or
        reactivate and retained_plan.get('schema')=='climax.guided-reactivation/2' and retained_plan.get('request')==request))
    def finish_lifecycle_preparation():
        marker=state.get('completion_lifecycle')
        if 'completion_runtime' in saved and isinstance(marker,dict) and marker.get('phase')!='complete':
            from completion_storage import lifecycle_finish_stopped
            stopped();lifecycle_finish_stopped(system,state,saved,locator,release,manifest,stopped)
        if prepare_completion and saved['phase']=='complete':
            from completion_storage import setup_runtime
            _,binding,selected,selected_manifest=installed_inputs(system)
            setup_runtime(system,locator,binding,selected,selected_manifest)
    def outcome():
        return dict(release_switched=reconfigure is None and saved['old']['release']!=request['current'],configuration_published=reconfigure is not None,
            release_sha256=request['current'],services_start_requested=start,readiness='not_observed',stores_preserved='replacement_stores' not in saved,qualification=False,
            **({'execution_stores_replaced':True} if 'replacement_stores' in saved else {}),
            execution_disabled=retain)
    def start_committed_services():
        # Both callers have verified the committed tuple and durable root
        # publication. This is installation recovery, not command resubmission;
        # a startup failure alone says nothing about a workload's outcome.
        need(saved['phase']=='complete','cohort_completion')
        if (saved.get('reconfigure') or {}).get('continuity') is not None:
            continue_continuity(system,state,saved,locator,release,manifest,journal)
        try:system.start_cohort_services(release,locator,units)
        except (ValueError,OSError,subprocess.SubprocessError) as error:
            diagnostic={**host.cohort_diagnostic(error),'recovery':dict(operation=operation,
                publication='committed',original_operation_required=True)}
            raise host.StartupFailure(diagnostic,'cohort_start_incomplete') from error
    if saved['phase']=='complete' and migration is None:
        # A completed retry may observe live new owners. Do not reuse the old
        # launcher acknowledgement or open offline snapshots against live stores.
        inspect(final=True)
        finish_lifecycle_preparation()
        for row in effective_files:
            if row['kind']=='connection_projection':verify_connection_projection(row,system,final=True,sync=True)
        if 'climax-connections.service' in managed_units and 'climax-connections.service' not in units:
            need(system.inactive('climax-connections.service') and system.disabled('climax-connections.service'),'cohort_retained_unit_not_disabled')
        if retain:
            root=system.path(locator['layout']['host_root'])
            current=json.loads(file_bytes(root/'installation.json',system,uid=role['uid'],mode=0o600))
            active=json.loads(file_bytes(root/'lifecycle/activation.json',system,uid=role['uid'],mode=0o600))
            floor=json.loads(file_bytes(root/'lifecycle/floor.json',system,uid=role['uid'],mode=0o600))
            need(active['mode']=='recovery_only' and current['release']==active['current']==request['current']
                and current['activation_digest']==digest(canonical(active))==saved['activation_digest']
                and current['activation_epoch']==active['epoch'] and floor==dict(schema='climax.activation-floor/1',epoch=active['epoch'],activation_digest=saved['activation_digest']),'cohort_completion')
        else:
            current=system.current_status(release,manifest,locator)
            need(current['current_bound'] is True and current['current']==request['current']
                 and current['activation_digest']==saved['activation_digest'],'cohort_completion')
        from installer_state_adapter import finish_completion,publish_corrective_status
        if linked:publish_corrective_status(system,state,saved)
        finish_completion(system,state,saved)
        if start:
            need({row['path'] for row in effective_files if row['kind']=='connection_projection'}==
                {row['configuration_ref'] for row in configuration['connections'].values()},
                'legacy_completed_cohort_requires_fresh_reconfiguration')
            start_committed_services()
        return outcome()
    # Exact readonly runtime producer observation is capacity evidence only.
    # It neither replaces stopped capture nor grants activation authority.
    if type(state) is SelectedState and 'runtime_host_contract' in manifest and saved.get('runtime_host') is None:
        from runtime_host import capacity_preflight
        measured=capacity_preflight(release,manifest,coupled['cohort']['deployment']['features'])
        prior=saved.get('runtime_capacity')
        need(prior is None or prior==measured,'runtime_capacity_inputs_changed')
        if prior is None:
            saved['runtime_capacity']=measured;checkpoint(journal,state,system)
    if type(state) is SelectedState and not prepare_completion:
        from installer_state_adapter import admit_completion
        admitted=admit_completion(system,state,saved,host.activation_api().publication_capacity_bound())
        if admitted is not None:checkpoint(journal,state,system)
    # Stopping occurs before either launcher or exclusive writer admission. If a
    # restart races this stop, nonblocking admission/rechecks reject publication.
    inspect()
    def record_stop(value):
        saved['safe_stop']=value;checkpoint(journal,state,system)
    expected_unit=payload_bytes(host_projection['before_hex']) if old_host else b''
    if administrative is not None and not retain:
        with installed_code_verification(release,request['current']):
            checked=admin_successor_policy(administrative['previous'],request,manifest,None)
            checked['enabled']=checked['installation']['enabled']=False
            system.validate_initial_admin_policy(release,manifest,checked)
    if old_host and decision is not None and selected['operation'] in ('repair','reactivate'):
        with installed_code_verification(system.path(RELEASES/selected['previous']),selected['previous']) as prior_manifest:
            require_adoption_drain(system,prior_manifest,selected['roles'])
    guard=system.cohort_stop_guard(locator,[(name,name in created) for name in managed_units],current=saved['old'],
            transaction=saved['transaction'],cohort_sha256=saved.get('stop_scope_sha256',saved['cohort_sha256']),expected_unit=expected_unit,
            previous=saved.get('safe_stop'),record_stop=record_stop) if old_host and not linked and not reactivate else nullcontext(lambda:None)
    with guard as check_launcher:
        if linked:stopped()
        if saved['phase']!='complete' and not linked:
            inspect()
            for name in reversed(managed_units):
                if name not in created or system.path(UNIT_DIR/name).exists():
                    if reactivate:
                        need(system.inactive(name),'cohort_owner_live_or_unknown')
                        continue
                    if name=='climax-host.service':check_launcher()
                    system.service('stop',name)
        stopped()
        reload_interrupted_units(system,saved,stopped,inspect)
        if 'runtime_host_contract' in manifest:
            from runtime_host import validate
            features=coupled['cohort']['deployment']['features']
            if saved.get('runtime_host') is None:
                measured_runtime=system.capture_runtime(release,manifest,locator,features,stopped)
                if type(state) is SelectedState:
                    from runtime_host import require_capacity_measurement
                    require_capacity_measurement(measured_runtime,saved.get('runtime_capacity'))
                project_cohort_runtime(saved,measured_runtime)
                checkpoint(journal,state,system)
            validate(release,manifest,saved['runtime_host'],features=features)
            need(saved['publication']['launch_policy'].get('runtime_host')==saved['runtime_host'],'cohort_runtime_projection_changed')
            for row in saved['files']:
                if row['kind']=='launch_policy':
                    need(payload_bytes(row['after_hex'])==canonical(saved['publication']['launch_policy']),'cohort_runtime_projection_changed')
                    with system.desired_configuration_pin(locator,configuration_raw):
                        with installed_code_verification(release,request['current']):
                            system.validate_cohort_policy(release,manifest,locator,saved['publication']['launch_policy'],configuration)
            coupled['runtime_host']=saved['runtime_host'];coupled['cohort']['sha256']=saved['cohort_sha256']
        validate_selected_recovery_dependencies(state,saved,locator,configuration,slots,manifest,finalized=True)
        if administrative is not None:
            from completion_storage import prepare_admin_rebind
            successor=None if retain else admin_successor_policy(administrative['previous'],request,manifest,saved['runtime_host'])
            if administrative['successor'] is None and successor is not None:
                administrative['successor']=successor;checkpoint(journal,state,system)
            need(administrative['successor']==successor,'admin_maintenance_original_plan_changed')
            prepare_admin_rebind(system,state,saved,locator,stopped)
        if prepare_completion:
            from completion_storage import lifecycle_prepare_stopped,setup_handoff_bound,setup_runtime_handoff
            if 'completion_runtime' not in saved:
                old_release=system.path(RELEASES/saved['old']['release'])
                with installed_code_scope(old_release,saved['old']['release']) as old_code:
                    old_manifest=old_code.check(old_release,saved['old']['release'])
                    saved['completion_runtime']=lifecycle_prepare_stopped(system,state,saved,locator,saved['old'],
                        old_release,old_manifest,release,manifest,stopped)
                    checkpoint(journal,state,system)
            if type(state) is SelectedState:
                from installer_state_adapter import admit_completion
                bound=setup_handoff_bound(host.activation_api().publication_capacity_bound(),saved)
                admitted=admit_completion(system,state,saved,bound)
                if admitted is not None:checkpoint(journal,state,system)
            exchange=setup_runtime_handoff(system,saved,exchange,stopped)
        if administrative is not None:
            coupled['cohort']['administrative']=admin_cohort_commitment(saved)
            ordinary_exchange=exchange
            def exchange(phase,activation_digest):
                from completion_storage import verify_admin_successor
                verify_admin_successor(system,saved,stopped)
                rows=admin_cohort_publication(system,locator,saved,release,manifest,activation_digest)
                inspect_admin_publication(system,rows,final=phase=='verify')
                ordinary_exchange(phase,activation_digest)
                publish_admin_cohort(system,state,saved,locator,release,manifest,phase,activation_digest,stopped)
        # Every root exchange sees this one content-verified image; mutable
        # projections and actual selected readers are still checked each time.
        with installed_code_scope(release,request['current']) as active_code:
            need(active_code.check(release,request['current'])==manifest,'installed_code_changed')
            code_scope=active_code
            from installer_state_adapter import consume_native_publication
            consume_native_publication(system,state)
            migration_scope=(migration.stopped_scope(release,manifest,coupled,stopped,active_code)
                if migration is not None else nullcontext(None))
            try:
                with migration_scope:
                    result=system.cohort_transition(release,manifest,locator,coupled,
                        migration.exchange(exchange) if migration is not None else exchange,
                        **({'migration':migration} if migration is not None else {}))
                    need(result['release']==request['current'] and result['activation_digest']==saved['activation_digest'],'cohort_completion')
                    inspect(final=True);stopped()
                    if saved['phase']!='complete':
                        if administrative is not None:finish_admin_cohort(system,state,saved,locator,release,manifest)
                        resources=resource_index(state)
                        for row in saved['files']:
                            owned=resources.get((row['kind'],row['path']))
                            if row['after_hex'] is None:
                                need(owned is not None,'cohort_file_not_owned');state['resources'].remove(owned);continue
                            if owned is None:owned={'kind':row['kind'],'path':row['path']};state['resources'].append(owned)
                            owned['sha256']=row['after_sha256']
                            if row['kind']=='tailscale_verifiers':state['tailscale_verifiers']=dict(sha256=row['after_sha256'],gid=row['gid'])
                        if (saved.get('reconfigure') or {}).get('continuity') is not None:
                            saved.setdefault('continuity_phase','published')
                        saved['phase']='complete';state['phase']='services_published';state['pending']=None
                        if reactivate:state['removed_units']=[]
                        state['service_publication']={'release_sha256':result['release'],'activation_digest':result['activation_digest'],'primary':state['service_publication']['primary'] if reconfigure is None else reconfigure['primary'],**published_initial_ready(saved['publication'])}
                        if reconfigure is not None and 'local_execution' in reconfigure:
                            state['module_selection']={'local_execution':reconfigure['local_execution']}
                        if linked:
                            from guided_connections import advance_record
                            from setup import corrective_result
                            change=state['guided_configuration']
                            need(change['identity']==link['plan']['guided'] and change['phase']=='publication',
                                 'original_change_completion_changed')
                            advance_record(change,'complete',corrective_result(link,result['release']))
                        checkpoint(journal,state,system)
                    else:
                        # Lost M6 acknowledgement: the exact original root
                        # publication already completed. Do not re-remove its
                        # retired resources or checkpoint a new completion.
                        need(state['pending'] is None and state['phase']=='services_published'
                             and state['service_publication']['release_sha256']==result['release']
                             and state['service_publication']['activation_digest']==result['activation_digest'],
                             'migration_original_completion_required')
                    if migration is not None:migration.finish(result)
                    finish_lifecycle_preparation()
            finally:code_scope=None
        # A fresh read-only current binding is required before explicit service start.
        status=system.control_command(release,manifest,locator,'activation-status')
        ready=(status.get('mode')=='recovery_only' and status.get('launch_ready') is False) if retain else (
            status['launch_ready'] is True or coupled.get('cohort',{}).get('deployment',{}).get('stage')=='management' and status.get('management_available') is True)
        need(ready and status['activation_digest']==result['activation_digest'],'cohort_not_ready')
        from installer_state_adapter import finish_completion,publish_corrective_status
        if linked:publish_corrective_status(system,state,saved)
        finish_completion(system,state,saved)
        if start:
            inspect(final=True)
            start_committed_services()
        return outcome()


def setup_material_units(release,manifest):
    """Fixed reboot gates: inspect backing source, mount RO, then verify identity."""
    python=system_atom(str(release/manifest['runtime_python']['path']));entry=system_atom(str(release/'setup.py'))
    before='climax-authority.service climax-host.service climax-connections.service'
    # Regenerating a historical unit must reproduce its exact approved bytes.
    brand='CLImax' if any(row['path']=='product-version.json' for row in manifest.get('files',())) else 'Climax'
    source=('[Unit]\nDescription=Verify '+brand+' sealed material backing\nBefore=var-lib-climax-materials.mount\n'
        '[Service]\nType=oneshot\nUser=0\nGroup=0\nExecStart='+python+' -I -B '+entry+' material-source\n'
        'RemainAfterExit=yes\nRestart=no\nKillMode=control-group\nNoNewPrivileges=yes\nUMask=0077\n')
    mount=('[Unit]\nDescription='+brand+' sealed executable volume\nRequires=climax-material-source.service\n'
        'After=climax-material-source.service\nBefore=climax-material-verified.service\n'
        '[Mount]\nWhat=/var/lib/climax/material-volume.ext4\nWhere=/var/lib/climax/materials\nType=ext4\n'
        'Options=loop,ro,noload,nosuid,nodev,noatime\n')
    verify=('[Unit]\nDescription=Verify '+brand+' material mount identity\nRequires=var-lib-climax-materials.mount\n'
        'After=var-lib-climax-materials.mount\nBefore='+before+'\n[Service]\nType=oneshot\nUser=0\nGroup=0\n'
        'ExecStart='+python+' -I -B '+entry+' material-verify\nRemainAfterExit=yes\nRestart=no\nKillMode=control-group\nNoNewPrivileges=yes\nUMask=0077\n')
    return dict(zip(MATERIAL_UNITS,[source,mount,verify]))


def material_dependency(raw):
    text=raw.decode() if isinstance(raw,bytes) else raw
    need(text.startswith('[Unit]\n'),'service_template')
    if 'Requires=climax-material-verified.service\n' in text:return text.encode()
    return text.replace('[Unit]\n','[Unit]\nRequires=climax-material-verified.service\nAfter=climax-material-verified.service\n',1).encode()


def setup_successor_origin(state,locator,binding,activation):
    """Freeze the pre-capacity setup origin; this is not activation authority.

    The caller supplies state and inputs under the installer lease and existing
    installed-code/activation custody scopes. No record is written here.
    """
    setup=state['setup'];intent=setup['intent'];cohort=state['cohort_switch'];waiting=setup.get('waiting')
    release=intent['release_sha256'];activation_sha=digest(canonical(activation))
    need(setup.get('phase')=='management_start' and type(waiting) is dict
         and waiting.get('kind')=='completion_capacity'
         and waiting.get('phase')=='management_start'
         and state.get('phase')=='services_published' and state.get('pending') is None,
         'setup_successor_original_phase')
    need(setup.get('intent_sha256')==digest(canonical(intent))
         and binding['release']==release and activation.get('current')==release
         and binding['activation_digest']==activation_sha
         and activation.get('mode')=='active'
         and activation.get('deployment',{}).get('stage')=='management',
         'setup_successor_original_binding')
    need(cohort.get('phase')=='complete' and cohort.get('setup_phase')=='management'
         and cohort.get('locator')==locator
         and cohort.get('transaction')==cohort.get('request',{}).get('transaction_id')
         and cohort['request'].get('current')==release
         and cohort.get('activation_digest')==activation_sha
         and setup.get('completed',{}).get('management',{}).get('activation_digest')==activation_sha
         and state.get('service_publication',{}).get('activation_digest')==activation_sha
         and state['service_publication'].get('release_sha256')==release,
         'setup_successor_original_cohort')
    workload=setup['accepted']['workload_plan'];plan=workload['plan']
    need(workload['plan_sha256']==digest(canonical(plan)) and plan.get('release_sha256')==release,
         'setup_successor_original_workload')
    origin={'schema':'climax.setup-code-successor-origin/1',
        'setup_intent_sha256':setup['intent_sha256'],'setup_transaction':state['plan']['transaction'],
        'management_transaction':cohort['transaction'],'management_cohort_sha256':logical_digest(cohort),
        'workload_plan_sha256':workload['plan_sha256'],'binding_sha256':digest(canonical(binding)),
        'activation_sha256':activation_sha,'release_sha256':release}
    return origin


def setup_successor_plan(state,locator,binding,activation,original_release,original_manifest,
                         candidate_release,candidate_manifest,transaction):
    """Derive an exact same-authority, same-store successor; perform no effects.

    Caller holds the installer lease, stopped-owner checks and verified code
    custody for both manifests and their source paths throughout this function.
    """
    import host
    from platform_contract import profile_row,qualification_record
    from release_compatibility import validate_policy
    origin=setup_successor_origin(state,locator,binding,activation)
    old_sha=origin['release_sha256'];candidate_sha=digest(canonical(candidate_manifest))
    need(re.fullmatch(r'setup-code-successor-[0-9a-f]{32}',transaction) and candidate_sha!=old_sha
         and digest(canonical(original_manifest))==old_sha
         and original_manifest['platform']==candidate_manifest['platform'], 'setup_successor_release_binding')
    candidate_path=absolute(str(candidate_release));need(candidate_path!=absolute(str(original_release)),
         'setup_successor_release_binding')
    def compatibility(release,manifest):
        rows=[r for r in manifest['files'] if r['path']=='compatibility.json']
        raw=(release/'compatibility.json').read_bytes()
        need(len(rows)==1 and digest(raw)==rows[0]['sha256'],'setup_successor_release_binding')
        return validate_policy(json.loads(raw),allow_legacy=False)
    old_policy=compatibility(original_release,original_manifest)
    new_policy=compatibility(candidate_release,candidate_manifest)
    need({k:v['store_format'] for k,v in old_policy['domains'].items()}==
         {k:v['store_format'] for k,v in new_policy['domains'].items()}
         and profile_row(original_manifest)['sha256']==profile_row(candidate_manifest)['sha256'],
         'setup_successor_store_or_profile_changed')
    previous=state['cohort_switch'];request=copy.deepcopy(previous['request'])
    request.update(transaction_id=transaction,expected_binding=origin['binding_sha256'],
        expected_activation=origin['activation_sha256'],candidate=candidate_sha,current=candidate_sha,fallback=None)
    evidence=qualification_record(candidate_manifest,candidate_sha,candidate_sha,None,request.get('purpose','production'))
    request['qualification']={'path':str(Path(locator['layout']['authority_parent'])/'setup'/(transaction+'-qualification.json')),
                              'sha256':digest(canonical(evidence))}
    host.activation_api().validate_request(request)
    deployment=copy.deepcopy(previous['deployment'])
    host.activation_api().validate_deployment(deployment,request['mode'],request['enabled_writes'])
    plan={'schema':'climax.setup-code-successor-plan/1','origin':origin,
          'candidate':{'path':str(candidate_path),'sha256':candidate_sha},'request':request,
          'evidence':evidence,'deployment':deployment}
    return {'plan':plan,'plan_sha256':digest(canonical(plan))}


def setup_successor_intent_capacity(system,state,plan):
    """Fail closed until the archive-and-intent checkpoint has a native reserve."""
    raise ValueError('setup_successor_intent_capacity_required')


def setup_successor_intent(system,state,locator,binding,activation,plan,approval):
    """Persist or reopen one exact pre-capacity code successor; never dispatch it.

    Caller holds the installer lease and verified old/candidate code custody.
    The original management reservation is retired before its cohort is archived.
    A failed checkpoint must be reconciled from the same plan and transaction.
    """
    import host
    from installer_state_adapter import (SelectedState,finish_completion,
        setup_successor_original,stage_setup_successor_original)
    need(type(state) is SelectedState and state.writable,'installer_storage_required')
    need(type(plan) is dict and set(plan)=={'schema','origin','candidate','request','evidence','deployment'}
         and plan['schema']=='climax.setup-code-successor-plan/1'
         and type(approval) is str and approval==digest(canonical(plan)), 'setup_successor_plan')
    candidate=plan['candidate'];request=plan['request']
    need(type(candidate) is dict and set(candidate)=={'path','sha256'}
         and type(candidate['path']) is str and str(absolute(candidate['path']))==candidate['path']
         and type(candidate['sha256']) is str and DIGEST.fullmatch(candidate['sha256']), 'setup_successor_plan')
    host.activation_api().validate_request(request)
    need('cohort' not in request and 'runtime_host' not in request
         and re.fullmatch(r'setup-code-successor-[0-9a-f]{32}',request['transaction_id'])
         and request['current']==request['candidate']==candidate['sha256'] and request['fallback'] is None
         and request['mode']=='active' and request['qualification']['sha256']==digest(canonical(plan['evidence']))
         and Path(request['qualification']['path']).parent==Path(locator['layout']['authority_parent'])/'setup',
         'setup_successor_plan')
    marker=state['setup'].get('code_successor')
    if marker is not None:
        need(type(marker) is dict and marker.get('plan')==plan and marker.get('approval')==approval,
             'setup_successor_original_required')
        original=setup_successor_original(state,plan['origin']['management_transaction'],
                                          plan['origin']['management_cohort_sha256'])
        current=state.get('cohort_switch')
        need(type(current) is dict and current.get('setup_phase')=='code_successor'
             and current.get('transaction')==request['transaction_id'] and current.get('request')==request
             and digest(canonical(current.get('old')))==plan['origin']['binding_sha256'] and current.get('locator')==locator
             and current.get('deployment')==plan['deployment'] and current.get('evidence')==plan['evidence']
             and original.get('locator')==locator,'setup_successor_original_required')
        old_selected=digest(canonical(binding))==plan['origin']['binding_sha256']
        new_selected=(binding.get('release')==candidate['sha256'] and activation.get('current')==candidate['sha256']
                      and activation.get('schema')=='climax.production-activation/1' and activation.get('mode')=='active'
                      and activation.get('deployment',{}).get('stage')=='management'
                      and binding.get('activation_epoch')==activation.get('epoch') and type(activation.get('epoch')) is int
                      and binding.get('activation_digest')==digest(canonical(activation))
                      and current.get('phase') in ('publishing','complete'))
        need(old_selected or new_selected,'setup_successor_original_required')
        # Candidate selection here is only an observation. The native original
        # transition/floor and root publication must still be reconciled.
        return {'transaction':request['transaction_id'],'phase':current['phase'],'resumed':True,
                'selection':'original' if old_selected else 'candidate_observed_reconcile'}
    origin=setup_successor_origin(state,locator,binding,activation)
    need(plan['origin']==origin and candidate['sha256']!=origin['release_sha256']
         and request['expected_binding']==origin['binding_sha256']
         and request['expected_activation']==origin['activation_sha256'], 'setup_successor_plan')
    original=state['cohort_switch'];previous=original['request']
    need(plan['deployment']==original['deployment']
         and all(request.get(key)==previous.get(key) for key in
                 ('purpose','enabled_writes','required_recovery','authority','retained')),
         'setup_successor_authority_changed')
    host.activation_api().validate_deployment(plan['deployment'],request['mode'],request['enabled_writes'])
    # Validate the entire candidate and its manifest before changing a journal.
    manifest=validate_package(system.path(candidate['path']),candidate['sha256'],purpose=request.get('purpose','production'))
    from installer_state_adapter import require_storage_command_contract
    require_storage_command_contract(manifest)
    need(digest(canonical(manifest))==candidate['sha256'],'setup_successor_release_binding')
    from platform_contract import qualification_record
    expected=qualification_record(manifest,candidate['sha256'],candidate['sha256'],None,request.get('purpose','production'))
    need(plan['evidence']==expected,'setup_successor_qualification_changed')
    original_path=system.path(RELEASES/origin['release_sha256'])
    candidate_path=system.path(candidate['path'])
    with installed_code_scope(original_path,origin['release_sha256']) as original_code, \
         installed_code_scope(candidate_path,candidate['sha256']) as candidate_code:
        original_manifest=original_code.check(original_path,origin['release_sha256'])
        need(candidate_code.check(candidate_path,candidate['sha256'])==manifest,'installed_code_changed')
        derived=setup_successor_plan(state,locator,binding,activation,original_path,original_manifest,
                                     candidate_path,manifest,request['transaction_id'])
        need(derived['plan']==plan and derived['plan_sha256']==approval,'setup_successor_plan_changed')
        need(original_code.check(original_path,origin['release_sha256'])==original_manifest
             and candidate_code.check(candidate_path,candidate['sha256'])==manifest,'installed_code_changed')
    # No original retirement, history publication or SQLite checkpoint may
    # occur until this exact transaction has a source-derived physical reserve.
    setup_successor_intent_capacity(system,state,plan)
    retired=state.get('storage_completion')
    if retired is not None:
        need(retired.get('transaction')==original['transaction'] and retired.get('released') is True,
             'capacity_original_required')
        finish_completion(system,state,original)
        retired=copy.deepcopy(retired)
    # Archive and replacement current record commit in the same SQLite CAS.
    stage_setup_successor_original(state,origin['management_transaction'],origin['management_cohort_sha256'])
    if retired is not None:state.pop('storage_completion')
    state['setup']['code_successor']={'plan':copy.deepcopy(plan),'approval':approval,'retired_completion':retired,
        'result':{'complete':False,'release_sha256':candidate['sha256'],'activation_sha256':'0'*64,
                  'activation_epoch':2**63-1,'transaction':request['transaction_id']}}
    state['cohort_switch']={'setup_phase':'code_successor','transaction':request['transaction_id'],
        'request':copy.deepcopy(request),'deployment':copy.deepcopy(plan['deployment']),'evidence':copy.deepcopy(plan['evidence']),
        'phase':'staging','old':copy.deepcopy(binding),'locator':copy.deepcopy(locator),'files':None,'completed':[]}
    checkpoint(system.path(CONFIG/'install-transaction.json'),state,system)
    return {'transaction':request['transaction_id'],'phase':'staging','resumed':False}


def setup_successor_workload(workload,original_release,original_manifest,original_sha,original_runtime,
                             candidate_release,candidate_manifest,candidate_sha,candidate_runtime,
                             enrollment,control_uid,control_gid):
    """Derive only a verified code successor of the original accepted workload.

    The caller must hold both installed-code custody scopes and the stopped
    installer/native leases throughout this operation and subsequent publication.
    This calculation does not select code, persist an intent or publish policy.
    """
    import host
    from runtime_host import validate,projection
    need(type(workload) is dict and set(workload)=={'plan','plan_sha256'},'setup_successor_original_workload')
    plan=workload['plan'];need(type(plan) is dict and workload['plan_sha256']==digest(canonical(plan))
        and plan.get('schema')=='climax.workload-installation-plan/1'
        and plan.get('release_sha256')==original_sha and plan.get('fresh_enrollment')==enrollment,
        'setup_successor_original_workload')
    need(original_sha!=candidate_sha and digest(canonical(original_manifest))==original_sha
        and digest(canonical(candidate_manifest))==candidate_sha,'setup_successor_release_binding')
    def asset(manifest,name):
        rows=[r for r in manifest['files'] if r['path']==name]
        need(len(rows)==1,'setup_successor_release_asset');return rows[0]['sha256']
    original_helper=(original_release/'bin/climax-workload-launcher').read_bytes()
    candidate_helper=(candidate_release/'bin/climax-workload-launcher').read_bytes()
    original_helper_sha=asset(original_manifest,'bin/climax-workload-launcher')
    candidate_helper_sha=asset(candidate_manifest,'bin/climax-workload-launcher')
    need(digest(original_helper)==original_helper_sha and digest(candidate_helper)==candidate_helper_sha,
         'setup_successor_release_asset')
    policy=copy.deepcopy(plan['root_policy'])
    need(plan['actions']==[
        dict(action='install_verified_image',source=str(original_release/'bin/climax-workload-launcher'),
             destination=str(WORKLOAD_HELPER),sha256=original_helper_sha,uid=0,gid=0,mode=0o4755),
        dict(action='install_canonical_policy',destination=str(WORKLOAD_POLICY),
             sha256=digest(canonical(policy)),uid=0,gid=control_gid,mode=0o640)],
         'setup_successor_original_workload')
    validate(original_release,original_manifest,original_runtime,features=['core'])
    validate(candidate_release,candidate_manifest,candidate_runtime,features=['core'])
    policy['host_runtime']=projection(original_runtime)
    host.activation_api().verify_workload_projection(policy,original_helper,original_manifest,original_sha,
        enrollment,control_uid,control_gid,original_runtime)
    successor=copy.deepcopy(policy)
    successor['release_sha256']=candidate_sha;successor['launcher_sha256']=candidate_helper_sha
    need(type(successor['supervisors']) is list and len(successor['supervisors'])==1,
         'setup_successor_workload_authority')
    successor['supervisors'][0]['image_sha256']=asset(candidate_manifest,'bin/climax-supervisor-service')
    successor['host_runtime']=projection(candidate_runtime)
    host.activation_api().verify_workload_projection(successor,candidate_helper,candidate_manifest,candidate_sha,
        enrollment,control_uid,control_gid,candidate_runtime)
    return {'policy':successor,'helper_sha256':candidate_helper_sha}


def setup_cohort_files(state,phase,system,locator,record,release,manifest,request,status,*,capacity_only=False,successor=None):
    """Reconstruct first projections from typed native results, never action lists."""
    saved=state['setup'];accepted=saved['accepted'];workload=accepted['workload_plan'];plan=workload['plan']
    original_sha=record['release'] if successor is None else successor['original_sha']
    need(workload['plan_sha256']==digest(canonical(plan)) and plan['schema']=='climax.workload-installation-plan/1'
        and plan['release_sha256']==original_sha,'setup_workload_plan_changed')
    role=locator['accounts']['host'];gid=locator['native_group']['gid'];root=Path(locator['layout']['host_root'])
    enrollment=json.loads(file_bytes(system.path(root/'config/enrollment.json'),system,uid=role['uid'],mode=0o600))
    import host
    effective=host.upgrade_api().effective_enrollment(enrollment)
    need(plan['fresh_enrollment']==effective,'setup_workload_enrollment_changed')
    assets={row['path']:row for row in manifest['files']};helper=(release/'bin/climax-workload-launcher').read_bytes()
    policy=copy.deepcopy(plan['root_policy'])
    workload_role=locator['accounts']['workload'];workspace=system.path(locator['layout']['workload_root'])
    with system.directory(workspace) as fd:
        meta=os.fstat(fd);system.assert_owner(meta,workload_role['uid'],workload_role['gid'])
        need(stat.S_IMODE(meta.st_mode)==0o700,'setup_workload_workspace')
        physical={'path':locator['layout']['workload_root'],'device':meta.st_dev,'inode':meta.st_ino}
    expected_roots=sorted([str(root/'workspace'),str(root),'/var/lib/climax/materials/store',
        '/var/lib/climax/authority-owner/material-control',locator['layout']['authority_parent']])
    need(len(policy.get('targets',[]))==1 and policy['targets'][0]==dict(principal=effective['identity']['principal'],
        run_as={'ref':'uid-'+str(workload_role['uid']),'generation':'1'},uid=workload_role['uid'],gid=workload_role['gid'],
        groups=[],workspace=physical,control_roots=expected_roots),'setup_workload_target')
    if successor is not None:
        need(phase=='management','setup_successor_stage')
        need(set(successor)=={'original_sha','original_release','original_manifest','original_runtime'},
             'setup_successor_original_required')
        derived=setup_successor_workload(workload,successor['original_release'],successor['original_manifest'],
            successor['original_sha'],successor['original_runtime'],release,manifest,record['release'],
            request['runtime_host'],effective,role['uid'],gid)
        policy=derived['policy']
    else:
        if 'runtime_host' in request:
            from runtime_host import projection
            policy['host_runtime']=projection(request['runtime_host'])
        host.activation_api().verify_workload_projection(policy,helper,manifest,record['release'],effective,role['uid'],gid,request.get('runtime_host'))
        # The original producer actions are evidence, not root action selection.
        need(plan['actions']==[
            dict(action='install_verified_image',source=str(release/'bin/climax-workload-launcher'),destination=str(WORKLOAD_HELPER),
                 sha256=assets['bin/climax-workload-launcher']['sha256'],uid=0,gid=0,mode=0o4755),
            dict(action='install_canonical_policy',destination=str(WORKLOAD_POLICY),sha256=digest(canonical(plan['root_policy'])),uid=0,gid=gid,mode=0o640)],'setup_workload_actions_changed')
    targets=[('workload_policy',str(WORKLOAD_POLICY),canonical(policy),0o640,0,gid),
             ('workload_helper',str(WORKLOAD_HELPER),helper,0o4755,0,0),
             ('clients',str(root/'config/clients.json'),canonical([]),0o600,role['uid'],gid)]
    publication=None;units={}
    if phase in ['management','execution']:
        authority=request['authority'];need(authority is not None,'setup_authority_required')
        if phase=='management':
            bindings={'RELEASE':str(release),'PYTHON':str(release/manifest['runtime_python']['path']),
                'OPERATOR_UID':role['uid'],'NATIVE_GID':gid,'AUTHORITY_ROOT':locator['layout']['authority_root'],
                'OPERATOR_SOCKET':str(Path(locator['layout']['authority_parent'])/'operator.sock'),
                'CLOCK_UNCERTAINTY':0,'HOST_CONFIG':str(Path(locator['layout']['authority_parent'])/'host-channel.json'),
                'AUTHORITY_DATA':authority['data'] if authority['data']!=str(Path(authority['root'])/'data') else None,
                'TAILSCALE_CONFIG':None,'APPLICATION_LISTENERS':None,'AUTHORITY_ACTIVATION':str(root/'lifecycle/activation.json'),
                'HOST_UID':role['uid'],'HOST_ROOT':str(root),'HOSTNAME':locator['hostname'],'RELEASE_SHA':record['release'],
                'LAUNCH_POLICY':locator['layout']['launch_policy'],'DESIRED_VIEW':locator['layout']['desired_view']}
            units={'climax-authority.service':render_services(release,bindings,native_only=True)['climax-authority.service']}
        else:
            desired=json.loads(file_bytes(system.path(locator['layout']['desired_view']),system,uid=role['uid'],mode=0o600))
            need(desired['schema']=='climax.configuration/3' and desired['connections']=={},'setup_initial_connections_changed')
            publication=service_plan(release,manifest,locator,desired,{},status,None,initial_ready_observation=initial_ready_for_services(system,state))['plan']
            if 'runtime_host' in request:publication['launch_policy']['runtime_host']=copy.deepcopy(request['runtime_host'])
            system.validate_cohort_policy(release,manifest,locator,publication['launch_policy'],desired,**({'configuration_only':True} if capacity_only else {}))
            targets.append(('launch_policy',locator['layout']['launch_policy'],canonical(publication['launch_policy']),0o644,0,0))
            units={name:text.encode() for name,text in publication['units'].items()}
            if saved['intent']['choices']['local_execution']:
                endpoint=operator_endpoint_value(locator,True)
                targets.append(('operator_endpoint',str(root/'config/operator-execution.json'),canonical(endpoint),0o600,role['uid'],gid))
        units={name:material_dependency(raw) for name,raw in units.items()}
    units.update({name:raw.encode() for name,raw in setup_material_units(release,manifest).items()})
    targets.extend(('unit',str(UNIT_DIR/name),raw,0o644,0,0) for name,raw in units.items())
    known=resource_index(state);files=[]
    for kind,path,after,mode,uid,gid in targets:
        actual=system.path(path);owned=known.get((kind,path));before=None
        if owned is not None:
            before=file_bytes(actual,system,uid=uid,mode=mode)
            need(digest(before)==owned['sha256'],'setup_owned_projection_changed')
        else:
            need(not actual.exists() and not actual.is_symlink(),'setup_foreign_projection')
            if kind=='unit':
                name=Path(path).name
                need(system.missing_unit(name) or name==MATERIAL_UNITS[1]
                    and system.unpublished_material_mount(state),'setup_foreign_unit')
        files.append(dict(kind=kind,path=path,mode=mode,uid=uid,gid=gid,before_hex=before.hex() if before is not None else None,
            after_hex=after.hex(),before_sha256=digest(before) if before is not None else None,after_sha256=digest(after)))
    return files,publication


def setup_activation_request(state,phase,system,locator,record,release,manifest):
    """Capabilities come from a closed stage matrix; normal IDs are generated."""
    import host
    api=host.activation_api();policy=json.loads((release/'compatibility.json').read_bytes())
    mode='initializing' if phase=='initializing' else 'recovery_only' if phase=='recovery_only' else 'active'
    stage='initializing' if phase in ['initializing','recovery_only'] else phase
    enabled={name:[] for name in policy['domains']}
    if phase=='initializing':enabled.update(broker=['broker.history/1'],supervisor=['supervisor.physical-journal/1','supervisor.separated-workload/2'])
    if phase=='management':enabled.update(broker=['broker.native-policy/1','broker.completion-capacity/1','broker.output-collection/1'],
        supervisor=['supervisor.completion-capacity/1'],authority=sorted(
            AUTHORITY_STORAGE_WRITES | {'control-authority/2','configuration/3','permission-group/1'}))
    broker_format=policy['domains']['broker']['store_format']
    need(broker_format in ['climax.broker-store/1','climax.broker-store/2'],'native_capability_format')
    if broker_format=='climax.broker-store/2' and phase in ['initializing','management']:
        enabled['broker'].append('broker.checkpoint/1')
    if phase=='execution':enabled={name:row['writes'] for name,row in policy['domains'].items()}
    root=system.path(locator['layout']['host_root']);active=json.loads(file_bytes(root/'lifecycle/activation.json',system,
        uid=locator['accounts']['host']['uid'],mode=0o600)) if (root/'lifecycle/activation.json').exists() else None
    request=dict(schema='climax.activation-request/1',purpose=record.get('purpose','production'),transaction_id='setup-'+phase.replace('_','-')+'-'+uuid.uuid4().hex,
        expected_binding=digest(canonical(record)),expected_activation=digest(canonical(active)) if active is not None else None,
        candidate=record['release'],fallback=None,current=record['release'],mode=mode,retained=[],enabled_writes=enabled,
        required_recovery={name:([] if phase=='initializing' or name=='authority' and phase=='recovery_only' else row['recovery']) for name,row in policy['domains'].items()},
        authority=None if phase in ['initializing','recovery_only'] else {'root':locator['layout']['authority_root'],
            'data':str(Path(locator['layout']['authority_root'])/'data'),'restore_from':None})
    from platform_contract import qualification_record,read_qualification
    selected=read_qualification(release,record['release'],expected_sha256=record['qualification_sha256']) if record.get('qualification_sha256') else None
    evidence=qualification_record(manifest,request['current'],request['candidate'],request['fallback'],request['purpose'],selected['record'] if selected else None)
    path=Path(locator['layout']['authority_parent'])/'setup'/('qualification-'+phase+'.json')
    raw=canonical(evidence)
    request['qualification']={'path':str(path),'sha256':digest(raw)}
    deployment={'schema':'climax.deployment-cohort/1','stage':stage,
        'units':[] if stage=='initializing' else ['climax-authority.service'] if stage=='management' else ['climax-authority.service','climax-host.service'],
        'features':['core']}
    api.validate_deployment(deployment,mode,enabled)
    return request,deployment,evidence


def setup_cohort(state,phase,system=None):
    """Initial and same-release expansion through the existing single publisher."""
    need(phase in ['initializing','recovery_only','management','execution'],'setup_cohort_stage')
    system=system or System();journal=system.path(CONFIG/'install-transaction.json')
    from installer_state_adapter import SelectedState,admit_completion,finish_completion,consume_projection,consume_native_publication
    selected=type(state) is SelectedState
    saved_setup=state['setup'];need(saved_setup['phase']==phase,'setup_phase_changed')
    if phase=='execution' and not saved_setup['intent']['choices']['local_execution']:
        return {'management_only':True,'execution_capabilities_enabled':False}
    locator,record,release,manifest=installed_inputs(system);role=locator['accounts']['host'];root=system.path(locator['layout']['host_root'])
    require_no_admin_rebind(system,Path(locator['layout']['host_root']))
    prior=state.get('cohort_switch');resuming=prior is not None and prior.get('setup_phase')==phase
    if not resuming:
        need(prior is None or prior['phase']=='complete','cohort_resume_required')
        if selected and state.get('storage_completion') is not None:
            need(prior is not None and state['storage_completion']['transaction']==prior['transaction'],'capacity_original_required')
            finish_completion(system,state,prior)
            need(state['storage_completion'].get('released') is True,'capacity_terminal_changed')
            state.pop('storage_completion')
        request,deployment,evidence=setup_activation_request(state,phase,system,locator,record,release,manifest)
        # This intent precedes every stop/capture/publication. There is no host
        # unit at these first-install boundaries and no fabricated stop receipt.
        saved=dict(setup_phase=phase,transaction=request['transaction_id'],request=request,deployment=deployment,evidence=evidence,
            phase='staging',old=record,locator=locator,files=None,completed=[])
        if phase=='execution':
            from completion_storage import setup_runtime
            need(selected,'setup_completion_selected_state_required')
            saved['completion_runtime']=setup_runtime(system,locator,record,release,manifest)
        state['cohort_switch']=saved;checkpoint(journal,state,system)
    else:saved=prior;request=saved['request'];deployment=saved['deployment']
    need(saved['locator']==locator and request['current']==saved_setup['intent']['release_sha256'],'setup_cohort_changed')
    if phase=='execution':need('completion_runtime' in saved,'completion_setup_original_required')
    # All currently selected native units are known. The never-started host must
    # remain absent until the final expansion publishes it under native fencing.
    old_units=[Path(row['path']).name for row in resource_rows(state,'unit') if Path(row['path']).name in OWNED_UNITS]
    if saved['phase']!='complete':
        need('climax-host.service' not in old_units,'setup_existing_host_requires_safe_stop')
    def stopped():
        need(all(system.inactive(name,allow_missing=True) for name in OWNED_UNITS),'cohort_owner_live_or_unknown')
        need(file_bytes(system.path(CONFIG/'installation.json'),system,mode=0o644)==canonical(locator),'setup_locator_changed')
    if saved['phase']=='complete':
        current=json.loads(file_bytes(root/'installation.json',system,uid=role['uid'],mode=0o600))
        active=json.loads(file_bytes(root/'lifecycle/activation.json',system,uid=role['uid'],mode=0o600))
        floor=json.loads(file_bytes(root/'lifecycle/floor.json',system,uid=role['uid'],mode=0o600))
        need(current['activation_digest']==saved['activation_digest']==digest(canonical(active))
            and current['activation_epoch']==active['epoch'] and floor==dict(schema='climax.activation-floor/1',epoch=active['epoch'],activation_digest=saved['activation_digest']),'cohort_completion')
        if phase=='execution':
            from completion_storage import setup_runtime,setup_handoff_bytes
            observed=setup_runtime(system,locator,current,release,manifest)
            _,after=setup_handoff_bytes(saved['completion_runtime'],saved['activation_digest'])
            need(bytes.fromhex(observed['before_hex'])==after,'completion_setup_runtime_changed')
        finish_completion(system,state,saved)
        return {'activation_digest':saved['activation_digest'],'stage':deployment['stage'],'management_available':False,'execution_ready':False}
    def setup_status():
        if phase!='execution':return None
        active=json.loads(file_bytes(root/'lifecycle/activation.json',system,uid=role['uid'],mode=0o600))
        need(digest(canonical(active))==request['expected_activation'] and active['mode']=='active'
            and active.get('deployment',{}).get('stage')=='management','setup_management_cohort_required')
        return dict(schema='climax.current-deployment/1',current_bound=True,current=active['current'],activation_digest=request['expected_activation'],
            mode=active['mode'],authority=request['authority'],domains=active['domains'])
    if selected and phase=='execution':
        configuration_cas={key:saved_setup['configuration'][key] for key in ['control_revision','desired_revision','desired_sha256']}
        need(saved.get('configuration_cas',configuration_cas)==configuration_cas,'native_configuration_changed')
        saved['configuration_cas']=configuration_cas
    if selected and saved['files'] is None:
        # Pure producer preview: no stop, runtime admission, directory or file
        # publication. Stopped reconstruction below still performs full checks.
        preview_request=request
        if 'runtime_host_contract' in manifest and 'runtime_host' not in request:
            from runtime_host import capacity_preflight,require_capacity_measurement
            saved['runtime_capacity']=capacity_preflight(release,manifest,deployment['features'])
            # Bootstrap captured the host used to construct the accepted
            # workload plan. Bind the preview to that exact observation, not
            # the package builder's host. This is capacity evidence only:
            # stopped-cohort capture and remeasurement still occur below.
            bootstrap_runtime=saved_setup.get('runtime_host')
            if bootstrap_runtime is not None:
                require_capacity_measurement(bootstrap_runtime,saved['runtime_capacity'])
                preview_request=dict(request,runtime_host=bootstrap_runtime)
        files,publication=setup_cohort_files(state,phase,system,locator,saved['old'],release,manifest,preview_request,setup_status(),capacity_only=True)
        directories=[]
        for path in ['/usr/libexec','/usr/libexec/climax']:
            actual=system.path(Path(path))
            if actual.exists():
                with system.directory(actual) as fd:system.assert_owner(os.fstat(fd),0,0)
            else:directories.append(path)
        saved.update(files=files,publication=publication,phase='prepared',setup_capacity_directories=directories,
            cohort_sha256=digest(canonical(cohort_description(files,request['current'],saved['transaction']))))
        saved['stop_scope_sha256']=saved['cohort_sha256'];checkpoint(journal,state,system)
    if selected:
        import host
        native_bound=host.activation_api().publication_capacity_bound()
        if phase=='execution':
            from completion_storage import setup_handoff_bound
            native_bound=setup_handoff_bound(native_bound,saved)
        admitted=admit_completion(system,state,saved,native_bound)
        if admitted is not None:checkpoint(journal,state,system)
    for name in reversed(old_units):system.service('stop',name)
    stopped()
    if saved['evidence']:
        if selected:consume_projection(system,state,request['qualification']['path'])
        atomic_new_file(system.path(request['qualification']['path']),canonical(saved['evidence']),0o600,system,role['uid'],locator['native_group']['gid'],token=saved['transaction'])
    if saved['files'] is None or selected and not saved.get('setup_prepared'):
        if 'runtime_host_contract' in manifest and 'runtime_host' not in request:
            if selected:
                measured=system.capture_runtime(release,manifest,locator,deployment['features'],stopped)
                from runtime_host import require_capacity_measurement
                require_capacity_measurement(measured,saved.get('runtime_capacity'))
                saved['runtime_host']=measured
            else:
                request['runtime_host']=system.capture_runtime(release,manifest,locator,deployment['features'],stopped);checkpoint(journal,state,system)
        # Helper parents remain fixed and journal-owned. Allocation and all
        # three directory checkpoints have original finite reserve components.
        for path in [Path('/usr/libexec'),Path('/usr/libexec/climax')]:
            if selected and str(path) in saved.get('setup_capacity_directories',[]):
                consume_projection(system,state,str(path))
                resource_directory(state,journal,system,str(path),0,0,0o755,
                    capacity_phase='setup-directory-'+digest(str(path).encode()))
            elif system.path(path).exists():
                with system.directory(system.path(path)) as fd:system.assert_owner(os.fstat(fd),0,0)
            else:resource_directory(state,journal,system,str(path),0,0,0o755)
        producer_request=dict(request,**({'runtime_host':saved['runtime_host']} if selected and saved.get('runtime_host') else {}))
        files,publication=setup_cohort_files(state,phase,system,locator,saved['old'],release,manifest,producer_request,setup_status())
        if selected:
            need([(r['kind'],r['path'],r['before_sha256'],r['mode'],r['uid'],r['gid']) for r in files]==
                [(r['kind'],r['path'],r['before_sha256'],r['mode'],r['uid'],r['gid']) for r in saved['files']],'cohort_projection_changed')
            for old,new in zip(saved['files'],files):
                expected=payload_bytes(old['after_hex'])
                if saved.get('runtime_host') is not None and old['kind'] in ['workload_policy','launch_policy']:
                    value=json.loads(expected)
                    if old['kind']=='workload_policy':
                        from runtime_host import projection
                        value['host_runtime']=projection(saved['runtime_host'])
                    else:value['runtime_host']=saved['runtime_host']
                    expected=canonical(value)
                need(payload_bytes(new['after_hex'])==expected,'capacity_projection_changed')
            state.capacity_step='setup-prepared';saved['setup_prepared']=True
        saved.update(files=files,publication=publication,phase='prepared',cohort_sha256=digest(canonical(cohort_description(files,request['current'],saved['transaction']))))
        checkpoint(journal,state,system)
    def inspect(final=False):
        for row in saved['files']:
            actual=system.path(row['path']);before=payload_bytes(row['before_hex']) if row['before_hex'] is not None else None
            if not final and before is None and not actual.exists():
                need(not actual.is_symlink(),'managed_file_changed')
                if row['kind']=='unit':
                    name=actual.name
                    need(system.missing_unit(name) or name==MATERIAL_UNITS[1]
                        and system.unpublished_material_mount(state),'setup_foreign_unit')
                continue
            raw=file_bytes(actual,system,uid=row['uid'],mode=row['mode']);after=payload_bytes(row['after_hex'])
            need(raw==after if final else raw in [before,after],'managed_file_changed')
    need(saved['cohort_sha256']==digest(canonical(cohort_description(saved['files'],request['current'],saved['transaction']))),'cohort_projection_changed')
    coupled=dict(request,**({'runtime_host':saved['runtime_host']} if selected and saved.get('runtime_host') else {}),cohort={'schema':'climax.root-cohort/1','sha256':saved['cohort_sha256'],'deployment':deployment})
    if phase=='execution':
        configuration=saved_setup['configuration'];coupled['cohort']['configuration']={key:configuration[key] for key in ['control_revision','desired_revision','desired_sha256']}
        saved['configuration_cas']=coupled['cohort']['configuration']
    exchange=cohort_exchange(system,state,journal,locator,saved,coupled,stopped,inspect)
    if phase=='execution':
        from completion_storage import setup_runtime_handoff
        exchange=setup_runtime_handoff(system,saved,exchange,stopped)
    reload_interrupted_units(system,saved,stopped,inspect)
    inspect();consume_native_publication(system,state)
    result=system.cohort_transition(release,manifest,locator,coupled,exchange)
    need(result['activation_digest']==saved['activation_digest'] and result['release']==request['current'],'cohort_completion')
    inspect(final=True);stopped()
    resources=resource_index(state)
    for row in saved['files']:
        owned=resources.get((row['kind'],row['path']))
        if owned is None:owned={'kind':row['kind'],'path':row['path']};state['resources'].append(owned)
        owned.update(sha256=row['after_sha256'],mode=row['mode'],uid=row['uid'],gid=row['gid'])
    saved['phase']='complete';state['phase']='services_published';state['pending']=None
    state['service_publication']={'release_sha256':request['current'],'activation_digest':saved['activation_digest'],'primary':None,**published_initial_ready(saved.get('publication') or {})}
    checkpoint(journal,state,system)
    finish_completion(system,state,saved)
    return {'activation_digest':saved['activation_digest'],'stage':deployment['stage'],'management_available':False,'execution_ready':False}


def setup_successor_publish(system,state):
    """Publish or reconcile the already journaled setup successor, never start services."""
    import host
    from installer_state_adapter import (SelectedState,admit_staging,finish_staging,
        admit_completion,finish_completion,consume_projection,consume_native_publication)
    need(type(state) is SelectedState and state.writable,'installer_storage_required')
    system.installer_lease_check()
    marker=state['setup'].get('code_successor');need(type(marker) is dict,'setup_successor_original_required')
    plan=marker['plan'];request=plan['request'];saved=state['cohort_switch'];locator=saved['locator']
    need(state['setup']['phase']=='management_start' and saved.get('setup_phase')=='code_successor',
         'setup_successor_original_phase')
    role=locator['accounts']['host'];gid=locator['native_group']['gid'];root=system.path(locator['layout']['host_root'])
    observed_locator=json.loads(file_bytes(system.path(CONFIG/'installation.json'),system,mode=0o644))
    need(observed_locator==locator,'setup_locator_changed')
    binding=json.loads(file_bytes(root/'installation.json',system,uid=role['uid'],mode=0o600))
    active=json.loads(file_bytes(root/'lifecycle/activation.json',system,uid=role['uid'],mode=0o600))
    observation=setup_successor_intent(system,state,locator,binding,active,plan,marker['approval'])
    need(observation['resumed'] is True,'setup_successor_original_required')
    # Refuse even an older retained marker until its original intent reservation
    # can be authenticated; no release staging or native operation is permitted.
    setup_successor_intent_capacity(system,state,plan)
    target_sha=plan['candidate']['sha256'];target=system.path(RELEASES/target_sha)
    original_sha=plan['origin']['release_sha256'];original=system.path(RELEASES/original_sha)
    package=target if target.exists() else system.path(plan['candidate']['path'])
    manifest=validate_package(package,target_sha,purpose=request.get('purpose','production'))
    from installer_state_adapter import require_storage_command_contract
    require_storage_command_contract(manifest)
    need(digest(canonical(manifest))==target_sha,'setup_successor_release_binding')
    system.privileged(manifest,purpose=request.get('purpose','production'))
    if saved['phase']!='complete':
        device=admit_staging(system,state,saved,package,target,manifest)
        stage_release(package,target,target_sha,manifest,system,
                      staging=target.with_name('.cohort-'+saved['transaction']),resume=True,capacity_device=device)
        verify_installed_code(target,target_sha);finish_staging(system,state)
    journal=system.path(CONFIG/'install-transaction.json')
    with installed_code_scope(original,original_sha) as old_code, installed_code_scope(target,target_sha) as code:
        old_manifest=old_code.check(original,original_sha)
        need(code.check(target,target_sha)==manifest,'installed_code_changed')
        def stopped():
            system.installer_lease_check()
            need(old_code.check(original,original_sha)==old_manifest and code.check(target,target_sha)==manifest,
                 'installed_code_changed')
            need(all(system.inactive(name,allow_missing=True) for name in OWNED_UNITS),'cohort_owner_live_or_unknown')
            need(file_bytes(system.path(CONFIG/'installation.json'),system,mode=0o644)==canonical(locator),'setup_locator_changed')
        def inspect(final=False):
            for row in saved['files']:
                actual=system.path(row['path']);before=payload_bytes(row['before_hex']) if row['before_hex'] is not None else None
                after=payload_bytes(row['after_hex']) if row['after_hex'] is not None else None
                if not final and before is None and not actual.exists():
                    need(not actual.is_symlink(),'managed_file_changed');continue
                raw=file_bytes(actual,system,uid=row['uid'],mode=row['mode'])
                need(raw==after if final else raw in [before,after],'managed_file_changed')
        if saved['phase']=='complete':
            need(observation['selection']=='candidate_observed_reconcile','setup_successor_original_required')
            floor=json.loads(file_bytes(root/'lifecycle/floor.json',system,uid=role['uid'],mode=0o600))
            result=marker['result']
            need(result['complete'] is True and result['transaction']==saved['transaction']
                 and result['release_sha256']==target_sha and result['activation_sha256']==saved['activation_digest']
                 and result['activation_sha256']==binding['activation_digest'] and result['activation_epoch']==active['epoch']
                 and floor==dict(schema='climax.activation-floor/1',epoch=active['epoch'],activation_digest=result['activation_sha256']),
                 'setup_successor_completion')
            inspect(final=True);stopped();finish_completion(system,state,saved)
            return {'transaction':saved['transaction'],'activation_digest':result['activation_sha256'],'reconciled':True}
        stopped()
        if saved['files'] is None:
            runtime=system.capture_runtime(target,manifest,locator,plan['deployment']['features'],stopped)
            saved['runtime_host']=runtime
            successor={'original_sha':original_sha,'original_release':original,'original_manifest':old_manifest,
                       'original_runtime':state['setup']['runtime_host']}
            target_record=dict(saved['old'],release=target_sha)
            producer_request=dict(request,runtime_host=runtime)
            files,publication=setup_cohort_files(state,'management',system,locator,target_record,target,manifest,
                producer_request,None,successor=successor)
            # The original management cohort owns these parents. Do not create
            # new privileged directories without an admitted projection.
            for directory in (Path('/usr/libexec'),Path('/usr/libexec/climax')):
                with system.directory(system.path(directory)) as fd:system.assert_owner(os.fstat(fd),0,0)
            saved.update(files=files,publication=publication,phase='prepared',setup_capacity_directories=[],
                         cohort_sha256=digest(canonical(cohort_description(files,target_sha,saved['transaction']))))
            saved['stop_scope_sha256']=saved['cohort_sha256']
            admitted=admit_completion(system,state,saved,host.activation_api().publication_capacity_bound())
            need(admitted is not None,'setup_successor_capacity_required')
            # This first durable preview includes the new cohort and files, so
            # consume the measured setup-prepared database bound, not admitted.
            state.capacity_step='setup-prepared';checkpoint(journal,state,system)
        else:
            from runtime_host import validate
            validate(target,manifest,saved['runtime_host'],features=plan['deployment']['features'])
            admitted=admit_completion(system,state,saved,host.activation_api().publication_capacity_bound())
            if admitted is not None:checkpoint(journal,state,system)
        need(saved['cohort_sha256']==digest(canonical(cohort_description(saved['files'],target_sha,saved['transaction']))),
             'cohort_projection_changed')
        stopped()
        if saved['evidence']:
            consume_projection(system,state,request['qualification']['path'])
            atomic_new_file(system.path(request['qualification']['path']),canonical(saved['evidence']),0o600,
                            system,role['uid'],gid,token=saved['transaction'])
        coupled=dict(request,runtime_host=saved['runtime_host'],cohort={'schema':'climax.root-cohort/1',
                     'sha256':saved['cohort_sha256'],'deployment':plan['deployment']})
        exchange=cohort_exchange(system,state,journal,locator,saved,coupled,stopped,inspect)
        reload_interrupted_units(system,saved,stopped,inspect)
        inspect();consume_native_publication(system,state)
        result=system.cohort_transition(target,manifest,locator,coupled,exchange)
        need(result['release']==target_sha and result['activation_digest']==saved['activation_digest'],'cohort_completion')
        inspect(final=True);stopped()
        selected=json.loads(file_bytes(root/'installation.json',system,uid=role['uid'],mode=0o600))
        activation=json.loads(file_bytes(root/'lifecycle/activation.json',system,uid=role['uid'],mode=0o600))
        floor=json.loads(file_bytes(root/'lifecycle/floor.json',system,uid=role['uid'],mode=0o600))
        need(selected['release']==target_sha and selected['activation_digest']==result['activation_digest']==digest(canonical(activation))
             and selected['activation_epoch']==activation['epoch']
             and floor==dict(schema='climax.activation-floor/1',epoch=activation['epoch'],activation_digest=result['activation_digest']),
             'setup_successor_completion')
        resources=resource_index(state)
        for row in saved['files']:
            owned=resources.get((row['kind'],row['path']))
            if owned is None:owned={'kind':row['kind'],'path':row['path']};state['resources'].append(owned)
            owned.update(sha256=row['after_sha256'],mode=row['mode'],uid=row['uid'],gid=row['gid'])
        saved['phase']='complete';state['phase']='services_published';state['pending']=None
        state['service_publication']={'release_sha256':target_sha,'activation_digest':result['activation_digest'],'primary':None}
        marker['result']={'complete':True,'release_sha256':target_sha,'activation_sha256':result['activation_digest'],
                          'activation_epoch':activation['epoch'],'transaction':saved['transaction']}
        checkpoint(journal,state,system);finish_completion(system,state,saved)
        return {'transaction':saved['transaction'],'activation_digest':result['activation_digest'],'reconciled':False}


def publish_setup_profile(state,source,system):
    """Publish only the collector's exact native-produced stopped profile source."""
    path=CONFIG/'installed-profile.json';raw=canonical(source)
    need(source.get('schema')=='climax.installed-profile-source/1' and source['release_sha256']==state['setup']['intent']['release_sha256'],'setup_profile_source')
    atomic_new_file(system.path(path),raw,0o644,system,token=state['plan']['transaction'])
    owned=resource_at_path(state,str(path));rows=[] if owned is None else [owned]
    if rows:need(len(rows)==1 and rows[0]['sha256']==digest(raw),'setup_profile_changed')
    else:state['resources'].append({'kind':'installed_profile','path':str(path),'sha256':digest(raw),'mode':0o644,'uid':0,'gid':0})
    checkpoint(system.path(CONFIG/'install-transaction.json'),state,system)


def start_setup_services(state,units,system):
    need(units in [['climax-authority.service'],['climax-authority.service','climax-host.service']],'setup_selected_units')
    locator,record,release,manifest=installed_inputs(system)
    status=system.current_status(release,manifest,locator)
    need(status['current_bound'] and set(units)<=set(status['deployment']['units']),'setup_selected_units')
    from completion_storage import RUNTIME,present,setup_runtime
    if not present(system.path(RUNTIME)):
        need(state['setup']['phase']=='management_start','completion_setup_runtime_missing')
        return {'services_start_requested':False,'completion_capacity_required':True,
                'management_available':False,'execution_ready':False,'readiness':'not_observed'}
    setup_runtime(system,locator,record,release,manifest)
    import material_volume as volume
    volume.verify(state,readonly=True)
    resources={Path(row['path']).name:row for row in resource_rows(state,'unit')}
    for name in units:
        row=resources[name];raw=file_bytes(system.path(row['path']),system,mode=0o644)
        need(digest(raw)==row['sha256'],'setup_owned_projection_changed')
    import host
    for name in units:
        try:
            system.service('enable',name)
            system.service('start',name)
        except host.StartupFailure as error:
            # Root command presentation only. Preserve the original diagnostic
            # and checkpoint, including systemctl's own exit status.
            error._climax_setup_unit=name
            raise
    state['services_start_requested']=True;checkpoint(system.path(CONFIG/'install-transaction.json'),state,system)
    return {'services_start_requested':True,'management_available':False,'execution_ready':False,'readiness':'not_observed'}


def continuity_projection(previous):
    """Only two explicit transport/readiness fields may change; no identity edit."""
    need(isinstance(previous,dict) and {'channel','signing_key','clock_uncertainty_ms','authority_server_name'}<=set(previous)
        and set(previous)<={'channel','signing_key','clock_uncertainty_ms','authority_server_name','idle_protocol','continuity_protocol','required_continuity_version'},'continuity_native_configuration')
    need(previous.get('continuity_protocol') in [None,'climax.online-continuity/3']
        and previous.get('required_continuity_version') in [None,3],'unsupported_continuity_requirement')
    return dict(previous,continuity_protocol='climax.online-continuity/3',required_continuity_version=3)


def continuity_routes(desired,identity,role):
    routes=[]
    for name,row in sorted(desired['connections'].items()):
        settings=row['settings'];brokers=settings.get('brokers')
        need(row.get('transport')=='openai_tunnel' and settings.get('connection',{}).get('schema')=='climax.dedicated-tunnel/2'
            and settings['connection'].get('trust_mode')=='provider_tunnel_id','continuity_family_unsupported')
        need(isinstance(brokers,dict) and brokers,'continuity_routes_required')
        for host_ref,route in sorted(brokers.items()):
            need(host_ref==identity['host_ref'] and route['host_generation']==identity['host_generation']
                and route['socket']=='/var/lib/climax/ipc/host/native.sock' and route['uid']==role['uid']
                and route['owner']['broker_ref']==identity['broker']['ref']
                and route['owner']['broker_generation']==identity['broker']['generation'],'continuity_unmanaged_peer')
            routes.append(dict(connection=name,host_ref=host_ref,route=copy.deepcopy(route)))
    need(routes,'continuity_routes_required')
    return routes


def continuity_plan(system,locator,record,release,manifest,configured,request):
    """Review-only extension of the existing configuration/cohort transaction."""
    role=locator['accounts']['host'];root=Path(locator['layout']['host_root'])
    before=file_bytes(system.path(root/'config/native.json'),system,uid=role['uid'],mode=0o600)
    previous=json.loads(before);after=canonical(continuity_projection(previous))
    enrollment_raw=file_bytes(system.path(root/'config/enrollment.json'),system,uid=role['uid'],mode=0o600)
    import host
    enrollment=host.upgrade_api().effective_enrollment(json.loads(enrollment_raw));identity=enrollment['identity']
    routes=continuity_routes(configured['desired'],identity,role)
    observation=system.continuity_control(release,manifest,locator,'observe')
    need(observation.get('schema')=='climax.session-continuity-observation/1'
        and observation.get('control_revision')==configured['control_revision']
        and observation.get('version') in [None,2,3],'continuity_authority_changed')
    before_ready=system.setup_readiness(release,manifest,locator,execution=True)
    need(before_ready.get('execution_ready') is True,'continuity_existing_readiness_required')
    broker_before=host.continuity_observation(before_ready.get('continuity'))
    expected_owner={k:enrollment['components']['broker'][v] for k,v in [('broker_ref','ref'),('broker_generation','generation'),('store_uuid','store_uuid'),('store_generation','store_generation')]}
    need(broker_before['owner']==expected_owner and all(broker_before['target']==dict(host_ref=r['host_ref'],host_generation=r['route']['host_generation'],broker_ref=r['route']['owner']['broker_ref'],broker_generation=r['route']['owner']['broker_generation']) for r in routes),'continuity_peer_changed')
    original=None if observation['version']==3 else dict(command='manage',request_id='continuity-'+uuid.uuid4().hex,
        expected_revision=observation['control_revision'],mutation={'operation':'enable_indexed_session_continuity'})
    return dict(schema='climax.indexed-continuity-migration/1',before_hex=before.hex(),after_hex=after.hex(),
        enrollment_sha256=digest(enrollment_raw),authority=observation,broker_before=broker_before,
        broker_owner={k:enrollment['components']['broker'][v] for k,v in [('broker_ref','ref'),('broker_generation','generation'),('store_uuid','store_uuid'),('store_generation','store_generation')]},original_request=original,routes=routes)


def validate_continuity_change(value):
    need(isinstance(value,dict) and set(value)=={'schema','before_hex','after_hex','enrollment_sha256','authority','broker_before','broker_owner','original_request','routes'}
        and value['schema']=='climax.indexed-continuity-migration/1','continuity_review')
    before=payload_bytes(value['before_hex']);after=payload_bytes(value['after_hex'])
    need(after==canonical(continuity_projection(json.loads(before))) and DIGEST.fullmatch(value['enrollment_sha256'])
        and isinstance(value['routes'],list) and 0<len(value['routes'])<=128,'continuity_review')
    import host
    baseline=host.continuity_observation(value['broker_before'])
    need(baseline['owner']==value['broker_owner'] and all(isinstance(row,dict) and set(row)=={'connection','host_ref','route'} for row in value['routes']),'continuity_review')
    authority=value['authority']
    need(isinstance(authority,dict) and set(authority)=={'schema','control_revision','actor','version','fence_revision'}
        and authority['schema']=='climax.session-continuity-observation/1'
        and type(authority['control_revision']) is int and authority['control_revision']>=0
        and isinstance(authority['actor'],str) and authority['actor']
        and authority['version'] in [None,2,3]
        and (authority['fence_revision'] is None or type(authority['fence_revision']) is int and authority['fence_revision']>=0),'continuity_review')
    original=value['original_request']
    need(original is None or isinstance(original,dict) and set(original)=={'command','request_id','expected_revision','mutation'}
        and original['command']=='manage' and re.fullmatch('continuity-[0-9a-f]{32}',original['request_id'])
        and original['expected_revision']==value['authority']['control_revision']
        and original['mutation']=={'operation':'enable_indexed_session_continuity'},'continuity_review')
    need((original is None)==(authority['version']==3) and (authority['version']!=3 or authority['fence_revision'] is not None),'continuity_review')
    return value


def require_continuity_publication(system,locator,expected):
    """Persistent root collection admission gate; reuses the original journal."""
    with checkpoint_observation(system.path(CONFIG/'install-transaction.json'),system) as state:
        saved=state.get('cohort_switch') or {};change=(saved.get('reconfigure') or {}).get('continuity')
        if change is None or saved.get('phase')=='aborted':return
        validate_continuity_change(change)
        selected=saved.get('request',{}).get('current')
        if 'recovery_code' in saved:
            from continuity_recovery import effective_publication
            selected=effective_publication(system,state,locator,expected)['release']
        need(selected==expected and saved.get('phase')=='complete'
            and saved.get('continuity_phase')=='complete','continuity_adoption_pending')



def continue_continuity(system,state,saved,locator,release,manifest,journal):
    """Forward-only continuation of the original committed cohort; no new owner."""
    change=validate_continuity_change(saved['reconfigure']['continuity'])
    need(saved['phase']=='complete','continuity_cohort_pending')
    if saved.get('continuity_phase')=='complete':
        from installer_state_adapter import finish_completion
        finish_completion(system,state,saved);return
    need(system.inactive('climax-connections.service'),'continuity_frontend_active')
    current=system.current_status(release,manifest,locator)
    expected=saved['activation_digest']
    if 'recovery_code' in saved:
        from continuity_recovery import effective_publication
        expected=effective_publication(system,state,locator,current['current'])['activation_digest']
    need(current['current_bound'] and current['activation_digest']==expected,'activation_stale_epoch')
    from installer_state_adapter import SelectedState,admit_completion
    if type(state) is SelectedState:
        import host
        admitted=admit_completion(system,state,saved,host.activation_api().publication_capacity_bound(),continuity_only=True)
        if admitted is not None:checkpoint(journal,state,system)
    # A rebooted broker is fail-closed behind required3 until adoption. It must
    # not be stopped implicitly here: original resume requires exact custody.
    if saved.get('continuity_phase') not in ['authority_adopted','brokers_ready']:
        system.start_cohort_services(release,locator,['climax-authority.service'])
        original=change['original_request'];receipt=None
        if original is not None:
            receipt=system.continuity_control(release,manifest,locator,'receipt',original)
            if receipt is None:
                need(system.inactive('climax-host.service'),'continuity_host_active')
                saved['continuity_phase']='authority_intent';checkpoint(journal,state,system)
                # Native idempotency owns exact original-request reconciliation;
                # never generate a replacement ID/revision after uncertainty.
                receipt=system.continuity_control(release,manifest,locator,'apply',original)
            from local_cli import management_result
            receipt=management_result(receipt,{'request':original,'review':{'principal':{'principal_id':change['authority']['actor']}}})
            need(receipt['object_ids']==[],'continuity_receipt_invalid')
            saved['continuity_receipt']=receipt
        observed=system.continuity_control(release,manifest,locator,'observe')
        need(observed.get('version')==3 and type(observed.get('fence_revision')) is int,'continuity_authority_pending')
        old=change['authority'].get('fence_revision')
        expected_fence=old if old is not None else receipt['committed_revision'] if receipt is not None else None
        need(observed['fence_revision']==expected_fence and observed.get('actor')==change['authority']['actor'],'continuity_fence_changed')
        saved['continuity_authority']=observed;saved['continuity_phase']='authority_adopted';checkpoint(journal,state,system)
    # Every configured route was mapped to this exact installed broker. Its
    # native required3 startup gate verifies signed proof/fence before readiness.
    system.start_cohort_services(release,locator,['climax-host.service'])
    observed=system.setup_readiness(release,manifest,locator,execution=True)
    need(observed.get('execution_ready') is True,'continuity_brokers_pending')
    import host
    proof=host.continuity_observation(observed.get('continuity'))
    need(proof['version']==3 and proof['fence_revision']==saved['continuity_authority']['fence_revision'],'continuity_broker_fence_changed')
    for row in change['routes']:
        route=row['route']
        need(proof['target']==dict(host_ref=row['host_ref'],host_generation=route['host_generation'],
            broker_ref=route['owner']['broker_ref'],broker_generation=route['owner']['broker_generation'])
            and proof['owner']==change['broker_owner'],'continuity_peer_changed')
    saved['continuity_phase']='complete';saved['continuity_peers']=[proof]
    checkpoint(journal,state,system)
    from installer_state_adapter import finish_completion
    finish_completion(system,state,saved)


def reconfigure_services(request_path, *, desired_sha256, desired_revision, control_revision, primary, system=None, start=False, verifier_review=None, verifier_review_sha256=None):
    """Explicit same-code root projection change after authenticated native CAS."""
    system=system or System();locator,record,_,_=installed_inputs(system)
    change=dict(primary=primary,desired_sha256=desired_sha256,desired_revision=desired_revision,control_revision=control_revision)
    need((verifier_review is None)==(verifier_review_sha256 is None),'tailscale_verifier_review_required')
    if verifier_review is not None:
        raw=file_bytes(verifier_review,system,uid=locator['accounts']['host']['uid'],mode=0o600,limit=262144)
        need(digest(raw)==verifier_review_sha256,'tailscale_verifier_review_changed');change['verifier']=json.loads(raw)
        need(canonical(change['verifier'])==raw,'tailscale_verifier_review_changed')
    return switch_release(Path(record['release_store'])/record['release'],request_path,system,start=start,reconfigure=change)


def abort_switch(system=None):
    """Cancel only uncommitted staging; keep staged code and all native data."""
    system=system or System();journal=system.path(CONFIG/'install-transaction.json');state=recover_checkpoint(journal,system)
    saved=state.get('cohort_switch');need(saved is not None,'cohort_staging_missing')
    if saved['phase']=='aborted':return dict(staging_aborted=True,stores_preserved=True,staged_code_retained=True)
    from guided_update_abort import validate_abort
    validate_abort(saved,system)
    saved['phase']='aborted';checkpoint(journal,state,system)
    return dict(staging_aborted=True,stores_preserved=True,staged_code_retained=True)


def render_services(package, bindings, *, native_only=False, include_connections=None, initial_ready_observation=None):
    """Literal fixed units; no shell syntax, arbitrary executable or secret values."""
    def atom(value):
        value=str(value)
        need(re.fullmatch(r'[A-Za-z0-9_./:-]+',value) is not None,'service_binding_syntax')
        return value
    optionals=[]
    for field,option,required in [('AUTHORITY_DATA','--data',False),('HOST_CONFIG','--host-config',True),('TAILSCALE_CONFIG','--tailscale-config',False),
                                  ('APPLICATION_LISTENERS','--application-listeners',False),('AUTHORITY_ACTIVATION','--activation',True)]:
        value=bindings.get(field)
        need(value is not None or not required,'service_binding_missing')
        if value is not None:optionals += [option,atom(value)]
    primary=[bindings.get(name) for name in ['APPLICATION_SOCKET','BACKEND_UID','APPLICATION']]
    need(all(value is None for value in primary) if native_only else all(value is not None for value in primary),'service_primary_slot')
    primary_args='' if native_only else ' '+' '.join(atom(value) for value in primary)
    result={}
    if include_connections is None:include_connections=not native_only
    for name in (OWNED_UNITS if include_connections else OWNED_UNITS[:2]):
        template=name+'.in'
        if name=='climax-host.service' and initial_ready_observation is not None:
            policy=validate_initial_ready_observation(initial_ready_observation)
            template='climax-host-initial-ready.service.in'
        text=(Path(package)/'services'/template).read_text()
        if template=='climax-host-initial-ready.service.in':
            need(digest(text.encode()) in (INITIAL_READY_TEMPLATE_SHA,PREVIOUS_INITIAL_READY_SHA,LEGACY_INITIAL_READY_SHA),'candidate_service_plan_templates')
            text=text.replace('@INITIAL_READY_ARGUMENTS@',' --initial-ready-wait-ms '+str(policy['wait_ms']))
        text=text.replace('@PRIMARY_APPLICATION@',primary_args)
        text=text.replace('@AUTHORITY_OPTIONALS@',' '+' '.join(optionals))
        keys=set(re.findall(r'@([A-Z_]+)@',text));need(keys<=set(bindings),'service_binding_missing')
        for key in keys:text=text.replace('@'+key+'@',atom(bindings[key]))
        need('@' not in text and 'KillMode=control-group' in text and 'Restart=no' in text,'service_template')
        result[name]=text.encode()
    return result


def _admin_replay(system,args,state):
    key='administrative_installation' if args.action=='install-disabled-admin' else 'administrative_policy_update'
    saved=state.get(key)
    need(type(saved) is dict and saved.get('review_sha256')==args.review_sha256
         and digest(canonical(saved['review']))==args.review_sha256,'admin_update_original_review_required')
    uid=saved['locator']['accounts']['host']['uid']
    raw=file_bytes(args.review,system,uid=uid,mode=0o600,limit=2*1024*1024)
    validator=validate_admin_install_review if key=='administrative_installation' else validate_admin_update_review
    need(validator(raw,args.review_sha256)==saved['review'],'admin_update_original_review_required')
    marker=state.get('completion_lifecycle')
    if marker and marker.get('phase')!='complete':
        need(marker.get('owner')=='admin' and marker['owner_transaction']==saved['review']['transaction_id'],
             'completion_original_lifecycle_required')


def main():
    parser=argparse.ArgumentParser(prog='climax install',description='Advanced installation and recovery commands.')
    sub=parser.add_subparsers(dest='action',required=True)
    plan=sub.add_parser('plan');plan.add_argument('--package',required=True,type=Path);plan.add_argument('--manifest-sha256',required=True)
    for name in ['operator','host-user','hostname']:plan.add_argument('--'+name,required=True)
    plan.add_argument('--workload-user',default='climax-workload')
    users=sub.add_parser('accounts');users.add_argument('--package',required=True,type=Path);users.add_argument('--manifest-sha256',required=True);users.add_argument('--operator',required=True);users.add_argument('--connection',action='append',default=[],help='Explicit NAME=PROVIDER slot; no provider account is created.')
    apply=sub.add_parser('apply');apply.add_argument('--plan',required=True,type=Path);apply.add_argument('--plan-sha256',required=True)
    uninstall=sub.add_parser('uninstall-retain');uninstall.add_argument('--activation-request',type=Path);sub.add_parser('recover-install')
    boot=sub.add_parser('bootstrap');boot.add_argument('arguments',nargs=argparse.REMAINDER)
    material=sub.add_parser('materials');material.add_argument('arguments',nargs=argparse.REMAINDER)
    slot=sub.add_parser('slot');slot.add_argument('connection');slot.add_argument('--application',required=True);slot.add_argument('--application-generation',required=True,type=int);slot.add_argument('--admission',required=True);slot.add_argument('--project-id',required=True);slot.add_argument('--host-ref',required=True)
    setup=sub.add_parser('setup-connection');setup.add_argument('connection');setup.add_argument('--provider',required=True,choices=sorted(PROVIDERS))
    for field in ['expected-accounts-sha256','expected-binding','expected-activation','application','admission','project-id','host-ref']:
        setup.add_argument('--'+field,required=True)
    setup.add_argument('--application-generation',type=int,required=True);setup.add_argument('--expected-native-revision',type=int,required=True);setup.add_argument('--review-setup-sha256')
    reconfigure=sub.add_parser('reconfigure-services');reconfigure.add_argument('--activation-request',required=True,type=Path)
    reconfigure.add_argument('--desired-sha256',required=True);reconfigure.add_argument('--desired-revision',required=True,type=int)
    reconfigure.add_argument('--control-revision',required=True,type=int);reconfigure.add_argument('--start',action='store_true')
    reconfigure.add_argument('--verifier-review',type=Path);reconfigure.add_argument('--verifier-review-sha256')
    primary=reconfigure.add_mutually_exclusive_group(required=True);primary.add_argument('--primary');primary.add_argument('--no-primary',action='store_true')
    admin=sub.add_parser('update-admin-policy');admin.add_argument('--review',required=True,type=Path);admin.add_argument('--review-sha256',required=True);admin.add_argument('--start',action='store_true')
    initial=sub.add_parser('install-disabled-admin');initial.add_argument('--review',required=True,type=Path);initial.add_argument('--review-sha256',required=True);initial.add_argument('--start',action='store_true')
    sub.add_parser('abort-switch')
    from guided_update_abort import add_arguments
    add_arguments(sub.add_parser('abort-guided-update'))
    switch=sub.add_parser('switch-release');switch.add_argument('--package',required=True,type=Path);switch.add_argument('--activation-request',required=True,type=Path);switch.add_argument('--start',action='store_true')
    switch.add_argument('--manifest-sha256',required=True,help='independently approved package manifest SHA-256')
    switch.add_argument('--qualification-sha256',help='approved SHA-256 only for historical adjacent evidence')
    for action in ['publish-services']:
        services=sub.add_parser(action);services.add_argument('--primary');services.add_argument('--start',action='store_true')
    recover=sub.add_parser('recover-accounts');recover.add_argument('--package',required=True,type=Path);recover.add_argument('--manifest-sha256',required=True);recover.add_argument('--operator',required=True)
    args=parser.parse_args()
    if args.action=='plan':
        result=plan_install(args.package,args.manifest_sha256,operator=args.operator,host_user=args.host_user,workload_user=args.workload_user,hostname=args.hostname)
    else:
        system=System()
        from completion_storage import lifecycle_lease
        if args.action in ('install-disabled-admin','update-admin-policy'):
            lease=lifecycle_lease(system,administrative=True,
                admit_replayed_state=lambda state:_admin_replay(system,args,state))
        else:lease=system.lease()
        with lease:
            if args.action in ['accounts','recover-accounts']:
                pairs=[value.split('=',1) for value in getattr(args,'connection',[])]
                need(all(len(row)==2 for row in pairs),'connection_slot_identity')
                result=provision_accounts(args.package,args.manifest_sha256,args.operator,connections=pairs,system=system,resume=args.action=='recover-accounts')
            elif args.action=='apply':result=install(load(args.plan)['plan'],args.plan_sha256,system)
            elif args.action=='recover-install':result=recover_install(system)
            elif args.action=='publish-services':result=publish_services(args.primary,system,start=args.start)
            elif args.action=='update-admin-policy':result=update_admin_policy(args.review,args.review_sha256,system,start=args.start)
            elif args.action=='install-disabled-admin':result=install_disabled_admin(args.review,args.review_sha256,system,start=args.start)
            elif args.action=='abort-switch':result=abort_switch(system)
            elif args.action=='abort-guided-update':
                from guided_update_abort import invoke
                result=invoke(args,system)
            elif args.action=='switch-release':
                result=_switch_release(args.package,args.activation_request,system,start=args.start,
                    external_approval=(args.manifest_sha256,args.qualification_sha256))
            elif args.action=='bootstrap':result=bootstrap(args.arguments,system)
            elif args.action=='materials':result=materials(args.arguments,system)
            elif args.action=='slot':result=publish_slot(args.connection,application=args.application,application_generation=args.application_generation,admission=args.admission,project_id=args.project_id,host_ref=args.host_ref,system=system)
            elif args.action=='setup-connection':result=setup_connection(args.connection,provider=args.provider,
                expected_accounts=args.expected_accounts_sha256,expected_binding=args.expected_binding,expected_activation=args.expected_activation,
                expected_native_revision=args.expected_native_revision,application=args.application,application_generation=args.application_generation,
                admission=args.admission,project_id=args.project_id,host_ref=args.host_ref,system=system,review_setup_sha256=args.review_setup_sha256)
            elif args.action=='reconfigure-services':result=reconfigure_services(args.activation_request,desired_sha256=args.desired_sha256,
                desired_revision=args.desired_revision,control_revision=args.control_revision,primary=args.primary,system=system,start=args.start,
                verifier_review=args.verifier_review,verifier_review_sha256=args.verifier_review_sha256)
            else:result=uninstall_retain(system,activation_request=args.activation_request)
    print(canonical(result).decode())


if __name__=='__main__':main()
