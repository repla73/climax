"""One guided, resumable installer over the existing native lifecycle owners.

The only durable controller state is the existing installer transaction. Its
checkpoints describe progress, never principal/grant/configuration authority.
Every privileged destination and subprocess below is a fixed typed product
operation. Native owner calls always run as the selected ordinary operator.
"""
from __future__ import annotations
import argparse
import copy
from contextlib import contextmanager, ExitStack, nullcontext
from datetime import datetime, timezone
from functools import partial
import json
import os
from pathlib import Path
import pwd
import socket
import stat
import subprocess
import sys
import time
import uuid

sys.path.insert(0,str(Path(__file__).absolute().parent))
import install as i
from release_compatibility import need
from setup_questions import PortableInputError, validate_runtime_limits, collect_setup, confirm_review, validate_review, validate_choices, profile_validity, SetupCancelled, SetupInputError


PRESERVING_UPDATE = i.PRESERVATION_FORMAT


def _admit_replay(system,state,owner,reader_sha):
    """Check the authenticated preimage, before allowing original SQLite replay."""
    allowed=(owner,) if isinstance(owner,str) else owner
    error='completion_original_lifecycle_required'
    if 'setup' not in state:
        # The initial account approval can precede the installer's setup row.
        need('setup' in allowed or 'repair' in allowed,error)
        with i.checkpoint_observation(system.path(i.CONFIG/'account-transaction.json'),system) as account:
            need(account['install_plan']['plan']==state['plan'] and
                 account['setup_approval']==i.digest(i.canonical(account['setup_intent'])),error)
        return
    _validate_setup_state(state,system)
    setup=state['setup']
    need(setup['approvals'].get('installation')==setup['intent_sha256'],error)
    cohort=state.get('cohort_switch') or {}
    operation=cohort.get('operation')
    active=cohort.get('phase') not in (None,'complete','aborted')
    if setup['phase'] not in ('complete','installed'):
        need('setup' in allowed or 'repair' in allowed,error)
        return
    if operation=='staged_install':
        plan=cohort['plan']
        key={'update':'guided_update','reinstall':'guided_reactivation','uninstall':'guided_retention',
             'repair':'repair'}.get(plan['action'])
        need(key in allowed or 'repair' in allowed,error)
        need(plan['request']==cohort['request'] and plan['request']['transaction_id']==cohort['transaction']
             and plan['installation']==state['plan_sha256'],error)
        if plan['action']!='repair':need(i.digest(i.canonical(plan))==cohort['approval'],error)
    else:
        key={'code_update':'guided_update','reactivate':'guided_reactivation','retain':'guided_retention',
             'configuration':'guided_reconfiguration'}.get(operation)
        if not active:
            # The first root intent can precede publication of the nested cohort.
            for name in ('guided_retention','guided_reactivation','guided_local_control','guided_configuration'):
                if state.get(name,{}).get('phase','complete')!='complete':
                    key=name
                    break
            else:
                if _update_start_completion(state.get('guided_update')) is False:key='guided_update'
                elif 'guided_configuration' in allowed and state.get('guided_configuration',{}).get('choices',{}).get('action')=='timeout':
                    # The last timeout commit may already have landed while
                    # the older, completed activation is still selected.
                    key='guided_configuration'
        if key is None:
            need(reader_sha is None and not active and ('setup' in allowed or 'repair' in allowed),error)
            return
        if key=='guided_configuration':
            need(reader_sha is None,error)
            import guided_connections
            _,change=guided_connections._configuration_state(state)
            need(change is not None and ('guided_configuration' in allowed or 'repair' in allowed),error)
            if change['choices']['action']=='timeout' and 'publication' in change['completed']:
                latest=state.get('connection_publication') or {}
                current=state.get('service_publication') or {}
                need(latest.get('original')==change['identity']
                     and latest.get('approval')==change['approvals']['configuration']
                     and latest.get('receipt')==change['completed']['configuration']
                     and latest.get('activation_digest')==current.get('activation_digest')
                     and latest.get('release')==current.get('release_sha256'),error)
            return
        saved=state.get(key)
        need(isinstance(saved,dict),error)
        plan=saved['plan']
        need(i.digest(i.canonical(plan))==saved['approval'],error)
        if key=='guided_update':
            validate_update_plan(plan)
            if reader_sha is not None:
                need(plan['schema']==PRESERVING_UPDATE and plan['completion_preparation'].get('entry')=='verified_package',error)
        if active:
            need(cohort['request']==plan['request'] and cohort['transaction']==plan['request']['transaction_id']
                 and cohort['package']==plan['package'],error)
            if operation=='configuration':
                need(cohort.get('reconfigure')==plan['change'],error)
                local=state.get('guided_local_control') or {}
                if local.get('phase')=='publication':
                    need(local['plan']['publication']['plan']==plan and
                         i.digest(i.canonical(local['plan']))==local['approval'],error)
                    key='guided_local_control'
                elif state.get('guided_configuration',{}).get('phase')=='publication':
                    change=state['guided_configuration']
                    need(change['plans']['publication']['plan']==plan and
                         change['approvals']['publication']==saved['approval'],error)
                    key='guided_configuration'
        need(key in allowed or 'repair' in allowed,error)
    funding=state.get('completion_lifecycle') or {}
    if active and funding.get('owner')=='cohort':
        need(funding.get('owner_transaction')==cohort['transaction'],error)
    if 'lifecycle' in plan:i.validate_lifecycle(plan)
    if reader_sha is not None:
        need(plan.get('request',{}).get('current')==reader_sha,'lifecycle_repair_original_required')


@contextmanager
def lifecycle_lease(system,*,owner=None,reader_sha=None,**options):
    from completion_storage import lifecycle_lease as held
    path=system.path(i.CONFIG/'install-transaction.json')
    pending=path.with_name(path.name+'.pending')
    if owner is not None and (pending.exists() or pending.is_symlink()) and path.exists() and i.root_storage_selected(
            path,system,i.file_bytes(path,system,uid=system.journal_uid,mode=0o600)):
        options['admit_replayed_state']=lambda state:_admit_replay(system,state,owner,reader_sha)
    with held(system,**options):
        if reader_sha is not None and (pending.exists() or pending.is_symlink()):
            # JSON recovery can rename even malformed input. A candidate must
            # first prove this pending revision belongs to its saved request.
            def read(file):
                raw=i.file_bytes(file,system,uid=system.journal_uid,mode=0o600)
                value=json.loads(raw)
                need(isinstance(value,dict) and i.canonical(value)==raw,'installer_checkpoint_invalid')
                return value
            old=read(path);new=read(pending)
            need(new.get('journal_revision')==old['journal_revision']+1 and
                 all(old.get(k)==new.get(k) for k in ('schema','transaction','release_sha256','plan_sha256')),
                 'installer_checkpoint_invalid')
            _admit_replay(system,new,owner,reader_sha)
        yield


@contextmanager
def _entry(system,owner,*,preview=False,held=False,reader_sha=None):
    """A preview never acquires a writer. Internal repair routes keep one lease."""
    if preview:
        with setup_state_observation(system) as state:
            yield state
    elif held:
        yield
    else:
        with lifecycle_lease(system,owner=owner,reader_sha=reader_sha):
            yield

SCHEMA='climax.setup-intent/1'
INSTALL_ONLY='climax.install-only/1'
CURRENT_SCHEMA='climax.setup-intent/2'
INITIAL_READY_SCHEMA='climax.setup-intent/3'
OWNER=Path('/var/lib/climax/authority-owner')
PRIVATE=OWNER/'setup'
MATERIAL_CHECKPOINT=OWNER/'materials.json'
MATERIAL_ROOT=Path('/var/lib/climax/materials/store')
MATERIAL_CONTROL=OWNER/'material-control'
PROFILE_SOURCE=i.CONFIG/'installed-profile.json'
PHASES=('resources','material_catalog','material_prepare','material_seal','material_activate',
        'bootstrap_plan','owner_initialize','host_review','host_accept','initializing',
        'native_genesis','recovery_only','management','management_start','native_cutover',
        'profile_source','configuration_review','configuration_commit','policy_refresh',
        'execution','execution_start','local_access','complete')
LIFECYCLE_PROBLEMS={
    'predecessor_idle_fence_required':'The previous Host must be idle and stopped before this upgrade. Suspend new submissions, confirm all work has drained, then stop the Host and repeat the verified package preview.',
    'lifecycle_approval_changed':'The activation request differs from the reviewed plan. Preserve the original transaction and inspect its recovery state before proceeding.',
    'install_only_release_changed':'Use the selected package to repair local files. To switch releases, review an update with the newer verified package.',
    'completion_profile_unavailable':'A required package file for storage initialization is missing.',
    'completion_candidate_contract_unqualified':'The candidate cannot preserve the existing completion reservations. The current selection is retained.',
    'completion_profile_source_changed':'The completion evidence does not match the package source and native images.',
    'completion_retained_bounds_required':'The package cannot verify completion bounds for the retained native work. A package with the required native inspection support is needed.',
    'completion_retained_bounds_changed':'Retained native work changed during inspection. Its original identities and history were preserved; retry the same lifecycle after the owners are stopped.',
    'completion_retained_profile_unsupported':'The retained work uses an execution profile this package cannot fund safely. Its original work and history were preserved.',
    'completion_retained_tail_unqualified':'The package cannot prove enough completion capacity for an existing unfinished attempt. It has not reset or reissued that work.',
    'completion_evidence_native_artifacts_required':'This package is missing the original native completion-check evidence.',
    'completion_evidence_native_checks_changed':'The package completion-check evidence does not match its source and native images.',
    'completion_migrated_candidate_evidence_required':'The candidate needs complete evidence for this existing migrated reservation contract. The selected Book and its retained migration obligations were preserved.',
    'completion_retained_selector_missing':'An existing completed storage preparation has lost its selected runtime policy. The retained Book and receipts were preserved; automatic creation of replacement history is refused.',
    'completion_native_logical_headroom':'The existing native work exceeds the package\'s supported completion headroom.',
    'completion_native_database_headroom':'The existing native store needs more supported completion headroom before the update can proceed.',
    'completion_broker_original_checkpoint_required':'The broker has an existing WAL that needs its supported native checkpoint path before first-time provisioning.',
    'completion_admin_original_checkpoint_required':'The administrative store has an existing WAL that needs its supported native checkpoint path before first-time provisioning.',
    'completion_original_lifecycle_required':'An interrupted storage preparation belongs to a different saved lifecycle. Resume its original operation.',
    'completion_installer_checkpoint_recovery_required':'Recovery of the interrupted installer checkpoint could not be verified. Its data and journal are preserved. This command cannot safely resume that checkpoint; retain this diagnostic for review.',
    'installer_checkpoint_intent_changed':'The saved installer checkpoint does not match this package or its original state. Use the same verified package that began it; the database and journal remain preserved.',
    'installer_checkpoint_reader_required':'This package cannot read the interrupted installer checkpoint contract. Use a compatible verified package; the database and journal remain preserved.',
    'installer_checkpoint_bound_changed':'The saved installer checkpoint reservation no longer matches its proved storage bound. The database and journal remain preserved for review.',
    'installer_checkpoint_preimage_changed':'The interrupted installer journal could not restore its proved original state. The database and journal are preserved for review.',
    'installer_checkpoint_database_changed':'The installer database identity changed. Automatic recovery is refused and the retained data is preserved.',
    'lifecycle_repair_selected_storage_required':'Linked repair requires the existing supported installer storage migration; no history was replaced.',
    'incompatible_reader':'A selected, candidate or fallback package cannot read this lifecycle request. Use a compatible verified package.',
    'reactivation_completion_review_required':'This retained reinstall was approved by an older plan that did not prepare completion storage. Its original request and approval were preserved. It cannot publish an active installation without a funded policy; a separately reviewed recovery is required.',
    'release_not_available':'No accessible qualified production package is published for this update.',
    'release_not_production':'The requested release is a qualification prerelease, not a production package.',
    'published_release_platform_unavailable':'The published release has no supported package for this host architecture.',
    'release_download_unavailable':'The package download is unavailable. The installed release was not changed.',
    'release_download_identity':'The downloaded package failed checksum verification. The installed release was not changed.',
    'release_independent_digest_required':'Supply --archive-sha256 with the independently approved digest of the exact update archive.',
    'release_approval_mismatch':'The release differs from the approved digest. Check the tag, architecture and selected clients.',
    'release_archive_evidence_changed':'Cached evidence differs from the approved archive. Retain the original recovery material.',
    'release_acquisition_space':'There is not enough free storage to acquire the verified package.',
    'capacity_bytes_unavailable':'There is not enough free storage to reserve safe completion of this lifecycle.',
    'capacity_inodes_unavailable':'There are not enough free filesystem entries to reserve safe completion of this lifecycle.',
    'capacity_allocation_failed':'Physical storage reservation failed. Resolve the storage or quota limit and retry the same saved lifecycle.',
    'capacity_replenishment_failed':'The completed checkpoint could not restore its reserved workspace. Resolve the storage or quota limit and retry the same saved lifecycle.',
    'completion_storage_space_required':'There is not enough free storage to reserve safe completion. Resolve the storage shortage, then retry the same lifecycle.',
    'completion_storage_quota_required':'The filesystem quota prevents the required completion reservation. Resolve the quota limit, then retry the same lifecycle.',
    'completion_storage_filesystem_unsupported':'This filesystem cannot perform the required physical storage reservation.',
    'capacity_physical_allocation':'The filesystem could not prove the required physical reservation.',
    'capacity_ledger_allocation':'The completion records could not obtain their required physical reservation.',
    'capacity_protected_bytes_unavailable':'The storage needed to finish the original operation is unavailable.',
    'capacity_protected_inodes_unavailable':'The filesystem entries needed to finish the original operation are unavailable.',
    'capacity_filesystem_uuid_unavailable':'The required filesystem identity could not be verified.',
    'capacity_filesystem_uuid_length':'The filesystem identity does not match the supported storage contract.',
    'capacity_database_headroom':'The native database has insufficient headroom to preserve completion of original work.',
    'capacity_database_bound':'The native database exceeds the supported completion bound.',
    'capacity_database_checkpoint_required':'The native database requires its original checkpoint before this reservation can proceed.',
    'capacity_checkpoint_pool_required':'The native database requires its supported checkpoint allocation pool.',
    'capacity_original_profile_changed':'The original completion contract changed; its reservations and history were preserved.',
    'capacity_native_floor_changed':'Native storage history changed during preparation. Its evidence was preserved.',
    'capacity_owner_limit':'The package cannot reserve completion for this many retained operation owners.',
    'capacity_root_qualification_required':'The protected native storage reservation is missing.',
}


def lifecycle_problem(error):
    code=str(error) if isinstance(error,ValueError) else None
    if isinstance(error,OSError):
        import errno
        code={errno.ENOSPC:'completion_storage_space_required',errno.EDQUOT:'completion_storage_quota_required',
              errno.EOPNOTSUPP:'completion_storage_filesystem_unsupported'}.get(error.errno)
    return {'code':code,'message':LIFECYCLE_PROBLEMS[code]} if code in LIFECYCLE_PROBLEMS else None
OWNER_STEPS=frozenset(('material-catalog','material-prepare','material-activate','bootstrap-plan',
    'owner-initialize','host-review','host-review-status','repair-host-review-status','host-accept','native-genesis','native-cutover',
    'profile-source','configuration-plan','configuration-commit','policy-refresh','readiness',
    'connections-inspect','connections-plan','connections-commit','connections-authorize-plan',
    'connections-authorize-commit','connections-tailscale-plan','connections-readiness',
    'connections-provider-plan','connections-provider-commit',
    'access-local-plan','access-local-apply','access-local-status','access-local-resume','access-local-replan-proof'))


def fixed_paths(seed):
    need(isinstance(seed,str) and len(seed)==32 and all(c in '0123456789abcdef' for c in seed),'setup_identity')
    return {'store_id':'materials-'+seed,'generation':'generation-'+seed,
            'plan':str(PRIVATE/'bootstrap-plan.json'),'choices':str(PRIVATE/'bootstrap-choices.json'),
            'result':str(PRIVATE/'bootstrap-result.json'),'configuration':str(PRIVATE/'configuration-request.json')}


def saved_plan(path,system):
    """Read one explicit private root-reviewed plan, never a mutable script."""
    raw=i.file_bytes(i.absolute(path),system,mode=0o600,limit=262144)
    value=json.loads(raw);need(i.canonical(value)==raw and isinstance(value,dict),'setup_plan_file')
    return value


def save_plan(path,value,system):
    with i.setup_preflight_stage('save_plan'):
        i.atomic_new_file(i.absolute(path),i.canonical(value),0o600,system,token=i.digest(i.canonical(value)))


def review(title,summary,consequences,subject):
    return dict(title=title,summary=summary,consequences=consequences,
                approval_token=i.digest(i.canonical(subject)))


def configuration_review(request):
    desired=request['mutation']['configuration'];profile=desired['profiles']['default'];bounds=profile['bounds']
    limits=bounds['limits'];validity=profile['validity']
    lines=['Default profile for workspace '+profile['workspace']+'.',
        'Executable: '+profile['shell']+'; maximum elapsed time: '+str(profile['timeout_ms'])+' ms.',
        'Native privilege: '+bounds['native_privilege']+'; host trust: '+bounds['trust']+'.',
        'Allowed effects: '+(', '.join(bounds['effects']) or 'none')+'.',
        'Filesystem scopes: '+(', '.join(bounds['filesystem']) or 'none')+'.',
        'Granted network scopes: '+(', '.join(bounds['network']) or 'none')+'.',
        'Granted secret scopes: '+(', '.join(bounds['secrets']) or 'none')+'.',
        'Limits: '+', '.join(name+'='+str(value) for name,value in sorted(limits.items()))+'.',
        'Authorization lifetime: '+('until explicitly revoked' if validity['kind']=='until_revoked' else 'expires '+datetime.fromtimestamp(validity['expires_ms']/1000,timezone.utc).isoformat())+'.',
        'Required evidence: '+', '.join(bounds['required_evidence'])+'.']
    return review('Review the native-derived default execution profile',lines,
        ['Save this profile with no remote connections.',
         'Separate execution access approval is still required.'],request)


def adoption_summary(intent):
    origin=intent.get('adoption')
    if origin is None:return []
    return ['Reuse settings from identity '+origin['source']['identity_sha256'][:12]+'.',
            'Create a new local identity. Original permissions and execution history stay with the source.',
            'Review '+str(origin['connections'])+' provider connections separately.']+(
            [] if origin['source']['locator_matches'] else [
            'The saved installer and active release differ. Only preferences can be adopted.'])


def initial_review(intent):
    if intent.get('schema')==INSTALL_ONLY:
        return review('Install CLImax',[
            'Install the verified '+intent['platform']+' application and its local management commands.',
            'Bind the existing operator '+intent['operator']['name']+' and reserve a separate non-login workload identity.'],
            ['Publish protected installation records and /usr/local/bin/climax.',
             'Execution storage, host enrollment and provider setup are deferred.'],intent)
    need(intent.get('schema') in (SCHEMA,CURRENT_SCHEMA,INITIAL_READY_SCHEMA)
        and ('startup_observation' in intent)==(intent['schema'] in (CURRENT_SCHEMA,INITIAL_READY_SCHEMA))
        and ('initial_ready_observation' in intent)==(intent['schema']==INITIAL_READY_SCHEMA),'setup_intent_changed')
    c=intent['choices'];operator=intent['operator']
    validity=intent.get('profile_validity',profile_validity(c,intent['created_ms']))
    return review('Install CLImax',adoption_summary(intent)+[
        'Install the verified '+intent['platform']+' artifact for '+c['purpose']+' use.',
        'Use your existing login '+operator['name']+' (UID '+str(operator['uid'])+') as the native control owner.',
        'Create a distinct non-login workload account and a dedicated CLImax API group.',
        'Create a '+str(c['material_capacity_bytes'])+' byte dedicated sealed executable volume.',
        'Local execution requested: '+('yes' if c['local_execution'] else 'no')+'. Use --skip-setup to install only. Providers stay off until configured.',
        'Profile authorization: '+('until explicitly revoked' if validity['kind']=='until_revoked' else
            'expires '+datetime.fromtimestamp(validity['expires_ms']/1000,timezone.utc).isoformat()+'; this expiry does not move when setup resumes')+'.'
    ]+(['Online transport: '+c['idle_transport']+'. V2 requires compatible broker and Authority peers and does not fall back automatically.'] if c.get('schema')=='climax.setup-choices/3' else [])+startup_observation_review(intent)+initial_ready_observation_review(intent),['Publish /usr/local/bin/climax, managed code, fixed root helper/policy and service files; keep application data under /var/lib/climax.',
       'Generate private native identity and host recovery custody for this installation.',
       'Host enrollment, measured execution permissions and local access each have a separate review.'],intent)


def startup_observation_review(plan):
    if 'startup_observation' not in plan:return []  # Keep legacy reviews byte-compatible.
    policy=i.validate_startup_observation(plan['startup_observation']);wait=policy['wait_ms']
    return [('Startup observation: one bounded snapshot, without polling.' if wait==0 else
        'Startup observation: poll for up to '+str(wait)+' ms after the service-start command.'),
        'An unready live service is pending, not failed. Started services continue; resume the original operation to continue any remaining ordered steps.',
        'This caller wait is not a persistent initialization watchdog and does not stop services.']


def initial_ready_observation_review(plan):
    if 'initial_ready_observation' not in plan:return []
    policy=i.validate_initial_ready_observation(plan['initial_ready_observation'])
    return ['Initial native ready observation: up to '+str(policy['wait_ms'])+' ms for each Broker and Supervisor initial ready frame.',
        'This separately approved service policy does not change caller polling, native transport or evidence validity, publisher/postcommit windows, or cleanup.',
        'A longer observation does not grant admission or make expired readiness evidence valid.']


@contextmanager
def initial_ready_scope(system,plan):
    """An approved operation owns only its own initial-ready publication policy."""
    absent=object();previous=getattr(system,'initial_ready_observation',absent)
    i.configure_initial_ready_observation(system,plan)
    try:yield
    finally:
        if previous is absent:del system.initial_ready_observation
        else:system.initial_ready_observation=previous


def resolve_startup_observation(system,seconds=None):
    """Reuse an approved preference; new ordinary flows use a bounded caller wait."""
    if seconds is not None:return i.startup_observation_policy(seconds)
    path=system.path(i.CONFIG/'install-transaction.json')
    if path.exists():
        # Choosing a preference is observation, not journal recovery/admission.
        with setup_state_observation(system) as state:
            saved=state.get('guided_update')
            if isinstance(saved,dict) and 'startup_observation' in saved.get('plan',{}):
                validate_update_plan(saved['plan'])
                need(saved.get('approval')==i.digest(i.canonical(saved['plan'])),'setup_approval_changed')
                return copy.deepcopy(i.validate_startup_observation(saved['plan']['startup_observation']))
            intent=state['setup']['intent']
            if 'startup_observation' in intent:
                need(state['setup']['approvals'].get('installation')==i.digest(i.canonical(intent)),'setup_approval_changed')
                return copy.deepcopy(i.validate_startup_observation(intent['startup_observation']))
    # This is a caller observation window, not qualification, a native watchdog
    # or permission to retry effects. A timeout retains the original operation.
    return i.startup_observation_policy(180)


def startup_wait_choice(system,seconds,*,interactive,input_fn=input,output_fn=print):
    if seconds is not None:return seconds
    try:resolve_startup_observation(system)
    except i.StartupObservationRequired:
        if not interactive:raise
        output_fn('Choose the caller startup wait; there is no calibrated default. A positive number waits for normal ordered completion. '
            'Zero explicitly chooses one snapshot and may require resume to start remaining services. This is not a service watchdog.')
        raw=input_fn('Startup wait in whole seconds: ').strip()
        need(raw.isascii() and raw.isdecimal(),'startup_observation_policy')
        seconds=int(raw);i.startup_observation_policy(seconds)
    return seconds


def _installation_decision(intent,manifest):
    roles=['management'] if intent['schema']==INSTALL_ONLY else ['execution','management']
    return i.classify_lifecycle(intent,operation='install',predecessor=None,candidate=manifest,
                                requirements=None,roles=roles,original=None)


def make_plan(artifact,choices,system=None,*,now_ms=None,seed=None,startup_wait_seconds=None,initial_ready_wait_seconds=None,install_only=False,portable_document=None):
    """Read-only planning. The normal interface calculates all identities."""
    system=system or i.System()
    policy=None if install_only else resolve_startup_observation(system,startup_wait_seconds)
    initial_ready=(i.validate_initial_ready_observation(i.startup_observation_policy(initial_ready_wait_seconds))
        if initial_ready_wait_seconds is not None else None)
    with i.setup_preflight_stage('choices'):
        if portable_document is not None:
            import portable
            need(not install_only and choices.get('operator'),
                 'installation_operator_required')
            now_ms=int(time.time()*1000) if now_ms is None else now_ms
            choices=portable.setup_choices(portable_document,choices['operator'],now_ms,purpose=choices['purpose'])
        choices=validate_choices(choices)
        if not install_only:validate_runtime_limits(choices)
        need(choices['schema']=='climax.setup-choices/3','setup_transport_choice_required')
    with i.setup_preflight_stage('artifact'):
        artifact=i.absolute(artifact)
        raw=(system.path(artifact)/'manifest.json').read_bytes();manifest=json.loads(raw)
        expected=i.digest(raw);need(i.canonical(manifest)==raw,'release_manifest_canonical')
    with i.setup_preflight_stage('provenance'):
        from platform_contract import read_qualification
        evidence=read_qualification(system.path(artifact),expected) if 'target_build' in manifest else None
    with i.setup_preflight_stage('package'):
        i.validate_package(system.path(artifact),expected,purpose=choices['purpose'],probe_runtime=False,**({'qualification_sha256':evidence['sha256']} if evidence else {}))
        i.require_guided_update_reader(manifest,PRESERVING_UPDATE)
        if not install_only:
            from completion_storage import load_release_profile
            load_release_profile(system.path(artifact),manifest)
    if initial_ready is not None:i.require_initial_ready_reader(manifest)
    with i.setup_preflight_stage('guest_prerequisites'):
        prerequisites=(system.install_prerequisites(manifest) if install_only else
            system.setup_prerequisites(manifest,choices,package=system.path(artifact),observe_only=True))
    with i.setup_preflight_stage('operator'):
        try:operator=i.account(choices['operator'])
        except KeyError as error:
            raise i._setup_prerequisite_error('setup_operator_missing','setup_operator_missing',stage='operator') from error
        need(operator['uid']>0,'native_control_owner_required')
    with i.setup_preflight_stage('plan'):
        now=int(time.time()*1000) if now_ms is None else now_ms
        value={'schema':INSTALL_ONLY if install_only else CURRENT_SCHEMA,
               'artifact':str(artifact),'release_sha256':expected,'platform':manifest['platform'],
               'choices':choices,'operator':operator,'hostname':socket.gethostname(),
               'identity_seed':seed or uuid.uuid4().hex,'created_ms':now,
               'prerequisites':prerequisites,'qualification':evidence,'qualification_sha256':evidence['sha256'] if evidence else None}
        if install_only:
            need(not choices['local_execution'] and initial_ready is None and startup_wait_seconds is None,'install_only_startup_conflict')
        else:
            value.update(startup_observation=policy,profile_validity=profile_validity(choices,now),certificate_expires_ms=now+365*86400000)
            if initial_ready is not None:value.update(schema=INITIAL_READY_SCHEMA,initial_ready_observation=initial_ready)
        fixed_paths(value['identity_seed'])
        if portable_document is not None:
            from runtime_contract import tunnel_clients
            providers={row['provider'].removesuffix('_tunnel') for row in portable_document['connections'].values()}
            need(not providers or providers <= set(tunnel_clients(manifest)), 'provider_client_missing')
            value['adoption']=portable.origin(portable_document)
        value['lifecycle']=_installation_decision(value,manifest)
        return {'plan':value,'plan_sha256':i.digest(i.canonical(value)),'review':initial_review(value)}


def checkpoint(state,system):
    i.checkpoint(system.path(i.CONFIG/'install-transaction.json'),state,system)
    publish_setup_status(state,system)


def setup_release(state):
    return state.get('service_publication', {}).get('release_sha256',
        state.get('staged_release', state['setup']['intent']['release_sha256']))


def setup_status_projection(state):
    saved=state['setup']
    # Readable progress is a projection only. Resume never consumes this file.
    public={'schema':'climax.setup-status/1','phase':saved['phase'],
        'lifecycle_phase':state['phase'],
        'release_sha256':setup_release(state),'purpose':saved['intent']['choices']['purpose'],
        'waiting':saved.get('waiting'),'last_error':saved.get('last_error'),
        'core_installed':saved['phase']=='complete',
        'onboarding_status':saved.get('onboarding',{}).get('status','not_selected'),
        'local_enabled':state.get('module_selection',{}).get('local_execution'),
        'local_access_initially_authorized':saved['completed'].get('local_access',{}).get('authorized',False)}
    public.update(lifecycle_progress(state))
    if 'last_observation' in saved:public['last_observation']=saved['last_observation']
    return i.canonical(public)


def publish_setup_status(state,system):
    if 'setup' not in state:return
    path=system.path(i.CONFIG/'setup-status.json');raw=setup_status_projection(state)
    if path.exists() or path.is_symlink():
        before=i.file_bytes(path,system,mode=0o644)
        need(json.loads(before).get('schema')=='climax.setup-status/1','setup_status_foreign')
        i.replace_managed_file(path,before,raw,system,token=state['plan']['transaction'],check=lambda:None)
    else:i.atomic_new_file(path,raw,0o644,system,token=state['plan']['transaction'])


def load_state(system):
    state=i.recover_checkpoint(system.path(i.CONFIG/'install-transaction.json'),system)
    return _validate_setup_state(state,system)


def _validate_setup_state(state,system):
    i._plan(state['plan'],state['plan_sha256'])
    saved=state.get('setup');need(isinstance(saved,dict) and saved.get('schema')=='climax.guided-setup/1','guided_setup_missing')
    intent=saved['intent'];need(intent['schema'] in (INSTALL_ONLY,SCHEMA,CURRENT_SCHEMA,INITIAL_READY_SCHEMA) and saved['intent_sha256']==i.digest(i.canonical(intent))
        and intent['operator']==state['plan']['accounts']['operator'] and intent['hostname']==state['plan']['hostname']
        and intent['choices']['purpose']==state['plan'].get('purpose','production'),'setup_intent_changed')
    validate_choices(intent['choices']);fixed_paths(intent['identity_seed'])
    if 'lifecycle' in intent:i.validate_lifecycle(intent)
    need(('startup_observation' in intent)==(intent['schema'] in (CURRENT_SCHEMA,INITIAL_READY_SCHEMA))
        and ('initial_ready_observation' in intent)==(intent['schema']==INITIAL_READY_SCHEMA),'setup_intent_changed')
    if 'initial_ready_observation' in intent:i.validate_initial_ready_observation(intent['initial_ready_observation'])
    if 'startup_observation' in intent:i.validate_startup_observation(intent['startup_observation'])
    if 'last_observation' in saved:
        import host
        need(i.startup_pending(host.validate_cohort_diagnostic(saved['last_observation'],root_controller=True)),'setup_state')
    if 'profile_validity' in intent:
        need(intent['profile_validity']==profile_validity(intent['choices'],intent['created_ms']),'setup_validity_changed')
    system.allowed_owners=frozenset(set(system.allowed_owners)|{row['uid'] for row in state['plan']['accounts'].values()})
    valid_phase=(saved['phase']=='installed' and state['plan'].get('defer_execution') is True
        if intent['schema']==INSTALL_ONLY else saved['phase'] in PHASES)
    need(valid_phase and isinstance(saved['completed'],dict) and isinstance(saved['approvals'],dict),'setup_state')
    _update_start_completion(state.get('guided_update'))
    return state


@contextmanager
def setup_state_observation(system):
    with i.checkpoint_observation(system.path(i.CONFIG/'install-transaction.json'),system) as state:
        try:validated=_validate_setup_state(state,system)
        except (KeyError,TypeError):raise ValueError('guided_setup_invalid') from None
        yield validated


def advance(state,phase,result,system):
    saved=state['setup'];need(saved['phase']==phase,'setup_phase_changed')
    saved['completed'][phase]=copy.deepcopy(result)
    saved['phase']=PHASES[PHASES.index(phase)+1] if phase!='complete' else 'complete'
    saved['waiting']=None;saved['last_error']=None;saved.pop('last_observation',None);checkpoint(state,system)


def approve(state,key,presentation,system,*,input_fn,output_fn,interactive,approval=None):
    saved=state['setup'];token=presentation['approval_token']
    prior=saved['approvals'].get(key)
    if prior is not None:need(prior==token,'setup_approval_changed');return
    saved['waiting']={'kind':'approval','step':key,'review':presentation};checkpoint(state,system)
    if approval is None and getattr(system,'_setup_yes',False):
        need('adoption' not in saved.get('intent',{}),'import_requires_explicit_review')
        approval=reviewed_consent(presentation,output_fn)
    accepted=confirm_review(presentation,input_fn=input_fn,output_fn=output_fn,interactive=interactive,approval=approval)
    need(accepted==token,'setup_approval_changed');saved['approvals'][key]=token;saved['waiting']=None;checkpoint(state,system)


def reviewed_consent(presentation,output_fn=print):
    """The explicit --yes option consents to each concrete validated review.

    It does not relax package, native, ownership, stopped-state or capacity
    checks. Optional provider credentials and access choices are never filled.
    """
    validate_review(presentation)
    output_fn(presentation['title'])
    for line in presentation['summary']+presentation['consequences']:output_fn('  '+line)
    return presentation['approval_token']


def fresh_quiescent(state,system):
    """No invented safe-stop acknowledgement when no host was ever published."""
    need(state['setup']['phase'] in PHASES[:13],'setup_material_maintenance_required')
    for name in i.OWNED_UNITS:
        need(system.inactive(name,allow_missing=True),'setup_owner_live_or_unknown')
    root=system.path(state['plan']['layout']['host_root'])
    need(not (root/'state/bootstrap.json').exists(),'setup_material_maintenance_required')


def resources(intent,approved,system):
    """Reconcile existing account/install journals rather than starting afresh."""
    need(approved==initial_review(intent)['approval_token'],'setup_approval_required')
    # Saved plans are observations, not a waiver of current prerequisites.
    # Repeat before even acknowledging an old first-journal publication; this
    # never changes the reviewed intent or replaces later stopped admission.
    package=system.path(intent['artifact'])
    manifest=i.validate_package(package,intent['release_sha256'],purpose=intent['choices']['purpose'],
        **({'qualification_sha256':intent['qualification_sha256']} if intent.get('qualification_sha256') else {}))
    if 'lifecycle' in intent:
        i.require_guided_update_reader(manifest,PRESERVING_UPDATE)
        need(intent['lifecycle']==_installation_decision(intent,manifest),'setup_intent_changed')
    if 'initial_ready_observation' in intent:i.require_initial_ready_reader(manifest)
    deferred=intent['schema']==INSTALL_ONLY
    if deferred:system.install_prerequisites(manifest)
    else:system.setup_prerequisites(manifest,intent['choices'],package=package)
    config=system.path(i.CONFIG);account_journal=config/'account-transaction.json'
    journal=config/'install-transaction.json'
    if journal.with_name(journal.name+'.pending').exists():i.recover_checkpoint(journal,system)
    if not (config/'install-transaction.json').exists():
        current=i.account_publication_state(system) if not config.exists() or account_journal.exists() or account_journal.with_name(account_journal.name+'.pending').exists() else None
        if current is not None:
            need(current.get('setup_intent')==intent and current.get('setup_approval')==approved,'setup_intent_changed')
            i.provision_accounts(intent['artifact'],intent['release_sha256'],intent['operator']['name'],
                system=system,resume=True,purpose=intent['choices']['purpose'],setup_intent=intent,setup_approval=approved)
        else:
            i.provision_accounts(intent['artifact'],intent['release_sha256'],intent['operator']['name'],
                system=system,purpose=intent['choices']['purpose'],setup_intent=intent,setup_approval=approved)
        planned=i.plan_install(system.path(intent['artifact']),intent['release_sha256'],operator=intent['operator']['name'],
            host_user=intent['operator']['name'],workload_user='climax-workload',hostname=intent['hostname'],purpose=intent['choices']['purpose'],
            **({'install_only':True} if deferred else {}),**({'qualification_sha256':intent['qualification_sha256']} if intent.get('qualification_sha256') else {}))
        # plan_install measures real account facts. Persist this generated plan in
        # the existing account journal before creating the installer transaction.
        account_state=i.recover_checkpoint(account_journal,system)
        if 'install_plan' in account_state:planned=account_state['install_plan']
        else:account_state['install_plan']=planned;i.checkpoint(account_journal,account_state,system)
        from installer_storage_migration import FRESH_PREPARE
        fresh_pending=(config/FRESH_PREPARE).exists() or (config/(FRESH_PREPARE+'.pending')).exists()
        i.install(planned['plan'],planned['plan_sha256'],system,resume=fresh_pending)
    state=i.recover_checkpoint(config/'install-transaction.json',system)
    if state['phase']=='preparing':i.recover_install(system);state=i.recover_checkpoint(config/'install-transaction.json',system)
    if 'setup' not in state:
        need(state['phase']=='awaiting_native_enrollment','setup_existing_installation')
        previous=i.recover_checkpoint(account_journal,system)
        need(previous.get('setup_intent')==intent and previous.get('setup_approval')==approved,'setup_intent_changed')
        state['setup']={'schema':'climax.guided-setup/1','intent':intent,'intent_sha256':i.digest(i.canonical(intent)),
            'phase':'installed' if deferred else 'resources','completed':{},'approvals':{'installation':approved},'requests':{},'waiting':None,'last_error':None}
        state['module_selection']={'local_execution':intent['choices']['local_execution']}
        checkpoint(state,system)
    need(state['setup']['intent']==intent,'setup_intent_changed')
    return state


def owner_call(system,state,step,body,*,checked_inputs=None):
    need(step in OWNER_STEPS,'setup_native_step')
    if checked_inputs is None:
        locator,record,release,manifest=i.installed_inputs(system)
    else:
        need(step in ('material-catalog','material-prepare','material-activate','bootstrap-plan',
                      'owner-initialize','host-review','host-accept','profile-source','configuration-plan',
                      'configuration-commit','policy-refresh','access-local-plan','access-local-apply'),
             'setup_native_step')
        locator,record,release,manifest=checked_inputs()
    if step in ('host-review','host-accept','host-review-status') or ('bootstrap_release_sha256' in state['setup'] and state['setup']['phase'] in PHASES[:PHASES.index('initializing')]):
        need(record['release']==state['setup']['intent']['release_sha256'],'setup_repair_original_changed')
    if step=='host-review':
        # Hash the installed artifact before starting a new four-minute review.
        # A prior attempt always keeps its original deadline and identity.
        attempt=stable(state,'host-review',lambda:{'attempt':uuid.uuid4().hex,'expires_ms':int(time.time()*1000)+240000},system)
        body=dict(body,**attempt)
    observer=getattr(system,'_setup_repair_observer',None)
    if step=='host-review-status' and observer is not None:
        package,identity,reader_manifest=observer
        return system.setup_owner(package,reader_manifest,locator,'repair-host-review-status',
            dict(body,reader_sha256=identity))
    return system.setup_owner(release,manifest,locator,step,body)


def stable(state,key,make,system):
    saved=state['setup']
    if key not in saved['requests']:
        saved['requests'][key]=make();checkpoint(state,system)
    return saved['requests'][key]


def _expire_host_review(state,system,*,renewal=None):
    """Retain the original proof, then retire only this expired challenge."""
    from installer_state_adapter import SelectedState
    saved=state['setup'];prior=saved['requests']['host-review']
    need(prior['expires_ms']<=int(time.time()*1000),'setup_review_changed')
    proof=dict(request=prior,review=saved.get('host_review'))
    if 'host' in saved['approvals']:
        need(saved['phase']=='host_accept' and renewal is not None and renewal.get('renewable') is True,
             'setup_review_changed')
        proof.update(approval=saved['approvals']['host'],renewal=renewal)
    else:need(saved['phase']=='host_review' and renewal is None,'setup_review_changed')
    if isinstance(state,SelectedState):
        # The existing versioned root indexes original requests, challenges
        # and approvals. Only a link and the new status proof stay on the hot path.
        root=state.store.root_at(state.engine_revision)
        original=root['metadata']['value']['setup']
        need(original['requests']['host-review']==prior and original.get('host_review')==proof['review']
             and original['approvals'].get('host')==proof.get('approval'),'setup_review_changed')
        saved['previous_host_review']=dict(revision=state.engine_revision,attempt=prior['attempt'],
            renewal=renewal,sha256=i.digest(i.canonical(proof)))
    else:
        # An original JSON journal has no indexed version history.
        saved.setdefault('host_review_history',[]).append(proof)
    del saved['requests']['host-review']
    saved.pop('host_review',None);saved['completed'].pop('host_review',None)
    saved['approvals'].pop('host',None);saved['phase']='host_review';saved['waiting']=None
    checkpoint(state,system)


SETUP_PROGRESS = {
    'resources': 'Preparing CLImax…',
    'material_catalog': 'Checking executables…',
    'material_prepare': 'Sealing the approved executables…',
    'host_review': 'Checking this host…',
    'initializing': 'Verifying the installed services. This can take several minutes…',
    'management_start': 'Starting the management service…',
    'configuration_review': 'Checking permissions…',
    'execution_start': 'Starting the approved services…',
    'local_access': 'Checking local access…',
}


def run_setup(system=None,*,input_fn=input,output_fn=print,interactive=True,approvals=None):
    """Continue precisely one saved intent; all new effects have durable intent."""
    with ExitStack() as selections:
        return _run_setup(system,input_fn,output_fn,interactive,approvals,selections)


def _run_setup(system,input_fn,output_fn,interactive,approvals,selections):
    system=system or i.System();approvals=approvals or {};state=load_state(system)
    writer=None;challenged=False
    saved=state['setup'];intent=saved['intent'];c=intent['choices']
    fixed_paths(intent['identity_seed'])

    def selected_inputs():
        nonlocal writer
        if writer is None:
            # Resume acceptance independently. A repair reader cannot extend
            # its compatibility exception to any new owner or activation.
            if saved['phase']=='host_accept' or (saved['phase']!='host_review' and getattr(system,'_repair_predecessor',None)):
                return i.installed_inputs(system)
            writer = selections.enter_context(i.installed_inputs_scope(system, setup_writer=True))
        return writer()

    call = partial(owner_call, system, state, checked_inputs=selected_inputs)
    if saved['phase']=='installed':
        need(state.get('cohort_switch',{}).get('phase','complete')=='complete','cohort_resume_required')
        publish_setup_status(state,system)  # The projection can lag the committed installation.
        return status(system)
    if 'bootstrap_release_sha256' in saved and saved['phase'] in PHASES[:PHASES.index('initializing')]:
        locator,record,_,_=i.installed_inputs(system)
        need(locator['release_sha256']==record['release']==intent['release_sha256']==saved['bootstrap_release_sha256'],'setup_intent_changed')
    i.configure_startup_observation(system,intent)
    i.configure_initial_ready_observation(system,intent)
    preparing=saved['phase'] in ('material_catalog','material_prepare')
    sealed=saved['phase']=='material_seal' and state['material_volume'].get('phase')=='sealed'
    if preparing or sealed or saved['phase'] in ('material_activate','bootstrap_plan','owner_initialize','host_review','host_accept'):
        # Before the persistent mount unit exists, resume must restore the
        # recorded volume in the mode required by the next owner step.
        import material_volume as volume
        boot=Path('/proc/sys/kernel/random/boot_id').read_text().strip()
        volume.restore_enrollment_mount(state,lambda:checkpoint(state,system),boot,
            readonly=not preparing,quiescent=lambda:fresh_quiescent(state,system))
    while saved['phase']!='complete':
        phase=saved['phase']
        if phase in SETUP_PROGRESS:
            output_fn(SETUP_PROGRESS[phase])
        try:
            if phase=='resources':
                if state['plan'].get('defer_execution'):
                    i.execution_directories(state,system.path(i.CONFIG/'install-transaction.json'),system)
                role=state['plan']['accounts']['operator'];gid=state['plan']['native_group']['gid']
                i.resource_directory(state,system.path(i.CONFIG/'install-transaction.json'),system,str(PRIVATE),role['uid'],gid,0o700)
                import material_volume as volume
                if 'material_volume' not in state:
                    state['material_volume']=volume.plan(c['material_capacity_bytes'],control_uid=role['uid'],control_gid=gid);checkpoint(state,system)
                for path,uid,gid,mode in volume.directories():
                    # The underlying mountpoint receipt is reconciled by the
                    # volume owner after first mount, never by mounted st_ino.
                    if i.resource_at_path(state,path) is None:
                        i.resource_directory(state,system.path(i.CONFIG/'install-transaction.json'),system,path,uid,gid,mode)
                result=volume.provision(state,lambda:checkpoint(state,system),quiescent=lambda:fresh_quiescent(state,system))
            elif phase=='material_catalog':
                result=call('material-catalog',{'choices':c,'identity_seed':intent['identity_seed']})
                catalog=result['catalog'];objects=catalog['plan']['manifest']['objects']
                presentation=review('Review sealed executable materials',
                    [name+': '+catalog['plan']['sources'][name]+'; SHA256 '+obj['source_sha256'] for name,obj in sorted(objects.items())],
                    ['Copy only these measured ELF files into the dedicated fs-verity volume.',
                     'Seal the filesystem read-only before native activation. No executable runs during acquisition.'],catalog)
                saved['catalog']=catalog;checkpoint(state,system)
                approve(state,'materials',presentation,system,input_fn=input_fn,output_fn=output_fn,interactive=interactive,approval=approvals.get('materials'))
            elif phase=='material_prepare':
                result=call('material-prepare',{'catalog':saved['catalog'],'identity_seed':intent['identity_seed']})
            elif phase=='material_seal':
                import material_volume as volume
                result=volume.seal(state,lambda:checkpoint(state,system),quiescent=lambda:fresh_quiescent(state,system))
            elif phase=='material_activate':
                result=call('material-activate',{'identity_seed':intent['identity_seed']})
            elif phase=='bootstrap_plan':
                locator,record,release,manifest=selected_inputs()
                if 'runtime_host_contract' in manifest and 'runtime_host' not in saved:
                    saved['runtime_host']=system.capture_runtime(release,manifest,locator,['core'],lambda:fresh_quiescent(state,system));checkpoint(state,system)
                body={key:intent[key] for key in ['choices','identity_seed','created_ms','certificate_expires_ms']}
                if 'runtime_host' in saved:body['runtime_host']=saved['runtime_host']
                result=call('bootstrap-plan',body)
                saved['bootstrap']=result;checkpoint(state,system)
            elif phase=='owner_initialize':
                result=call('owner-initialize',{'plan_sha256':saved['bootstrap']['plan_sha256']})
            elif phase=='host_review':
                prior=saved['requests'].get('host-review')
                if prior is not None and 'host' not in saved['approvals'] and prior['expires_ms']<=int(time.time()*1000):
                    _expire_host_review(state,system)
                if challenged:return status(system)
                challenged=True
                result=call('host-review',{'plan_sha256':saved['bootstrap']['plan_sha256']})
                saved['host_review']=result;checkpoint(state,system)
                details=result['review'];identity=details['target']
                presentation=review('Review native host enrollment',[
                    'Register this measured host as '+identity['host_ref']+'.',
                    'Use the separate workload UID '+str(state['plan']['accounts']['workload']['uid'])+' in '+state['plan']['layout']['workload_root']+'.',
                    'Granted network/secret rights: none. This profile trusts the host OS; it is not a network sandbox. Workspace writes: '+('allowed' if c['allow_workspace_write'] else 'denied')+'.',
                    'Limits: '+str(c['timeout_ms'])+' ms elapsed, '+str(c['cpu_ms'])+' ms CPU per process (rounded up to seconds), '+str(c['memory_bytes'])+' bytes of address space per process, '+str(c['pids'])+' tasks including threads.',
                    'Output: '+str(c['output_bytes'])+' bytes per stream, maximum file size: '+str(c['disk_bytes'])+' bytes, open files per process: '+str(c['open_files'])+'.'
                ],['Sign the exact native host challenge and enroll these independent maximum ceilings.',
                   'This does not authorize a principal to execute commands.'],details)
                approve(state,'host',presentation,system,input_fn=input_fn,output_fn=output_fn,interactive=interactive,approval=approvals.get('host'))
            elif phase=='host_accept':
                if saved['requests']['host-review']['expires_ms']<=int(time.time()*1000):
                    evidence=owner_call(system,state,'host-review-status',{'plan_sha256':saved['bootstrap']['plan_sha256'],
                        'attempt':saved['requests']['host-review']['attempt'],'review_sha256':saved['host_review']['review_sha256']})
                    if evidence['renewable']:
                        _expire_host_review(state,system,renewal=evidence)
                        continue
                result=call('host-accept',{'plan_sha256':saved['bootstrap']['plan_sha256'],
                    'review_sha256':saved['host_review']['review_sha256'],'attempt':saved['requests']['host-review']['attempt'],
                    'expires_ms':saved['requests']['host-review']['expires_ms'],'host_ref':saved['host_review']['review']['target']['host_ref']})
                saved['accepted']=result;checkpoint(state,system)
            elif phase in ['initializing','recovery_only','management','execution']:
                result=i.setup_cohort(state,phase,system)
            elif phase=='native_genesis':
                result=owner_call(system,state,'native-genesis',{})
            elif phase=='management_start':
                from completion_storage import lifecycle_prepare_setup
                lifecycle_prepare_setup(system,state)
                result=i.start_setup_services(state,['climax-authority.service'],system)
                if result.get('completion_capacity_required'):
                    saved['waiting']={'kind':'completion_capacity','phase':phase}
                    checkpoint(state,system);return status(system)
                locator,record,release,manifest=i.installed_inputs(system)
                result.update(system.setup_readiness(release,manifest,locator,execution=False))
            elif phase=='native_cutover':
                result=owner_call(system,state,'native-cutover',{})
            elif phase=='profile_source':
                parameters=stable(state,'profile-parameters',lambda:{'shell_name':c['shell_name'],'timeout_ms':c['timeout_ms'],
                    'validity':intent.get('profile_validity') or profile_validity(c,int(time.time()*1000))},system)
                result=call('profile-source',parameters)
                i.publish_setup_profile(state,result['source'],system)
            elif phase=='configuration_review':
                request=stable(state,'initial-configuration',lambda:call('configuration-plan',{'request_id':'setup-config-'+uuid.uuid4().hex})['request'],system)
                presentation=configuration_review(request)
                approve(state,'configuration',presentation,system,input_fn=input_fn,output_fn=output_fn,interactive=interactive,approval=approvals.get('configuration'))
                result={'request_id':request['request_id']}
            elif phase=='configuration_commit':
                result=call('configuration-commit',{'request':saved['requests']['initial-configuration']})
                saved['configuration']=result;checkpoint(state,system)
            elif phase=='policy_refresh':
                result=call('policy-refresh',{})
            elif phase=='execution_start':
                if c['local_execution']:
                    result=i.start_setup_services(state,['climax-authority.service','climax-host.service'],system)
                else:
                    result=i.start_setup_services(state,['climax-authority.service'],system)
                locator,record,release,manifest=i.installed_inputs(system)
                result.update(system.setup_readiness(release,manifest,locator,execution=c['local_execution']))
            elif phase=='local_access':
                if c['local_execution']:
                    request_id=stable(state,'local-access',lambda:'setup-access-'+uuid.uuid4().hex,system)
                    selected_inputs()  # Check the binding even when the plan is already saved.
                    access=stable(state,'local-access-plan',lambda:call('access-local-plan',
                        {'profile':'default','request_id':request_id}),system)
                    if access.get('state')=='already_authorized':result={'authorized':True,'request_id':request_id,'reused_consent':True}
                    else:
                        try:
                            approve(state,'local_access',access['review'],system,input_fn=input_fn,output_fn=output_fn,
                                interactive=interactive,approval=approvals.get('local_access'))
                        except SetupCancelled:
                            if not interactive:return status(system)
                            result={'authorized':False,'declined':True,'request_id':request_id}
                        else:result=call('access-local-apply',{'plan':access['plan'],
                            'approval':saved['approvals']['local_access']})
                    if not result.get('authorized') and not result.get('declined'):
                        saved['waiting']={'kind':'access_resume','request_id':request_id,'result':result};checkpoint(state,system)
                        return status(system)
                    if result.get('authorized'):
                        locator,_,release,manifest=selected_inputs()
                        system.setup_readiness(release,manifest,locator,execution=True)
                else:result={'authorized':False,'requested':False}
            else:raise ValueError('setup_phase')
            # A cohort change or service start always needs new admission.
            if phase in ('host_accept','policy_refresh','local_access'):
                selections.close()
                writer=None
            advance(state,phase,result,system)
        except SetupCancelled:
            return status(system)
        except Exception as error:
            # Publication reserves only its own checkpoints. A diagnostic write
            # here could mask the original failure or consume a recovery step.
            if getattr(state,'capacity_context',None) is not None:
                raise
            import host
            diagnostic=host.cohort_diagnostic(error)
            if i.startup_pending(diagnostic):
                saved['last_error']=None;saved['last_observation']=diagnostic
            else:
                saved.pop('last_observation',None)
                saved['last_error']={'step':phase,'code':diagnostic['code'],'diagnostic':diagnostic}
            checkpoint(state,system)
            raise
    return status(system)


def status(system=None):
    """Read progress and live readiness independently; a checkpoint is not health."""
    system=system or i.System()
    def readiness(state):
        with i.installed_observation_scope(system) as (locator,_,release,manifest):
            return system.setup_observation(release,manifest,locator,'readiness') if state is not None else observe_readiness(locator)
    return _status(system,readiness)


def _status(system,readiness):
    """Private readonly continuation; the caller owns its live verification scope."""
    path=system.path(i.CONFIG/'install-transaction.json')
    if type(system) is i.System and os.geteuid()!=0:
        projection=system.path(i.CONFIG/'setup-status.json')
        if not projection.exists():return {'installed':False,'phase':'not_started','management_available':False,'execution_ready':False}
        from release_closure import _ReadonlyCustody
        try:
            with _ReadonlyCustody(system.anchor) as custody:
                raw=custody.read(projection,uid=system.root_uid,mode=0o644,limit=1024*1024,owners={system.root_uid})
                result=json.loads(raw)
                need(isinstance(result,dict) and i.canonical(result)==raw
                     and result.pop('schema',None)=='climax.setup-status/1','setup_status_foreign')
                result.update(installed=True,management_available=False,execution_ready=False)
                if result['phase']!='installed':
                    try:result.update(readiness(None))
                    except (ValueError,OSError,subprocess.SubprocessError):result['readiness']='unavailable'
                return describe_status(result)
        except (ValueError,OSError):return _progress_unavailable()
    if path.with_name(path.name+'.pending').exists() or path.with_name(path.name+'.pending').is_symlink():
        return {'installed':path.exists(),'phase':'recovery_pending','recovery_pending':True,
                'management_available':False,'execution_ready':False,'readiness':'unavailable',
                'application_state':'recovery_required','next_command':'sudo climax repair',
                'guidance':'An installer checkpoint was interrupted. Repair verifies its saved original state before resuming; it does not resubmit workloads.'}
    if not path.exists():
        accounts=system.path(i.CONFIG/'account-transaction.json')
        if accounts.with_name(accounts.name+'.pending').exists() or accounts.with_name(accounts.name+'.pending').is_symlink():
            return {'installed':False,'phase':'accounts','recovery_pending':True,
                    'management_available':False,'execution_ready':False,'readiness':'unavailable'}
        if accounts.exists():
            with i.checkpoint_observation(accounts,system) as value:
                return {'installed':False,'phase':'accounts','resumable':isinstance(value.get('setup_intent'),dict),
                        'management_available':False,'execution_ready':False}
        staged=i.pending_account_publication(system) if not accounts.parent.exists() else None
        value=staged[1] if staged else None
        if value is not None:
            return {'installed':False,'phase':'accounts','resumable':isinstance(value.get('setup_intent'),dict),
                    'management_available':False,'execution_ready':False}
        return {'installed':False,'phase':'not_started','management_available':False,'execution_ready':False}
    try:
        with setup_state_observation(system) as state:
            return _setup_status_result(state,readiness)
    except (ValueError,OSError):
        # A torn or changing progress record is not permission to repair it and
        # cannot turn an earlier native observation into a healthy result.
        return _progress_unavailable()


def _progress_unavailable():
    return {'installed':True,'phase':'unavailable','management_available':False,
            'execution_ready':False,'readiness':'unavailable'}


def _setup_status_result(state,readiness):
    saved=state['setup']
    result={'installed':True,'phase':saved['phase'],'purpose':saved['intent']['choices']['purpose'],
        'lifecycle_phase':state['phase'],
        'release_sha256':setup_release(state),'waiting':saved.get('waiting'),
        'last_error':saved.get('last_error'),'management_available':False,'execution_ready':False,
        'core_installed':saved['phase']=='complete',
        'onboarding_status':saved.get('onboarding',{}).get('status','not_selected'),
        'local_enabled':state.get('module_selection',{}).get('local_execution'),
        'local_access_initially_authorized':saved['completed'].get('local_access',{}).get('authorized',False)}
    if 'last_observation' in saved:result['last_observation']=saved['last_observation']
    result.update(lifecycle_progress(state))
    cohort=state.get('cohort_switch',{})
    if cohort.get('operation')=='staged_install' and cohort['phase']!='complete':
        result['staged_maintenance']={'transaction':cohort['transaction'],'phase':cohort['phase'],
            'action':cohort['plan']['action']}
    if 'management' in saved['completed'] and state['phase']!='uninstalled_retained':
        try:result.update(readiness(state))
        except (ValueError,OSError,subprocess.SubprocessError):result['readiness']='unavailable'
    return describe_status(result)


def lifecycle_progress(state):
    """Public, bounded progress; publication and service health stay separate."""
    result={}
    if state.get('phase')=='uninstalled_retained':
        return {'installed':False,'data_retained':True,'next_command':'sudo climax reinstall'}
    saved=state.get('guided_update')
    if saved is not None:
        cohort=state.get('cohort_switch') or {}
        request=saved.get('plan',{}).get('request',{})
        matches=(cohort.get('request')==request and cohort.get('transaction')==request.get('transaction_id'))
        complete=matches and cohort.get('phase')=='complete'
        started=_update_start_completion(saved)
        result['update']={'publication':'committed' if complete else 'pending' if matches else 'not_confirmed',
                          'startup':'complete' if started is True else 'incomplete' if started is False else 'unknown'}
        if saved.get('last_error'):result['update']['last_error']=copy.deepcopy(saved['last_error'])
        if saved.get('prerequisite'):result['update']['prerequisite']=copy.deepcopy(saved['prerequisite'])
        if started is False:
            result['next_command']='sudo climax repair' if complete else 'sudo climax update --resume'
        if started is not True and saved.get('plan',{}).get('completion_preparation',{}).get('entry')=='verified_package':
            result['next_command']='Rerun the same verified downloaded package with --repair.'
    repair=state.get('lifecycle_repair')
    if repair is not None:
        result['repair']={'phase':repair['phase'],'original_publication':'committed',
                          'original_startup':'incomplete'}
        if repair['phase']!='complete':
            result['next_command']=('Rerun the same verified downloaded package with --repair.'
                if repair.get('plan',{}).get('completion_preparation',{}).get('entry')=='verified_package'
                else 'sudo climax repair')
    preparation=state.get('completion_lifecycle')
    if preparation is not None:result['prerequisites']={'completion_storage':preparation['phase']}
    return result


def describe_status(result):
    """Classify installation honestly without converting optional setup to failure."""
    if 'staged_maintenance' in result:
        result.update(application_state='recovery_required',next_command='sudo climax repair')
    elif result.get('lifecycle_phase')=='uninstalled_retained':
        result.update(installed=False,data_retained=True,management_available=False,execution_ready=False,
                      application_state='uninstalled_data_retained',next_command='sudo climax reinstall')
    elif result.get('phase')=='installed':
        result.update(application_state='installed_unconfigured',core_installed=True,local_management_available=True,
                      management_available=False,execution_ready=False,next_command='sudo climax configure execution')
    elif result.get('phase')!='complete':result['application_state']='installation_pending'
    elif result.get('repair',{}).get('phase') not in (None,'complete') or result.get('update',{}).get('startup')=='incomplete':
        result['application_state']='recovery_required'
    elif result.get('local_enabled') is False and result.get('onboarding_status') in ('skipped','not_selected'):
        action='sudo climax configure local enable' if result.get('local_access_initially_authorized') else 'sudo climax configure'
        result.update(application_state='installed_unconfigured',next_command=action)
    else:result['application_state']='ready' if result.get('execution_ready') else 'installed_not_ready'
    return result


def resume(system=None,**kwargs):
    system=system or i.System();path=system.path(i.CONFIG/'install-transaction.json')
    if path.with_name(path.name+'.pending').exists():i.recover_checkpoint(path,system)
    if not path.exists():
        previous=i.account_publication_state(system)
        need(previous is not None,'setup_intent_not_published: rerun setup to review installation')
        resources(previous['setup_intent'],previous['setup_approval'],system)
    else:
        value=i.recover_checkpoint(path,system)
        if 'setup' not in value or value['phase']=='preparing':
            previous=i.recover_checkpoint(system.path(i.CONFIG/'account-transaction.json'),system)
            resources(previous['setup_intent'],previous['setup_approval'],system)
    return run_setup(system,**kwargs)


def execution_plan(system,state,*,startup_wait_seconds=None,initial_ready_wait_seconds=None,
                   portable_document=None,now_ms=None):
    """Plan a deferred installation with the same checks for preview and application."""
    original=state['setup']['intent']
    need(state['phase']=='awaiting_native_enrollment','staged_retained_reinstall_required')
    locator,binding,_,_=i.installed_inputs(system)
    require_staged_install(state,system)
    need(binding['release']==locator['release_sha256']==setup_release(state)
        and locator['accounts']['operator']==original['operator'],'setup_intent_changed')
    choices=dict(original['choices'],local_execution=True)
    planned=make_plan(Path(locator['release']),choices,system,seed=original['identity_seed'],portable_document=portable_document,now_ms=now_ms,
        startup_wait_seconds=startup_wait_seconds,initial_ready_wait_seconds=initial_ready_wait_seconds)
    intent=planned['plan']
    need(intent['release_sha256']==binding['release'] and intent['operator']==original['operator']
        and intent['hostname']==original['hostname']
        and intent['choices']['purpose']==original['choices']['purpose'],'setup_intent_changed')
    choices=intent['choices']
    presentation=review('Configure this installation',adoption_summary(intent)+[
        'Use the verified installed release '+binding['release']+' for '+intent['operator']['name']+'.',
        'Create a '+str(choices['material_capacity_bytes'])+' byte sealed executable volume.'
        ]+startup_observation_review(intent)+initial_ready_observation_review(intent),
        ['Prepare executable materials and begin native host enrollment.',
         'Host enrollment, execution permissions and local access each require their own review.'],intent)
    return dict(planned, review=presentation)


def enable_execution(system,*,interactive,output_fn,approvals,startup_wait_seconds=None,
                     initial_ready_wait_seconds=None,portable_document=None,reviewed_plan=None):
    state=load_state(system);saved=state['setup']
    if saved['phase']=='installed':
        planned=execution_plan(system,state,startup_wait_seconds=startup_wait_seconds,
            initial_ready_wait_seconds=initial_ready_wait_seconds,portable_document=portable_document,
            now_ms=reviewed_plan['plan']['created_ms'] if reviewed_plan is not None else None)
        need(reviewed_plan is None or reviewed_plan==planned,'setup_plan_changed')
        intent=planned['plan']
        choices=intent['choices']
        approval=confirm_review(planned['review'],interactive=interactive,output_fn=output_fn,
            approval=approvals.get('installation') or
                (reviewed_consent(planned['review'],output_fn) if getattr(system,'_setup_yes',False) else None))
        saved.update(install_only_intent_sha256=saved['intent_sha256'],install_only_approval=saved['approvals']['installation'],bootstrap_release_sha256=intent['release_sha256'],intent=intent,intent_sha256=planned['plan_sha256'],
                     phase='resources',approvals={'installation':approval})
        state['module_selection']={'local_execution':choices['local_execution']}
        checkpoint(state,system)
    else:
        need(reviewed_plan is None,'setup_resume_original')
        if portable_document is not None:
            import portable
            need(saved['intent'].get('adoption')==portable.origin(portable_document),'setup_import_changed')
        # Direct imports can be interrupted after publishing the original setup.
        # The checked adoption above identifies it without a second installation.
        need((saved.get('install_only_intent_sha256') or portable_document is not None)
            and startup_wait_seconds is None and initial_ready_wait_seconds is None,'setup_enable_original_required')
    return run_setup(system,interactive=interactive,output_fn=output_fn,approvals=approvals)


def replan_setup_access(system):
    """An explicit new permission review after native proof of no old commit."""
    state=load_state(system);saved=state['setup']
    need(saved['phase']=='local_access' and 'local-access-plan' in saved['requests'],'setup_access_replan_unavailable')
    original=saved['requests']['local-access-plan']
    need(original.get('plan') is not None,'setup_access_replan_unavailable')
    proof=access_replan_proof(system,state,original['plan'])
    identity='setup-access-'+uuid.uuid4().hex
    planned=owner_call(system,state,'access-local-plan',{'profile':'default','request_id':identity})
    saved['previous_access_review']={'plan':original['plan'],'proof':proof}
    saved['requests']['local-access']=identity;saved['requests']['local-access-plan']=planned
    saved['approvals'].pop('local_access',None);saved['waiting']=None;saved['last_error']=None
    checkpoint(state,system)
    return run_setup(system,interactive=False,output_fn=lambda text:None)


def access_replan_proof(system,state,plan):
    proof=owner_call(system,state,'access-local-replan-proof',{'plan':plan})
    expected=plan['requests'][0]['expected_revision']
    need(proof.get('schema')=='climax.local-access-replan-proof/1' and proof.get('state')=='superseded_before_commit'
        and proof.get('safe_to_replan') is True and proof.get('receipts_absent') is True
        and type(proof.get('committed_steps')) is int and proof['committed_steps']==0
        and proof.get('plan_sha256')==i.digest(i.canonical(plan)) and proof.get('request_id')==plan['request_id']
        and proof.get('expected_revision')==expected and type(proof.get('observed_revision')) is int
        and proof['observed_revision']>expected and proof.get('actor')==plan['actor'] and proof.get('authority')==plan['authority'],
        'access_replan_not_safe')
    return proof


def owner_step(step,body):
    """Fixed installed-owner producers. No caller-selected command/path/identity."""
    from arch_gpt import native_bootstrap as b
    from arch_gpt.configuration import ControlClient, publish_desired_view
    import host
    need(step in OWNER_STEPS and isinstance(body,dict),'setup_native_step')
    receipt,_=b.installed(i.CONFIG/'install-plan.json',i.CONFIG/'accounts.json');plan=b.bootstrap_installation(receipt)
    if step in ('readiness','connections-readiness'):
        b.fields(body,())
        # The exec/UID boundary always obtains fresh current selection custody.
        # The original install receipt remains provenance, not current release.
        with i.installed_observation_scope(i.System()) as (locator,_,_,_):
            need(locator['accounts']['operator']==plan['accounts']['operator'] and locator['layout']==plan['layout'],
                 'installation_binding')
            if step=='readiness':return observe_readiness(locator)
            from guided_connections import observe_connections
            return observe_connections(locator)
    if step.startswith('connections-'):
        from guided_connections import owner_step as connection_step
        return connection_step(step,body,plan)
    if step.startswith('access-'):
        from guided_access import owner_step as access_step
        return access_step(step,body,plan)
    native=b.Native(plan);root=Path(plan['layout']['host_root']);release=Path(plan['release'])
    client=ControlClient(OWNER/'operator.sock')
    def exact(keys):b.fields(body,keys)
    def args(action):
        import types
        return types.SimpleNamespace(root=root,hostname=plan['hostname'],manifest_sha=plan['release_sha256'],action=action,package=None)
    if step.startswith('material-'):
        from arch_gpt._climax_verity import provision
        if step=='material-catalog':
            exact(('choices','identity_seed'));c=validate_choices(body['choices']);paths=fixed_paths(body['identity_seed'])
            return {'catalog':provision.catalog(c['executables'],paths['store_id'],paths['generation'],plan['release_sha256'])}
        exact(('catalog','identity_seed') if step=='material-prepare' else ('identity_seed',));paths=fixed_paths(body['identity_seed'])
        if step=='material-prepare':
            catalog=body['catalog'];need(catalog['plan']['manifest']['store_id']==paths['store_id']
                and catalog['plan']['manifest']['generation_id']==paths['generation']
                and catalog['plan']['manifest']['candidate_sha256']==plan['release_sha256'],'setup_material_changed')
            provision.resume_owned_initialize(MATERIAL_CHECKPOINT,MATERIAL_ROOT,MATERIAL_CONTROL,paths['store_id'],separated=True,stable_identity=True)
            return provision.resume_owned_prepare(MATERIAL_CHECKPOINT,catalog['plan'],catalog['catalog_sha256'])
        report=provision.recover(MATERIAL_CHECKPOINT)
        pending=report['expected_action']
        need(pending is None or pending=={'action':'activate','generation_id':paths['generation']},'setup_material_activation_changed')
        if pending is not None or report['checkpoint_publication'] is not None:
            provision.recover(MATERIAL_CHECKPOINT,accept=True)
        observed=provision.inspect(MATERIAL_CHECKPOINT)
        need(observed['store_id']==paths['store_id'] and observed['active'] in [None,paths['generation']],'setup_material_changed')
        if observed['active']==paths['generation']:
            return {'activated':True,'authority':observed['authority'],'recovered':True}
        return provision.activate(MATERIAL_CHECKPOINT,paths['generation'])
    if step=='bootstrap-plan':
        exact(('choices','identity_seed','created_ms','certificate_expires_ms',*(['runtime_host'] if 'runtime_host' in body else [])));paths=fixed_paths(body['identity_seed'])
        chosen=b.guided_choices(plan,native.manifest,body['choices'],identity_seed=body['identity_seed'],material_checkpoint=MATERIAL_CHECKPOINT,
            created_ms=body['created_ms'],certificate_expires_ms=body['certificate_expires_ms'])
        b.publish(Path(paths['choices']),chosen)
        return b.plan(i.CONFIG/'install-plan.json',i.CONFIG/'accounts.json',Path(paths['choices']),Path(paths['plan']),runtime_host=body.get('runtime_host'))
    if step=='owner-initialize':
        exact(('plan_sha256',));return b.initialize_owner(PRIVATE/'bootstrap-plan.json',body['plan_sha256'])
    if step=='host-review':
        exact(('plan_sha256','attempt','expires_ms'));path=PRIVATE/('host-review-'+body['attempt']+'.json')
        if path.exists():
            actual=b.read(path);need(actual['plan_sha256']==body['plan_sha256'] and actual['review_attempt']==body['attempt']
                and actual['challenge_expires_ms']==body['expires_ms'],'setup_review_changed')
            return {'review':actual,'review_sha256':b.commitment(actual)}
        result=b.prepare_host(PRIVATE/'bootstrap-plan.json',body['plan_sha256'],path,body['attempt'],body['expires_ms'])
        return {'review':b.read(path),'review_sha256':result['review_sha256']}
    if step=='host-accept':
        exact(('plan_sha256','review_sha256','attempt','expires_ms','host_ref'))
        return b.accept_host(PRIVATE/'bootstrap-plan.json',body['plan_sha256'],PRIVATE/('host-review-'+body['attempt']+'.json'),
            body['review_sha256'],body['host_ref'],PRIVATE/'bootstrap-result.json',body['expires_ms'])
    if step in ('host-review-status','repair-host-review-status'):
        repair=step=='repair-host-review-status'
        exact(('plan_sha256','attempt','review_sha256',*(['reader_sha256'] if repair else [])))
        need(isinstance(body['attempt'],str) and len(body['attempt'])==32 and all(c in '0123456789abcdef' for c in body['attempt']),'setup_review_changed')
        review_path=PRIVATE/('host-review-'+body['attempt']+'.json')
        args=(PRIVATE/'bootstrap-plan.json',body['plan_sha256'],review_path,body['review_sha256'])
        if not repair:return b.expired_host_review(*args)
        # Verify the observer again after the uid transition. Only this single
        # read uses the successor. Every owner mutation still uses the selected
        # release, its original custody and its original native request.
        package=Path(__file__).resolve().parent
        with i.installed_code_verification(package,body['reader_sha256']) as reader:
            need(reader['platform']==native.manifest['platform'],'setup_repair_platform')
            def registration_status(original,query):
                need(query['command']=='host_registration_status','setup_native_step')
                return b.native_reply([str(package/'bin/climax-authority'),'prepared-control',str(native.root),
                    str(native.custody)],{'plan':original,'command':query})
            return b.expired_host_review(*args,registration_status=registration_status)
    if step=='native-genesis':
        exact(());return host.activation_api().initialize_native(args('initialize-native'))
    if step=='native-cutover':
        exact(());candidate=root/'config/native-candidate.json';input_=b.read(candidate)
        custody=b.read(OWNER/'host-custody.json');bootstrap=b.read(PRIVATE/'bootstrap-plan.json');b.validate_host_custody(bootstrap,custody)
        path=root/'state/native-cutover.json';api=host.upgrade_api()
        if not path.exists() and (root/'config/native.json').exists():
            need(b.read(root/'config/native.json')==input_['online'],'native_configuration_changed')
            with api.native_admin(root,release) as (current,_):
                policy=current['native_policy'];need(policy is not None and policy['trust']==input_['trust']
                    and policy['maximum']==input_['profiles'] and policy['selected'] is not None and not policy['quarantine'],'native_cutover_incomplete')
            return {'selected':True,'recovered':True,'readiness':'management_only'}
        arguments=args('recover-cutover' if path.exists() else 'cutover-native');arguments.candidate=candidate
        arguments.expected_policy_digest=host.sha(root/'config/enrollment.json')
        return api.native_transition(arguments,custody['broker_recovery'])
    if step=='profile-source':
        exact(('shell_name','timeout_ms','validity'));material=__import__('arch_gpt._climax_verity.provision',fromlist=['inspect']).inspect(MATERIAL_CHECKPOINT)
        authority=material['authority'];objects=authority['generation']['objects']
        need(body['shell_name'] in objects and objects[body['shell_name']]['role']=='interpreter','setup_shell')
        shell=Path(authority['root'])/'generations'/authority['generation']['generation_id']/body['shell_name']
        source=i.installed_profile_source(host,root,release,profile_index=0,shell=shell,timeout_ms=body['timeout_ms'],validity=body['validity'])
        return {'source':source}
    if step=='configuration-plan':
        exact(('request_id',));source=b.read(PROFILE_SOURCE,root=True);owner=b.read(OWNER/'bootstrap-owner.json')
        current=client.inspect();principal=owner['owner']['object_ids'][0]
        return {'request':b.initial_configuration_request(client,source,principal,'default',current['revision'],body['request_id'])}
    if step=='configuration-commit':
        exact(('request',));request=body['request'];b.publish(PRIVATE/'configuration-request.json',request)
        result=b.commit_initial_configuration(client,request)
        publish_desired_view(client,Path(plan['layout']['desired_view']),result['desired_revision']);return result
    if step=='policy-refresh':
        exact(());api=host.upgrade_api()
        with host.launcher_lease(root),host.management_authority(root) as authority_check:
            authority_check()
            with api.native_admin(root,release) as (_,call):
                current=call({'action':'refresh','online':host.load(root/'config/native.json')})
                policy=current['native_policy'];need(policy is not None and policy['selected'] is not None and not policy['quarantine'],'native_refresh_unavailable')
        return {'refreshed':True,'broker_floor':current['floor'],'selected':policy['selected']}
    raise ValueError('setup_native_step')


def observe_readiness(plan):
    from arch_gpt.configuration import ControlClient
    import host
    client=ControlClient(Path(plan['layout']['authority_parent'])/'operator.sock')
    root=Path(plan['layout']['host_root'])
    observed=client.request({'command':'status'});configuration=client.inspect()
    record=host.load(root/'installation.json');deployment=host.activation_api().selection(root)
    management=deployment is not None and deployment['mode']=='active' and observed.get('installation',{}).get('initialized') is True
    peers=[];execution=False
    if (root/'run/cohort.json').exists():
        cohort=host.load(root/'run/cohort.json');peers=cohort.get('peers',[])
        execution=bool(peers) and all(host.alive(peer) for peer in peers) and deployment.get('deployment',{}).get('stage')=='execution'
    # Management native revision alone cannot establish host-applied policy.
    # Host readiness must carry its acknowledged current publication proof.
    ready=root/'run/readiness.json'
    proof=host.load(ready) if ready.exists() else None
    launcher=cohort.get('safe_update',{}).get('launcher') if peers else None
    observed_at=proof.get('observed_at_ms') if isinstance(proof,dict) else None
    fresh=type(observed_at) is int and 0<=int(time.time()*1000)-observed_at<=5000
    # A negative reason is a current observation only with the same provenance
    # required of a positive proof. Neither this projection nor its reason is
    # execution authority, and saved installer errors are a separate history.
    current=isinstance(proof,dict) and proof.get('schema')=='climax.host-readiness-observation/1'\
        and fresh and isinstance(launcher,dict) and proof.get('launcher')==launcher and host.alive(launcher)\
        and launcher.get('uid')==plan['accounts']['host']['uid'] and launcher.get('gid')==plan['native_group']['gid']\
        and proof.get('release_sha256')==record['release']\
        and proof.get('activation_digest')==record['activation_digest'] and proof.get('control_revision')==observed.get('revision')
    execution=execution and current and proof.get('execution_ready') is True
    reason=proof.get('reason') if current and proof.get('execution_ready') is False else None
    reason=reason if isinstance(reason,str) and reason in host.READINESS_REASONS and reason!='observed' else 'not_execution_ready'
    continuity=host.continuity_observation(proof['continuity']) if current and 'continuity' in proof else None
    return {**({'continuity':continuity} if continuity is not None else {}),'release_sha256':record['release'],'management_available':management,'execution_ready':bool(execution),'readiness':'observed' if execution else reason,
            'control_revision':observed.get('revision'),'desired_revision':configuration.get('configuration',{}).get('desired_revision') if configuration.get('configuration') else None}


def material_gate(action,system=None):
    system=system or i.System();need(os.getuid()==os.geteuid()==0,'privileged_install_required')
    need(action in ['material-source','material-verify'],'setup_material_action')
    path=system.path(i.CONFIG/'install-transaction.json')
    need(not path.with_name(path.name+'.pending').exists() and not path.with_name(path.name+'.pending').is_symlink(),'installer_resume_required')
    with i.checkpoint_observation(path,system) as state:
        i._plan(state['plan'],state['plan_sha256'])
        import material_volume as volume
        return volume.verify_boot_source(state) if action=='material-source' else volume.verify(state,readonly=True)


STAGED_UPDATE = 'climax.guided-update/8'


def _staged(plan):
    return plan.get('schema')==STAGED_UPDATE or plan.get('schema')==PRESERVING_UPDATE and 'action' in plan


def require_staged_install(state, system, *, pending=False):
    plan = state['plan']
    saved = state['setup']
    need(plan.get('defer_execution') is True and saved['phase'] == 'installed'
         and saved['intent']['schema'] == INSTALL_ONLY and not saved['completed'] and not saved['requests']
         and state['phase'] in ('awaiting_native_enrollment', 'uninstalled_retained')
         and state['pending'] is None and state['services_activated'] is False
         and not state.get('services_start_requested') and 'material_volume' not in state
         and 'service_publication' not in state and not list(i.resource_rows(state, 'unit')),
         'staged_installation_required')
    prior = state.get('cohort_switch')
    need(pending or 'storage_completion' not in state or state['storage_completion'].get('released') is True,
         'cohort_resume_required')
    need(prior is None or prior.get('operation') == 'staged_install' and
         (pending or prior['phase'] == 'complete'), 'cohort_resume_required')
    need(plan['hostname'] == socket.gethostname() and system.find_group('climax-api') == plan['native_group']
         and all(i.account(role['name']) == role for role in plan['accounts'].values()), 'installation_account_changed')
    receipt=json.loads(i.file_bytes(system.path(i.CONFIG/'install-plan.json'),system,mode=0o644))
    need(receipt==dict(schema='climax.installed-plan/1',plan=plan,plan_sha256=state['plan_sha256']),
         'installation_plan_identity')
    accounts=json.loads(i.file_bytes(system.path(i.CONFIG/'accounts.json'),system,mode=0o644))
    need(accounts['schema']=='climax.installer-accounts/1' and accounts['release_sha256']==plan['release_sha256']
         and accounts['operator']==plan['accounts']['operator'] and accounts['native_group']==plan['native_group']
         and all(accounts['accounts'][key]==plan['accounts'][key] for key in ('host','workload')),
         'installation_accounts_changed')
    root = Path(plan['layout']['host_root'])
    role=plan['accounts']['host']
    row=i.resource_get(state,'directory',str(root))
    need(row is not None,'installation_resource_missing')
    with system.directory(system.path(root)) as fd:
        info=os.fstat(fd)
        system.assert_owner(info,role['uid'],role['gid'])
        need((info.st_dev,info.st_ino,stat.S_IMODE(info.st_mode))==(row['device'],row['inode'],0o700),
             'installation_resource_changed')
    i.require_no_admin_rebind(system, root)
    for name in (root/'lifecycle',root/'state',root/'config',Path(plan['layout']['authority_parent']),MATERIAL_ROOT.parent):
        target = system.path(name)
        need(not target.exists() and not target.is_symlink(), 'staged_enrollment_started')


def staged_candidate(system, path, expected, locator, platform, *, version=PRESERVING_UPDATE):
    from installer_state_adapter import require_storage_contract
    from platform_contract import read_qualification
    package = system.path(path)
    manifest = json.loads((package/'manifest.json').read_bytes())
    evidence = read_qualification(package, expected) if 'target_build' in manifest else None
    kwargs = {'qualification_sha256': evidence['sha256']} if evidence else {}
    verified = i.validate_package(package, expected, purpose=locator.get('purpose','production'),probe_runtime=False, **kwargs)
    need(verified == manifest and manifest['platform'] == platform, 'installation_platform_changed')
    i.require_guided_update_reader(verified, version)
    require_storage_contract(verified)
    system.privileged(verified, purpose=locator.get('purpose','production'),
        **i.evidence_arguments(package, expected, kwargs.get('qualification_sha256')))
    return verified, evidence


def staged_review(plan):
    return review('Review CLImax '+plan['action'], [
        'Installed release '+plan['previous_release']+'.',
        'Selected package '+plan['package']+' ('+plan['request']['current']+').',
        'Keep the original installation, accounts and recovery receipts.'],
        ['Retain the installation for later restoration.' if plan['action']=='uninstall' else
         'Publish local management files and leave execution unconfigured.'], plan)


def staged_plan(state, system, action, artifact=None, *, token=None, package_entry=False):
    from installer_state_adapter import SelectedState
    require_staged_install(state, system)
    need(isinstance(state, SelectedState), 'installer_storage_reader_required')
    retained = state['phase'] == 'uninstalled_retained'
    need(action in ('update','uninstall','reinstall','repair') and (not retained or action=='reinstall'),
         'staged_retained_reinstall_required')
    locator, record, _, manifest = i.installed_inputs(system)
    previous = setup_release(state)
    need(record['schema']=='climax.installation-staged/1' and record['release']==previous==locator['release_sha256']
         and locator['release']==str(i.RELEASES/previous) and record['bootstrap_sha256'] is None
         and all(locator[key]==state['plan'][key] for key in ('accounts','layout','native_group','hostname')),
         'staged_installation_changed')
    package = i.absolute(artifact) if artifact is not None else i.RELEASES/previous
    current = i.digest((system.path(package)/'manifest.json').read_bytes())
    candidate,evidence=staged_candidate(system, package, current, locator, manifest['platform'])
    if package_entry:
        require_repair_code(system,package,candidate)
        i.require_journal_reader(state,manifest)
    else:i.require_guided_update_reader(manifest,PRESERVING_UPDATE)
    if action in ('repair','uninstall'):need(current==previous,'install_only_release_changed')
    request = {'current':current, 'transaction_id':token or 'update-'+uuid.uuid4().hex}
    prior = state.get('cohort_switch', {})
    plan = dict(schema=PRESERVING_UPDATE, action=action, package=str(package), previous_release=previous,
        predecessor=prior.get('transaction'), installation=state['plan_sha256'], request=request,
        lifecycle_phase=state['phase'], platform=manifest['platform'],qualification_sha256=evidence['sha256'] if evidence else None)
    if package_entry:plan['entry']='verified_package'
    plan['lifecycle']=i.classify_lifecycle(plan,operation='staged',predecessor=manifest,candidate=candidate,
                                           requirements=None,roles=['management'],original=None)
    return {'plan':plan, 'review':staged_review(plan)}


def staged_files(system, state, locator, record, plan, evidence):
    target = plan['request']['current']
    selected = dict(locator, release_sha256=target, release=str(i.RELEASES/target))
    binding = dict(record, release=target, durable_release=target)
    for data in (selected,binding):
        data.pop('qualification_sha256',None)
        if evidence:data['qualification_sha256']=evidence['sha256']
    role=locator['accounts']['host']
    files=[]
    def projection(path, old, new, mode, uid=0, gid=0, *, optional=False, registered=True):
        path=str(path)
        row=i.resource_at_path(state,path)
        if registered:
            need(row is not None and (row['kind'],row['sha256'],row['mode'],row['uid'],row['gid'])==
                 ('file',i.digest(old),mode,uid,gid),'installation_file_changed')
        actual=system.path(path)
        if actual.exists() or actual.is_symlink():
            i.sync_verified_file(actual,old,mode,system,uid,gid)
        else:
            need(optional,'installation_resource_missing')
            old=None
        files.append(dict(kind='file',path=path,uid=uid,gid=gid,mode=mode,
            before_sha256=i.digest(old) if old is not None else None,
            before_hex=old.hex() if old is not None else None,after_hex=new.hex(),after_sha256=i.digest(new)))
    projection(i.PUBLIC_COMMAND,i.command_launcher(locator),i.command_launcher(selected),0o755,optional=True)
    projection(Path(locator['layout']['host_root'])/'installation.json',i.canonical(record),i.canonical(binding),
        0o600,role['uid'],role['gid'])
    projection(i.CONFIG/'installation.json',i.canonical(locator),i.canonical(selected),0o644)
    future=dict(state,staged_release=target,phase=('uninstalled_retained' if plan['action']=='uninstall'
        else 'awaiting_native_enrollment'))
    projection(i.CONFIG/'setup-status.json',setup_status_projection(state),setup_status_projection(future),
        0o644,optional=True,registered=i.resource_at_path(state,str(i.CONFIG/'setup-status.json')) is not None)
    return files


def apply_staged(plan, approval, system, action):
    import re
    from installer_state_adapter import (SelectedState, admit_completion, admit_staging, consume_projection,
        finish_completion, finish_staging)
    from installer_storage_migration import MAGIC, STAGED_SCHEMA, parse_selector
    need(_staged(plan) and plan.get('action')==action and
         (action=='repair' or approval==i.digest(i.canonical(plan))),
         'setup_approval_changed')
    token=plan['request']['transaction_id']
    need(type(token) is str and re.fullmatch('update-[0-9a-f]{32}',token),'guided_update_plan')
    state=load_state(system)
    require_staged_install(state,system,pending=True)
    need(isinstance(state,SelectedState),'installer_storage_reader_required')
    journal=system.path(i.CONFIG/'install-transaction.json')
    prior=state.get('cohort_switch')
    resuming=prior is not None and prior['transaction']==token
    if plan['schema']==PRESERVING_UPDATE:_check_decision(plan,'staged')
    else:need(resuming,'guided_update_resume_original')
    current=plan['request']['current']
    package=i.absolute(plan['package'])
    dest=i.RELEASES/current
    if resuming:
        need(prior['plan']==plan and prior['approval']==approval,'guided_update_resume_original')
        saved=prior
    else:
        if action=='repair':
            prior_approval=(prior['approval'] if prior else state['setup']['approvals']['installation'])
            need(approval==prior_approval,'setup_approval_changed')
        planned=staged_plan(state,system,action,package,token=token,package_entry=plan.get('entry')=='verified_package')
        need(planned['plan']==plan,'staged_installation_changed')
        locator,record,_,manifest=i.installed_inputs(system)
        verified,evidence=staged_candidate(system,package,current,locator,manifest['platform'])
        rows=staged_files(system,state,locator,record,plan,evidence)
        target=system.path(dest)
        staging=target.with_name('.cohort-'+token)
        need(not staging.exists() and not staging.is_symlink(),'release_staging_exists')
        if target.exists() or target.is_symlink():
            owned=i.resource_get(state,'release',str(dest))
            need(owned is not None and owned['sha256']==current,'release_already_present')
        # Older writers parse the selector before opening SQLite for mutation.
        selector=parse_selector(state.selector_raw)
        if selector['schema']!=STAGED_SCHEMA:
            old=state.selector_raw
            i.close_root_storage(system)
            i.replace_managed_file(journal,old,MAGIC+i.canonical(dict(selector,schema=STAGED_SCHEMA)),system,
                token='staged-selector',check=system.installer_lease_check,mode=0o600)
            state=load_state(system)
        if 'storage_completion' in state:
            finish_completion(system,state,state['cohort_switch'])
            need(state['storage_completion']['released'],'capacity_terminal_changed')
            state.pop('storage_completion')
        saved=dict(operation='staged_install',phase='staging',transaction=token,request=plan['request'],
            plan=plan,approval=approval,locator=locator,qualification_sha256=plan['qualification_sha256'],files=rows,completed=[],
            cohort_sha256=i.digest(i.canonical([(r['path'],r['before_sha256'],r['after_sha256']) for r in rows])))
        state['cohort_switch']=saved
        i.checkpoint(journal,state,system)
    release=system.path(dest)
    source=dest if release.exists() else package
    # Sidecar publication can lag the immutable directory rename.
    if saved['phase']=='staging' and saved.get('qualification_sha256') and not (release.parent/(current+'.qualification.json')).exists():
        source=package
    verified,evidence=staged_candidate(system,source,current,saved['locator'],plan['platform'],version=plan['schema'])
    if 'entry' in plan:
        need(plan['schema']==PRESERVING_UPDATE and plan['entry']=='verified_package','lifecycle_package_entry')
        require_repair_code(system,source,verified)
    need((evidence['sha256'] if evidence else None)==plan['qualification_sha256'],'qualification_changed')
    if saved['phase']=='staging':
        qualification=i.canonical(evidence['record']) if evidence else None
        device=admit_staging(system,state,saved,system.path(source),release,verified,qualification)
        i.stage_release(system.path(source),release,current,verified,system,
            staging=release.with_name('.cohort-'+token),resume=True,capacity_device=device)
        if evidence:
            i.atomic_new_file(release.parent/(current+'.qualification.json'),qualification,0o444,system,token=token)
        finish_staging(system,state)
        if i.resource_get(state,'release',str(dest)) is None:
            state['resources'].append(dict(kind='release',path=str(dest),sha256=current))
        saved['phase']='prepared'
        i.checkpoint(journal,state,system)
    if saved['phase']!='complete':
        need(saved['phase'] in ('prepared','publishing'),'cohort_resume_required')
        reserved=state.get('storage_completion') is not None
        admit_completion(system,state,saved,None)
        if not reserved:i.checkpoint(journal,state,system)
        if saved['phase']=='prepared':
            saved['phase']='publishing'
            i.checkpoint(journal,state,system)
        for row in saved['files']:
            path=system.path(row['path'])
            after=i.payload_bytes(row['after_hex'])
            if row['path'] not in saved['completed']:
                consume_projection(system,state,row['path'])
                if row['before_hex'] is None:
                    i.atomic_new_file(path,after,row['mode'],system,row['uid'],row['gid'],token=token)
                else:
                    i.replace_managed_file(path,i.payload_bytes(row['before_hex']),after,system,
                        token=token,check=system.installer_lease_check,mode=row['mode'],uid=row['uid'],gid=row['gid'])
                saved['completed'].append(row['path'])
                i.checkpoint(journal,state,system)
            i.sync_verified_file(path,after,row['mode'],system,row['uid'],row['gid'])
        for row in saved['files']:
            i.resource_path_index(state)[row['path']]={key:row[key] for key in ('kind','path','uid','gid','mode')} | {
                'sha256':row['after_sha256']}
        state['staged_release']=current
        state['phase']='uninstalled_retained' if action=='uninstall' else 'awaiting_native_enrollment'
        saved['phase']='complete'
        i.checkpoint(journal,state,system)
    finish_completion(system,state,saved)
    need(state.get('staged_release')==current,'staged_installation_changed')
    for row in saved['files']:
        i.sync_verified_file(system.path(row['path']),i.payload_bytes(row['after_hex']),row['mode'],system,row['uid'],row['gid'])
    result=_setup_status_result(state,lambda _: {})
    result.update(transaction=token,data_retained=True)
    if action=='uninstall':result['uninstalled']=True
    return result


def update_plan(artifact,system,*,retained=None,retention="preserve",startup_wait_seconds=None,publisher_wait_seconds=None,postcommit_wait_seconds=None,initial_ready_wait_seconds=None,repair=None,package_entry=False):
    """Read current protected selection and generate an exact reviewed successor."""
    with setup_state_observation(system) as state:
        change=state.get('guided_configuration',{})
        need(change.get('choices',{}).get('action')!='timeout' or change.get('phase')=='complete',
             'connection_original_resume_required')
        if state['setup']['phase']=='installed':
            need(retention=='preserve' and retained is None and repair is None and
             all(v is None for v in (startup_wait_seconds,publisher_wait_seconds,postcommit_wait_seconds,initial_ready_wait_seconds)),
             'staged_execution_options')
            return staged_plan(state,system,'update',artifact,package_entry=package_entry)
    publisher=None
    if publisher_wait_seconds is not None:
        publisher=i.startup_observation_policy(publisher_wait_seconds)
        need(publisher['wait_ms']>0,'publisher_observation_policy')
    postcommit=None
    if postcommit_wait_seconds is not None:
        need(publisher_wait_seconds is not None,'postcommit_publisher_required')
        postcommit=i.startup_observation_policy(postcommit_wait_seconds)
        need(postcommit['wait_ms']>0,'postcommit_observation_policy')
    initial_ready=(i.validate_initial_ready_observation(i.startup_observation_policy(initial_ready_wait_seconds))
        if initial_ready_wait_seconds is not None else None)
    policy=resolve_startup_observation(system,startup_wait_seconds)
    required_format=PRESERVING_UPDATE
    with initial_ready_scope(system,{'initial_ready_observation':initial_ready} if initial_ready is not None else {}):
        planned=_lifecycle_update_plan(artifact,system,retained=retained,retention=retention,
            required_format=required_format,repair=repair,package_entry=package_entry)
    plan=planned['plan']
    plan.update(schema=required_format,startup_observation=policy,
        completion_preparation={'schema':'climax.lifecycle-preparation/1','repair':repair})
    if publisher is not None:plan['publisher_observation']=publisher
    if postcommit is not None:plan['postcommit_observation']=postcommit
    if initial_ready is not None:plan['initial_ready_observation']=initial_ready
    if package_entry:planned['plan']['completion_preparation']['entry']='verified_package'
    planned['review']=update_review(planned['plan'])
    return planned


def _lifecycle_update_plan(artifact,system,*,retained=None,retention="preserve",required_format=None,repair=None,package_entry=False,reactivate=False,operation=None):
    """Other lifecycle owners retain their distinct reviewed plan contracts."""
    with setup_state_observation(system) as state,i.installed_inputs_scope(system) as inputs:
        return _update_plan(artifact,system,inputs,state=state,retained=retained,retention=retention,required_format=required_format,repair=repair,package_entry=package_entry,reactivate=reactivate,operation=operation)


def _qualification_update_input(package,expected,manifest,system):
    """Snapshot only a no-sidecar qualification candidate before runtime probes.

    Import is not installation or qualification. Failed/unselected copies remain
    inert; the original input is never repaired, removed, or used again by apply.
    """
    from platform_contract import require_artifact,require_target_provenance,read_qualification
    need(callable(getattr(system,'installer_lease_check',None)),'installer_serialization_required')
    system.installer_lease_check()
    source=system.path(package)
    need(i.verify_release(source,expected)==manifest,'release_copy_manifest')
    require_artifact(manifest,expected,purpose='qualification',host=False)
    require_target_provenance(source,manifest)
    need(read_qualification(source,expected) is None,'qualification_changed')
    try:
        i.verify_installed_code(source,expected)
        return package
    except ValueError as error:
        if str(error) not in ['root_code_custody','system_code_directory_mode']:raise
    # Isolate adjacency: a same-digest receipt already in RELEASES must never
    # qualify this input merely because its new copy has root custody.
    # Content-addressed input, not another transaction: an interrupted planner
    # reuses the same exact partial copy under the existing exclusive lease.
    folder=i.RELEASES/('.update-input-'+expected)
    with system.directory(system.path(i.RELEASES)) as parent:
        try:os.mkdir(folder.name,0o755,dir_fd=parent)
        except FileExistsError:pass
        os.fsync(parent)
    with system.directory(system.path(folder)) as held:
        system.assert_owner(os.fstat(held),0,0)
        need(stat.S_IMODE(os.fstat(held).st_mode) in [0o700,0o755]
            and set(os.listdir(held))<={'candidate','.candidate-staging'},'release_staging_foreign_file')
        os.fchmod(held,0o755);os.fsync(held)  # only this admitted input container
    copied=folder/'candidate'
    system.installer_lease_check()
    i.stage_release(source,system.path(copied),expected,manifest,system,
        staging=system.path(folder/'.candidate-staging'),resume=True)
    need(i.verify_installed_code(system.path(copied),expected)==manifest,'release_copy_manifest')
    need(read_qualification(source,expected) is None
        and read_qualification(system.path(copied),expected) is None,'qualification_changed')
    system.installer_lease_check()
    return copied


def _qualification_at_apply(plan,approval,system):
    """Only the approved /9 operation may import a loose qualification input."""
    from platform_contract import read_qualification
    validate_update_plan(plan)
    need(i.digest(i.canonical(plan))==approval,'setup_approval_required')
    expected=plan['request']['current'];target=i.absolute(plan['package'])
    destination=system.path(target)
    if destination.exists() or destination.is_symlink():
        # A complete copy is immutable evidence. Never require the original
        # removable medium on a retry, or borrow adjacent qualification.
        system.installer_lease_check()
        manifest=i.verify_installed_code(destination,expected)
        need(manifest.get('qualification')=='native_target_candidate' and
             read_qualification(destination,expected) is None,'qualification_changed')
        i.require_guided_update_reader(manifest,PRESERVING_UPDATE)
        return target
    source=i.absolute(plan['qualification_source'])
    manifest=i.verify_release(system.path(source),expected)
    need(manifest.get('qualification')=='native_target_candidate','qualification_changed')
    i.require_guided_update_reader(manifest,PRESERVING_UPDATE)
    need(_qualification_update_input(source,expected,manifest,system)==target,'qualification_changed')
    return target


def _selection_writes(policy,requirements,*,prepare,continuity=False,fallback=None):
    from release_compatibility import lifecycle_required_writes,require_current,require_pair
    enabled=(lifecycle_required_writes(policy,requirements) if prepare else
             {name:list(row['enabled_writes']) for name,row in requirements['domains'].items()})
    if continuity:
        for name in ('authority','broker'):
            need(name in enabled,'continuity_domain_missing')
            enabled[name]=sorted(set(enabled[name])|{'session-continuity/3'})
    proposed=copy.deepcopy(requirements)
    for name,writes in enabled.items():proposed['domains'][name]['enabled_writes']=writes
    require_current(policy,proposed)
    if fallback is not None:require_pair(policy,fallback,proposed)
    return enabled


def _update_plan(artifact,system,inputs,*,state=None,retained=None,preflight_fallback=True,retention="preserve",required_format=None,repair=None,package_entry=False,reactivate=False,operation=None):
    """Private calculation inside the caller's live installed_inputs_scope."""
    if state is None:
        # Existing continuity and storage-recovery callers need the same pure reader.
        with setup_state_observation(system) as observed:
            return _update_plan(artifact,system,inputs,state=observed,retained=retained,
                preflight_fallback=preflight_fallback,retention=retention,required_format=required_format,
                repair=repair,package_entry=package_entry,reactivate=reactivate,operation=operation)
    need(retention in ['preserve','selected-recovery'],'guided_update_retention')
    need(retained is None or retention=='preserve','guided_update_retention')
    if retention=='selected-recovery':retention_ready(state,system)
    locator,record,current,current_manifest=inputs
    need(type(package_entry) is bool and (not package_entry or required_format==PRESERVING_UPDATE),
         'lifecycle_package_entry')
    need(type(reactivate) is bool and (not reactivate or retained is not None and required_format==PRESERVING_UPDATE),
         'guided_reactivation_plan')
    need(state['setup']['phase']=='complete','guided_setup_resume_required')
    def require_reader(value):
        i.require_journal_reader(state,value)
        if required_format is not None or operation:i.require_guided_update_reader(value,required_format or PRESERVING_UPDATE)
        if reactivate:i.require_guided_reactivation_reader(value)
    if not package_entry:require_reader(current_manifest)
    else:
        i.require_adoption_drain(system,current_manifest,_roles(state))
        # The old package supplies only an authenticated historical read.
        i.require_journal_reader(state,current_manifest)
        previous=state.get('guided_update',{}).get('plan')
        if previous is not None:
            validate_update_plan(previous)
            i.require_guided_update_reader(current_manifest,previous['schema'])
    current_status=retained['status'] if retained is not None else system.current_status(current,current_manifest,locator,**({'maintenance':True} if 'runtime_host_contract' in current_manifest else {}))
    if retained is not None:need(retained['record']==record,'reactivation_retained_state_changed')
    package=i.absolute(artifact);raw=(system.path(package)/'manifest.json').read_bytes();manifest=json.loads(raw)
    expected=i.digest(raw);need(i.canonical(manifest)==raw,'release_manifest_canonical')
    # Deny known-incompatible readers before inert qualification input copying.
    # This untrusted manifest check never admits code; repeat after authentication.
    require_reader(manifest)
    purpose=record.get('purpose','production')
    from platform_contract import read_qualification,qualification_record
    envelope=read_qualification(system.path(package),expected,**({'expected_sha256':record['qualification_sha256']} if expected==record['release'] and record.get('qualification_sha256') else {})) if 'target_build' in manifest else None
    if system.path(package)==current:
        # Reuse only this exact selected path while its content/custody scope is
        # still held. A separate candidate path with equal bytes is not covered.
        need(expected==record['release'] and manifest==current_manifest,'installation_binding_changed')
    else:
        # Validation here is data-only. No copy or probe during planning.
        i.validate_package(system.path(package),expected,purpose=purpose,probe_runtime=False,**({'qualification_sha256':envelope['sha256']} if envelope else {}))
    require_reader(manifest)
    if required_format==PRESERVING_UPDATE:
        from completion_storage import load_release_profile
        load_release_profile(system.path(package),manifest)
        if repair is not None:
            _repair_original(state,repair)
        if repair is not None or package_entry:require_repair_code(system,package,manifest)
    root=system.path(locator['layout']['host_root']);active=json.loads(i.file_bytes(root/'lifecycle/activation.json',system,uid=locator['accounts']['host']['uid'],mode=0o600))
    need(i.digest(i.canonical(active))==current_status['activation_digest'],'activation_stale_epoch')
    supplied=active['qualification']['record'] if expected==record['release'] else envelope['record'] if envelope else None
    fallback=active['fallback'] if expected==record['release'] else supplied['fallback'] if supplied else None
    need(fallback is None or fallback==record['release'] or expected==record['release'] and fallback==active['fallback'],'cohort_fallback_not_previous')
    manifests=None
    if fallback:
        previous_path=system.path(i.RELEASES/fallback)
        import host
        # Authenticate the other selected artifact against the same reviewed
        # pair evidence; its older adjacent single-release receipt is unrelated.
        previous_manifest=host.verified_release_files(previous_path,fallback,purpose=purpose,
            **({'qualification':supplied} if supplied and supplied.get('schema')=='climax.native-release-qualification/1' else {}))
        require_reader(previous_manifest)
        manifests={expected:manifest,fallback:previous_manifest}
    evidence=qualification_record(manifest,expected,expected,fallback,purpose,supplied,manifests=manifests)
    if fallback is not None and preflight_fallback:
        # Pair evidence is native recovery capability, not service compatibility.
        # Reject an unsupported promised target before accepting the review.
        i.preflight_service_target(system,state,locator,current_status,system.path(i.RELEASES/fallback),fallback,retained=retained)
    transaction='update-'+uuid.uuid4().hex
    evidence_path=PRIVATE/(transaction+'-qualification.json')
    requirements=active['requirements']
    if required_format==PRESERVING_UPDATE or operation:
        from release_compatibility import require_current
        require_current(json.loads((current/'compatibility.json').read_bytes()),requirements)
        enabled=_selection_writes(json.loads((system.path(package)/'compatibility.json').read_bytes()),requirements,
            prepare=required_format==PRESERVING_UPDATE,
            fallback=json.loads((previous_path/'compatibility.json').read_bytes()) if fallback else None)
    else:enabled={name:list(row['enabled_writes']) for name,row in requirements['domains'].items()}
    request=dict(schema='climax.activation-request/1',purpose=purpose,transaction_id=transaction,
        expected_binding=i.digest(i.canonical(record)),expected_activation=current_status['activation_digest'],
        candidate=expected,fallback=fallback,current=expected,mode='active',retained=sorted(set(active.get('retained',[]))),
        enabled_writes=enabled,
        required_recovery={name:row['recovery'] for name,row in active['requirements']['domains'].items()},
        authority=current_status['authority'],qualification={'path':str(evidence_path),'sha256':i.digest(i.canonical(evidence))})
    plan={'schema':'climax.guided-update/1','package':str(package),'request':request,'evidence':evidence,
          'platform':manifest['platform'],'request_path':str(PRIVATE/(transaction+'.json')),'previous_release':record['release']}
    if (required_format==PRESERVING_UPDATE and operation is None and not package_entry and repair is None
            and not reactivate and system.path(package)!=current and purpose=='qualification'
            and envelope is None and manifest.get('qualification')=='native_target_candidate'):
        try:i.verify_installed_code(system.path(package),expected)
        except ValueError as error:
            if str(error) not in ('root_code_custody','system_code_directory_mode'):raise
            plan['qualification_source']=str(package)
            plan['package']=str(i.RELEASES/('.update-input-'+expected)/'candidate')
    if retention=='selected-recovery':
        plan['schema']='climax.guided-update/2'
        plan['retention']={'mode':retention,'before':sorted(set(active['retained']))}
        request['retained']=sorted({expected}|({fallback} if fallback is not None else set()))
    if required_format==PRESERVING_UPDATE or operation:
        if operation=='retain':request['mode']='recovery_only'
        plan['lifecycle']=i.classify_lifecycle(plan,operation=operation or ('reactivate' if reactivate else
            'repair' if repair is not None or package_entry else 'update'),predecessor=current_manifest,
            candidate=manifest,requirements=requirements,roles=_roles(state),original=repair)
        return {'plan':plan}
    return {'plan':plan,'review':update_review(plan)}


def _roles(state):
    return sorted(Path(row['path']).name for row in i.resource_rows(state,'unit'))


def retention_ready(state,system):
    """A new narrowing intent never replaces unfinished recovery work."""
    need(state.get('pending') is None and state['setup']['phase']=='complete','guided_setup_resume_required')
    need(state.get('cohort_switch',{}).get('phase','complete') in ['complete','aborted'],'cohort_resume_required')
    for key in ['guided_retention','guided_reactivation','guided_configuration','guided_local_control']:
        need(state.get(key,{}).get('phase','complete')=='complete','guided_retention_dependency_pending:'+key)
    for key in ['guided_update','guided_reconfiguration']:
        saved=state.get(key)
        cohort=state.get('cohort_switch',{})
        need(saved is None or saved['plan']['request']==cohort.get('request') or
            cohort.get('activation_digest') is not None and saved['plan']['request']['expected_activation']!=cohort['activation_digest'],
            'guided_retention_dependency_pending:'+key)
    for path in system.path(i.CONFIG).glob('slot-transaction-*.json'):
        with i.checkpoint_observation(path,system) as saved:
            need(saved.get('phase')=='slot_ready','connection_setup_incomplete')


def _check_decision(plan,operation,original=None):
    selection=i.validate_lifecycle(plan)['selection']
    need(selection['operation']==operation and selection['original']==original,'lifecycle_approval_changed')


def validate_update_plan(plan):
    fields={'schema','package','request','evidence','platform','request_path','previous_release'}
    version=plan.get('schema')
    if version in ('climax.guided-update/7',PRESERVING_UPDATE):
        required=fields|{'startup_observation','completion_preparation'}
        if version==PRESERVING_UPDATE:required.add('lifecycle')
        optional={'retention','publisher_observation','postcommit_observation','initial_ready_observation'}
        if version==PRESERVING_UPDATE:optional.add('qualification_source')
        need(required<=set(plan) and set(plan)<=required|optional,'guided_update_plan')
        i.validate_startup_observation(plan['startup_observation'])
        preparation=plan['completion_preparation']
        need(type(preparation) is dict and set(preparation) in ({'schema','repair'},{'schema','repair','entry'})
             and preparation['schema']=='climax.lifecycle-preparation/1','guided_update_plan')
        if 'entry' in preparation:need(preparation['entry']=='verified_package','lifecycle_package_entry')
        if preparation['repair'] is not None:validate_repair_origin(preparation['repair'])
        need('postcommit_observation' not in plan or 'publisher_observation' in plan,'postcommit_publisher_required')
        for field in ('publisher_observation','postcommit_observation','initial_ready_observation'):
            if field in plan:need(i.validate_startup_observation(plan[field])['wait_ms']>0,field+'_policy')
    elif version=='climax.guided-update/6':
        required=fields|{'startup_observation','initial_ready_observation'}
        optional={'retention','publisher_observation','postcommit_observation'}
        need(required<=set(plan) and set(plan)<=required|optional,'guided_update_plan')
        i.validate_startup_observation(plan['startup_observation'])
        i.validate_initial_ready_observation(plan['initial_ready_observation'])
        need('postcommit_observation' not in plan or 'publisher_observation' in plan,'postcommit_publisher_required')
        for field in ('publisher_observation','postcommit_observation'):
            if field in plan:need(i.validate_startup_observation(plan[field])['wait_ms']>0,field+'_policy')
    elif version=='climax.guided-update/5':
        required=fields|{'startup_observation','publisher_observation','postcommit_observation'}
        need(set(plan) in (required,required|{'retention'}),'guided_update_plan')
        i.validate_startup_observation(plan['startup_observation'])
        for field in ('publisher_observation','postcommit_observation'):
            policy=i.validate_startup_observation(plan[field])
            need(policy['wait_ms']>0,field+'_policy')
    elif version=='climax.guided-update/4':
        need(set(plan) in (fields|{'startup_observation','publisher_observation'},fields|{'startup_observation','publisher_observation','retention'}),'guided_update_plan')
        i.validate_startup_observation(plan['startup_observation'])
        policy=i.validate_startup_observation(plan['publisher_observation'])
        need(policy['wait_ms']>0,'publisher_observation_policy')
    elif version=='climax.guided-update/3':
        need(set(plan) in (fields|{'startup_observation'},fields|{'startup_observation','retention'}),'guided_update_plan')
        i.validate_startup_observation(plan['startup_observation'])
    elif version=='climax.guided-update/2':need(set(plan)==fields|{'retention'},'guided_update_plan')
    else:need(set(plan)==fields and version=='climax.guided-update/1','guided_update_plan')
    if 'retention' in plan:
        choice=plan['retention'];before=choice.get('before') if isinstance(choice,dict) else None
        need(isinstance(choice,dict) and set(choice)=={'mode','before'} and choice['mode']=='selected-recovery'
            and isinstance(before,list) and all(isinstance(x,str) and i.DIGEST.fullmatch(x) for x in before)
            and before==sorted(set(before)),'guided_update_retention')
        request=plan['request'];selected=sorted({request['candidate']}|({request['fallback']} if request['fallback'] else set()))
        need(request['current']==request['candidate'] and request['mode']=='active' and request['retained']==selected,'guided_update_retention')
    if version==PRESERVING_UPDATE:
        if 'qualification_source' in plan:
            source=i.absolute(plan['qualification_source'])
            need(preparation['repair'] is None and 'entry' not in preparation
                 and plan['request']['purpose']=='qualification'
                 and plan['package']==str(i.RELEASES/('.update-input-'+plan['request']['current'])/'candidate')
                 and str(source)!=plan['package'],'qualification_changed')
        _check_decision(plan,'repair' if preparation['repair'] or 'entry' in preparation else 'update',preparation['repair'])


def publisher_observation_review(plan):
    if 'publisher_observation' not in plan:return []  # Legacy review bytes stay exact.
    policy=i.validate_startup_observation(plan['publisher_observation'])
    need(policy['wait_ms']>0,'publisher_observation_policy')
    return ['Publisher observation: up to '+str(policy['wait_ms'])+' ms for each original cohort publisher invocation.',
        'This separately approved parent observation window does not change child deadlines, native admission, or startup/readiness observation.',
        'An uncertain publication requires the same approved update and native request; the window is not permission to replace or replay it.']


def postcommit_observation_review(plan):
    if 'postcommit_observation' not in plan:return []
    policy=i.validate_startup_observation(plan['postcommit_observation'])
    need(policy['wait_ms']>0,'postcommit_observation_policy')
    return ['Post-commit activation-status observation: up to '+str(policy['wait_ms'])+' ms per original status invocation.',
        'This separately approved observation does not change publisher-child, startup/readiness, or native admission budgets; uncertainty still requires the same original operation.']


def update_review(plan):
    if _staged(plan):return staged_review(plan)
    retention=[]
    snapshot=(['A verified root-owned qualification input copy was prepared before runtime checks; the original input and unused copies are retained.']
        if plan['package']==str(i.RELEASES/('.update-input-'+plan['request']['current'])/'candidate') else [])
    if 'qualification_source' in plan:
        snapshot=['After approval, verify and stage '+plan['qualification_source']+
                  ' before runtime checks. The original input and unused copies are retained.']
    if plan.get('schema') in ('climax.guided-update/3','climax.guided-update/4','climax.guided-update/5','climax.guided-update/6','climax.guided-update/7',PRESERVING_UPDATE):validate_update_plan(plan)
    if 'retention' in plan:
        validate_update_plan(plan)
        before=plan['retention']['before'];after=plan['request']['retained']
        retention=['Logical retention: selected-recovery.',
            'Before retained identities: '+', '.join(before)+'.',
            'After retained identities: '+', '.join(after)+'.',
            'Logically retired identities: '+(', '.join(sorted(set(before)-set(after))) or 'none')+'.',
            'All physical release directories, data, credentials, grants, material storage and recovery history remain unchanged.']
    repair=plan.get('completion_preparation',{}).get('repair')
    preparation=(['Prepare authenticated completion storage and required runtime capabilities before changing the selected release.']
        if plan.get('schema') in ('climax.guided-update/7',PRESERVING_UPDATE) else [])
    if plan.get('schema')==PRESERVING_UPDATE:
        preparation+=['Preserve native stores, floors, credentials, completion credits and original recovery evidence.',
                      'Freeze new dispatch and drain the affected owners. If busy, leave the current selection in place.']
        if plan['request']['fallback'] is None:
            preparation+=['Forward-only transition. Keep the previous code and resume this exact transaction if interrupted.']
    if repair:preparation+=['Preserve the original committed update and its incomplete startup as immutable history; link this repair to that original.']
    if plan.get('completion_preparation',{}).get('entry')=='verified_package':
        preparation+=['This verified package owns the update while the older selected release cannot read it. If interrupted, rerun this same package with --repair to resume the saved request.']
    return review('Review CLImax repair' if repair else 'Review CLImax update' if plan['request']['current']!=plan['previous_release'] else 'Review CLImax runtime refresh',[
        'Select the verified '+plan['platform']+' artifact for '+plan['request']['purpose']+' use.',
        'Artifact: '+plan['package']+'; SHA256 '+plan['request']['current']+'.',
        'Keep the current native identities, configuration, access grants, material volume and original operation history.',
        'Retain the current set of selected local and remote modules.',
        'Native fallback evidence and service rollback compatibility are separate. The declared fallback passed current planner/desired-file preflight; applying it requires fresh preflight.' if plan['request']['fallback'] is not None else 'No native fallback or service rollback is selected.'
    ]+preparation+snapshot+retention+startup_observation_review(plan)+publisher_observation_review(plan)+postcommit_observation_review(plan)+initial_ready_observation_review(plan),[
       'Only stop affected services once the owners have drained.' if plan.get('schema')==PRESERVING_UPDATE else
       'Fence new dispatch, stop the owned runtime, and verify workload termination. Maintenance can interrupt active commands.' if plan.get('schema')=='climax.guided-update/7' else 'Fence new dispatch and stop the installation.',
       *(['Retain original execution stores as inactive evidence and start the selected runtime with empty execution history.'] if plan.get('schema')=='climax.guided-update/7' else []),
       'Remeasure this host’s compatible runtime dependencies in the stopped transaction, publish the complete cohort, then restart selected services.',
       'An interrupted publication resumes forward from the same durable request.'],plan)


def _update_start_completion(saved):
    """Root progress only: absence is legacy unknown, false is not no effects."""
    if saved is None:return None
    need(isinstance(saved,dict),'guided_update_plan')
    if 'services_start_complete' not in saved:return None
    value=saved['services_start_complete']
    need(type(value) is bool,'guided_update_plan')
    return value


def _matching_update_cohort(state,plan,approval,*,complete=False):
    """Bind recovery progress to the original approved root transaction."""
    saved=state.get('guided_update');cohort=state.get('cohort_switch')
    need(isinstance(saved,dict) and saved.get('plan')==plan and saved.get('approval')==approval
        and approval==i.digest(i.canonical(plan)),'setup_approval_changed')
    need(isinstance(cohort,dict) and cohort.get('request')==plan['request']
        and cohort.get('transaction')==plan['request']['transaction_id']
        and cohort.get('operation')=='code_update' and cohort.get('reconfigure') is None
        and cohort.get('package')==plan['package']
        and cohort.get('phase') in (['complete'] if complete else ['staging','prepared','publishing','complete']),
        'guided_update_resume_original')
    if cohort['phase']=='complete':
        publication=state.get('service_publication',{})
        need(state.get('pending') is None and state.get('phase') in ['services_published','services_start_requested']
            and isinstance(cohort.get('activation_digest'),str) and i.DIGEST.fullmatch(cohort['activation_digest'])
            and publication.get('release_sha256')==plan['request']['current']
            and publication.get('activation_digest')==cohort['activation_digest'],'cohort_completion')
    return cohort


def _resume_update(state,system,*,matching=False):
    """Caller holds the one installer lease; never generate a replacement plan."""
    cohort=state.get('cohort_switch',{})
    if state['setup']['phase']=='installed' and cohort.get('operation')=='staged_install':
        return apply_staged(cohort['plan'],cohort['approval'],system,'update')
    saved=state.get('guided_update');need(isinstance(saved,dict),'guided_update_missing')
    _update_start_completion(saved)
    plan=saved.get('plan');need(isinstance(plan,dict),'guided_update_plan')
    validate_update_plan(plan)
    approval=saved.get('approval')
    need(approval==i.digest(i.canonical(plan)),'setup_approval_required')
    if matching:_matching_update_cohort(state,plan,approval)
    return apply_update(plan,approval,system)


def _completed_update_identity(state,plan,approval,system):
    cohort=_matching_update_cohort(state,plan,approval,complete=True)
    locator,record,release,manifest=i.installed_inputs(system)
    current=system.current_status(release,manifest,locator)
    need(record['release']==current['current']==plan['request']['current'] and current['current_bound'] is True
        and record['activation_digest']==current['activation_digest']==cohort['activation_digest'],
        'cohort_completion')


def validate_repair_origin(value):
    need(type(value) is dict and set(value)=={'schema','revision','database_sha256','transaction',
        'activation_sha256','release_sha256','plan_sha256','cohort_sha256'}
        and value['schema']=='climax.lifecycle-repair-origin/1'
        and type(value['revision']) is int and value['revision']>0
        and type(value['transaction']) is str and __import__('re').fullmatch('update-[0-9a-f]{32}',value['transaction']),
        'lifecycle_repair_origin')
    for name in ('database_sha256','activation_sha256','release_sha256','plan_sha256','cohort_sha256'):
        need(type(value[name]) is str and i.DIGEST.fullmatch(value[name]),'lifecycle_repair_origin')
    return value


def repair_origin(state):
    """Link an existing immutable root revision, without copying a history ledger."""
    from installer_state_adapter import SelectedState,logical_identity,durable_checkpoint_matches
    need(type(state) is SelectedState and state.writable and durable_checkpoint_matches(state),
         'lifecycle_repair_selected_storage_required')
    original=state.get('guided_update')
    need(_update_start_completion(original) is False,'lifecycle_repair_original_required')
    cohort=_matching_update_cohort(state,original['plan'],original['approval'],complete=True)
    value={'schema':'climax.lifecycle-repair-origin/1','revision':state.engine_revision,
        'database_sha256':i.digest(i.canonical(state.store.database_identity())),
        'transaction':cohort['transaction'],'activation_sha256':cohort['activation_digest'],
        'release_sha256':original['plan']['request']['current'],
        'plan_sha256':i.digest(i.canonical(original['plan'])),'cohort_sha256':logical_identity(cohort)[0]}
    _repair_original(state,value)
    return value


def _repair_original(state,origin):
    """Authenticate the original failed start independently of the current pointer."""
    from installer_state_adapter import SelectedState,current_state,logical_identity
    validate_repair_origin(origin)
    need(type(state) is SelectedState and origin['revision']<=state.engine_revision
        and i.digest(i.canonical(state.store.database_identity()))==origin['database_sha256'],
        'lifecycle_repair_original_changed')
    original=current_state(state.store,root=state.store.root_at(origin['revision']))
    saved=original.get('guided_update')
    need(_update_start_completion(saved) is False,'lifecycle_repair_original_changed')
    cohort=_matching_update_cohort(original,saved['plan'],saved['approval'],complete=True)
    need(cohort['transaction']==origin['transaction'] and cohort['activation_digest']==origin['activation_sha256']
        and saved['plan']['request']['current']==origin['release_sha256']
        and i.digest(i.canonical(saved['plan']))==origin['plan_sha256']
        and logical_identity(cohort)[0]==origin['cohort_sha256'],'lifecycle_repair_original_changed')
    return original


def require_repair_code(system,package,manifest):
    """An explicitly invoked verified package may update older selected code.

    Only this entry owns the new /9 request before selection. Old readers reject
    that format rather than resuming a transaction without its prerequisites.
    No unchecked script, dynamically selected command or downloaded code runs.
    """
    source=Path(__file__).absolute().parent
    expected=i.digest(i.canonical(manifest))
    with i.installed_code_scope(source,expected) as code:
        need(code.check(source,expected)==manifest,'lifecycle_repair_runner_changed')
        i.require_guided_update_reader(manifest,PRESERVING_UPDATE)
        need(Path(i.__file__).absolute().parent==source,'lifecycle_repair_runner_changed')
    return expected


def verify_repair_entry(system,artifact):
    """Authenticate the explicit candidate entry before any lifecycle effect."""
    package=system.path(i.absolute(artifact));raw=(package/'manifest.json').read_bytes()
    manifest=json.loads(raw);expected=i.digest(raw)
    need(i.canonical(manifest)==raw,'release_manifest_canonical')
    i.require_guided_update_reader(manifest,PRESERVING_UPDATE)
    require_repair_code(system,package,manifest)
    with i.installed_inputs_scope(system,repair_reader=expected) as (_,binding,_,_):
        purpose=binding.get('purpose','production')
    from platform_contract import read_qualification
    qualification=read_qualification(package,expected) if 'target_build' in manifest else None
    verified=i.validate_package(package,expected,purpose=purpose,probe_runtime=False,
        **({'qualification_sha256':qualification['sha256']} if qualification else {}))
    need(verified==manifest,'lifecycle_repair_runner_changed')
    # System is private to this command. Its future reads must still prove the
    # exact selected manifest under custody, including after a process cut.
    if binding['release']!=expected:system._repair_predecessor=binding['release']
    return expected


def repair_incomplete_setup(system,state,artifact,identity,parsed,output):
    # No selection change or new setup intent. Hold both packages through this
    # one repair invocation; all staged native effects remain on the original.
    package=system.path(i.absolute(artifact));setup=state['setup']
    original=setup['intent']['release_sha256']
    with i.installed_inputs_scope(system) as (_,binding,_,installed), i.installed_code_scope(package,identity) as code:
        reader=code.check(package,identity)
        need(binding['release']==original and installed['platform']==reader['platform'],'setup_repair_original_changed')
        plan={'setup_intent_sha256':setup['intent_sha256'],'transaction':state['plan']['transaction'],
            'original_release':original,'repair_release':identity,'phase':setup['phase']}
        presentation=review('Resume the original installation',
            ['Continue phase '+setup['phase']+' with the original accounts, grants and operation records.'],
            ['The repair package can check the outcome of the original host registration.'],plan)
        if parsed.plan:return {'plan':plan,'review':presentation}
        confirm_review(presentation,interactive=sys.stdin.isatty(),output_fn=output,
            approval=reviewed_consent(presentation,output) if parsed.yes else None)
    # Management setup may legitimately change the installed binding. Retain
    # the immutable observer scope; each subsequent effect rechecks selection.
    with i.installed_code_scope(package,identity) as code:
        system._setup_repair_observer=(package,identity,code.check(package,identity))
        system._setup_yes=parsed.yes
        try:return resume(system,interactive=sys.stdin.isatty(),output_fn=output)
        finally:del system._setup_repair_observer


def _apply_repair(plan,approval,system):
    validate_update_plan(plan)
    origin=plan.get('completion_preparation',{}).get('repair')
    need(origin is not None and approval==i.digest(i.canonical(plan)),'lifecycle_repair_approval')
    state=load_state(system);_repair_original(state,origin)
    saved=state.get('lifecycle_repair')
    if saved is None or saved.get('phase')=='complete' and saved.get('plan')!=plan:
        original=state.get('guided_update')
        need(original is not None and original['plan']['request']['transaction_id']==origin['transaction'],
             'lifecycle_repair_original_changed')
        _completed_update_identity(state,original['plan'],original['approval'],system)
        need(plan['request']['expected_activation']==origin['activation_sha256']
             and plan['previous_release']==origin['release_sha256'],'lifecycle_repair_original_changed')
        validate_update_plan(plan)
        need(plan['schema']==PRESERVING_UPDATE,'lifecycle_repair_original_required')
        _require_update_readers(plan,system)
        state['lifecycle_repair']={'phase':'applying','origin':copy.deepcopy(origin),
            'plan':copy.deepcopy(plan),'approval':approval}
        checkpoint(state,system)
    else:
        need(saved.get('plan')==plan and saved.get('approval')==approval and saved.get('origin')==origin,
             'lifecycle_repair_original_required')
    result=apply_update(plan,approval,system)
    if result.get('already_complete'):
        state=load_state(system)
        state['lifecycle_repair']['phase']='complete'
        checkpoint(state,system)
    return result


def require_original_continuity(state,request,change=None):
    """Do not replace the original guided pointer before its native adoption settles."""
    prior=state.get('cohort_switch') or {}
    original=prior.get('reconfigure') or {}
    if original.get('continuity') and prior.get('continuity_phase')!='complete' and prior.get('phase')!='aborted':
        need(prior.get('request')==request and original==change,
            'continuity_original_resume_required')


def apply_update(plan,approval,system,*,start=True):
    """Scope only this exact approved update's parent publisher observation."""
    if _staged(plan):return apply_staged(plan,approval,system,'update')
    validate_update_plan(plan)
    need(approval==i.digest(i.canonical(plan)),'setup_approval_required')
    need(getattr(system,'_publisher_observation',None) is None,'publisher_observation_nested')
    need(getattr(system,'_postcommit_observation',None) is None,'postcommit_observation_nested')
    # Omission means the unchanged legacy 180-second publisher window. Never
    # inherit another operation's publisher setting or its startup preference.
    system._publisher_observation=copy.deepcopy(plan.get('publisher_observation'))
    system._postcommit_observation=copy.deepcopy(plan.get('postcommit_observation'))
    try:
        with initial_ready_scope(system,plan):return _apply_update(plan,approval,system,start=start)
    except (ValueError,OSError,subprocess.SubprocessError) as error:
        # This diagnostic cannot change the reviewed request or native outcome.
        # Unavailable storage must not hide the original failure.
        try:
            state=load_state(system);saved=state.get('guided_update')
            if plan['schema']==PRESERVING_UPDATE and saved is not None and saved.get('plan')==plan and saved.get('approval')==approval and _update_start_completion(saved) is False:
                import host
                saved['last_error']=host.cohort_diagnostic(error)
                problem=lifecycle_problem(error)
                if problem:saved['prerequisite']=problem
                else:saved.pop('prerequisite',None)
                checkpoint(state,system)
        except (ValueError,OSError,subprocess.SubprocessError):pass
        raise
    finally:
        system._publisher_observation=None
        system._postcommit_observation=None


def _require_update_readers(plan,system,*,required_format=None,package=None,reactivate=False):
    """Authenticate current, candidate and fallback before persisting a review.

    This does not replace switch_release's later package/runtime/native guards.
    Older plan formats retain their existing admission and byte meanings.
    """
    version=required_format or plan['schema']
    # Pre-contract approvals retain their original reader semantics. They
    # can only finish a previously committed selection in _apply_update.
    if version in ('climax.guided-update/1','climax.guided-update/2','climax.guided-update/3'):return
    need(version in tuple('climax.guided-update/'+str(n) for n in range(4,10)),'incompatible_reader')
    import host
    state=load_state(system)
    def require_reader(value):
        i.require_journal_reader(state,value)
        i.require_guided_update_reader(value,version)
        if reactivate:i.require_guided_reactivation_reader(value)
    # Until selection commits, normal resume dispatch still uses current code.
    with i.installed_inputs_scope(system) as inputs:
        preparation=plan.get('completion_preparation',{})
        repair=preparation.get('repair');package_entry=preparation.get('entry')=='verified_package'
        if repair is None and not package_entry:require_reader(inputs[3])
        elif version==PRESERVING_UPDATE:i.require_adoption_drain(system,inputs[3],_roles(state))
        if repair is not None:
            _repair_original(load_state(system),repair)
    request=plan['request']
    selections=[(i.absolute(package if package is not None else plan['package']),request['candidate'])]
    if request['fallback'] is not None:selections.append((i.RELEASES/request['fallback'],request['fallback']))
    candidate_manifest=None
    for package,expected in selections:
        manifest=host.verified_release_files(system.path(package),expected,
            purpose=request.get('purpose','production'),qualification=plan['evidence'])
        require_reader(manifest)
        if (repair is not None or package_entry) and expected==request['candidate']:require_repair_code(system,package,manifest)
        if expected==request['candidate']:candidate_manifest=manifest
    if version==PRESERVING_UPDATE:
        from release_compatibility import require_current
        selection=plan['lifecycle']['selection']
        requirements=selection['requirements']
        candidate_path=system.path(selections[0][0])
        enabled=_selection_writes(json.loads((candidate_path/'compatibility.json').read_bytes()),requirements,
            prepare=selection['operation'] in ('update','repair','reactivate'),
            continuity=bool(plan.get('change',{}).get('continuity')),
            fallback=json.loads((system.path(selections[1][0])/'compatibility.json').read_bytes()) if len(selections)>1 else None)
        need(request['enabled_writes']==enabled and request['required_recovery']=={
             name:row['recovery'] for name,row in requirements['domains'].items()},
             'reactivation_completion_capabilities' if reactivate else 'lifecycle_capabilities')
        i.validate_lifecycle(plan)
        if (state.get('cohort_switch') or {}).get('request')!=request:
            locator,record,current,_=inputs
            need(record['release']==selection['previous'] and i.digest(i.canonical(record))==request['expected_binding'],
                 'activation_stale_binding')
            root=system.path(locator['layout']['host_root'])
            active=json.loads(i.file_bytes(root/'lifecycle/activation.json',system,uid=locator['accounts']['host']['uid'],mode=0o600))
            need(i.digest(i.canonical(active))==request['expected_activation'] and
                 active['requirements']==requirements and _roles(state)==selection['roles'],'activation_stale_epoch')
            require_current(json.loads((current/'compatibility.json').read_bytes()),requirements)
    return candidate_manifest


def publish_activation_request(system,plan):
    """Publish only the files bound by the caller's approved native request."""
    locator,_,_,_=i.installed_inputs(system)
    role=locator['accounts']['host']
    token=plan['request']['transaction_id']
    if plan['evidence']:
        i.atomic_new_file(system.path(plan['request']['qualification']['path']),i.canonical(plan['evidence']),0o600,system,
            role['uid'],locator['native_group']['gid'],token=token)
    i.atomic_new_file(system.path(plan['request_path']),i.canonical(plan['request']),0o600,system,
        role['uid'],locator['native_group']['gid'],token=token)


def selected_readiness(system,state):
    locator,_,release,manifest=i.installed_inputs(system)
    execution='climax-host.service' in state['cohort_switch']['publication']['units']
    return system.setup_readiness(release,manifest,locator,execution=execution)


def _apply_update(plan,approval,system,*,start=True):
    state=load_state(system);need(state['setup']['phase']=='complete','guided_setup_resume_required')
    validate_update_plan(plan)
    import host,re
    request=host.activation_api().validate_request(plan['request']);token=request['transaction_id']
    need(re.fullmatch('update-[0-9a-f]{32}',token) and plan['request_path']==str(PRIVATE/(token+'.json'))
        and request['qualification']=={'path':str(PRIVATE/(token+'-qualification.json')),'sha256':i.digest(i.canonical(plan['evidence']))},'guided_update_plan')
    need(approval==i.digest(i.canonical(plan)),'setup_approval_required')
    require_original_continuity(state,request)
    i.configure_startup_observation(system,plan)
    saved=state.get('guided_update')
    if saved is not None and saved['plan']!=plan:
        if _update_start_completion(saved) is False:
            repair=plan.get('completion_preparation',{}).get('repair')
            need(repair is not None,'guided_update_resume_original')
            _repair_original(state,repair)
            marker=state.get('lifecycle_repair')
            need(marker is not None and marker['plan']==plan and marker['approval']==approval,
                 'lifecycle_repair_original_required')
    prior=state.get('cohort_switch')
    if start and saved is not None and saved['plan']==plan and _update_start_completion(saved) is True:
        _completed_update_identity(state,plan,approval,system)
        result=dict(release_sha256=request['current'],already_complete=True,services_start_requested=False,
            stores_preserved='replacement_stores' not in prior)
        if 'replacement_stores' in prior:result['execution_stores_replaced']=True
        result.update(selected_readiness(system,state))
        return result
    package=None
    if isinstance(prior,dict) and prior.get('request')==request and prior.get('package')==plan['package']:
        staged=i.RELEASES/request['current']
        if system.path(staged).exists():package=staged
    if package is None and 'qualification_source' in plan:
        with i.installed_inputs_scope(system) as (_,record,_,manifest):
            need(i.digest(i.canonical(record))==request['expected_binding'],'activation_stale_binding')
            i.require_guided_update_reader(manifest,PRESERVING_UPDATE)
        package=_qualification_at_apply(plan,approval,system)
    _require_update_readers(plan,system,package=package)
    if plan['schema']!=PRESERVING_UPDATE:
        # A historical approval can recover a committed selection only. Never
        # reinterpret a replacement review as a new preservation transaction.
        need(saved is not None and saved.get('plan')==plan and saved.get('approval')==approval
             and prior is not None and prior.get('request')==request and prior.get('phase')=='complete',
             'guided_update_resume_original')
    if not isinstance(prior,dict) or prior.get('request')!=request:
        # Reject an already stale/superseded review before replacing saved
        # intent or creating an unacknowledged-start marker. A genuine pre-switch
        # interruption may still match these original preconditions even while
        # the journal retains an older completed cohort. Native checks repeat.
        locator,record,current,current_manifest=i.installed_inputs(system)
        need(i.digest(i.canonical(record))==request['expected_binding'],'activation_stale_binding')
        observed=system.current_status(current,current_manifest,locator,
            **({'maintenance':True} if 'runtime_host_contract' in current_manifest else {}))
        need(observed['current_bound'] is True and observed['activation_digest']==request['expected_activation'],
            'activation_stale_epoch')
    elif start and prior.get('phase')=='complete':
        # An acknowledged original may also be stale even if a later native
        # change did not replace the root cohort record. Do not mark it pending.
        _completed_update_identity(state,plan,approval,system)
    # The command that obtained approval supplies this exact complete object.
    if saved is None or saved['plan']!=plan:
        if 'retention' in plan:
            retention_ready(state,system)
            locator,record,release,manifest=i.installed_inputs(system)
            active=json.loads(i.file_bytes(system.path(Path(locator['layout']['host_root'])/'lifecycle/activation.json'),system,
                uid=locator['accounts']['host']['uid'],mode=0o600))
            need(i.digest(i.canonical(active))==request['expected_activation'] and active['retained']==plan['retention']['before'],
                'activation_stale_epoch')
        need(saved is None or state.get('cohort_switch',{}).get('phase') in ['complete','aborted'],'cohort_resume_required')
        saved={'plan':copy.deepcopy(plan),'approval':approval}
        if start:saved['services_start_complete']=False
        state['guided_update']=saved
        checkpoint(state,system)
    else:
        need(saved['approval']==approval,'setup_approval_changed')
        if start and _update_start_completion(saved) is None:
            saved['services_start_complete']=False
            checkpoint(state,system)
    publish_activation_request(system,plan)
    result=i.switch_release(Path(plan['package']),system.path(plan['request_path']),system,start=start,
                            reviewed_request=plan['request'])
    if start:
        # switch_release checkpoints its own loaded state. Never write our stale
        # pre-switch copy over its new activation, resources or journal revision.
        state=load_state(system);_completed_update_identity(state,plan,approval,system)
        try:result.update(selected_readiness(system,state))
        except (ValueError,OSError,subprocess.SubprocessError) as error:
            diagnostic={**host.cohort_diagnostic(error),'recovery':dict(operation='code_update',
                publication='committed',original_operation_required=True)}
            raise host.StartupFailure(diagnostic,'cohort_start_incomplete') from error
        state['guided_update']['services_start_complete']=True
        state['guided_update'].pop('last_error',None);state['guided_update'].pop('prerequisite',None)
        marker=state.get('lifecycle_repair')
        if marker is not None and marker['plan']==plan:
            marker['phase']='complete'
        checkpoint(state,system)
    return result


def retention_review(plan):
    if _staged(plan):return staged_review(plan)
    return review('Review CLImax uninstall with data retained',[
        'Disable execution for the current installation without changing its selected release.',
        'Retain native identities, grants, configuration, operation history, original recovery evidence and all accounts.',
        'Retain the material backing image and verified release code for deliberate recovery.'
    ],['Fence new dispatch. Let active commands drain or return busy without stopping them.',
       'Commit the same native recovery-only activation before disabling and removing owned CLImax service and mount units.',
       'Detach the retained material volume. External provider resources and credentials are unchanged.'],plan)


def retention_plan(system):
    with setup_state_observation(system) as state:
        if state['setup']['phase']=='installed':return staged_plan(state,system,'uninstall')
    locator,record,release,manifest=i.installed_inputs(system)
    plan=_lifecycle_update_plan(Path(locator['layout']['release_store'])/record['release'],system,
                                operation='retain')['plan']
    plan['schema']='climax.guided-retention/1';plan['request']['mode']='recovery_only'
    return {'plan':plan,'review':retention_review(plan)}


def apply_retention(plan,approval,system):
    """Reuse the single native cohort fence, then the owned-unit retain adapter."""
    if _staged(plan):return apply_staged(plan,approval,system,'uninstall')
    fields={'schema','package','request','evidence','platform','request_path','previous_release'}
    need(set(plan) in (fields,fields|{'lifecycle'})
        and plan['schema']=='climax.guided-retention/1' and approval==i.digest(i.canonical(plan)),'setup_approval_required')
    import host,re
    request=host.activation_api().validate_request(plan['request']);token=request['transaction_id']
    need(re.fullmatch('update-[0-9a-f]{32}',token) and request['mode']=='recovery_only'
        and request['current']==request['candidate']==plan['previous_release']
        and plan['package']==str(i.RELEASES/request['current']) and plan['request_path']==str(PRIVATE/(token+'.json'))
        and request['qualification']=={'path':str(PRIVATE/(token+'-qualification.json')),'sha256':i.digest(i.canonical(plan['evidence']))},'guided_retention_plan')
    state=load_state(system);need(state['setup']['phase']=='complete','guided_setup_resume_required')
    saved=state.get('guided_retention')
    if 'lifecycle' in plan:
        _check_decision(plan,'retain')
        _require_update_readers(plan,system,required_format=PRESERVING_UPDATE)
    else:need(saved is not None and saved['plan']==plan,'guided_retention_resume_original')
    if saved is None or saved.get('phase')=='complete' and state['phase'] in ['services_published','services_start_requested']:
        need(state.get('cohort_switch',{}).get('phase') in ['complete','aborted'],'cohort_resume_required')
        saved={'plan':copy.deepcopy(plan),'approval':approval,'phase':'reviewed'};state['guided_retention']=saved;checkpoint(state,system)
    else:need(saved['plan']==plan and saved['approval']==approval,'setup_approval_changed')
    if saved['phase']=='complete':
        need(state['phase']=='uninstalled_retained','guided_retention_state');return i.uninstall_retain(system)
    need(saved['phase'] in ['reviewed','fenced'],'guided_retention_state')
    if saved['phase']=='reviewed':
        publish_activation_request(system,plan)
        i.switch_release(Path(plan['package']),system.path(plan['request_path']),system,retain=True,
                         reviewed_request=plan['request'])
        state=load_state(system);state['guided_retention']['phase']='fenced';checkpoint(state,system)
    result=i.uninstall_retain(system)
    state=load_state(system);state['guided_retention']['phase']='complete';checkpoint(state,system)
    return result


def reactivation_review(plan):
    if _staged(plan):return staged_review(plan)
    return review('Review CLImax reinstallation with retained data',[
        'Reactivate the retained installation using the same accounts, native authority, material image and operation history.',
        'Restore only recorded CLImax units and mount the existing exact executable image read-only.',
        'Selected artifact: '+plan['package']+'.',
        'Preserve current local availability and named provider configuration.'
    ],(['Prepare the candidate completion capabilities and genuinely allocated storage while owners are stopped, before publishing an active installation.']
       if plan.get('schema')=='climax.guided-reactivation/2' else [])+[
       'Verify native stores and floors, capture current runtime dependencies, then commit a new monotonic active cohort before service start.',
       'Do not create identities, format material storage, or renew expired or revoked authorization.',
       'Interrupted restoration resumes this exact review; foreign files and changed custody stop restoration.'],plan)


def reactivation_plan(system,artifact=None,*,package_entry=False):
    import material_volume
    with setup_state_observation(system) as state:
        if state['setup']['phase']=='installed':return staged_plan(state,system,'reinstall',artifact,package_entry=package_entry)
        need(state['setup']['phase']=='complete','guided_setup_resume_required')
        snapshot=i.retained_snapshot(system,state)
        material=material_volume.retained_source(state)
    package=artifact or i.RELEASES/snapshot['record']['release']
    plan=_lifecycle_update_plan(Path(package),system,retained=snapshot,
        required_format=PRESERVING_UPDATE,package_entry=package_entry,reactivate=True)['plan']
    # A distinct version makes old readers reject the new prerequisite contract.
    # Never add capabilities or a new approval to a frozen historical /1 plan.
    preparation={'schema':'climax.lifecycle-preparation/1','repair':None}
    if package_entry:preparation['entry']='verified_package'
    plan.update(schema='climax.guided-reactivation/2',retained=snapshot,material=material,
        completion_preparation=preparation)
    return {'plan':plan,'review':reactivation_review(plan)}


def apply_reactivation(plan,approval,system,*,start=True):
    if _staged(plan):return apply_staged(plan,approval,system,'reinstall')
    fields={'schema','package','request','evidence','platform','request_path','previous_release','retained','material'}
    automatic=plan.get('schema')=='climax.guided-reactivation/2'
    if 'lifecycle' in plan:fields.add('lifecycle')
    need(set(plan)==fields|({'completion_preparation'} if automatic else set())
        and plan.get('schema') in ('climax.guided-reactivation/1','climax.guided-reactivation/2')
        and approval==i.digest(i.canonical(plan)),'setup_approval_required')
    if automatic:
        preparation=plan['completion_preparation']
        need(type(preparation) is dict and set(preparation) in ({'schema','repair'},{'schema','repair','entry'})
            and preparation['schema']=='climax.lifecycle-preparation/1' and preparation['repair'] is None
            and preparation.get('entry','verified_package')=='verified_package','guided_reactivation_plan')
    import host,re,material_volume
    request=host.activation_api().validate_request(plan['request']);token=request['transaction_id']
    need(re.fullmatch('update-[0-9a-f]{32}',token) and request['mode']=='active'
        and plan['request_path']==str(PRIVATE/(token+'.json'))
        and request['qualification']=={'path':str(PRIVATE/(token+'-qualification.json')),'sha256':i.digest(i.canonical(plan['evidence']))}
        and request['expected_binding']==i.digest(i.canonical(plan['retained']['record']))
        and request['expected_activation']==plan['retained']['record']['activation_digest'],'guided_reactivation_plan')
    state=load_state(system);saved=state.get('guided_reactivation')
    resuming=saved is not None and saved.get('plan')==plan and saved.get('approval')==approval
    if 'lifecycle' not in plan:need(resuming,'reactivation_resume_original')
    if resuming and saved['phase']=='complete':
        cohort=state.get('cohort_switch') or {}
        need(cohort.get('request')==request and cohort.get('operation')=='reactivate'
            and cohort.get('phase')=='complete','reactivation_resume_original')
        locator,binding,release,manifest=i.installed_inputs(system)
        active=system.current_status(release,manifest,locator)
        need(binding['release']==active['current']==request['current'] and active['current_bound'] is True
            and binding['activation_digest']==active['activation_digest']==cohort['activation_digest'],'cohort_completion')
        result={'release_sha256':request['current'],'reactivated':True,'already_complete':True,
                'data_retained':True,'services_start_requested':False}
        if start:result.update(selected_readiness(system,state))
        return result
    from completion_storage import RUNTIME,present,load_release_profile
    if not automatic:
        need(present(system.path(RUNTIME)),'reactivation_completion_review_required')
    else:
        # Repeat package/reader/profile admission before recording the approval
        # or restoring a mount/unit. Resume may use the already staged, exact
        # candidate after the original acquisition directory has gone away.
        package=i.RELEASES/request['current']
        if not system.path(package).exists():package=Path(plan['package'])
        manifest=_require_update_readers(plan,system,required_format=(
            PRESERVING_UPDATE if 'lifecycle' in plan else 'climax.guided-update/7'),package=package,reactivate=True)
        load_release_profile(system.path(package),manifest)
        if not resuming:
            # This admission precedes the immutable reviewed-state checkpoint.
            # During native commit recovery activation and binding can be at
            # different publication cuts; the exact saved request then owns
            # resumption through the existing native transition protocol.
            with i.installed_inputs_scope(system) as (locator,binding,_,_):
                root=system.path(locator['layout']['host_root'])
                active=json.loads(i.file_bytes(root/'lifecycle/activation.json',system,uid=locator['accounts']['host']['uid'],mode=0o600))
                need(i.digest(i.canonical(active))==binding['activation_digest'],'activation_stale_epoch')
                from release_compatibility import lifecycle_required_writes
                policy=json.loads((system.path(package)/'compatibility.json').read_bytes())
                need(request['enabled_writes']==lifecycle_required_writes(policy,active['requirements']),
                    'reactivation_completion_capabilities')
    if 'lifecycle' in plan:_check_decision(plan,'reactivate')
    if saved is None or saved.get('phase')=='complete' and state['phase']=='uninstalled_retained':
        need(i.retained_snapshot(system,state)==plan['retained'] and material_volume.retained_source(state)==plan['material'],
            'reactivation_retained_state_changed')
        saved={'plan':copy.deepcopy(plan),'approval':approval,'phase':'reviewed','restored_units':[]}
        state['guided_reactivation']=saved;state['phase']='reactivating_retained';checkpoint(state,system)
    else:need(saved['plan']==plan and saved['approval']==approval,'setup_approval_changed')
    if saved['phase']!='complete':
        # This approved intent also owns reversible release staging. Compatibility
        # must precede material mounts and restored unit writes on every retry.
        locator=json.loads(i.file_bytes(system.path(i.CONFIG/'installation.json'),system,mode=0o644))
        i._plan(state['plan'],state['plan_sha256'])
        need(locator['accounts']==state['plan']['accounts'] and locator['layout']==state['plan']['layout']
            and locator['native_group']==state['plan']['native_group'],'installation_binding')
        release=system.path(i.RELEASES/request['current'])
        source=release if release.exists() else system.path(Path(plan['package']))
        manifest=i.verify_cohort_candidate(system,source,request,plan['evidence'])
        if saved['phase'] in ['reviewed','material']:
            _,record,_,old_manifest=i.installed_inputs(system)
            i.inspect_admin_cohort(system,state,locator,record,old_manifest,source,manifest,request,'reactivate',supported=True)
        i.stage_cohort_candidate(system,source,release,request,manifest,plan['evidence'])
        cohort=state.get('cohort_switch',{})
        prepared=cohort if cohort.get('request')==request and cohort.get('files') is not None else None
        i.preflight_service_target(system,state,locator,plan['retained']['status'],release,request['current'],retained=plan['retained'],prepared=prepared)
        if request['fallback'] is not None and request['fallback']!=request['current']:
            i.preflight_service_target(system,state,locator,plan['retained']['status'],system.path(i.RELEASES/request['fallback']),request['fallback'],retained=plan['retained'],prepared=prepared)
    def stopped():
        need(all(system.inactive(name,allow_missing=True) for name in i.OWNED_UNITS),'reactivation_owner_live_or_unknown')
    if saved['phase'] in ['reviewed','material']:
        need(i.retained_snapshot(system,state,restoring=True)==plan['retained'],'reactivation_retained_state_changed')
        stopped();saved['phase']='material';checkpoint(state,system)
        # Resource identity is independently enforced by the material adapter at
        # each syscall, including uncertain attach or completed mount replay.
        material_volume.reactivate(state,lambda:checkpoint(state,system),quiescent=stopped)
        saved['phase']='units';checkpoint(state,system)
    if saved['phase']=='units':
        stopped();material_volume.verify(state,readonly=True)
        locator,record,release,manifest=i.installed_inputs(system)
        observed=system.control_command(release,manifest,locator,'activation-status')
        need(observed.get('mode')=='recovery_only' and observed.get('launch_ready') is False
            and observed.get('activation_digest')==plan['retained']['record']['activation_digest'],
            'reactivation_native_state_changed')
        i.restore_retained_units(state,plan['retained'],system)
        saved['phase']='cohort';checkpoint(state,system)
    need(saved['phase'] in ['cohort','complete'],'guided_reactivation_state')
    publish_activation_request(system,plan)
    result=i.switch_release(Path(plan['package']),system.path(plan['request_path']),system,start=start,reactivate=True,
                            reviewed_request=plan['request'])
    state=load_state(system)
    result.update(reactivated=True,data_retained=True)
    if start:
        result.update(selected_readiness(system,state))
    state['guided_reactivation']['phase']='complete';checkpoint(state,system)
    return result


def _approved_artifact(parsed, system, *, internal=False):
    """External unpacked inputs must match the operator's independent approval.

    A pure preview may inspect a candidate. It cannot save an executable plan
    without the same check. Internal repair already holds a verified release.
    """
    from release_compatibility import DIGEST
    if parsed.artifact is None or parsed.resume or parsed.plan_file or internal:
        need(parsed.manifest_sha256 is None and parsed.qualification_sha256 is None, 'release_source_conflict')
        return
    if parsed.plan and not parsed.save_plan and parsed.manifest_sha256 is None and parsed.qualification_sha256 is None:
        return
    need(parsed.manifest_sha256 is not None and DIGEST.fullmatch(parsed.manifest_sha256),
         'release_manifest_digest_required')
    package = system.path(i.absolute(parsed.artifact))
    need(i.digest(i.file_bytes(package/'manifest.json',system)) == parsed.manifest_sha256,
         'release_approval_mismatch')
    from platform_contract import read_qualification
    adjacent = read_qualification(package, parsed.manifest_sha256, expected_sha256=parsed.qualification_sha256)
    need(not adjacent or parsed.qualification_sha256 is not None, 'release_evidence_digest_required')


def reviewed_release(parsed,planned,system,output,review_plan,apply):
    expected = getattr(parsed, 'manifest_sha256', None)
    if expected is not None:
        plan = planned['plan']
        need(plan['request']['current'] == expected, 'release_approval_mismatch')
        # Staged installs keep the sidecar digest directly. The configured
        # path freezes the actual record in the original activation request.
        from platform_contract import SIDECAR_SCHEMA
        evidence = plan.get('evidence', {})
        selected = plan.get('qualification_sha256')
        if evidence.get('schema') == SIDECAR_SCHEMA:
            selected = i.digest(i.canonical(evidence))
        need(selected == parsed.qualification_sha256, 'release_approval_mismatch')
    need(set(planned)=={'plan','review'} and planned['review']==review_plan(planned['plan']),'setup_plan_file')
    need(parsed.save_plan is None or parsed.plan,'setup_save_plan_requires_plan')
    if parsed.plan:
        if parsed.save_plan:save_plan(parsed.save_plan,planned,system)
        return planned
    approval=confirm_review(planned['review'],interactive=sys.stdin.isatty(),output_fn=output,
        approval=parsed.approve or (reviewed_consent(planned['review'],output) if parsed.yes else None))
    return apply(planned['plan'],approval,system)


def repair_install_only(system,state,*,artifact=None,preview=False):
    """Restore the two local management projections from the protected installation."""
    original=state.get('cohort_switch',{})
    if original.get('operation')=='staged_install' and (original['phase']!='complete'
            or ('storage_completion' in state and not state['storage_completion'].get('released'))):
        need(artifact is None or i.absolute(artifact)==Path(original['plan']['package']),'cohort_resume_required')
        if preview:return {'resume':original['transaction'],'action':original['plan']['action']}
        return apply_staged(original['plan'],original['approval'],system,original['plan']['action'])
    action='reinstall' if state['phase']=='uninstalled_retained' else 'repair'
    planned=staged_plan(state,system,action,artifact)
    if preview:return dict(planned,restore_launcher=not system.path(i.PUBLIC_COMMAND).exists(),
        release_sha256=setup_release(state),application_state='installed_unconfigured')
    need(action=='repair','staged_retained_reinstall_required')
    # Explicit repair may restore only the exact already approved management files.
    approval=original['approval'] if original else state['setup']['approvals']['installation']
    return apply_staged(planned['plan'],approval,system,action)


def reactivation_main(arguments=None,*,package_entry=False,reinstall=False,_system=None):
    parser=argparse.ArgumentParser(prog='climax reinstall' if reinstall else 'climax reactivate',description='Reinstall CLImax while keeping data, configuration and identities.')
    parser.add_argument('--manifest-sha256',help='approved manifest SHA-256 for an explicit artifact')
    parser.add_argument('--qualification-sha256',help='approved evidence SHA-256 only for an artifact with a historical sidecar')
    parser.add_argument('--artifact',type=Path);parser.add_argument('--plan',action='store_true');parser.add_argument('--resume',action='store_true')
    parser.add_argument('--approve');parser.add_argument('--yes',action='store_true');parser.add_argument('--json',action='store_true')
    parser.add_argument('--plan-file',type=Path);parser.add_argument('--save-plan',type=Path)
    parsed=parser.parse_args(arguments);system=_system or i.System();output=(lambda text:print(text,file=sys.stderr)) if parsed.json else print
    # Holding the outer setup lease does not authenticate an external artifact.
    _approved_artifact(parsed,system,internal=package_entry)
    with _entry(system,('guided_reactivation','guided_update') if reinstall else 'guided_reactivation',
                preview=parsed.plan,held=_system is not None) as observed:
        state=observed if parsed.plan else load_state(system)
        retained=(state.get('cohort_switch') if state['setup']['phase']=='installed' else state.get('guided_reactivation'))
        restore=(state['setup']['phase']=='installed' or not reinstall or state['phase'] in ('uninstalled_retained','reactivating_retained')
            or retained is not None and (retained['phase']!='complete' or parsed.resume and
                state.get('cohort_switch',{}).get('request')==retained['plan']['request']))
        if parsed.resume:
            need(parsed.artifact is None and not parsed.plan and parsed.plan_file is None and parsed.save_plan is None
                and parsed.approve is None,'reactivation_resume_original')
            if restore:
                need(retained is not None,'guided_reactivation_missing')
                result=apply_reactivation(retained['plan'],retained['approval'],system)
            else:
                result=_resume_update(state,system)
        else:
            need(parsed.plan_file is None or parsed.artifact is None,'setup_artifact_or_plan_required')
            if restore:
                planned=saved_plan(parsed.plan_file,system) if parsed.plan_file else reactivation_plan(system,parsed.artifact,package_entry=package_entry)
                result=reviewed_release(parsed,planned,system,output,reactivation_review,apply_reactivation)
            else:
                if parsed.plan_file:
                    planned=saved_plan(parsed.plan_file,system)
                else:
                    artifact=parsed.artifact or i.RELEASES/i.installed_inputs(system)[1]['release']
                    planned=update_plan(artifact,system)
                result=reviewed_release(parsed,planned,system,output,update_review,apply_update)
    print(json.dumps(result,sort_keys=True,indent=2) if parsed.json or parsed.plan else 'CLImax reinstallation completed. Existing identity, data and authorization history were preserved.')
    return 0


def reinstall_main(arguments=None):
    argv=list(sys.argv[1:] if arguments is None else arguments)
    try:return reactivation_main(argv,reinstall=True)
    except (SetupCancelled,ValueError,OSError,subprocess.SubprocessError) as error:
        return _update_failure(error,json_output='--json' in argv,original_resume='--resume' in argv)


def retention_main(arguments=None,*,_system=None):
    parser=argparse.ArgumentParser(prog='climax uninstall',description='Review a safe CLImax uninstall that retains all data and recovery custody.')
    parser.add_argument('--plan',action='store_true');parser.add_argument('--resume',action='store_true')
    parser.add_argument('--approve');parser.add_argument('--json',action='store_true')
    parser.add_argument('--plan-file',type=Path);parser.add_argument('--save-plan',type=Path)
    parsed=parser.parse_args(arguments);system=_system or i.System();output=(lambda text:print(text,file=sys.stderr)) if parsed.json else print
    with _entry(system,'guided_retention',preview=parsed.plan,held=_system is not None):
        if parsed.resume:
            need(not parsed.plan and parsed.approve is None and parsed.plan_file is None and parsed.save_plan is None,'guided_retention_resume_original')
            state=load_state(system)
            saved=(state.get('cohort_switch') if state['setup']['phase']=='installed' else state.get('guided_retention'));need(saved is not None,'guided_retention_missing')
            result=apply_retention(saved['plan'],saved['approval'],system)
        else:
            planned=saved_plan(parsed.plan_file,system) if parsed.plan_file else retention_plan(system)
            need(set(planned)=={'plan','review'} and planned['review']==retention_review(planned['plan']),'setup_plan_file')
            need(parsed.save_plan is None or parsed.plan,'setup_save_plan_requires_plan')
            if parsed.plan:
                result=planned
                if parsed.save_plan:save_plan(parsed.save_plan,planned,system)
            else:
                approval=confirm_review(planned['review'],interactive=sys.stdin.isatty(),output_fn=output,approval=parsed.approve)
                result=apply_retention(planned['plan'],approval,system)
    print(json.dumps(result,sort_keys=True,indent=2) if parsed.json or parsed.plan else 'CLImax services removed. Native data, recovery code, accounts and the material image were retained.')
    return 0


def reconfiguration_plan(system,*,primary=None,verifier_review=None,verifier_review_sha256=None,local_execution=None):
    """Plan only the currently committed native desired view's root projection."""
    with i.installed_inputs_scope(system) as inputs:
        return _reconfiguration_plan(system,inputs,primary=primary,verifier_review=verifier_review,
            verifier_review_sha256=verifier_review_sha256,local_execution=local_execution)


def _reconfiguration_plan(system,inputs,*,primary,verifier_review,verifier_review_sha256,local_execution):
    """Private calculation; the caller retains the selected artifact's custody."""
    locator,record,release,manifest=inputs
    planned=_update_plan(Path(locator['layout']['release_store'])/record['release'],system,inputs,
                         operation='configuration',preflight_fallback=False);plan=planned['plan']
    observed=system.authority_query(release,locator,'configuration');configured=observed.get('configuration')
    need(isinstance(configured,dict),'config_missing')
    desired=configured['desired'];names=sorted(desired['connections'])
    if primary is None and names:
        with setup_state_observation(system) as state:previous=state.get('service_publication',{}).get('primary')
        primary=previous if previous in names else names[0]
    need((not names and primary is None) or names and primary in names,'service_primary_slot')
    change=dict(primary=primary,control_revision=observed['revision'],desired_revision=configured['desired_revision'],
        desired_sha256=i.digest(i.canonical(desired)))
    if local_execution is not None:
        need(type(local_execution) is bool,'local_execution_choice');change['local_execution']=local_execution
    need((verifier_review is None)==(verifier_review_sha256 is None),'tailscale_verifier_review_required')
    if verifier_review is not None:
        raw=i.file_bytes(system.path(verifier_review),system,uid=locator['accounts']['host']['uid'],mode=0o600,limit=262144)
        need(i.digest(raw)==verifier_review_sha256,'tailscale_verifier_review_changed')
        change['verifier']=json.loads(raw);need(i.canonical(change['verifier'])==raw,'tailscale_verifier_review_changed')
        need(change['verifier'].get('schema')=='climax.tailscale-verifier-review/1'
            and all(change['verifier'].get(key)==change[key] for key in ['control_revision','desired_revision','desired_sha256']),
            'native_configuration_changed')
    # Reconfiguration cannot opt in to every advertised capability.
    plan.update(schema='climax.guided-reconfiguration/1',change=change)
    plan['lifecycle']=i.reclassify_lifecycle(plan)
    if plan['request']['fallback'] is not None:
        status=system.current_status(release,manifest,locator,**({'maintenance':True} if 'runtime_host_contract' in manifest else {}))
        with setup_state_observation(system) as state:
            i.preflight_service_target(system,state,locator,status,system.path(i.RELEASES/plan['request']['fallback']),
                plan['request']['fallback'],reconfigure=change)
    presentation=review('Review CLImax connection service publication',[
        'Publish native desired revision '+str(change['desired_revision'])+' without changing code or native identities.',
        'Selected connections: '+(', '.join(names) if names else 'none')+'.',
        'Retain operation history, material identity and existing unrelated grants.',
        'Enable the full native execution cohort using the already reviewed execution profile.'
    ],['Fence new dispatch, wait for native idle proof, then publish all selected service and transport projections together.',
       'No provider credentials are created or copied; any execution grant remains a separate native review.',
       'Interrupted publication resumes the same captured configuration, activation request and permissions.'],plan)
    return {'plan':plan,'review':presentation}


def indexed_continuity_plan(system):
    """Explicit prospective migration; no grant, identity or lifetime change."""
    with i.installed_inputs_scope(system) as inputs:
        locator,record,release,manifest=inputs
        planned=_reconfiguration_plan(system,inputs,primary=None,verifier_review=None,verifier_review_sha256=None,local_execution=None)
        plan=planned['plan'];need(plan['request']['fallback'] is None,'continuity_fallback_unqualified')
        observed=system.authority_query(release,locator,'configuration')
        configured=observed.get('configuration')
        need(isinstance(configured,dict) and observed['revision']==plan['change']['control_revision']
            and configured['desired_revision']==plan['change']['desired_revision']
            and i.digest(i.canonical(configured['desired']))==plan['change']['desired_sha256'],'native_configuration_changed')
        active=json.loads(i.file_bytes(system.path(Path(locator['layout']['host_root'])/'lifecycle/activation.json'),system,
            uid=locator['accounts']['host']['uid'],mode=0o600))
        need(i.digest(i.canonical(active))==plan['request']['expected_activation'],'activation_stale_epoch')
        writes=_selection_writes(json.loads((release/'compatibility.json').read_bytes()),active['requirements'],
                                 prepare=False,continuity=True)
        plan['request']['enabled_writes']=writes
        plan['change']['continuity']=i.continuity_plan(system,locator,record,release,manifest,
            dict(configured,control_revision=observed['revision']),plan['request'])
        plan['lifecycle']=i.reclassify_lifecycle(plan)
        planned['review']=review('Review indexed session continuity adoption',[
            'Enable only the missing Authority/Broker session-continuity/3 write gates; retain other declarations.',
            'Publish fixed continuity/3 transport and require signed indexed-v3 readiness on every configured mapped peer.',
            'Commit the explicit native prospective continuity fence/version through the original owner request.',
            'Restart the selected carrier only after every mapped broker is ready, creating a genuine new family through ordinary issuance.',
            'Preserve old operation owner credential records, grants, workloads and timeouts; new carrier families use ordinary issuance and pre-fence families are never promoted.'
        ],['Native idle proof is required; an unresolved historical owner is not assumed terminal.',
            'No rollback after cohort native commit; interrupted adoption resumes the same forward-only receipt and journal.',
            'Boot and direct frontend starts remain closed while adoption is pending; no workload replay or cancellation.',
            'Any configured peer outside this installed lifecycle owner rejects the plan.'],plan)
        return planned


def continuity_main(arguments=None):
    parser=argparse.ArgumentParser(prog='climax continuity',description='Review or resume prospective indexed continuity using the original cohort lifecycle.')
    parser.add_argument('action',choices=['plan','apply','resume']);parser.add_argument('--plan-file',type=Path)
    parser.add_argument('--save-plan',type=Path);parser.add_argument('--approve');parser.add_argument('--json',action='store_true')
    args=parser.parse_args(arguments);system=i.System()
    with _entry(system,'guided_reconfiguration',preview=args.action=='plan'):
        if args.action=='plan':
            need(args.plan_file is None and args.approve is None,'continuity_plan_arguments')
            result=indexed_continuity_plan(system)
            if args.save_plan:save_plan(args.save_plan,result,system)
        elif args.action=='apply':
            need(args.plan_file is not None and args.save_plan is None and args.approve is not None,'continuity_apply_arguments')
            planned=saved_plan(args.plan_file,system)
            need(set(planned)=={'plan','review'} and planned['plan']['change'].get('continuity') is not None
                and planned['review']['approval_token']==i.digest(i.canonical(planned['plan'])),'continuity_review')
            result=apply_reconfiguration(planned['plan'],args.approve,system,start=True)
        else:
            need(args.plan_file is None and args.save_plan is None and args.approve is None,'continuity_resume_arguments')
            saved=load_state(system).get('guided_reconfiguration')
            need(isinstance(saved,dict) and saved['plan']['change'].get('continuity') is not None,'continuity_original_required')
            result=apply_reconfiguration(saved['plan'],saved['approval'],system,start=True)
    print(json.dumps(result,sort_keys=True,indent=2));return 0


def reconfiguration_replan_proof(system,original_plan=None):
    """Read-only proof for explicit re-review before any original publication.

    A generic error or phase string is not evidence of absence. Bind the last
    complete root publication to the current native tuple/files and reject every
    original native intent/receipt, including unreferenced pending bytes.
    """
    need(callable(getattr(system,'installer_lease_check',None)),'installer_serialization_required');system.installer_lease_check()
    state=load_state(system);need(state['pending'] is None,'connection_original_resume_required')
    prior=state.get('cohort_switch');need(isinstance(prior,dict) and prior.get('phase')=='complete','connection_original_resume_required')
    locator,record,release,manifest=i.installed_inputs(system)
    observed=system.current_status(release,manifest,locator,**({'maintenance':True} if 'runtime_host_contract' in manifest else {}))
    need(observed.get('current_bound') is True and observed['activation_digest']==record['activation_digest']==prior.get('activation_digest')
        and prior['request']['current']==record['release'],'connection_original_resume_required')
    original=None;guided=state.get('guided_reconfiguration')
    if original_plan is not None:
        need(isinstance(original_plan,dict) and original_plan.get('schema')=='climax.guided-reconfiguration/1','guided_reconfiguration_plan')
        candidates=[guided.get('plan') if isinstance(guided,dict) else None]
        local=state.get('guided_local_control')
        if isinstance(local,dict) and local.get('phase')=='publication':
            need(local.get('approval')==i.digest(i.canonical(local['plan'])),'setup_approval_changed')
            publication=local['plan'].get('publication')
            if isinstance(publication,dict):candidates.append(publication.get('plan'))
        change=state.get('guided_configuration',{})
        candidates.extend(row.get('plan') for row in change.get('plans',{}).values() if isinstance(row,dict))
        need(any(value==original_plan for value in candidates),'connection_original_resume_required')
        original=original_plan['request']['transaction_id']
        need(original!=prior['request']['transaction_id'],'connection_original_resume_required')
        if guided is not None and guided['plan']==original_plan:
            need(guided['approval']==i.digest(i.canonical(original_plan)),'setup_approval_changed')
    else:
        change=state.get('guided_configuration',{})
        plans=change.get('plans',{})
        complete_draft=plans.get('verifier',{}).get('needed') is True
        if not complete_draft:
            from guided_connections import validate_choices, REQUEST
            choices=validate_choices(change.get('choices'))
            draft_id=plans.get('verifier-id')
            need((choices['action']=='trust-tailscale' or choices['action'] in ['add','edit'] and choices['provider']=='tailscale')
                and isinstance(draft_id,str) and REQUEST.fullmatch(draft_id)
                and 'verifier' not in plans and 'verifier' not in change.get('approvals',{}),
                'connection_original_resume_required')
        need(change.get('phase')=='verifier' and 'verifier-publication' not in plans,'connection_original_resume_required')
        need(guided is None or guided['plan']['request']['transaction_id']==prior['request']['transaction_id'],'connection_original_resume_required')
    root=system.path(locator['layout']['host_root']);lifecycle=root/'lifecycle'
    paths=[lifecycle/'transition.json',lifecycle/'transition.json.pending',lifecycle/'installation.json.pending',root/'installation.json.pending']
    if original is not None:
        need(isinstance(original,str) and __import__('re').fullmatch('update-[0-9a-f]{32}',original),'guided_reconfiguration_plan')
        paths += [lifecycle/'pending-intents'/(original+'.transition.pending'),lifecycle/'transactions'/(original+'.json')]
    need(all(not path.exists() and not path.is_symlink() for path in paths),'connection_original_resume_required')
    need(isinstance(prior.get('files'),list) and bool(prior['files']),'connection_original_resume_required')
    for row in prior['files']:
        path=system.path(row['path'])
        if row['after_hex'] is None:need(not path.exists() and not path.is_symlink(),'connection_original_resume_required')
        else:need(i.file_bytes(path,system,uid=row['uid'],mode=row['mode'])==i.payload_bytes(row['after_hex']),'connection_original_resume_required')
    system.installer_lease_check()
    need(json.loads(i.file_bytes(root/'installation.json',system,uid=locator['accounts']['host']['uid'],mode=0o600))==record,'connection_original_resume_required')
    return {'publication_not_started':True,'original_transaction':original,'release_sha256':record['release'],
        'binding_sha256':i.digest(i.canonical(record)),'activation_digest':record['activation_digest']}


def replan_reconfiguration(plan,system):
    reconfiguration_replan_proof(system,plan)
    need('verifier' not in plan['change'],'verifier_replan_requires_current_review')
    if 'continuity' in plan['change']:return indexed_continuity_plan(system)
    return reconfiguration_plan(system,local_execution=plan['change'].get('local_execution'))


def apply_reconfiguration(plan,approval,system,*,start=True):
    fields={'schema','package','request','evidence','platform','request_path','previous_release','change'}
    need(set(plan) in (fields,fields|{'lifecycle'})
        and plan['schema']=='climax.guided-reconfiguration/1' and approval==i.digest(i.canonical(plan)),'setup_approval_required')
    state=load_state(system)
    if state.get('cohort_switch',{}).get('recovery_code') is not None:
        from continuity_recovery import origin,resume_original
        original,_=origin(state)
        if original['request']==plan['request']:
            need(start and state['guided_reconfiguration']=={'plan':plan,'approval':approval},'code_recovery_original_changed')
            return resume_original(system)
    import host,re
    request=host.activation_api().validate_request(plan['request']);token=request['transaction_id']
    need(re.fullmatch('update-[0-9a-f]{32}',token) and plan['request_path']==str(PRIVATE/(token+'.json'))
        and request['qualification']=={'path':str(PRIVATE/(token+'-qualification.json')),'sha256':i.digest(i.canonical(plan['evidence']))},'guided_update_plan')
    state=load_state(system);saved=state.get('guided_reconfiguration')
    require_original_continuity(state,request,plan['change'])
    if 'lifecycle' in plan:
        _check_decision(plan,'configuration')
        _require_update_readers(plan,system,required_format=PRESERVING_UPDATE)
    else:need(saved is not None and saved['plan']==plan,'connection_original_resume_required')
    if saved is None or saved['plan']!=plan:
        need(state.get('cohort_switch',{}).get('phase') in ['complete','aborted'],'cohort_resume_required')
        state['guided_reconfiguration']={'plan':copy.deepcopy(plan),'approval':approval};checkpoint(state,system)
    else:need(saved['approval']==approval,'setup_approval_changed')
    locator,record,release,manifest=i.installed_inputs(system);role=locator['accounts']['host']
    if plan['evidence']:
        i.atomic_new_file(system.path(request['qualification']['path']),i.canonical(plan['evidence']),0o600,system,
            role['uid'],locator['native_group']['gid'],token=token)
    i.atomic_new_file(system.path(plan['request_path']),i.canonical(request),0o600,system,
        role['uid'],locator['native_group']['gid'],token=token)
    return i.switch_release(Path(plan['package']),system.path(plan['request_path']),system,start=start,
                            reconfigure=plan['change'],reviewed_request=request)


def local_selection(state,system):
    """Availability is not permission; read the owned endpoint, never grants."""
    locator,_,_,_=i.installed_inputs(system)
    path=str(Path(locator['layout']['host_root'])/'config/operator-execution.json')
    row=i.resource_get(state,'operator_endpoint',path)
    if row is None:
        need(not system.path(path).exists() and not system.path(path).is_symlink(),'cohort_operator_changed')
        enabled=False
    else:
        raw=i.file_bytes(system.path(path),system,uid=locator['accounts']['host']['uid'],mode=0o600)
        need(i.digest(raw)==row['sha256'],'cohort_operator_changed');enabled=i.operator_endpoint(json.loads(raw),locator)
    if 'module_selection' in state:need(state['module_selection']=={'local_execution':enabled},'local_selection_changed')
    return enabled


def local_control_plan(enabled,system):
    need(type(enabled) is bool,'local_execution_choice')
    with setup_state_observation(system) as state:
        need(state['setup']['phase']=='complete' and state['phase'] in ['services_published','services_start_requested'],'local_setup_required')
        previous=state.get('guided_local_control')
        need(previous is None or previous['phase']=='complete','local_original_resume_required')
        old=local_selection(state,system)
    publication=reconfiguration_plan(system,local_execution=enabled) if old!=enabled else None
    locator,record,_,_=i.installed_inputs(system)
    plan={'schema':'climax.local-control/1','enabled':enabled,'previous':old,'publication':publication,
        'expected_binding':i.digest(i.canonical(record)),'request_id':'local-access-'+uuid.uuid4().hex}
    presentation=review('Review local command availability',[
        ('Enable' if enabled else 'Disable')+' new commands from the selected operator’s local CLImax endpoint.',
        'Keep existing operation lookup, status, output collection and cancellation available.',
        'Leave all remote connections, provider/group grants and native history unchanged.'
    ],['Publish the fixed endpoint setting through the same fenced cohort; running work is not cancelled.',
       'Native permission remains required. Enabling reuses valid consent or presents a separate exact permission review.'],plan)
    return {'plan':plan,'review':presentation}


def replan_local_control(system):
    """Explicit fresh review only after proving the old root intent never began."""
    state=load_state(system);saved=state.get('guided_local_control')
    need(saved is not None,'local_original_resume_required')
    if saved['phase']=='access':
        previous=saved.get('access');need(previous is not None and previous.get('plan') is not None,'local_original_resume_required')
        original=previous['plan']['request_id']
        proof=access_replan_proof(system,state,previous['plan'])
        request_id='local-access-'+uuid.uuid4().hex
        planned=owner_call(system,state,'access-local-plan',{'profile':'default','request_id':request_id})
        saved['access_replan']={'original_plan':previous['plan'],'proof':proof,'access':planned};checkpoint(state,system)
        return {'plan':saved['plan'],'review':planned['review'],'access_only':True}
    need(saved['phase']=='publication' and saved['plan']['publication'] is not None,'local_original_resume_required')
    old=saved['plan'];publication=old['publication']['plan']
    reconfiguration_replan_proof(system,publication)
    replacement=reconfiguration_plan(system,local_execution=old['enabled'])
    locator,record,_,_=i.installed_inputs(system)
    plan=dict(old,publication=replacement,expected_binding=i.digest(i.canonical(record)))
    presentation=review('Review refreshed local command availability',[
        ('Enable' if plan['enabled'] else 'Disable')+' new local submission after refreshing changed native preconditions.',
        'The previous root publication is proven not started. Existing grants and operation controls are unchanged.'
    ],['Replace only the unstarted review; preserve the same local permission request identity.',
       'Publish through the original native fencing and permission-review mechanisms.'],plan)
    return {'plan':plan,'review':presentation}


def apply_local_control(plan,approval,system,*,access_approval=None):
    need(isinstance(plan,dict) and set(plan)=={'schema','enabled','previous','publication','expected_binding','request_id'}
        and plan['schema']=='climax.local-control/1' and type(plan['enabled']) is bool and type(plan['previous']) is bool
        and approval==i.digest(i.canonical(plan)),'setup_approval_required')
    state=load_state(system);saved=state.get('guided_local_control')
    if saved is not None and saved['phase']=='publication' and saved['plan']!=plan:
        old=saved['plan'];need(plan['request_id']==old['request_id'] and plan['enabled']==old['enabled']
            and plan['previous']==old['previous'] and old['publication'] is not None,'local_original_resume_required')
        reconfiguration_replan_proof(system,old['publication']['plan'])
        saved=None  # A new exact review is now required and supplied above.
    if saved is None or saved['phase']=='complete' and saved['plan']!=plan:
        locator,record,_,_=i.installed_inputs(system)
        need(local_selection(state,system)==plan['previous'] and i.digest(i.canonical(record))==plan['expected_binding'],'local_selection_changed')
        if plan['enabled'] is False and plan['previous'] is False and plan['publication'] is None:
            return dict(status='complete',phase='complete',local_enabled=False,original_operation_control_retained=True,
                        observed={'readiness':'not_observed'})
        saved={'plan':copy.deepcopy(plan),'approval':approval,'phase':'publication','access':None,'access_approval':None}
        state['guided_local_control']=saved;checkpoint(state,system)
    else:need(saved['plan']==plan and saved['approval']==approval,'setup_approval_changed')
    if saved['phase']=='publication':
        publication=plan['publication']
        if publication is not None:
            need(publication['plan']['change'].get('local_execution')==plan['enabled']
                and publication['plan']['request']['expected_binding']==plan['expected_binding'],'local_projection_changed')
            apply_reconfiguration(publication['plan'],publication['review']['approval_token'],system)
            state=load_state(system);saved=state['guided_local_control']
        state['module_selection']={'local_execution':plan['enabled']}
        saved['phase']='access' if plan['enabled'] else 'complete';checkpoint(state,system)
    if saved['phase']=='access':
        replacement=saved.get('access_replan')
        if replacement is not None and access_approval is not None:
            need(access_approval==replacement['access']['review']['approval_token'],'setup_approval_changed')
            access_replan_proof(system,state,replacement['original_plan'])
            saved['access']=replacement['access'];saved['access_approval']=None
            saved['access_replan_origin']={'original_request':replacement['original_plan']['request_id'],'proof':replacement['proof']}
            del saved['access_replan'];checkpoint(state,system)
        if saved['access'] is None:
            saved['access']=owner_call(system,state,'access-local-plan',{'profile':'default','request_id':plan['request_id']});checkpoint(state,system)
        access=saved['access']
        if access.get('state')=='already_authorized':
            saved['phase']='complete';checkpoint(state,system)
        else:
            token=access['review']['approval_token']
            if access_approval is not None:
                need(access_approval==token,'setup_approval_changed');saved['access_approval']=token;checkpoint(state,system)
            if saved['access_approval'] is None:
                return {'status':'review_required','phase':'access','local_enabled':True,'review':access['review']}
            need(saved['access_approval']==token,'setup_approval_changed')
            # The private owner attempt reconciles its native receipt before
            # replay. An uncertain result never generates another grant ID.
            result=owner_call(system,state,'access-local-apply',{'plan':access['plan'],'approval':token})
            if not result.get('authorized'):
                return {'status':'pending','phase':'access','local_enabled':True,'result':result}
            saved['phase']='complete';checkpoint(state,system)
    need(saved['phase']=='complete' and local_selection(state,system)==plan['enabled'],'local_control_incomplete')
    return {'status':'complete','phase':'complete','local_enabled':plan['enabled'],
        'original_operation_control_retained':True,'observed':owner_call(system,state,'readiness',{})}


def local_main(arguments=None,*,_system=None):
    parser=argparse.ArgumentParser(prog='climax configure local',description='Enable or disable local command submission without losing original-operation controls.')
    parser.add_argument('action',choices=['enable','disable','resume','replan','status']);parser.add_argument('--json',action='store_true')
    args=parser.parse_args(arguments);system=_system or i.System();output=(lambda text:print(text,file=sys.stderr)) if args.json else print
    with _entry(system,'guided_local_control',preview=args.action=='status',held=_system is not None) as observed:
        if args.action=='status':
            result={'local_enabled':local_selection(observed,system),'observed':{'readiness':'not_observed'}}
        else:
            if args.action=='resume':
                saved=load_state(system).get('guided_local_control');need(saved is not None,'local_original_missing')
                plan,approval=saved['plan'],saved['approval']
            else:
                planned=replan_local_control(system) if args.action=='replan' else local_control_plan(args.action=='enable',system);plan=planned['plan']
                approval=confirm_review(planned['review'],interactive=sys.stdin.isatty(),output_fn=output)
                if planned.get('access_only'):
                    root_approval=load_state(system)['guided_local_control']['approval']
                    result=apply_local_control(plan,root_approval,system,access_approval=approval)
                else:result=apply_local_control(plan,approval,system)
            if args.action=='resume':result=apply_local_control(plan,approval,system)
            if result.get('status')=='review_required' and sys.stdin.isatty():
                try:
                    approved=confirm_review(result['review'],interactive=True,output_fn=output)
                    result=apply_local_control(plan,approval,system,access_approval=approved)
                except SetupCancelled:result=decline_local_access(system)
    if args.json:print(json.dumps(result,sort_keys=True,indent=2))
    elif args.action=='status' or result.get('status')=='complete':
        print('Local submissions: '+('enabled' if result['local_enabled'] else 'disabled')+'.')
        if result['local_enabled']:print('Use climax access to check current permissions.')
    else:print('CLImax local control: '+result['status']+'.')
    return 0


def decline_local_access(system):
    """Close an unapproved optional grant review after the availability change.

    This never abandons an approved or outcome-unknown native operation. The
    endpoint remains enabled; native consent stays exactly as it already was.
    A later enable can review access again, and disable remains available.
    """
    state=load_state(system);saved=state.get('guided_local_control')
    need(saved is not None and saved['phase']=='access' and saved.get('access_approval') is None
        and saved.get('access') is not None and saved.get('access_replan') is None,'local_original_resume_required')
    saved['access_declined']=True;saved['phase']='complete';checkpoint(state,system)
    need(local_selection(state,system) is True,'local_control_incomplete')
    return {'status':'complete','phase':'complete','local_enabled':True,'new_permission_granted':False,
        'original_operation_control_retained':True,'observed':owner_call(system,state,'readiness',{})}


def _update_main(arguments=None,*,_system=None):
    parser=argparse.ArgumentParser(prog='climax update',description='Review and apply a coherent CLImax code or host-runtime update.')
    parser.add_argument('--artifact',type=Path);parser.add_argument('--resume',action='store_true')
    parser.add_argument('--release',help='published release tag; default: latest published production release')
    parser.add_argument('--archive-sha256',help='independently approved SHA-256 of the published update archive')
    parser.add_argument('--manifest-sha256',help='approved manifest SHA-256 for an explicit artifact')
    parser.add_argument('--qualification-sha256',help='approved evidence SHA-256 only for an artifact with a historical sidecar')
    parser.add_argument('--tunnel-client',choices=('cloudflare','openai'),action='append',
        help='Include this private client in the published update, retaining installed clients.')
    parser.add_argument('--yes',action='store_true',help='consent to the displayed verified update review')
    parser.add_argument('--plan',action='store_true');parser.add_argument('--approve');parser.add_argument('--json',action='store_true')
    parser.add_argument('--plan-file',type=Path);parser.add_argument('--save-plan',type=Path)
    parser.add_argument('--retention',choices=['preserve','selected-recovery'])
    parser.add_argument('--startup-wait-seconds',type=int,metavar='SECONDS',
        help='explicit caller wait (or reuse a previously approved choice): positive seconds wait for ordered completion; 0 opts into a snapshot and possible resume; frozen into the plan')
    parser.add_argument('--publisher-wait-seconds',type=int,metavar='SECONDS',
        help='explicit positive parent publisher observation window, separately frozen into this update plan; omission keeps 180 seconds and does not reuse another plan choice')
    parser.add_argument('--postcommit-wait-seconds',type=int,metavar='SECONDS',
        help='explicit positive activation-status observation window, requires explicit publisher-wait-seconds on a new plan; omission keeps 120 seconds')
    parser.add_argument('--initial-ready-wait-seconds',type=int,metavar='SECONDS',help='positive initial Broker/Supervisor ready observation; separately reviewed service policy')
    parsed=parser.parse_args(arguments);system=_system or i.System();output=(lambda text:print(text,file=sys.stderr)) if parsed.json else print
    online = not parsed.resume and parsed.artifact is None and parsed.plan_file is None
    _approved_artifact(parsed,system,internal=_system is not None)
    need(parsed.archive_sha256 is None or online, 'release_source_conflict')
    if online and not parsed.plan:
        from release_delivery import SHA
        need(parsed.archive_sha256 is not None and SHA.fullmatch(parsed.archive_sha256),
             'release_independent_digest_required')
    need(not parsed.tunnel_client or not parsed.resume and parsed.artifact is None and parsed.plan_file is None,
         'release_source_conflict')
    if not parsed.resume and parsed.artifact is not None and not parsed.plan:
        # This rejection is intentionally before the lifecycle lease, including
        # before any pending checkpoint could be recovered.
        path=system.path(i.absolute(parsed.artifact))/'manifest.json'
        i.require_guided_update_reader(json.loads(path.read_bytes()),PRESERVING_UPDATE)
    with _entry(system,'guided_update',preview=parsed.plan,held=_system is not None) as observed:
        if parsed.resume:
            need(parsed.artifact is None and parsed.release is None and not parsed.plan and parsed.approve is None and parsed.plan_file is None and parsed.save_plan is None and parsed.retention is None and parsed.startup_wait_seconds is None and parsed.publisher_wait_seconds is None and parsed.postcommit_wait_seconds is None and parsed.initial_ready_wait_seconds is None,'guided_update_resume_original')
            result=_resume_update(load_state(system),system)
        else:
            need(parsed.artifact is None or parsed.plan_file is None,'setup_artifact_or_plan_required')
            need(parsed.release is None or parsed.artifact is None and parsed.plan_file is None,'release_source_conflict')
            if parsed.artifact is None and parsed.plan_file is None:
                # A remote fetch expands the cache and can require credentials.
                # An executable preview therefore consumes an acquired artifact.
                need(not parsed.plan,'update_preview_requires_local_artifact')
                from release_delivery import acquire
                import release_compatibility
                from runtime_contract import tunnel_clients
                with i.installed_inputs_scope(system) as (_,record,selected_release,manifest):
                    clients=sorted(set(tunnel_clients(manifest))|set(parsed.tunnel_client or []))
                    policy=release_compatibility.validate_policy(json.loads((selected_release/'compatibility.json').read_bytes()),allow_legacy=False)
                    broker_format=policy['domains']['broker']['store_format']
                acquired=acquire(system.path('/var/cache/climax/packages'),release=parsed.release or 'latest',
                    expected_sha256=parsed.archive_sha256,purpose=record.get('purpose','production'),
                    broker_format=broker_format,clients=clients)
                parsed.artifact=Path(acquired['artifact'])
                parsed.manifest_sha256=acquired['manifest_sha256']
                parsed.qualification_sha256=acquired['qualification_sha256']
            need(parsed.plan_file is None or parsed.retention is None,'guided_update_retention_frozen')
            need(parsed.plan_file is None or parsed.startup_wait_seconds is None,'startup_observation_frozen')
            need(parsed.plan_file is None or parsed.publisher_wait_seconds is None,'publisher_observation_frozen')
            need(parsed.plan_file is None or parsed.postcommit_wait_seconds is None,'postcommit_observation_frozen')
            need(parsed.plan_file is None or parsed.initial_ready_wait_seconds is None,'initial_ready_observation_frozen')
            seconds=(startup_wait_choice(system,parsed.startup_wait_seconds,interactive=sys.stdin.isatty(),output_fn=output)
                if parsed.plan_file is None and (observed if parsed.plan else load_state(system))['setup']['phase']!='installed' else parsed.startup_wait_seconds)
            planned=saved_plan(parsed.plan_file,system) if parsed.plan_file else update_plan(parsed.artifact,system,
                retention=parsed.retention or 'preserve',startup_wait_seconds=seconds,publisher_wait_seconds=parsed.publisher_wait_seconds,postcommit_wait_seconds=parsed.postcommit_wait_seconds,initial_ready_wait_seconds=parsed.initial_ready_wait_seconds)
            result=reviewed_release(parsed,planned,system,output,update_review,apply_update)
    if parsed.json or parsed.plan:print(json.dumps(result,sort_keys=True,indent=2))
    elif result.get('application_state')=='installed_unconfigured':print('CLImax updated. Execution is unconfigured.')
    else:print('CLImax update completed. Selected services passed startup checks. Native data, identities and operation history were retained.')
    return 0


def _update_failure(error,*,json_output=False,original_resume=False,package_entry=False):
    """Only validated in-process root evidence can say publication committed."""
    import host
    if isinstance(error,SetupCancelled):
        result={'status':'paused','error':{'code':'setup_cancelled'}};code=2
    else:
        diagnostic=host.cohort_diagnostic(error);pending=i.startup_pending(diagnostic)
        result={'status':'pending' if pending else 'blocked','error':diagnostic};code=2 if pending else 1
    recovery=result['error'].get('recovery')
    problem=lifecycle_problem(error)
    if problem:result['prerequisite']=problem
    if recovery==dict(operation='code_update',publication='committed',original_operation_required=True):
        guidance='Update publication committed. Selected-service startup completion was not confirmed. Run sudo climax repair to continue. To resume the saved update explicitly, use sudo climax update --resume --json. Recovery does not resubmit workloads.'
    elif original_resume:
        guidance='Reconcile the saved update with sudo climax update --resume --json before planning another update. Unacknowledged completion does not mean that effects did not occur.'
    else:
        guidance='Inspect saved progress with climax setup status --json before choosing the next action.'
    if package_entry:
        guidance='Rerun the same verified downloaded package with --repair to resume its saved request. Until selection completes, the older installed command cannot read this update. Identities and original operation history are retained.'
    result['guidance']=guidance
    if isinstance(error,i.StartupObservationRequired):
        result['configuration_required']='startup_wait_seconds'
        result['guidance']=guidance='No startup wait policy is configured. Set --startup-wait-seconds SECONDS when creating the plan: positive seconds for synchronous completion; 0 explicitly opts into pending/resume. No new update effects were started.'
    if result['status']=='pending':
        result['guidance']=guidance='Started services continue initialization. Caller observation ended without confirming readiness; this is not a service-health failure. '+guidance
    if problem:
        # Neither refusal proves the existence of a resumable request.
        if problem['code'] in ('predecessor_idle_fence_required','lifecycle_approval_changed'):
            guidance=problem['message']
        else:guidance=problem['message']+' '+guidance
        result['guidance']=guidance
    if json_output:print(json.dumps(result,sort_keys=True))
    else:print('CLImax update paused: '+host.canonical(result['error']).decode()+'\n'+guidance,file=sys.stderr)
    return code


def update_main(arguments=None):
    argv=list(sys.argv[1:] if arguments is None else arguments)
    try:return _update_main(argv)
    except (SetupCancelled,ValueError,OSError,subprocess.SubprocessError) as error:
        return _update_failure(error,json_output='--json' in argv,original_resume='--resume' in argv)


def recover_main(arguments=None):
    parser=argparse.ArgumentParser(prog='climax recover',description='Resume the saved lifecycle or review a stopped runtime refresh.')
    parser.add_argument('--json',action='store_true')
    parsed=parser.parse_args(arguments)
    try:return _repair_main(['--json'] if parsed.json else [],recover=True)
    except (SetupCancelled,ValueError,OSError,subprocess.SubprocessError) as error:
        return _update_failure(error,json_output=parsed.json,original_resume=True)


def original_configuration(state,identity):
    """Authenticate both saved owners, without deriving a replacement plan."""
    import guided_connections as g
    need(type(identity) is str and g.REQUEST.fullmatch(identity),'original_change_identity')
    _,change=g._configuration_state(state)
    need(change is not None and change['identity']==identity and change['phase'] in ('publication','complete'),
         'original_change_required')
    planned=change['plans'].get('publication');saved=state.get('guided_reconfiguration')
    need(type(planned) is dict and type(saved) is dict and saved.get('plan')==planned.get('plan')
         and saved.get('approval')==planned.get('review',{}).get('approval_token')
         ==change['approvals'].get('publication')==i.digest(i.canonical(saved['plan'])),
         'original_change_approval_changed')
    plan=saved['plan'];cohort=state.get('cohort_switch',{})
    need(plan.get('schema')=='climax.guided-reconfiguration/1' and
         cohort.get('operation')=='configuration' and cohort.get('transaction')==plan['request']['transaction_id']
         and cohort.get('request')==plan['request'] and cohort.get('package')==plan['package']
         and cohort.get('reconfigure')==plan['change']
         and plan['request']['current']==cohort['old']['release']==plan['previous_release'],
         'original_change_transaction_changed')
    need(change['phase']!='complete' or cohort.get('phase')=='complete','original_change_completion_changed')
    return change,plan,cohort


def _correction_commitment(link):
    return i.digest(i.canonical({key:link[key] for key in ('original','transaction','plan')}))


def _correction_original(state, identity, reader_sha, approval):
    """Recover the immutable original root by revision, under the named repair."""
    from installer_state_adapter import SelectedState, current_state, logical_identity
    need(type(state) is SelectedState,'installer_storage_required')
    link=state.get('corrective_transaction')
    if link is None:
        change,plan,original=original_configuration(state,identity)
        return change,plan,original
    need(link['approval']==approval==_correction_commitment(link)
         and link['plan']['reader_sha256']==reader_sha and link['plan']['guided']==identity,
         'original_change_approval_changed')
    ref=link['original'];root=state.store.root_at(ref['revision'])
    need(root['refs'].get('cohort_switch')==ref['snapshot_id']
         and i.digest(state.selector_raw)==link['plan']['database_selector_sha256']
         and logical_identity(root)[0]==link['plan']['root_sha256'],
         'original_change_transaction_changed')
    historical=current_state(state.store,root=root)
    previous,plan,original=original_configuration(historical,identity)
    import guided_connections as g
    _,change=g._configuration_state(state)
    need(original['transaction']==ref['transaction'] and logical_identity(original)[0]==ref['sha256']
         and state['guided_reconfiguration']==historical['guided_reconfiguration']
         and change is not None and change['phase'] in ('publication','complete')
         and all(change[key]==previous[key] for key in ('identity','choices','plans','approvals'))
         and {k:v for k,v in change['completed'].items() if k!='publication'}==previous['completed'],
         'original_change_approval_changed')
    return change,plan,original


def _correction_image_sha(saved):
    """Approve the static projection independently of its crash-recovery cursor."""
    from installer_state_adapter import logical_identity
    return logical_identity({k:v for k,v in saved.items()
        if k not in ('phase','completed','activation_digest')})[0]


def corrective_result(link,release_sha):
    """Both journal owners record one result for the selected release."""
    return dict(configuration_published=True,release_switched=False,release_sha256=release_sha,
        services_start_requested=False,readiness='not_observed',stores_preserved=True,qualification=False,
        execution_disabled=False,original_change=link['plan']['guided'],original_transaction=link['original']['transaction'],
        original_publication='interrupted',corrective_transaction=link['transaction'],
        repair_reader_sha256=link['plan']['reader_sha256'],native_child_sha256=release_sha,remote_carrier_held=True)


def _linked_configuration(system,state,change,plan,original,manifest,reader_sha,approval,preview,stopped):
    import completion_storage as completion
    import host
    import runtime_host
    from installer_state_adapter import (logical_identity,prepare_corrective_completion,
        consume_corrective_handoff,finish_completion,finish_corrective_original)
    locator=original['locator'];role=locator['accounts']['host'];release_sha=plan['request']['current']
    release=system.path(i.RELEASES/release_sha)
    native=system.path(Path(locator['layout']['host_root'])/'lifecycle')
    def record(path):
        raw=i.file_bytes(path,system,uid=role['uid'],mode=0o600,limit=host.MAX_FRAME)
        value=json.loads(raw)
        need(type(value) is dict and i.canonical(value)==raw,'original_change_native_changed')
        return value
    raw=i.file_bytes(system.path(locator['layout']['desired_view']),system,uid=locator['accounts']['operator']['uid'],mode=0o600,limit=262144)
    need(i.digest(raw)==original['configuration_sha256']==plan['change']['desired_sha256'],
         'original_change_configuration_changed')
    configuration=json.loads(raw);units=original['publication']['units']
    original_request=i.cohort_native_request(state,original,plan['request'],configuration,units,manifest,reconfigure=plan['change'])
    pending=native/'transition.json';archive=native/'pending-intents'/(original['transaction']+'.interrupted.json')
    link=state.get('corrective_transaction')
    # Before the cutter's atomic replacement, the old intent is still the
    # authoritative source. Afterwards only its immutable archived bytes qualify.
    old_intent=record(archive if completion.present(archive) else pending)
    old_sha=i.digest(i.canonical(old_intent))
    need(old_intent.get('request')==original_request and old_intent.get('old')==original['old']
         and old_intent.get('schema')=='climax.activation-transition/1'
         and type(old_intent.get('activation')) is dict
         and i.digest(i.canonical(old_intent['activation']))==original['activation_digest'],
         'original_change_native_changed')
    system.configuration_carrier_held()
    def reviewed(link):
        subject={k:link[k] for k in ('original','transaction','plan')}
        return {'status':'review_required','original_change':change['identity'],'original_transaction':original['transaction'],
            'corrective_transaction':link['transaction'],'plan':subject,
            'review':review('Complete the interrupted configuration through a linked transaction',
                ['Preserve the original interrupted native request and its approved configuration.',
                 'Publish the current measured runtime with the same installed release.'],
                ['Reserve separate completion capacity. Start local services after verified completion.',
                 'Keep remote carriers held for separate authorization narrowing.'],subject)}
    if link is None:
        need(change['phase']=='publication' and completion.present(system.path(completion.GUARD)),
             'original_change_guard_required')
        # A preview uses the held read-only root and trusted installed code.
        # Approval repeats the exact measurement under stopped-owner exclusion.
        leases=(nullcontext((None,None,stopped)) if preview else
                completion.stopped_leases(system,locator,stopped,include_lifecycle=True))
        with leases as (_,_,check):
            if preview:check()
            features=original_request['cohort']['deployment']['features']
            receipt=runtime_host.capture(release,manifest,features)
            reference=dict(transaction=original['transaction'],revision=state.engine_revision,
                snapshot_id=state.store.root()['refs']['cohort_switch'],sha256=logical_identity(original)[0])
            scope=dict(schema='climax.configuration-correction/1',guided=change['identity'],reader_sha256=reader_sha,
                original_approval=change['approvals']['publication'],original_intent_sha256=old_sha,
                runtime_sha256=i.digest(i.canonical(receipt)),database_selector_sha256=i.digest(state.selector_raw),
                root_sha256=logical_identity(state.store.root())[0])
            transaction='correct-'+i.digest(i.canonical([reference,scope]))[:32]
            request=dict(plan['request'],transaction_id=transaction)
            saved,coupled=i.corrective_cohort_projection(system,state,original,request,manifest,raw,receipt,
                **({'observe_only':True} if preview else {}))
            target=i.corrective_native_activation(old_intent,coupled)
            scope.update(request_sha256=i.digest(i.canonical(coupled)),projection_sha256=_correction_image_sha(saved),
                activation_sha256=i.digest(i.canonical(target)))
            link=dict(original=reference,transaction=transaction,plan=scope)
            token=_correction_commitment(link);check()
        if preview:return reviewed(link)
        system.corrective_native_fence(release,manifest,locator,old_sha,original_request,coupled,stopped,verify_only=True)
        need(approval==token,'original_change_approval_changed')
        state['corrective_transaction']=dict(link,approval=token)
    else:
        need(link['plan']['original_intent_sha256']==old_sha,'original_change_native_changed')
        saved=state['cohort_switch']
        need(saved.get('corrects')==original['transaction'] and saved['transaction']==link['transaction']
             and _correction_image_sha(saved)==link['plan']['projection_sha256'],'original_change_transaction_changed')
        coupled=i.cohort_native_request(state,saved,saved['request'],configuration,units,manifest,reconfigure=plan['change'])
        need(i.digest(i.canonical(coupled))==link['plan']['request_sha256'],'original_change_native_changed')
        if preview:return reviewed(link)
    if saved['phase']!='complete':
        need(change['phase']=='publication' and state['completion_lifecycle']['phase']=='prepared'
             and completion.present(system.path(completion.GUARD)),'original_change_guard_required')
        stopped()
        bound=completion.setup_handoff_bound(host.activation_api().publication_capacity_bound(),saved)
        prepare_corrective_completion(system,state,original,saved,bound,old_intent=old_intent,coupled=coupled)
        if completion.present(pending) and record(pending)==old_intent:
            consume_corrective_handoff(system,state)
        def verify_prefix():
            checked,native_request=i.corrective_cohort_projection(system,state,original,saved['request'],
                                                                   manifest,raw,saved['runtime_host'])
            need(_correction_image_sha(checked)==link['plan']['projection_sha256'] and native_request==coupled,
                 'original_change_transaction_changed')
        system.corrective_native_fence(release,manifest,locator,old_sha,original_request,coupled,stopped,
                                      verify_prefix=verify_prefix)
    if (saved['phase']!='complete' or state['completion_lifecycle']['phase']!='complete'
            or not state['storage_completion'].get('released')):
        i._switch_release(Path(plan['package']),None,system,reconfigure=plan['change'],corrective_approval=approval)
        state=load_state(system)
    change=state['guided_configuration'];result=corrective_result(link,release_sha)
    need(change['phase']=='complete' and change['completed'].get('publication')==result
         and state['completion_lifecycle']['phase']=='complete' and not completion.present(system.path(completion.GUARD))
         and state['storage_completion'].get('released') is True,'original_change_completion_changed')
    saved=state['cohort_switch'];digest=link['plan']['activation_sha256']
    receipt=record(native/'transactions'/(link['transaction']+'.json'))
    need(saved['phase']=='complete' and saved.get('activation_digest')==digest
         and receipt['request']==coupled and receipt['result']['activation_digest']==digest
         and not completion.present(pending) and record(archive)==old_intent
         and not completion.present(native/'transactions'/(original['transaction']+'.json')),
         'original_change_completion_changed')
    selected=system.current_status(release,manifest,locator)
    need(selected.get('current_bound') is True and selected['activation_digest']==digest
         and selected.get('runtime_host')==coupled['runtime_host'],'original_change_native_changed')
    finish_completion(system,state,saved)
    finish_corrective_original(system,state,saved)
    system.configuration_carrier_held()
    system.start_cohort_services(release,locator,[unit for unit in units if unit!='climax-connections.service'])
    observed=system.setup_readiness(release,manifest,locator,execution='climax-host.service' in units)
    system.configuration_carrier_held()
    return dict(result,phase='complete',transaction_status='complete',observed=observed)


def repair_original_configuration(system,artifact,identity,*,preview=False,corrective_approval=None):
    """Corrected root publisher; the original package still owns native effects.

    Carrier startup stays deferred, persistently, until a separately reviewed
    narrowing publication. Do not use this entrance as an upgrade operation.
    """
    import guided_connections as g,completion_storage as completion
    correcting=preview or corrective_approval is not None
    need(not preview or corrective_approval is None,'original_change_approval_changed')
    package=system.path(i.absolute(artifact));reader_sha=verify_repair_entry(system,artifact)
    def owners(state):
        if correcting:
            token=state.get('corrective_transaction',{}).get('approval') if preview else corrective_approval
            return _correction_original(state,identity,reader_sha,token)
        return original_configuration(state,identity)
    with i.installed_code_scope(package,reader_sha) as reader:
        manifest=reader.check(package,reader_sha)
        from installer_state_adapter import require_storage_command_contract
        require_storage_command_contract(manifest)
        # Read-only admission precedes guard recovery. An operator-supplied ID
        # alone never authorizes resolution of an unidentifiable pending DB.
        def admit_original(observed):
            _,saved_plan,saved_cohort=owners(observed)
            original=system.path(i.absolute(saved_plan['package']))
            with i.installed_code_scope(original,saved_plan['request']['current']) as old_code:
                old=old_code.check(original,saved_plan['request']['current'])
                require_storage_command_contract(old)
                need(old['platform']==manifest['platform'],'original_change_reader_incompatible')
            funding=observed.get('completion_lifecycle',{})
            need(funding.get('owner_transaction')==saved_cohort['transaction']
                 and funding.get('owner')=='cohort','original_change_funding_changed')
        journal=system.path(i.CONFIG/'install-transaction.json')
        if not journal.with_name(journal.name+'.pending').exists():
            with i.checkpoint_observation(journal,system) as observed:admit_original(observed)
        def admit_pending(observed):
            need(not preview,'installer_checkpoint_pending')
            admit_original(observed)
            if correcting and observed.get('corrective_transaction') is None:
                # The first link write may be hot. Verify the exact approval on
                # the authenticated preimage before permitting original DB replay.
                _,saved_plan,saved_cohort=owners(observed)
                expected=system.path(i.RELEASES/saved_plan['request']['current'])
                with i.installed_code_scope(expected,saved_plan['request']['current']) as old_code:
                    selected=old_code.check(expected,saved_plan['request']['current'])
                    reviewed=_linked_configuration(system,observed,observed['guided_configuration'],saved_plan,saved_cohort,
                        selected,reader_sha,None,True,check_stopped)
                    need(reviewed['review']['approval_token']==corrective_approval,'original_change_approval_changed')
        def check_stopped():
            import host
            if not preview:system.installer_lease_check()
            need(all(system.inactive(unit) for unit in i.OWNED_UNITS),'cohort_owner_live_or_unknown')
            host.require_workload_drained()
            system.configuration_carrier_held()
        with (i.checkpoint_observation(journal,system) if preview else
              lifecycle_lease(system,admit_replayed_state=admit_pending)) as observed:
            state=observed if preview else load_state(system)
            change,plan,cohort=owners(state)
            original=system.path(i.absolute(plan['package']));original_sha=plan['request']['current']
            with i.installed_code_scope(original,original_sha) as child:
                old_manifest=child.check(original,original_sha)
                require_storage_command_contract(old_manifest)
                need(old_manifest['platform']==manifest['platform'] and
                     (correcting or old_manifest['runtime_python']==manifest['runtime_python']),
                     'original_change_reader_incompatible')
                old_assets={r['path']:r['sha256'] for r in old_manifest['files']}
                assets={r['path']:r['sha256'] for r in manifest['files']}
                need(correcting or all(assets.get(name)==digest for name,digest in old_assets.items()
                         if name.startswith('bin/') and name!='bin/climax'),
                     'original_change_native_incompatible')
                funding=state.get('completion_lifecycle',{})
                need(funding.get('owner')=='cohort' and funding.get('owner_transaction')==cohort['transaction']
                     and funding.get('target_sha256')==original_sha,
                     'original_change_funding_changed')
                if correcting:
                    selected=system.path(i.RELEASES/original_sha)
                    with i.installed_code_scope(selected,original_sha) as installed:
                        need(installed.check(selected,original_sha)==old_manifest,'original_change_reader_incompatible')
                        return _linked_configuration(system,state,change,plan,cohort,old_manifest,reader_sha,
                            corrective_approval,preview,check_stopped)
                if cohort['phase']!='complete':
                    need(completion.present(system.path(completion.GUARD)),
                         'original_change_guard_required')
                    with ExitStack() as stack:
                        prepared=completion._prepared_handoff(funding,stack,
                            runtime_host=cohort.get('runtime_host'),manifest=old_manifest)
                        need(prepared==cohort.get('completion_runtime'),'original_change_funding_changed')
                locator=cohort['locator'];root=Path(locator['layout']['host_root'])
                raw=i.file_bytes(system.path(locator['layout']['desired_view']),system,
                    uid=locator['accounts']['operator']['uid'],mode=0o600,limit=262144)
                need(i.digest(raw)==cohort['configuration_sha256']==plan['change']['desired_sha256'],
                     'original_change_configuration_changed')
                configuration=json.loads(raw);units=cohort['publication']['units']
                coupled=i.cohort_native_request(state,cohort,plan['request'],configuration,units,
                                                old_manifest,reconfigure=plan['change'])
                transition=system.path(root/'lifecycle/transition.json')
                receipt=system.path(root/'lifecycle/transactions'/(cohort['transaction']+'.json'))
                owner=locator['accounts']['host']['uid']
                if transition.exists():
                    intent=json.loads(i.file_bytes(transition,system,uid=owner,mode=0o600))
                    need(intent.get('schema')=='climax.activation-transition/1' and intent['request']==coupled
                         and intent['old']==cohort['old'],'original_change_native_changed')
                    digest=i.digest(i.canonical(intent['activation']))
                    binding=json.loads(i.file_bytes(system.path(root/'installation.json'),system,uid=owner,mode=0o600))
                    need(binding in (intent['old'],intent['new']),'original_change_native_changed')
                else:
                    completed=json.loads(i.file_bytes(receipt,system,uid=owner,mode=0o600))
                    need(completed['request']==coupled,'original_change_native_changed')
                    digest=completed['result']['activation_digest']
                paths=[row['path'] for row in cohort['files']]
                need(cohort['completed']==paths[:len(cohort['completed'])]
                     and (cohort.get('activation_digest') is None or
                          cohort['activation_digest']==digest and cohort['completed']==paths),
                     'original_change_native_changed')
                for row in cohort['files']:
                    if row['kind']=='connection_projection':
                        i.verify_connection_projection(row,system,final=row['path'] in cohort['completed'])
                    elif row['after_hex'] is not None:
                        path=system.path(row['path'])
                        actual=i.file_bytes(path,system,uid=row['uid'],mode=row['mode']) if path.exists() or path.is_symlink() else None
                        after=i.payload_bytes(row['after_hex'])
                        need(actual==after if row['path'] in cohort['completed'] else
                             actual in (None if row['before_hex'] is None else i.payload_bytes(row['before_hex']),after),
                             'managed_file_changed')
                before,after,certificate=completion._handoff_documents(cohort['completion_runtime'],digest)
                selector=system.path(completion.RUNTIME)
                actual=i.file_bytes(selector,system,mode=0o444,limit=completion.LIMIT) if completion.present(selector) else None
                need(actual in (before,after),'completion_setup_runtime_changed')
                if before is not None and actual==before:
                    need(completion.identity(selector.lstat())==cohort['completion_runtime']['identity'],
                         'completion_setup_runtime_replaced')
                if change['phase']=='complete':
                    result=change['completed']['publication']
                    need(result.get('repair_reader_sha256')==reader_sha,'original_change_reader_changed')
                    need(not transition.exists() and cohort['phase']=='complete'
                         and funding.get('phase')=='complete'
                         and not completion.present(system.path(completion.GUARD)),
                         'original_change_completion_changed')
                    selected=system.current_status(original,old_manifest,locator)
                    need(selected.get('current_bound') is True and selected.get('activation_digest')==digest,
                         'original_change_native_changed')
                    system.configuration_carrier_held()
                else:
                    import host
                    def stopped():
                        system.installer_lease_check()
                        need(all(system.inactive(unit) for unit in i.OWNED_UNITS),
                             'cohort_owner_live_or_unknown')
                        host.require_workload_drained()
                        child.check(original,original_sha);reader.check(package,reader_sha)
                    # Existing exclusion proves actual stopped workload/launcher
                    # state, not merely process absence. The native child takes
                    # these same leases again at the original publication.
                    with completion.stopped_leases(system,locator,stopped,include_lifecycle=True) as (_,_,check):
                        check()
                        system.hold_configuration_carrier()
                    result=apply_reconfiguration(plan,change['approvals']['publication'],system,start=False)
                    state=load_state(system);change,_,cohort=original_configuration(state,identity)
                    need(cohort['phase']=='complete' and
                         state['completion_lifecycle'].get('phase')=='complete'
                         and not completion.present(system.path(completion.GUARD))
                         and state.get('storage_completion',{}).get('released') is True,
                         'original_change_completion_changed')
                    system.configuration_carrier_held()
                    child.check(original,original_sha);reader.check(package,reader_sha)
                    result.update(original_change=identity,repair_reader_sha256=reader_sha,
                        native_child_sha256=original_sha,remote_carrier_held=True)
                    g._advance(system,change,'complete',result)
                units=cohort['publication']['units']
                system.start_cohort_services(original,cohort['locator'],
                    [unit for unit in units if unit!='climax-connections.service'])
                observed=system.setup_readiness(original,old_manifest,cohort['locator'],
                    execution='climax-host.service' in units)
                system.configuration_carrier_held()
                return dict(result,phase='complete',transaction_status='complete',observed=observed,remote_carrier_held=True,
                    guidance='Remote carriers remain stopped behind a persistent unresolved systemd requirement. Keep this hold until a separate explicit native configuration narrows the dedicated Cloudflare subjects and its effective authorization and Access policy are verified.')


def _repair_main(arguments=None,*,recover=False):
    parser=argparse.ArgumentParser(prog='climax repair',allow_abbrev=False,description='Resume the original lifecycle or repair a committed update without replaying operations.')
    parser.add_argument('--artifact',type=Path,help='verified repair package, needed when installed code predates this recovery path')
    parser.add_argument('--plan',action='store_true');parser.add_argument('--yes',action='store_true')
    parser.add_argument('--json',action='store_true')
    parser.add_argument('--original-change')
    parser.add_argument('--approve-correction',metavar='TOKEN',help='approve the linked request shown by --original-change ID --plan')
    parsed=parser.parse_args(arguments);system=i.System()
    output=(lambda text:print(text,file=sys.stderr)) if parsed.json else print
    need(parsed.approve_correction is None or parsed.original_change is not None,'original_change_artifact_required')
    if parsed.original_change is not None:
        need(parsed.artifact is not None and not parsed.yes and not (parsed.plan and parsed.approve_correction is not None),
             'original_change_artifact_required')
        options={'preview':True} if parsed.plan else (
            {'corrective_approval':parsed.approve_correction} if parsed.approve_correction is not None else {})
        result=repair_original_configuration(system,parsed.artifact,parsed.original_change,**options)
        if parsed.plan:
            print(json.dumps(result,sort_keys=True,indent=2));return 0
        if parsed.json:print(json.dumps(result,sort_keys=True,indent=2))
        else:
            if result.get('corrective_transaction'):
                print('Configuration completed through '+result['corrective_transaction']+'. The original native publication remains interrupted.')
            else:print('Original configuration '+parsed.original_change+' committed.')
            print('Remote carriers remain stopped pending separate founder-only reconciliation.')
            print('Local execution readiness: '+str(result['observed'].get('execution_ready',False)).lower()+'.')
        return 0 if result['observed'].get('management_available') and result['observed'].get('execution_ready') else 2
    reader_sha=verify_repair_entry(system,parsed.artifact) if parsed.artifact is not None else None
    route=None;route_options={};extra=['--json'] if parsed.json else []
    with _entry(system,'repair',preview=parsed.plan,reader_sha=reader_sha) as observed:
        state=observed if parsed.plan else load_state(system)
        marker=state.get('lifecycle_repair')
        if marker is not None and marker['phase']!='complete':
            need(not parsed.plan,'lifecycle_repair_original_required')
            need(parsed.artifact is None or reader_sha==marker['plan']['request']['current'],
                 'lifecycle_repair_original_required')
            result=_apply_repair(marker['plan'],marker['approval'],system)
        elif state.get('guided_update',{}).get('plan',{}).get('schema') in ('climax.guided-update/7',PRESERVING_UPDATE) \
                and _update_start_completion(state.get('guided_update')) is not True:
            # The new package, not the old selected reader, owns this saved
            # request until selection and startup both settle. Never regenerate
            # an ID or infer that a pre-switch interruption had no effects.
            saved=state['guided_update'];need(not parsed.plan,'guided_update_resume_original')
            need(parsed.artifact is None or reader_sha==saved['plan']['request']['current'],
                 'lifecycle_repair_original_required')
            result=_resume_update(state,system,matching=recover)
        elif state['setup']['phase']=='installed':
            cohort=state.get('cohort_switch',{})
            continuing=cohort.get('operation')=='staged_install' and (cohort['phase']!='complete'
                or 'storage_completion' in state and not state['storage_completion'].get('released'))
            if not continuing and (state['phase']=='uninstalled_retained' or reader_sha and reader_sha!=setup_release(state)):
                action='reinstall' if state['phase']=='uninstalled_retained' else 'update'
                planned=staged_plan(state,system,action,parsed.artifact,package_entry=reader_sha is not None)
                if parsed.plan:result=planned
                else:
                    approval=confirm_review(planned['review'],interactive=sys.stdin.isatty(),output_fn=output,
                        approval=reviewed_consent(planned['review'],output) if parsed.yes else None)
                    result=apply_staged(planned['plan'],approval,system,action)
            else:result=repair_install_only(system,state,artifact=parsed.artifact,preview=parsed.plan)
            return _render_result(result,json_output=parsed.json or parsed.plan)
        elif state['setup']['phase']!='complete':
            if parsed.artifact is not None:
                result=repair_incomplete_setup(system,state,parsed.artifact,reader_sha,parsed,output)
                _render_result(result,json_output=parsed.json or parsed.plan)
                if parsed.plan:return 0
                if result.get('phase')!='complete':return 2
                return 0 if result.get('management_available') and (not result.get('local_enabled') or result.get('execution_ready')) else 1
            need(not parsed.plan,'guided_setup_resume_required')
            system._setup_yes=parsed.yes
            result=resume(system,interactive=sys.stdin.isatty(),output_fn=output)
            return _render_result(result,json_output=parsed.json)
        elif state.get('guided_retention',{}).get('phase','complete')!='complete':
            need(not parsed.plan and parsed.artifact is None,'cohort_resume_required')
            route=(retention_main,['--resume',*extra])
        elif state['phase']=='uninstalled_retained':
            route=(reactivation_main,[*(['--artifact',str(parsed.artifact)] if parsed.artifact is not None else []),
                *(['--plan'] if parsed.plan else []),*(['--yes'] if parsed.yes else []),*extra])
            if parsed.artifact is not None:route_options={'package_entry':True}
        elif state['phase']=='reactivating_retained' or state.get('guided_reactivation',{}).get('phase','complete')!='complete':
            saved=state.get('guided_reactivation');need(not parsed.plan,'reactivation_resume_original')
            need(parsed.artifact is None or saved is not None and i.absolute(parsed.artifact)==Path(saved['plan']['package']),
                 'lifecycle_repair_original_required')
            route=(reactivation_main,['--resume',*extra])
        elif state.get('guided_local_control',{}).get('phase','complete')!='complete':
            need(not parsed.plan and parsed.artifact is None,'local_original_resume_required')
            route=(local_main,['resume',*extra])
        else:
            cohort=state.get('cohort_switch') or {}
            unfinished=cohort.get('phase') not in (None,'complete','aborted')
            if unfinished or recover and _update_start_completion(state.get('guided_update')) is False:
                need(parsed.artifact is None and not parsed.plan,'cohort_resume_required')
                if unfinished and cohort.get('operation')=='configuration':
                    original=state.get('guided_reconfiguration')
                    need(original is not None,'advanced_cohort_request_requires_original_resume')
                    result=apply_reconfiguration(original['plan'],original['approval'],system)
                else:
                    try:result=_resume_update(state,system,matching=True)
                    except (ValueError,OSError,subprocess.SubprocessError) as error:
                        return _update_failure(error,json_output=parsed.json,original_resume=True)
            elif _update_start_completion(state.get('guided_update')) is False:
                origin=repair_origin(state)
                locator,binding,release,manifest=i.installed_inputs(system)
                original=state['guided_update'];_completed_update_identity(state,original['plan'],original['approval'],system)
                artifact=parsed.artifact or release
                planned=update_plan(artifact,system,repair=origin,package_entry=parsed.artifact is not None)
                if parsed.plan:result=planned
                else:
                    approval=confirm_review(planned['review'],interactive=sys.stdin.isatty(),output_fn=output,
                        approval=reviewed_consent(planned['review'],output) if parsed.yes else None)
                    result=_apply_repair(planned['plan'],approval,system)
            else:
                if parsed.artifact is None and not recover and not parsed.plan:
                    observed=status(system)
                    if observed.get('management_available') and (observed.get('local_enabled') is False or observed.get('execution_ready')):
                        return _render_result(observed,json_output=parsed.json)
                _,_,release,_=i.installed_inputs(system)
                if parsed.artifact is None:
                    route=(_update_main,['--artifact',str(i.RELEASES/release.name),*(['--plan'] if parsed.plan else []),
                        *(['--yes'] if parsed.yes else []),*extra])
                else:
                    planned=update_plan(parsed.artifact,system,package_entry=True)
                    if parsed.plan:result=planned
                    else:
                        approval=confirm_review(planned['review'],interactive=sys.stdin.isatty(),output_fn=output,
                            approval=reviewed_consent(planned['review'],output) if parsed.yes else None)
                        result=apply_update(planned['plan'],approval,system)
        if route:return route[0](route[1],_system=system,**route_options)
    if parsed.json or parsed.plan:print(json.dumps(result,sort_keys=True,indent=2))
    else:print('CLImax repair completed. Original update history, identities, settings and operation receipts were preserved; selected services passed startup checks.')
    return 0


def repair_main(arguments=None):
    argv=list(sys.argv[1:] if arguments is None else arguments)
    try:return _repair_main(argv)
    except (SetupCancelled,ValueError,OSError,subprocess.SubprocessError) as error:
        original=next((argv[n+1] for n,word in enumerate(argv[:-1]) if word=='--original-change'),None)
        original=next((word.partition('=')[2] for word in argv if word.startswith('--original-change=')),original)
        if original is not None:
            import host,re
            result={'status':'blocked','error':host.cohort_diagnostic(error,root_controller=True),
                'stage':'original_configuration_recovery',
                'guidance':'Use the same verified successor package with --repair --original-change ID. The original transaction remains owned; do not plan an update or enable remote services.'}
            message=result['error']['code']
            if message=='runtime_host_refresh_required':
                result['guidance']=('The saved runtime receipt failed verification against the current host. '
                    'Keep the original transaction and carrier hold in place. '
                    'Review the linked same-release transaction with --original-change ID --plan before approving it.')
                message+='\n'+result['guidance']
            if re.fullmatch('[0-9a-f]{32}',original):result['original_change']=original
            print(json.dumps(result,sort_keys=True) if '--json' in argv else message,
                  file=sys.stdout if '--json' in argv else sys.stderr)
            return 1
        return _update_failure(error,json_output='--json' in argv,original_resume=True,
            package_entry=any(value=='--artifact' or value.startswith('--artifact=') for value in argv))


def defaults():
    operator=os.environ.get('SUDO_USER')
    if not operator or operator=='root':operator=pwd.getpwuid(os.getuid()).pw_name if os.getuid()!=0 else None
    result={'purpose':'production','local_execution':True,'material_capacity_bytes':256*1024**2,
        'executables':[{'name':'shell','path':'/usr/bin/bash','role':'interpreter'}],'shell_name':'shell','allow_workspace_write':True,
        'timeout_ms':10000,'cpu_ms':10000,'memory_bytes':256*1024**2,'pids':32,'open_files':256,
        'disk_bytes':16*1024**2,'output_bytes':65536,'authorization_lifetime':{'kind':'until_revoked'},
        'schema':'climax.setup-choices/2'}
    if operator:result.update(operator=operator,display_name=operator)
    return result


def simple_choices(base,*,skip_setup=False,interactive=True,input_fn=input):
    """The installation review covers the default mode. --skip-setup defers execution."""
    chosen=copy.deepcopy(base)
    if interactive and not chosen.get('operator'):
        try:operator=input_fn('Existing operator login: ').strip()
        except (EOFError,KeyboardInterrupt):raise SetupCancelled('Setup paused.') from None
        from setup_questions import LOGIN
        need(LOGIN.fullmatch(operator) is not None,'setup_operator_name')
        chosen['operator']=operator
        chosen.setdefault('display_name',operator)
    if chosen.get('schema')=='climax.setup-choices/2':
        chosen.update(schema='climax.setup-choices/3',idle_transport='v2')
    if skip_setup:chosen['local_execution']=False
    return validate_choices(chosen)


def _main(arguments=None,*,portable_document=None,portable_material=None,reviewed_plan=None):
    argv=list(sys.argv[1:] if arguments is None else arguments)
    if len(argv)==2 and argv[0]=='--native-step':
        need(argv[1] in OWNER_STEPS,'setup_native_step')
        import host
        try:
            from arch_gpt.configuration import decode
            result=owner_step(argv[1],decode(sys.stdin.buffer.read(262145)))
        except Exception as error:
            envelope={'schema':'climax.setup-step-error/1','step':argv[1],'error':host.cohort_diagnostic(error)}
            print('CLIMAX_STARTUP_ERROR='+host.canonical(envelope).decode(),file=sys.stderr,flush=True)
            return 1
        print(json.dumps(result,sort_keys=True,separators=(',',':')));return 0
    if argv and argv[0] in ['material-source','material-verify']:
        need(len(argv)==1,'setup_material_arguments');print(json.dumps(material_gate(argv[0])));return 0
    parser=argparse.ArgumentParser(prog='climax setup',allow_abbrev=False,description='Guided CLImax setup, resumable without supplying internal identifiers.')
    parser.add_argument('action',nargs='?',default='apply',choices=['plan','apply','resume','enable-execution','replan-access','status'])
    parser.add_argument('--artifact',type=Path);parser.add_argument('--choices',type=Path)
    parser.add_argument('--defer-connections',action='store_true',help='Import local settings now and leave connections unchanged')
    parser.add_argument('--import',dest='import_path',type=Path,help='Adopt settings with a fresh local identity')
    parser.add_argument('--key-file',type=Path,help='Private backup key file, never the key itself')
    parser.add_argument('--encrypted',action='store_true',help='Ask privately for the backup passphrase')
    parser.add_argument('--non-interactive',action='store_true',help='Pause when a review has no matching approval')
    parser.add_argument('--manifest-sha256',help='approved manifest SHA-256 for an explicit artifact')
    parser.add_argument('--qualification-sha256',help='approved evidence SHA-256 only for an artifact with a historical sidecar')
    parser.add_argument('--purpose',choices=['production','qualification'])
    parser.add_argument('--skip-setup',action='store_true',help='install without optional local execution or remote connections')
    parser.add_argument('--advanced',action='store_true',help='review individual execution resource and transport settings')
    parser.add_argument('--yes',action='store_true',help='consent to displayed installation reviews; never supplies provider credentials')
    parser.add_argument('--plan-file',type=Path);parser.add_argument('--save-plan',type=Path)
    parser.add_argument('--approve',action='append',default=[],metavar='STEP=TOKEN');parser.add_argument('--json',action='store_true')
    parser.add_argument('--startup-wait-seconds',type=int,metavar='SECONDS',
        help='explicit caller wait (or reuse a previously approved choice): positive seconds wait for ordered completion; 0 opts into a snapshot and possible resume; frozen into the setup plan')
    parser.add_argument('--initial-ready-wait-seconds',type=int,metavar='SECONDS',help='positive initial Broker/Supervisor ready observation; separately reviewed service policy')
    parsed=parser.parse_args(argv);system=i.System();approvals={};system._setup_yes=parsed.yes
    if parsed.import_path:
        need(not (parsed.non_interactive and parsed.encrypted), 'private_key_file_required')
        need(portable_document is None and parsed.action in ('plan','apply'), 'setup_import_scope')
        import portable_cli
        portable_document,material=portable_cli.read_input(parsed.import_path,parsed.key_file,parsed.encrypted)
    else:
        need(not parsed.key_file and not parsed.encrypted,'setup_import_required')
        material=portable_material or {}
    need(not parsed.defer_connections or portable_document is not None, 'setup_import_required')
    if portable_document is not None:
        import portable
        portable.check_expiry(portable_document,int(time.time()*1000))
        need(not any((parsed.yes,parsed.advanced,parsed.choices,parsed.plan_file,parsed.skip_setup)),
             'import_requires_explicit_review')
    parsed.plan=parsed.action=='plan'
    parsed.resume=parsed.action=='resume'
    need(parsed.action in ('plan','apply') or parsed.artifact is None and parsed.plan_file is None,'setup_choices_frozen')
    need(parsed.artifact is None or parsed.plan_file is None,'setup_artifact_or_plan_required')
    need(parsed.save_plan is None or parsed.plan,'setup_save_plan_requires_plan')
    _approved_artifact(parsed,system)
    need(not parsed.skip_setup or parsed.action in ('plan','apply') and not parsed.advanced and parsed.choices is None,'setup_skip_choices_conflict')
    need(parsed.action in ('plan','apply') or parsed.purpose is None and parsed.choices is None and not parsed.advanced,
         'setup_choices_frozen')
    need(parsed.action in ('plan','apply','enable-execution') or parsed.startup_wait_seconds is None,'startup_observation_frozen')
    need(parsed.action in ('plan','apply','enable-execution') or parsed.initial_ready_wait_seconds is None,'initial_ready_observation_frozen')
    for item in parsed.approve:
        key,separator,value=item.partition('=');need(separator and key not in approvals,'setup_approval');approvals[key]=value
    interactive=sys.stdin.isatty() and not parsed.non_interactive;output=(lambda text:print(text,file=sys.stderr)) if parsed.json else print
    with (nullcontext() if parsed.action in ('plan','status') else
          lifecycle_lease(system,owner=('setup','guided_reactivation'))):
        # Retained installs are deliberately restored, never sent down the fresh
        # account/genesis path. The saved restore intent wins on every retry.
        journal=system.path(i.CONFIG/'install-transaction.json')
        pending=journal.with_name(journal.name+'.pending')
        if parsed.action=='plan' and (pending.exists() or pending.is_symlink()):
            raise ValueError('installer_checkpoint_pending')
        if parsed.action not in ('status','enable-execution') and journal.exists():
            with (i.checkpoint_observation(journal,system) if parsed.action=='plan' else
                  nullcontext(i.recover_checkpoint(journal,system))) as existing:
                if 'setup' in existing:_validate_setup_state(existing,system)
            if existing['phase'] in ['uninstalled_retained','reactivating_retained'] or existing.get('guided_reactivation',{}).get('phase','complete')!='complete':
                need(not parsed.skip_setup or existing['setup']['phase']=='installed','setup_skip_existing_retained_installation')
                need(parsed.startup_wait_seconds is None and parsed.initial_ready_wait_seconds is None,'reactivation_uses_retained_choices')
                need(parsed.choices is None and portable_document is None,'reactivation_uses_retained_choices')
                pending=existing.get('guided_reactivation',{}).get('phase','complete')!='complete'
                need(not pending or parsed.action!='plan','reactivation_resume_original')
                forwarded=['--resume'] if pending else ['--plan'] if parsed.action=='plan' else []
                if not pending:
                    for key in ['artifact','manifest_sha256','qualification_sha256','plan_file','save_plan']:
                        value=getattr(parsed,key)
                        if value is not None:forwarded+=['--'+key.replace('_','-'),str(value)]
                    if approvals.get('reactivation'):forwarded+=['--approve',approvals['reactivation']]
                    if parsed.yes:forwarded+=['--yes']
                if parsed.json:forwarded+=['--json']
                return reactivation_main(forwarded,_system=system)
        if parsed.action=='status':
            result=status(system)
        else:
            if parsed.action=='resume':result=resume(system,interactive=interactive,output_fn=output,approvals=approvals)
            elif parsed.action=='enable-execution':
                result=enable_execution(system,interactive=interactive,output_fn=output,approvals=approvals,
                    startup_wait_seconds=parsed.startup_wait_seconds,initial_ready_wait_seconds=parsed.initial_ready_wait_seconds,
                    portable_document=portable_document,reviewed_plan=reviewed_plan)
            elif parsed.action=='replan-access':
                result=replan_setup_access(system)
                if interactive:result=run_setup(system,interactive=True,output_fn=output,approvals=approvals)
            else:
                need((parsed.artifact is None)!=(parsed.plan_file is None),'setup_artifact_or_plan_required')
                if parsed.plan_file:
                    need(parsed.startup_wait_seconds is None,'startup_observation_frozen')
                    need(parsed.initial_ready_wait_seconds is None,'initial_ready_observation_frozen')
                    need(parsed.choices is None and parsed.purpose is None and not parsed.advanced and not parsed.skip_setup,
                         'setup_plan_choices_conflict');planned=saved_plan(parsed.plan_file,system)
                    need(set(planned)=={'plan','plan_sha256','review'} and planned['plan_sha256']==i.digest(i.canonical(planned['plan']))
                        and planned['review']==initial_review(planned['plan']),'setup_plan_file')
                else:
                    with i.setup_preflight_stage('choices'):
                        base=json.loads(parsed.choices.read_bytes()) if parsed.choices else defaults()
                        if parsed.purpose:base['purpose']=parsed.purpose
                        chosen=(collect_setup(base,interactive=interactive and parsed.advanced,output_fn=output)
                            if parsed.advanced or parsed.choices else
                            simple_choices(base,skip_setup=parsed.skip_setup,interactive=interactive and not parsed.yes))
                    deferred=parsed.skip_setup or (not parsed.advanced and parsed.choices is None and not chosen['local_execution'])
                    seconds=(parsed.startup_wait_seconds if deferred else
                        startup_wait_choice(system,parsed.startup_wait_seconds,interactive=interactive,output_fn=output))
                    planned=make_plan(parsed.artifact,chosen,system,startup_wait_seconds=seconds,initial_ready_wait_seconds=parsed.initial_ready_wait_seconds,install_only=deferred,
                        **({'portable_document':portable_document} if portable_document is not None else {}))
                    if parsed.manifest_sha256 is not None:
                        need(planned['plan']['release_sha256']==parsed.manifest_sha256 and
                             planned['plan'].get('qualification_sha256')==parsed.qualification_sha256,
                             'release_approval_mismatch')
                if parsed.action=='plan':
                    result=planned
                    if parsed.save_plan:save_plan(parsed.save_plan,planned,system)
                else:
                    need(not (parsed.yes and 'adoption' in planned['plan']), 'import_requires_explicit_review')
                    accepted=confirm_review(planned['review'],interactive=interactive,output_fn=output,
                        approval=approvals.get('installation') or (reviewed_consent(planned['review'],output) if parsed.yes else None))
                    resources(planned['plan'],accepted,system)
                    result=run_setup(system,interactive=interactive,output_fn=output,approvals=approvals)
    if parsed.action=='resume' and result.get('onboarding_status')=='pending' and interactive:
        from operator_service import onboarding_cli
        result=onboarding_cli(system,output_fn=output,interactive=True)
    if (portable_document is not None and parsed.action in ('apply','enable-execution')
            and result.get('phase')=='complete' and result.get('management_available')
            and (not result.get('local_enabled') or result.get('execution_ready'))):
        import portable_cli
        return portable_cli.finish(system,portable_document,material,interactive,parsed.json,
                                   defer_connections=parsed.defer_connections)
    rendered=_render_result(result,json_output=parsed.json or parsed.action=='plan')
    if parsed.action not in ('status','plan'):
        if result.get('phase')=='installed' and result.get('local_management_available'):return 0
        if result.get('phase')!='complete':return 2
        if not result.get('management_available') or result.get('local_enabled') is True and not result.get('execution_ready'):return 1
    return rendered


def _render_result(result,*,json_output=False):
    if json_output:print(json.dumps(result,sort_keys=True,indent=2))
    else:
        if result.get('lifecycle_phase')=='uninstalled_retained':
            print('CLImax is uninstalled. User data, identities and history are retained. Run sudo climax reinstall to restore the app.')
        elif result.get('application_state')=='installed_unconfigured':
            print('CLImax is installed. Execution and provider setup are optional.')
        elif result.get('phase')=='complete':
            print('CLImax is installed.')
            if result.get('local_enabled'):
                print('Initial local access: '+('approved' if result.get('local_access_initially_authorized') else 'not granted')+
                      '. Use climax access to check current permissions.')
            print('Manage provider connections with sudo climax configure.')
        elif result.get('phase') == 'not_started':
            print('No setup record found. Use the verified installer for a new installation.')
        else:
            print('CLImax setup is at the ' + result.get('phase','planned').replace('_', ' ') + ' stage.')
        management=('local installation commands available' if result.get('local_management_available') else
            'available' if result.get('management_available') else 'not available')
        print('Management: '+management+'. Execution service: '+('ready' if result.get('execution_ready') else 'not ready')+'.')
        if result.get('phase')=='complete' and result.get('installed') and result.get('local_enabled') is not None:
            print('Local submissions: '+('enabled' if result['local_enabled'] else 'disabled')+'.')
        progress=result.get('update')
        if progress:
            if progress['publication']=='not_confirmed' and progress['startup']=='complete':
                print('Last update: startup completed. No matching current update.')
            else:
                print('Update publication: '+progress['publication'].replace('_',' ')+'. Startup: '+progress['startup']+'.')
            if progress.get('last_error'):print('Last update error: '+progress['last_error']['code'])
            if progress.get('prerequisite'):print(progress['prerequisite']['message'])
        if result.get('prerequisites'):print('Completion storage: '+result['prerequisites']['completion_storage']+'.')
        if result.get('next_command'):print('Next action: '+result['next_command'])
        if not result.get('execution_ready') and 'readiness' in result:
            import host
            reason=result['readiness']
            reason=reason if isinstance(reason,str) and reason in host.READINESS_REASONS and reason!='observed' else 'not_execution_ready'
            print('Current execution readiness: '+reason+'.')
        if (result.get('waiting') or {}).get('kind')=='completion_capacity':
            print('Setup is paused before service start because completion storage could not be prepared. Run sudo climax repair to retry after resolving the reported prerequisite.')
        elif result.get('waiting'):print('A review is waiting. Run sudo climax setup resume to continue.')
        if result.get('last_error'):print('Last setup error: '+result['last_error']['code'])
    return 0


def _preflight_diagnostic(error,diagnostic):
    """Add root-operator observations without widening a child-service frame."""
    detail=i.setup_preflight_diagnostic(error)
    if detail is None:return None
    code=detail.get('code',diagnostic['code']);probe=None
    if detail['stage']=='choices' and isinstance(error,SetupInputError):code='setup_choices_invalid'
    if detail['stage'] in ('package','runtime_closure','runtime_abi'):
        from runtime_host import setup_runtime_diagnostic
        runtime=setup_runtime_diagnostic(error)
        if runtime:
            code=runtime.get('code',code);probe=runtime.get('probe')
    return dict(schema='climax.setup-preflight-diagnostic/1',stage=detail['stage'],code=code,
                **({'probe':probe} if probe is not None else {}))


def main(arguments=None,*,portable_document=None,portable_material=None,reviewed_plan=None):
    """Use the same safe reporting boundary for imported and standalone setup.

    A CLI failure is not evidence that effects did not happen. Keep any proven
    recovery/context from the existing diagnostic; never infer replay safety.
    Parser exits and programmer faults retain their existing exception behavior.
    """
    argv=list(sys.argv[1:] if arguments is None else arguments)
    configuration_required=False
    try:
        if portable_document is not None:
            return _main(argv,portable_document=portable_document,portable_material=portable_material,reviewed_plan=reviewed_plan)
        return _main(argv)
    except SetupCancelled:
        result={'status':'paused','error':{'code':'setup_cancelled'}}
        message='Setup paused.'
        code=2
    except (ValueError,OSError,subprocess.SubprocessError) as error:
        import host
        configuration_required=isinstance(error,i.StartupObservationRequired)
        diagnostic=host.cohort_diagnostic(error,root_controller=os.geteuid()==0)
        pending=i.startup_pending(diagnostic)
        result={'status':'pending' if pending else 'blocked','error':diagnostic}
        if os.geteuid()==0:
            result['installer_state']=i.installation_snapshot(i.System())
            unit=getattr(error,'_climax_setup_unit',None)
            context=diagnostic.get('context',{})
            if (isinstance(error,host.StartupFailure) and unit in ('climax-authority.service','climax-host.service')
                    and context.get('role')=='systemd' and context.get('action') in ('enable','start')):
                result['service_command']={'unit':unit,'action':context['action']}
        message='CLImax setup paused: '+host.canonical(diagnostic).decode()
        if isinstance(error,SetupInputError):
            message=str(error)
        if isinstance(error,PortableInputError):
            import portable_cli
            message=portable_cli.GUIDANCE.get(str(error),str(error).replace('_',' '))
            result['error']={'code':str(error)}
        if 'installer_state' in result:
            message+='\nInstaller state: '+host.canonical(result['installer_state']).decode()
        problem=lifecycle_problem(error)
        if problem:
            result['prerequisite']=problem
            message+='\n'+problem['message']
        preflight=_preflight_diagnostic(error,diagnostic)
        if preflight is not None:
            result['setup_preflight']=preflight
            message+='; setup preflight: '+host.canonical(preflight).decode()
        code=2 if pending else 1
    result['guidance']='Inspect saved progress with climax setup status --json before choosing the next action.'
    if 'service_command' in result:
        command=result['service_command']
        result['guidance']=(f"Could not confirm systemctl {command['action']} {command['unit']}. "
                            f"Inspect sudo systemctl status {command['unit']}. "+result['guidance'])
    if configuration_required:
        result['configuration_required']='startup_wait_seconds'
        result['guidance']='No startup wait policy is configured. Set --startup-wait-seconds SECONDS when creating the setup plan: positive seconds for synchronous completion; 0 explicitly opts into pending/resume. No new installation effects were started.'
    if result['status']=='pending':
        result['guidance']='Started services continue initialization. Resume the saved setup with sudo climax setup resume --json to continue ordered steps; no service-health failure was established.'
    if '--json' in argv:print(json.dumps(result,sort_keys=True))
    else:print(message+'\n'+result['guidance'],file=sys.stderr)
    return code


if __name__=='__main__':raise SystemExit(main())
