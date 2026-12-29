"""Explicit code recovery linked to an already committed native continuity intent.

Root maintenance only. No native mutation, credential or permission API is added.
Bootstrap executes this manifest-covered module from an explicitly trusted,
qualified immutable candidate; self-checking is NOT a substitute for pre-exec trust.
"""
from __future__ import annotations
import argparse
import base64
import zlib
import copy
from contextlib import contextmanager
import json
from pathlib import Path
import sys
sys.path.insert(0,str(Path(__file__).absolute().parent))
import install as i

SCHEMA='climax.continuity-code-recovery/1'
SUCCESSOR_SCHEMA='climax.continuity-code-recovery/2'
OBSERVED_SUCCESSOR_SCHEMA='climax.continuity-code-recovery/3'
SUCCESSOR_SCHEMAS=(SUCCESSOR_SCHEMA,OBSERVED_SUCCESSOR_SCHEMA)
ORIGIN_FIELDS=('request','operation','reconfigure','phase','old','status','locator','transaction','package',
    'files','completed','publication','configuration_sha256','enrollment_sha256','cohort_sha256',
    'stop_scope_sha256','safe_stop','runtime_host','configuration_cas','activation_digest',
    'continuity_receipt','continuity_authority')

def origin(state):
    saved=state.get('cohort_switch');guided=state.get('guided_reconfiguration')
    if isinstance(saved,dict) and isinstance(saved.get('recovery_code'),dict):
        original_guided=saved['recovery_code'].get('original_guided')
        i.need(saved.get('continuity_phase')=='complete' or guided==original_guided,'code_recovery_original_changed')
        guided=original_guided
    i.need(isinstance(saved,dict) and saved.get('phase')=='complete'
        and saved.get('operation')=='configuration' and isinstance(saved.get('files'),list), 'code_recovery_original_required')
    change=i.validate_continuity_change(saved['reconfigure']['continuity'])
    i.need(change['original_request'] is not None and isinstance(guided,dict)
        and guided.get('approval')==i.digest(i.canonical(guided.get('plan')))
        and guided['plan']['request']==saved['request'] and guided['plan']['change']==saved['reconfigure'],
        'code_recovery_original_changed')
    i.need(saved.get('continuity_phase') in ('authority_adopted','complete')
        and saved.get('continuity_authority',{}).get('version')==3,'code_recovery_adoption_required')
    from local_cli import management_result
    receipt=management_result(saved.get('continuity_receipt'),{'request':change['original_request'],
        'review':{'principal':{'principal_id':change['authority']['actor']}}})
    authority=saved['continuity_authority']
    i.need(set(authority)=={'schema','control_revision','actor','version','fence_revision'}
        and authority['schema']=='climax.session-continuity-observation/1'
        and type(authority['control_revision']) is int and authority['control_revision']>=receipt['committed_revision']
        and authority['actor']==change['authority']['actor'],'code_recovery_original_observation')
    i.need(receipt['object_ids']==[] and receipt['committed_revision']==authority['fence_revision'],
        'code_recovery_original_receipt')
    return saved,dict(guided=copy.deepcopy(guided),cohort={key:copy.deepcopy(saved.get(key)) for key in ORIGIN_FIELDS})

def validate_plan(plan):
    fields={'schema','origin_sha256','code','configuration','native_receipt','native_observation','native_config_sha256'}
    successor=isinstance(plan,dict) and plan.get('schema') in SUCCESSOR_SCHEMAS
    observed=isinstance(plan,dict) and plan.get('schema')==OBSERVED_SUCCESSOR_SCHEMA
    required=fields|({'previous'} if successor else set())|({'publisher_observation'} if observed else set())
    optional={'initial_ready_observation'}|({'postcommit_observation'} if observed else set())
    i.need(isinstance(plan,dict) and required<=set(plan)<=required|optional
        and plan['schema'] in (SCHEMA,*SUCCESSOR_SCHEMAS) and i.DIGEST.fullmatch(plan['origin_sha256']) is not None,'code_recovery_plan')
    if observed:
        i.need(i.validate_startup_observation(plan['publisher_observation'])['wait_ms']>0,'publisher_observation_policy')
        if 'postcommit_observation' in plan:
            i.need(i.validate_startup_observation(plan['postcommit_observation'])['wait_ms']>0,'postcommit_observation_policy')
    if 'initial_ready_observation' in plan:i.validate_initial_ready_observation(plan['initial_ready_observation'])
    code=plan['code'];import setup
    setup.validate_update_plan(code)
    request=code['request']
    import host,re
    host.activation_api().validate_request(request)
    token=request['transaction_id']
    i.need(re.fullmatch('update-[0-9a-f]{32}',token) is not None
        and code['request_path']==str(setup.PRIVATE/(token+'.json'))
        and request['qualification']=={'path':str(setup.PRIVATE/(token+'-qualification.json')),
            'sha256':i.digest(i.canonical(code['evidence']))},'code_recovery_plan_paths')
    i.need(code['schema']=='climax.guided-update/1' and request['fallback'] is None
        and request['mode']=='active' and request['candidate']==request['current']
        and code['previous_release']!=request['current'],'code_recovery_code_scope')
    c=plan['configuration']
    i.need(isinstance(c,dict) and set(c)=={'control_revision','desired_revision','desired_sha256'}
        and all(type(c[k]) is int and c[k]>=0 for k in ('control_revision','desired_revision'))
        and isinstance(c['desired_sha256'],str) and i.DIGEST.fullmatch(c['desired_sha256'])
        and isinstance(plan['native_config_sha256'],str) and i.DIGEST.fullmatch(plan['native_config_sha256']), 'code_recovery_configuration')
    if successor:
        previous=plan['previous']
        i.need(type(previous) is dict and set(previous)=={'transaction','entry_sha256','slot_sha256','activation_digest',
            'record_sha256','selector_sha256','database_identity'} and isinstance(previous['transaction'],str)
            and all(isinstance(previous[k],str) and i.DIGEST.fullmatch(previous[k]) for k in
                ('entry_sha256','slot_sha256','activation_digest','record_sha256','selector_sha256'))
            and isinstance(previous['database_identity'],dict),'code_successor_plan')
    return plan

def _origin_fields(state,plan):
    validate_plan(plan);saved,binding=origin(state)
    i.need(i.logical_digest(binding)==plan['origin_sha256']
        and saved['continuity_receipt']==plan['native_receipt']
        and saved['continuity_authority']==plan['native_observation'],'code_recovery_original_changed')
    request=plan['code']['request'];old=saved['request']
    i.need(all(request.get(k)==old.get(k) for k in ('enabled_writes','required_recovery','authority','purpose'))
        and plan['configuration']['control_revision']==saved['continuity_authority']['control_revision']
        and plan['configuration']['desired_revision']==saved['reconfigure']['desired_revision']
        and plan['configuration']['desired_sha256']==saved['reconfigure']['desired_sha256']
        and plan['native_config_sha256']==i.digest(i.payload_bytes(saved['reconfigure']['continuity']['after_hex'])),
        'code_recovery_scope_changed')
    return saved

def _successor_retention(state,plan,saved):
    """One authenticated predecessor, not a caller waiver or history walk.

    Native activation adds exactly candidate (fallback is forbidden here).
    Previously committed predecessor requests are immutable history evidence;
    their fixed original scope is checked without recursively walking ancestors.
    """
    from installer_state_adapter import COMPLETED_CODE_NAMESPACE,lookup_history,completed_code_receipt
    slot=saved.get('recovery_code');previous=plan['previous']
    if isinstance(slot,dict) and slot.get('plan')!=plan:
        i.need(i.logical_digest(slot)==previous['slot_sha256'],'code_successor_predecessor_changed')
        oldslot=slot;publication=None
    else:
        entry=lookup_history(state,COMPLETED_CODE_NAMESPACE,previous['transaction'])
        i.need(entry is not None and i.logical_digest(entry)==previous['entry_sha256'],'code_successor_history_changed')
        completed_code_receipt(previous['transaction'],entry)
        oldslot=entry['original_slot'];publication=entry['publication']
    oldplan=oldslot['plan'];_origin_fields(state,oldplan)
    old=oldplan['code']['request'];child=oldslot.get('cohort',{})
    i.need(oldslot['approval']==i.digest(i.canonical(oldplan)) and child.get('request')==old
        and child.get('phase')=='complete' and child.get('transaction')==previous['transaction']
        and child.get('activation_digest')==previous['activation_digest'],'code_successor_predecessor_changed')
    expected=sorted(set(old['retained']+[old['current']]))
    i.need((oldplan['schema']!=SCHEMA or old['retained']==saved['request']['retained'])
        and set(saved['request']['retained'])<=set(old['retained'])
        and plan['code']['request']['retained']==expected
        and (publication is None or publication['activation']['retained']==expected),'code_recovery_scope_changed')
    return expected

def validate_origin(state,plan):
    saved=_origin_fields(state,plan)
    if plan['schema'] in SUCCESSOR_SCHEMAS:_successor_retention(state,plan,saved)
    else:i.need(plan['code']['request']['retained']==saved['request']['retained'],'code_recovery_scope_changed')
    return saved

def code_slot(state,request,package,plan):
    """Private typed context for the existing publisher; never a caller path/flag."""
    saved=validate_origin(state,plan);slot=saved.get('recovery_code')
    i.need(isinstance(slot,dict) and set(slot) in ({'plan','approval','original_guided'},{'plan','approval','original_guided','cohort'})
        and slot.get('plan')==plan and slot.get('approval')==i.digest(i.canonical(plan))
        and request==plan['code']['request'] and str(package)==plan['code']['package'], 'code_recovery_review_changed')
    i.need(request['transaction_id']!=saved['transaction'],'code_recovery_distinct_code_request')
    if plan['schema'] in SUCCESSOR_SCHEMAS:_successor_previous(state,plan)
    return slot

HISTORY_SCHEMA='climax.continuity-history-zlib/1'
HISTORY_LIMIT=16*1024*1024
COMPACTION_SCHEMA='climax.continuity-history-compaction/1'


def history_record(key,value):
    """Read legacy or lossless compact AUDIT evidence, never an admission input."""
    i.need(isinstance(key,str) and isinstance(value,dict),'continuity_history_invalid')
    if value.get('schema')==HISTORY_SCHEMA:
        i.need(set(value)=={'schema','transaction','sha256','bytes','codec','data'}
            and value['transaction']==key and value['codec']=='zlib'
            and type(value['bytes']) is int and 0<value['bytes']<=HISTORY_LIMIT
            and isinstance(value['sha256'],str) and i.DIGEST.fullmatch(value['sha256'])
            and isinstance(value['data'],str) and len(value['data'])<=HISTORY_LIMIT,'continuity_history_invalid')
        try:
            compressed=base64.b64decode(value['data'],validate=True)
            i.need(base64.b64encode(compressed).decode('ascii')==value['data'],'continuity_history_invalid')
            decoder=zlib.decompressobj()
            raw=decoder.decompress(compressed,value['bytes']+1)
            i.need(decoder.eof and not decoder.unconsumed_tail and not decoder.unused_data
                and len(raw)==value['bytes'] and i.digest(raw)==value['sha256'],'continuity_history_invalid')
            record=json.loads(raw)
            i.need(i.canonical(record)==raw,'continuity_history_invalid')
        except (ValueError,TypeError,zlib.error,UnicodeError):raise ValueError('continuity_history_invalid') from None
    else:record=value
    i.need(isinstance(record,dict) and record.get('transaction')==key
        and record.get('phase')=='complete' and record.get('continuity_phase')=='complete'
        and isinstance(record.get('recovery_code'),dict)
        and record['recovery_code'].get('cohort',{}).get('phase')=='complete','continuity_history_incomplete')
    original={'cohort_switch':record,'guided_reconfiguration':record['recovery_code'].get('original_guided')}
    plan=record['recovery_code'].get('plan')
    validate_origin(original,plan)
    code_slot(original,plan['code']['request'],plan['code']['package'],plan)
    i.need(len(i.canonical(record))<=HISTORY_LIMIT,'continuity_history_oversize')
    return record


def compact_history_record(key,record):
    record=history_record(key,record);raw=i.canonical(record)
    value=dict(schema=HISTORY_SCHEMA,transaction=key,sha256=i.digest(raw),bytes=len(raw),codec='zlib',
        data=base64.b64encode(zlib.compress(raw,9)).decode('ascii'))
    i.need(i.canonical(history_record(key,value))==raw,'continuity_history_invalid')
    return value


def archive_completed(state):
    """Audit history only; never consulted to admit or resume a new selection."""
    saved=state.get('cohort_switch')
    if not isinstance(saved,dict) or 'recovery_code' not in saved:return
    i.need(saved.get('phase')=='complete' and saved.get('continuity_phase')=='complete',
        'continuity_original_resume_required')
    plan=saved['recovery_code']['plan'];validate_origin(state,plan)
    i.need(saved['recovery_code'].get('cohort',{}).get('phase')=='complete','code_recovery_selection_pending')
    from installer_state_adapter import SelectedState,lookup_history,stage_history
    if type(state) is SelectedState:
        key=saved['transaction'];record=copy.deepcopy(saved)
        old=lookup_history(state,'continuity_recovery_history',key)
        i.need(old is None or i.logical_digest(old)==i.logical_digest(record),'code_recovery_history_changed')
        stage_history(state,'continuity_recovery_history',key,record)
        return
    history=state.setdefault('continuity_recovery_history',{})
    i.need(isinstance(history,dict),'code_recovery_history')
    key=saved['transaction'];record=copy.deepcopy(saved)
    i.need(key not in history or history_record(key,history[key])==record,'code_recovery_history_changed')
    history[key]=compact_history_record(key,record)


def history_transform(state):
    """Only completed audit representations change; active objects stay exact."""
    result=copy.deepcopy(state);history=result.get('continuity_recovery_history')
    i.need(isinstance(history,dict) and bool(history),'continuity_history_invalid')
    entries=[]
    for key,value in history.items():
        record=history_record(key,value);raw=i.canonical(record)
        encoded=value if value.get('schema')==HISTORY_SCHEMA else compact_history_record(key,record)
        history[key]=encoded
        entries.append(dict(transaction=key,sha256=i.digest(raw),bytes=len(raw)))
    entries.sort(key=lambda row:row['transaction'])
    return result,entries


def history_binding(system):
    """Read installed selection only; no owner invocation or native mutation."""
    locator,record,release,manifest=i.installed_inputs(system)
    active=i.file_bytes(system.path(Path(locator['layout']['host_root'])/'lifecycle/activation.json'),system,
        uid=locator['accounts']['host']['uid'],mode=0o600)
    i.need(i.digest(active)==record['activation_digest'],'activation_stale_epoch')
    return dict(record_sha256=i.digest(i.canonical(record)),activation_sha256=i.digest(active),release=record['release'])


def history_staging_binding(state):
    saved=state.get('cohort_switch',{});guided=state.get('guided_update',{})
    i.need(state.get('phase')=='services_published' and type(state.get('journal_revision')) is int
        and state['journal_revision']>=0 and saved.get('phase')=='staging'
        and saved.get('files') is None and saved.get('completed')==[]
        and saved.get('operation')=='code_update' and saved.get('reconfigure') is None
        and state.get('pending') is None and isinstance(guided.get('plan'),dict)
        and guided.get('approval')==i.digest(i.canonical(guided['plan']))
        and guided['plan']['request']==saved.get('request')
        and saved.get('transaction')==saved['request'].get('transaction_id'), 'continuity_history_staging_required')
    import setup
    setup.validate_update_plan(guided['plan'])
    token=saved['transaction'];plan=guided['plan']
    i.need(plan['package']==saved.get('package') and plan['request_path']==str(setup.PRIVATE/(token+'.json'))
        and saved['request'].get('qualification')=={'path':str(setup.PRIVATE/(token+'-qualification.json')),
            'sha256':i.digest(i.canonical(plan['evidence']))},'continuity_history_staging_required')
    return dict(revision=state['journal_revision'],transaction=saved['transaction'],
        request_sha256=i.digest(i.canonical(saved['request'])),guided_sha256=i.digest(i.canonical(guided)))


def validate_history_plan(plan,candidate):
    i.need(isinstance(plan,dict) and set(plan)=={'schema','candidate','binding','before_sha256','before_bytes','after_sha256','after_bytes',
        'revision','transaction','request_sha256','guided_sha256','entries'} and plan['schema']==COMPACTION_SCHEMA,
        'continuity_history_approval')
    i.need(all(isinstance(plan[k],str) and i.DIGEST.fullmatch(plan[k]) for k in
        ('candidate','before_sha256','after_sha256','request_sha256','guided_sha256'))
        and plan['candidate']==candidate and type(plan['revision']) is int and plan['revision']>=0
        and all(type(plan[k]) is int and 0<plan[k]<=HISTORY_LIMIT for k in ('before_bytes','after_bytes'))
        and plan['after_bytes']<plan['before_bytes'] and isinstance(plan['transaction'],str)
        and isinstance(plan['binding'],dict) and set(plan['binding'])=={'record_sha256','activation_sha256','release'}
        and all(isinstance(v,str) and i.DIGEST.fullmatch(v) for v in plan['binding'].values())
        and isinstance(plan['entries'],list) and bool(plan['entries']), 'continuity_history_approval')
    for row in plan['entries']:
        i.need(isinstance(row,dict) and set(row)=={'transaction','sha256','bytes'} and isinstance(row['transaction'],str)
            and isinstance(row['sha256'],str) and i.DIGEST.fullmatch(row['sha256'])
            and type(row['bytes']) is int and 0<row['bytes']<=HISTORY_LIMIT,'continuity_history_approval')
    i.need([row['transaction'] for row in plan['entries']]==sorted({row['transaction'] for row in plan['entries']}),
        'continuity_history_approval')
    return plan


def history_plan(system,candidate):
    path=system.path(i.CONFIG/'install-transaction.json')
    with i.checkpoint_observation(path,system) as state:
        binding=history_staging_binding(state)
        before=i.canonical(state);after,entries=history_transform(state)
        i.need(after!=state,'continuity_history_already_compact')
        after['journal_revision']=state['journal_revision']+1;raw=i.canonical(after)
        i.need(len(raw)<len(before) and len(raw)<=HISTORY_LIMIT,'cohort_projection_limit')
        plan=dict(schema=COMPACTION_SCHEMA,candidate=candidate,binding=history_binding(system),
            before_sha256=i.digest(before),before_bytes=len(before),after_sha256=i.digest(raw),after_bytes=len(raw),
            **binding,entries=entries)
        validate_history_plan(plan,candidate)
        return {'plan':plan,'review':{'approval_token':i.digest(i.canonical(plan)),
            'effect':'lossless_completed_audit_representation_only','native_effects':False}}


def apply_history_plan(system,plan,approval,candidate):
    validate_history_plan(plan,candidate)
    i.need(approval==i.digest(i.canonical(plan)),'continuity_history_approval')
    i.need(history_binding(system)==plan['binding'],'continuity_history_binding_changed')
    path=system.path(i.CONFIG/'install-transaction.json');pending=path.with_name(path.name+'.pending')
    raw=i.file_bytes(path,system,uid=system.journal_uid,mode=0o600)
    if i.digest(raw)==plan['after_sha256']:
        i.need(not pending.exists() and not pending.is_symlink(),'installer_checkpoint_pending')
        value=json.loads(raw)
        bound=history_staging_binding(value);bound['revision']-=1
        i.need(bound=={k:plan[k] for k in bound},'continuity_history_plan_changed')
        _,entries=history_transform(value)
        i.need(entries==plan['entries'],'continuity_history_invalid')
        return {'history_compacted':True,'already_applied':True,'checkpoint_sha256':plan['after_sha256']}
    i.need(i.digest(raw)==plan['before_sha256'] and len(raw)==plan['before_bytes'],'continuity_history_journal_changed')
    state=json.loads(raw);i.need(i.canonical(state)==raw,'canonical_configuration_required')
    bound=history_staging_binding(state)
    i.need(bound=={k:plan[k] for k in bound},'continuity_history_plan_changed')
    after,entries=history_transform(state);after['journal_revision']=state['journal_revision']+1
    expected=i.canonical(after)
    i.need(entries==plan['entries'] and i.digest(expected)==plan['after_sha256'] and len(expected)==plan['after_bytes']
        and len(expected)<=HISTORY_LIMIT,'continuity_history_plan_changed')
    # Reconcile only the exact planned checkpoint; never discard foreign or
    # truncated pending evidence through generic checkpoint recovery.
    i.need(history_binding(system)==plan['binding'],'continuity_history_binding_changed')
    if pending.exists() or pending.is_symlink():
        raw_pending=i.file_bytes(pending,system,uid=system.journal_uid,mode=0o600)
        i.need(raw_pending==expected,'continuity_history_pending_changed')
        i.recover_checkpoint(path,system)
    else:
        with i.checkpoint_observation(path,system) as observed:
            i.need(i.canonical(observed)==raw,'continuity_history_journal_changed')
        after['journal_revision']=state['journal_revision']
        i.checkpoint(path,after,system)
    i.need(i.file_bytes(path,system,uid=system.journal_uid,mode=0o600)==expected,'continuity_history_checkpoint_changed')
    return {'history_compacted':True,'already_applied':False,'checkpoint_sha256':plan['after_sha256']}


def native_configuration_hash(system,locator):
    raw=i.file_bytes(system.path(Path(locator['layout']['host_root'])/'config/native.json'),system,
        uid=locator['accounts']['host']['uid'],mode=0o600)
    value=json.loads(raw)
    i.need(value.get('continuity_protocol')=='climax.online-continuity/3' and value.get('required_continuity_version')==3,
        'code_recovery_indexed_config')
    return i.digest(raw)

def observe_original(system,locator,release,manifest,saved):
    """Read-only original receipt/version; never invoke native apply."""
    change=saved['reconfigure']['continuity'];request=change['original_request']
    receipt=system.continuity_control(release,manifest,locator,'receipt',request)
    from local_cli import management_result
    receipt=management_result(receipt,{'request':request,'review':{'principal':{'principal_id':change['authority']['actor']}}})
    observed=system.continuity_control(release,manifest,locator,'observe')
    i.need(receipt==saved['continuity_receipt'] and observed==saved['continuity_authority'], 'code_recovery_native_changed')
    return receipt,observed

def _initial_ready_candidate(package,system,policy,expected=None):
    if policy is None:return
    i.validate_initial_ready_observation(policy)
    path=system.path(package)
    if expected is None:expected=i.digest((path/'manifest.json').read_bytes())
    manifest=i.verify_installed_code(path,expected)
    i.require_initial_ready_reader(manifest)


def _prospective_observations(publisher_seconds,postcommit_seconds):
    i.need(publisher_seconds is not None or postcommit_seconds is None,'postcommit_observation_requires_publisher')
    result={}
    for key,seconds in (('publisher_observation',publisher_seconds),('postcommit_observation',postcommit_seconds)):
        if seconds is not None:
            value=i.startup_observation_policy(seconds)
            i.need(value['wait_ms']>0,key+'_policy');result[key]=value
    return result


def _prospective_reader(plan,system):
    if plan['schema']!=OBSERVED_SUCCESSOR_SCHEMA:return
    package=system.path(plan['code']['package'])
    manifest=i.verify_installed_code(package,plan['code']['request']['current'])
    require_successor_reader(package,manifest)


@contextmanager
def publication_observation_scope(system,plan):
    """Only a new /3 approval supplies prospective observation preferences.

    Legacy plans leave the existing separately approved maintenance wrapper
    unchanged. Nested successor -> code calls must agree exactly; no ambient
    wrapper can silently replace a /3 policy. Always restore caller state.
    """
    if plan['schema']!=OBSERVED_SUCCESSOR_SCHEMA:
        yield;return
    validate_plan(plan)
    absent=object();saved={}
    for name,key in (('_publisher_observation','publisher_observation'),('_postcommit_observation','postcommit_observation')):
        old=getattr(system,name,absent);value=plan.get(key)
        i.need(old is absent or old is None or old==value,key+'_nested')
        saved[name]=old
    try:
        system._publisher_observation=copy.deepcopy(plan['publisher_observation'])
        system._postcommit_observation=copy.deepcopy(plan.get('postcommit_observation'))
        yield
    finally:
        for name,old in saved.items():
            if old is absent:delattr(system,name)
            else:setattr(system,name,old)


def make_plan(package,system,*,initial_ready_wait_seconds=None):
    import setup
    policy=(i.validate_initial_ready_observation(i.startup_observation_policy(initial_ready_wait_seconds))
        if initial_ready_wait_seconds is not None else None)
    _initial_ready_candidate(package,system,policy)
    with setup.initial_ready_scope(system,{'initial_ready_observation':policy} if policy is not None else {}):
        return _make_plan(package,system,policy)


def make_successor_plan(package,system,*,initial_ready_wait_seconds=None,publisher_wait_seconds=None,postcommit_wait_seconds=None):
    import setup
    policy=(i.validate_initial_ready_observation(i.startup_observation_policy(initial_ready_wait_seconds))
        if initial_ready_wait_seconds is not None else None)
    _initial_ready_candidate(package,system,policy)
    with setup.initial_ready_scope(system,{'initial_ready_observation':policy} if policy is not None else {}):
        return _make_successor_plan(package,system,policy,_prospective_observations(publisher_wait_seconds,postcommit_wait_seconds))


def apply_code(plan,approval,system):
    import setup
    validate_plan(plan);i.need(approval==i.digest(i.canonical(plan)),'code_recovery_approval')
    _initial_ready_candidate(plan['code']['package'],system,plan.get('initial_ready_observation'),plan['code']['request']['current'])
    _prospective_reader(plan,system)
    with setup.initial_ready_scope(system,plan),publication_observation_scope(system,plan):
        return _apply_code(plan,approval,system)


def apply_successor(plan,approval,system):
    import setup
    validate_plan(plan);i.need(approval==i.digest(i.canonical(plan)),'code_recovery_approval')
    _initial_ready_candidate(plan['code']['package'],system,plan.get('initial_ready_observation'),plan['code']['request']['current'])
    _prospective_reader(plan,system)
    with setup.initial_ready_scope(system,plan),publication_observation_scope(system,plan):
        return _apply_successor(plan,approval,system)


def _make_plan(package,system,initial_ready=None):
    import setup
    # Observation refuses pending root checkpoints; no plan-time recovery.
    with i.checkpoint_observation(system.path(i.CONFIG/'install-transaction.json'),system) as current:
        state=copy.deepcopy(current)
        saved,binding=origin(state)
        i.need(saved['continuity_phase']=='authority_adopted' and 'recovery_code' not in saved
            and state.get('pending') is None,'code_recovery_original_pending')
        i.need(system.inactive('climax-host.service') and system.inactive('climax-connections.service'),'code_recovery_frontend_active')
        with i.installed_inputs_scope(system) as inputs:
            locator,record,release,manifest=inputs
            i.need(record['release']==saved['request']['current'] and record['activation_digest']==saved['activation_digest'],
                'code_recovery_original_selection')
            receipt,observed=observe_original(system,locator,release,manifest,saved)
            configured=system.authority_query(release,locator,'configuration');desired=configured.get('configuration')
            i.need(isinstance(desired,dict),'config_missing')
            code=setup._update_plan(package,system,inputs,preflight_fallback=False)['plan']
            plan=dict(schema=SCHEMA,origin_sha256=i.logical_digest(binding),code=code,
                configuration=dict(control_revision=configured['revision'],desired_revision=desired['desired_revision'],
                    desired_sha256=i.digest(i.canonical(desired['desired']))),native_receipt=receipt,native_observation=observed,
                native_config_sha256=native_configuration_hash(system,locator))
            if initial_ready is not None:plan['initial_ready_observation']=copy.deepcopy(initial_ready)
            validate_origin(state,plan)
            i.need(code['request']['enabled_writes']=={k:v['enabled_writes'] for k,v in
                json.loads(i.file_bytes(system.path(Path(locator['layout']['host_root'])/'lifecycle/activation.json'),system,
                    uid=locator['accounts']['host']['uid'],mode=0o600))['requirements']['domains'].items()},'code_recovery_declarations')
        return {'plan':plan,'review':{'approval_token':i.digest(i.canonical(plan)),
            'effects':['Select only this qualified immutable code under a new code activation transaction.',
                'Preserve the original continuity request, receipt, fence, historical files, declarations, configuration, grants and owners.',
                'Stop the exact managed cohort; do not start frontends or dispatch workloads. Resume only this recovery record.',
                'Original forward continuation is a separate explicit resume-original action; no native migration replay.']+setup.initial_ready_observation_review(plan)}}

def require_successor_reader(package,manifest):
    """No fallback to a SQLite-only reader that cannot interpret schema /2.

    The reviewed candidate must carry these exact executing reader semantics.
    Old readers reject /2 rather than reinterpret it as the first child.
    """
    from installer_state_adapter import require_storage_contract
    require_storage_contract(manifest)
    rows={row['path']:row for row in manifest['files']}
    for name in ('continuity_recovery.py','installer_state_adapter.py'):
        raw=Path(__file__).with_name(name).read_bytes()
        i.need(name in rows and rows[name]['sha256']==i.digest(raw)
            and (package/name).read_bytes()==raw,'code_successor_reader_required')


def _successor_previous(state,plan):
    from installer_state_adapter import SelectedState,COMPLETED_CODE_NAMESPACE,lookup_history,completed_code_receipt
    previous=plan['previous']
    i.need(type(state) is SelectedState and i.digest(state.selector_raw)==previous['selector_sha256']
        and state.store.database_identity()==previous['database_identity'],'code_successor_storage_changed')
    entry=lookup_history(state,COMPLETED_CODE_NAMESPACE,previous['transaction'])
    i.need(entry is not None and i.logical_digest(entry)==previous['entry_sha256'],'code_successor_history_changed')
    receipt=completed_code_receipt(previous['transaction'],entry)
    saved=validate_origin(state,plan);oldslot=entry['original_slot'];oldplan=oldslot['plan'];old=oldslot['cohort']
    _origin_fields(state,oldplan)
    i.need(oldslot['approval']==i.digest(i.canonical(oldplan)) and oldslot['original_guided']==saved['recovery_code']['original_guided']
        and old.get('request')==oldplan['code']['request'] and old.get('operation')=='code_update' and old.get('reconfigure') is None
        and receipt['original_transaction']==saved['transaction']
        and receipt['original_native_request_id']==saved['reconfigure']['continuity']['original_request']['request_id']
        and receipt['origin_sha256']==plan['origin_sha256']
        and receipt['successor_transaction']==plan['code']['request']['transaction_id']
        and receipt['previous_transaction']!=receipt['successor_transaction']
        and receipt['slot_sha256']==previous['slot_sha256']
        and receipt['activation_digest']==previous['activation_digest']==old.get('activation_digest')
        and receipt['record_sha256']==previous['record_sha256']
        and plan['code']['request']['expected_activation']==receipt['activation_digest']
        and plan['code']['request']['expected_binding']==receipt['record_sha256']
        and plan['code']['previous_release']==oldplan['code']['request']['current'],'code_successor_predecessor_changed')
    return entry


def _completed_successor_parent(saved):
    slot=saved.get('recovery_code');child=slot.get('cohort') if isinstance(slot,dict) else None
    i.need(isinstance(child,dict) and child.get('phase')=='complete' and isinstance(child.get('files'),list)
        and isinstance(child.get('completed'),list) and len(child['completed'])==len(child['files'])
        and set(child['completed'])=={row['path'] for row in child['files']},'code_successor_parent_incomplete')
    return slot


def _successor_entry(state,plan,publication):
    saved,_=origin(state);slot=saved['recovery_code'];key=slot['cohort']['transaction']
    old=slot['plan']['code']['request']
    i.need(publication['activation']['retained']==sorted(set(old['retained']+[old['current']])),'code_recovery_scope_changed')
    receipt=dict(schema='climax.completed-code-child/1',original_transaction=saved['transaction'],
        original_native_request_id=saved['reconfigure']['continuity']['original_request']['request_id'],
        previous_transaction=key,successor_transaction=plan['code']['request']['transaction_id'],origin_sha256=plan['origin_sha256'],
        slot_sha256=i.logical_digest(slot),activation_digest=slot['cohort']['activation_digest'],
        record_sha256=i.logical_digest(publication['record']),outcome='completed_code_selection',native_effects=True)
    return dict(original_slot=copy.deepcopy(slot),publication=copy.deepcopy(publication),receipt=receipt)


def _successor_id_available(system,state,plan):
    from installer_state_adapter import ALL_HISTORY_NAMES,lookup_history
    key=plan['code']['request']['transaction_id'];original=state['cohort_switch'];slot=original['recovery_code']
    i.need(key not in (original['transaction'],slot['plan']['code']['request']['transaction_id'])
        and all(lookup_history(state,namespace,key) is None for namespace in ALL_HISTORY_NAMES),'code_successor_transaction_used')
    root=system.path(original['locator']['layout']['host_root'])/'lifecycle'
    for path in (root/'transition.json',root/'transition.json.pending',root/'abort.json',root/'transactions'/(key+'.json'),root/'transactions'/(key+'.json.pending')):
        i.need(not path.exists() and not path.is_symlink(),'code_successor_native_pending')


def _successor_service_preflight(system,state,inputs,package,expected,desired_sha256):
    """Existing pure candidate readers, before replacing a completed child.

    Unindexed legacy slots use held checkpoint observations, never repair.
    Forward retries use the publisher's prepared-state guards instead.
    """
    locator,record,release,manifest=inputs
    raw=i.file_bytes(system.path(locator['layout']['desired_view']),system,
        uid=locator['accounts']['operator']['uid'],mode=0o600,limit=262144)
    i.need(i.digest(raw)==desired_sha256,'code_recovery_configuration_changed')
    configuration=json.loads(raw)
    with system.desired_configuration_pin(locator,raw) as check:
        status=system.current_status(release,manifest,locator,
            **({'maintenance':True} if 'runtime_host_contract' in manifest else {}))
        i.need(status['current']==record['release'] and status['activation_digest']==record['activation_digest'],
            'code_recovery_original_selection')
        result=i.preflight_service_target(system,state,locator,status,package,expected)
        check()
    return i.digest(i.canonical(result))


def _make_successor_plan(package,system,initial_ready=None,observations=None):
    observations=observations or {}
    import setup
    from installer_state_adapter import SelectedState
    with i.checkpoint_observation(system.path(i.CONFIG/'install-transaction.json'),system) as state:
        i.need(type(state) is SelectedState and state.get('pending') is None,'code_successor_storage_required')
        saved,binding=origin(state)
        _completed_successor_parent(saved)
        from installer_state_adapter import validate_successor_reserve
        validate_successor_reserve(state,saved['recovery_code']['cohort'])
        i.need(saved['continuity_phase']=='authority_adopted','code_recovery_original_pending')
        i.need(system.inactive('climax-host.service') and system.inactive('climax-connections.service'),'code_recovery_frontend_active')
        with i.installed_inputs_scope(system) as inputs:
            locator,record,release,manifest=inputs
            _,publication=_checked_publication(system,state,locator,record['release'])
            receipt,observed=observe_original(system,locator,release,manifest,saved)
            configured=system.authority_query(release,locator,'configuration');desired=configured.get('configuration')
            i.need(isinstance(desired,dict),'config_missing')
            code=setup._update_plan(package,system,inputs,preflight_fallback=False)['plan']
            candidate=system.path(package);candidate_manifest=i.verify_installed_code(candidate,code['request']['current'])
            require_successor_reader(candidate,candidate_manifest)
            # Entry's successor ID is known, but its own hash is not recursive.
            plan=dict(schema=OBSERVED_SUCCESSOR_SCHEMA if observations else SUCCESSOR_SCHEMA,origin_sha256=i.logical_digest(binding),code=code,
                configuration=dict(control_revision=configured['revision'],desired_revision=desired['desired_revision'],desired_sha256=i.digest(i.canonical(desired['desired']))),
                native_receipt=receipt,native_observation=observed,native_config_sha256=native_configuration_hash(system,locator),previous={})
            if initial_ready is not None:plan['initial_ready_observation']=copy.deepcopy(initial_ready)
            plan.update(copy.deepcopy(observations))
            # Bind the verified completed predecessor before validating successor scope.
            entry=_successor_entry(state,plan,publication);key=entry['receipt']['previous_transaction']
            plan['previous']=dict(transaction=key,entry_sha256=i.logical_digest(entry),slot_sha256=entry['receipt']['slot_sha256'],
                activation_digest=entry['receipt']['activation_digest'],record_sha256=entry['receipt']['record_sha256'],
                selector_sha256=i.digest(state.selector_raw),database_identity=state.store.database_identity())
            validate_origin(state,plan);_successor_id_available(system,state,plan)
            _successor_service_preflight(system,state,inputs,candidate,code['request']['current'],plan['configuration']['desired_sha256'])
        return {'plan':plan,'review':{'approval_token':i.digest(i.canonical(plan)),
            'effects':['Archive this completed native code child immutably; atomically stage a distinct reviewed successor.',
                'Preserve the original continuity request, receipt, fence, configuration and owners; no migration replay.',
                'Use the existing guarded code publisher with no fallback or frontend start; resume the same successor after interruption.',
                'Original forward continuation remains a separate resume-original action after successor completion.']+setup.initial_ready_observation_review(plan)+
            (['Publisher observation: up to '+str(plan['publisher_observation']['wait_ms'])+' ms; child/native deadlines unchanged.'] if observations else [])+
            (['Postcommit activation-status observation: up to '+str(plan['postcommit_observation']['wait_ms'])+' ms; no native replay on timeout.'] if 'postcommit_observation' in plan else [])}}


def _apply_successor(plan,approval,system):
    from installer_state_adapter import SelectedState,COMPLETED_CODE_NAMESPACE,stage_history,finish_completion,validate_successor_reserve,park_original_completion,refresh_original_completion,CONTINUITY_RESERVE
    validate_plan(plan);i.need(plan['schema'] in SUCCESSOR_SCHEMAS and approval==i.digest(i.canonical(plan)),'code_recovery_approval')
    journal=system.path(i.CONFIG/'install-transaction.json');state=i.recover_checkpoint(journal,system)
    i.need(type(state) is SelectedState and state.get('pending') is None,'code_successor_storage_required')
    saved=validate_origin(state,plan);slot=saved.get('recovery_code')
    candidate=system.path(plan['code']['package']);manifest=i.verify_installed_code(candidate,plan['code']['request']['current'])
    require_successor_reader(candidate,manifest)
    if isinstance(slot,dict) and slot.get('plan')==plan:
        code_slot(state,plan['code']['request'],plan['code']['package'],plan)
        # This is the exact already-published root successor identity. Native
        # uncertainty belongs to its existing forward-only publisher, not replan.
        return apply_code(plan,approval,system)
    _completed_successor_parent(saved)
    validate_successor_reserve(state,slot['cohort'])
    i.need(saved['continuity_phase']=='authority_adopted','code_recovery_original_pending')
    i.need(system.inactive('climax-host.service') and system.inactive('climax-connections.service'),'code_recovery_frontend_active')
    with i.installed_inputs_scope(system) as inputs:
        locator,record,release,current_manifest=inputs
        _,publication=_checked_publication(system,state,locator,record['release'])
        observe_original(system,locator,release,current_manifest,saved)
        i.need(native_configuration_hash(system,locator)==plan['native_config_sha256'],'code_recovery_configuration_changed')
        _successor_id_available(system,state,plan)
        _successor_service_preflight(system,state,inputs,candidate,plan['code']['request']['current'],plan['configuration']['desired_sha256'])
        if state.get(CONTINUITY_RESERVE,{}).get('phase') not in (None,'parked'):
            import host
            refresh_original_completion(system,state,host.activation_api().publication_capacity_bound())
        entry=_successor_entry(state,plan,publication)
        newslot=dict(plan=copy.deepcopy(plan),approval=approval,original_guided=copy.deepcopy(slot['original_guided']))
        proposed=copy.deepcopy(state);park_original_completion(proposed,slot['cohort']);stage_history(proposed,COMPLETED_CODE_NAMESPACE,plan['previous']['transaction'],entry)
        proposed['cohort_switch']['recovery_code']=newslot
        code_slot(proposed,plan['code']['request'],plan['code']['package'],plan)
        # Reconcile ONLY this completed child's reserve before removing its
        # current slot. Original continuity reservation is not declared terminal.
        finish_completion(system,state,slot['cohort'])
        retired=state.get('storage_completion')
        if retired is not None and retired.get('transaction')==slot['cohort']['transaction']:
            i.need(retired.get('released') is True,'code_successor_completion_pending');state.pop('storage_completion')
        park_original_completion(state,slot['cohort'])
        stage_history(state,COMPLETED_CODE_NAMESPACE,plan['previous']['transaction'],entry)
        saved['recovery_code']=newslot
        i.checkpoint(journal,state,system)
    return apply_code(plan,approval,system)


def validate_projection(saved,plan,configuration_raw):
    i.need(i.digest(configuration_raw)==plan['configuration']['desired_sha256'],'code_recovery_configuration_changed')
    # Code pins may move; existing non-code execution/connection/native settings
    # must remain exact. The ordinary publisher also checks the closed inventory.
    for row in saved['files']:
        i.need(row['before_hex'] is not None and row['after_hex'] is not None,'code_recovery_projection_expansion')
        if row['kind'] in ('connection_projection','native_execution','operator_endpoint','native_configuration','tailscale_verifiers'):
            i.need(row['before_hex']==row['after_hex'],'code_recovery_configuration_changed')

def _apply_code(plan,approval,system):
    validate_plan(plan);i.need(approval==i.digest(i.canonical(plan)),'code_recovery_approval')
    journal=system.path(i.CONFIG/'install-transaction.json');state=i.recover_checkpoint(journal,system)
    saved=validate_origin(state,plan);slot=saved.get('recovery_code')
    if slot is None:
        i.need(plan['schema']==SCHEMA,'code_successor_original_required')
        i.need(saved['continuity_phase']=='authority_adopted' and state.get('pending') is None,'code_recovery_original_pending')
        locator,record,release,manifest=i.installed_inputs(system)
        i.need(record['release']==plan['code']['previous_release'] and record['activation_digest']==saved['activation_digest'],
            'code_recovery_original_selection')
        i.need(system.inactive('climax-host.service') and system.inactive('climax-connections.service'),'code_recovery_frontend_active')
        observe_original(system,locator,release,manifest,saved)
        i.need(native_configuration_hash(system,locator)==plan['native_config_sha256'],'code_recovery_configuration_changed')
        saved['recovery_code']={'plan':copy.deepcopy(plan),'approval':approval,
            'original_guided':copy.deepcopy(state['guided_reconfiguration'])}
        i.need(i.checkpoint_fits(state,16*1024*1024-32),'cohort_projection_limit')
        i.checkpoint(journal,state,system)
    else:code_slot(state,plan['code']['request'],plan['code']['package'],plan)
    # The original code publisher owns native quiescence/CAS and every crash
    # boundary after this checkpoint; do not restart old owners on an uncertain retry.
    code=plan['code'];locator=json.loads(i.file_bytes(system.path(i.CONFIG/'installation.json'),system,mode=0o644))
    role=locator['accounts']['host'];token=code['request']['transaction_id']
    if code['evidence']:
        i.atomic_new_file(system.path(code['request']['qualification']['path']),i.canonical(code['evidence']),0o600,system,
            role['uid'],locator['native_group']['gid'],token=token)
    i.atomic_new_file(system.path(code['request_path']),i.canonical(code['request']),0o600,system,
        role['uid'],locator['native_group']['gid'],token=token)
    return i._switch_release(Path(code['package']),system.path(code['request_path']),system,start=False,recovery_code=plan)

def _checked_publication(system,state,locator,expected=None):
    """Read-only protected tuple/receipt check; no owner invocation or lease upgrade."""
    original=state.get('cohort_switch',{});slot=original.get('recovery_code')
    i.need(isinstance(slot,dict),'code_recovery_required');plan=slot.get('plan');saved=validate_origin(state,plan)
    code_slot(state,plan['code']['request'],plan['code']['package'],plan)
    selected=slot.get('cohort');request=plan['code']['request']
    i.need(isinstance(selected,dict) and selected.get('phase')=='complete' and selected.get('request')==request
        and selected.get('operation')=='code_update' and selected.get('reconfigure') is None,'code_recovery_selection_pending')
    root=system.path(locator['layout']['host_root']);uid=locator['accounts']['host']['uid']
    def read(path):return i.file_bytes(path,system,uid=uid,mode=0o600)
    raw=read(root/'installation.json');record=json.loads(raw);active=json.loads(read(root/'lifecycle/activation.json'))
    floor=json.loads(read(root/'lifecycle/floor.json'))
    receipt=json.loads(read(root/'lifecycle/transactions'/(request['transaction_id']+'.json')))
    native_request=receipt.get('request',{})
    i.need(all(native_request.get(k)==v for k,v in request.items())
        and native_request.get('cohort',{}).get('sha256')==selected.get('cohort_sha256')
        and native_request.get('cohort',{}).get('configuration')==plan['configuration'], 'code_recovery_activation_receipt')
    import host
    host.activation_api().validate_request(native_request)
    predecessor=(_successor_previous(state,plan)['receipt']['activation_digest']
        if plan['schema'] in SUCCESSOR_SCHEMAS else saved['activation_digest'])
    i.need(request['expected_binding']==i.digest(i.canonical(selected.get('old')))
        and request['expected_activation']==predecessor,'code_recovery_origin_selection')
    digest=selected.get('activation_digest')
    i.need(record.get('release')==active.get('current')==request['current']
        and (expected is None or expected==request['current'])
        and active.get('transaction_id')==request['transaction_id']
        and record.get('activation_digest')==i.digest(i.canonical(active))==digest
        and record.get('activation_epoch')==active.get('epoch')
        and floor==dict(schema='climax.activation-floor/1',epoch=active['epoch'],activation_digest=digest)
        and receipt.get('result',{}).get('activation_digest')==digest
        and all(receipt['result'].get(k)==v for k,v in {'schema':'climax.activation-result/1',
            'transaction_id':request['transaction_id'],'epoch':active['epoch'],'release':request['current'],'mode':'active'}.items()),
        'code_recovery_activation_changed')
    i.need(read(root/'installation.json')==raw,'code_recovery_activation_changed')
    # Preserve the maintained Authority -> host -> frontend order, not JSON
    # object's alphabetical key order. The publisher's exact launch instances
    # are the configuration's connection rows, including disabled rows.
    connections=selected['publication']['launch_policy']['instances']
    units=tuple(name for name in i.OWNED_UNITS if name in selected['publication']['units']
        and (name!='climax-connections.service' or connections))
    return {'release':request['current'],'activation_digest':digest,'units':units},dict(record=record,activation=active,floor=floor,receipt=receipt)

def effective_publication(system,state,locator,expected=None):
    return _checked_publication(system,state,locator,expected)[0]

def resume_original(system):
    journal=system.path(i.CONFIG/'install-transaction.json');state=i.recover_checkpoint(journal,system)
    locator,record,release,manifest=i.installed_inputs(system)
    selected=effective_publication(system,state,locator,record['release']);saved=state['cohort_switch']
    from installer_state_adapter import finish_completion
    finish_completion(system,state,saved['recovery_code']['cohort'])
    from installer_state_adapter import refresh_original_completion
    import host
    refresh_original_completion(system,state,host.activation_api().publication_capacity_bound())
    if saved['continuity_phase']=='complete':
        finish_completion(system,state,saved)
        # A lost reply/checkpoint after logical completion must still finish the
        # original ordered starts, exactly like normal completed-cohort resume.
        system.start_cohort_services(release,locator,selected['units'])
        return {'original_continuity_complete':True,'release_sha256':record['release']}
    i.need(system.inactive('climax-connections.service'),'continuity_frontend_active')
    system.start_cohort_services(release,locator,['climax-authority.service'])
    ready=system.setup_observation(release,manifest,locator,'readiness')
    i.need(ready.get('management_available') is True,'code_recovery_authority_pending')
    observe_original(system,locator,release,manifest,saved)
    i.continue_continuity(system,state,saved,locator,release,manifest,journal)
    system.start_cohort_services(release,locator,selected['units'])
    return {'original_continuity_complete':True,'release_sha256':record['release'],
        'original_request_id':saved['reconfigure']['continuity']['original_request']['request_id']}

PUBLISHER_SCHEMA='climax.prepared-publisher-resume/1'

def validate_publisher_plan(value):
    i.need(type(value) is dict and set(value) in ({'schema','executor','target_plan','target_approval','binding','publisher_observation'},
        {'schema','executor','target_plan','target_approval','binding','publisher_observation','postcommit_observation'})
        and value['schema']==PUBLISHER_SCHEMA,'publisher_resume_plan')
    plan=validate_plan(value['target_plan'])
    i.need(value['target_approval']==i.digest(i.canonical(plan)),'publisher_resume_approval')
    executor=value['executor']
    i.need(type(executor) is dict and set(executor)=={'manifest_sha256','evidence'}
        and isinstance(executor['manifest_sha256'],str) and i.DIGEST.fullmatch(executor['manifest_sha256'])
        and isinstance(executor['evidence'],dict),'publisher_executor_binding')
    policy=i.validate_startup_observation(value['publisher_observation'])
    i.need(policy['wait_ms']>0,'publisher_observation_policy')
    if 'postcommit_observation' in value:
        postcommit=i.validate_startup_observation(value['postcommit_observation'])
        i.need(postcommit['wait_ms']>0,'postcommit_observation_policy')
    if plan['schema']==OBSERVED_SUCCESSOR_SCHEMA:
        i.need(value['publisher_observation']==plan['publisher_observation']
            and value.get('postcommit_observation')==plan.get('postcommit_observation'),'publisher_observation_plan_changed')
    binding=value['binding']
    i.need(type(binding) is dict and set(binding)=={'database_identity','transaction','request_sha256','stop_scope_sha256','old'}
        and type(binding['database_identity']) is dict and type(binding['old']) is dict
        and all(isinstance(binding[k],str) and i.DIGEST.fullmatch(binding[k]) for k in ('request_sha256','stop_scope_sha256'))
        and binding['transaction']==plan['code']['request']['transaction_id'],'publisher_resume_binding')
    return value


def _publisher_subject(system,state,plan,manifest,*,initial=False):
    from installer_state_adapter import SelectedState
    i.need(type(state) is SelectedState and state.get('pending') is None,'publisher_resume_storage')
    saved=validate_origin(state,plan)
    i.need(saved['continuity_phase']=='authority_adopted','publisher_original_pending')
    code=plan['code'];slot=code_slot(state,code['request'],code['package'],plan)
    child=slot.get('cohort')
    i.need(type(child) is dict and child.get('phase') in ('prepared','publishing','complete')
        and child.get('files') is not None and child['request']==code['request']
        and child['transaction']==code['request']['transaction_id'],'publisher_prepared_required')
    if initial:i.need(child['phase']=='prepared' and child.get('completed')==[],'publisher_prepared_required')
    binding=dict(database_identity=state.store.database_identity(),transaction=child['transaction'],
        request_sha256=i.digest(i.canonical(child['request'])),stop_scope_sha256=child['stop_scope_sha256'],old=copy.deepcopy(child['old']))
    # Read-only classification only; existing native publisher still validates
    # the entire coupled request and reconciles its own receipt/intent.
    locator=json.loads(i.file_bytes(system.path(i.CONFIG/'installation.json'),system,mode=0o644))
    root=system.path(Path(locator['layout']['host_root']));uid=locator['accounts']['host']['uid']
    raw=i.file_bytes(system.path(locator['layout']['desired_view']),system,uid=locator['accounts']['operator']['uid'],mode=0o600,limit=262144)
    i.need(i.digest(raw)==plan['configuration']['desired_sha256'],'code_recovery_configuration_changed')
    configuration=json.loads(raw)
    units=tuple(name for name in i.OWNED_UNITS if name in child['publication']['units']
        and (name!='climax-connections.service' or configuration['connections']))
    coupled=i.cohort_native_request(state,child,child['request'],configuration,units,manifest,recovery_code=plan)
    for path in (root/'lifecycle/transition.json',root/'lifecycle/transactions'/(child['transaction']+'.json')):
        i.need(not path.is_symlink(),'publisher_native_identity')
        if path.exists():
            i.need(not initial,'publisher_native_already_started')
            value=json.loads(i.file_bytes(path,system,uid=uid,mode=0o600,limit=1048576))
            request=value.get('request')
            i.need(request==coupled,'publisher_native_identity')
            if path.name=='transition.json':
                i.need(set(value)=={'schema','request','old','new','previous','activation','inputs','proofs'}
                    and value['schema']=='climax.activation-transition/1','publisher_native_identity')
            else:
                result=value.get('result')
                i.need(set(value)=={'request','result'} and type(result) is dict
                    and set(result)=={'schema','transaction_id','epoch','activation_digest','release','mode','durable_release'}
                    and result['schema']=='climax.activation-result/1' and result['transaction_id']==child['transaction']
                    and result['release']==child['request']['current'] and result['mode']==child['request']['mode']
                    and type(result['epoch']) is int and result['epoch']>0
                    and isinstance(result['activation_digest'],str) and i.DIGEST.fullmatch(result['activation_digest']),
                    'publisher_native_identity')
    return binding


def _publisher_target(system,plan):
    from platform_contract import read_qualification,qualification_record
    code=plan['code'];package=system.path(code['package']);expected=code['request']['current']
    purpose=code['request'].get('purpose','production')
    with i.installed_code_verification(package,expected) as held:
        envelope=read_qualification(package,expected)
        manifest=i.validate_package(package,expected,purpose=purpose,
            **({'qualification_sha256':envelope['sha256']} if envelope is not None else {}))
        i.need(manifest==held,'publisher_target_changed')
        evidence=qualification_record(manifest,expected,expected,None,purpose,envelope['record'] if envelope else None)
        i.need(evidence==code['evidence'],'publisher_target_changed')
    return manifest


def make_publisher_plan(system,target,executor_sha,evidence,seconds,*,postcommit_seconds=None):
    plan=validate_plan(target['plan'])
    i.need(target['review']['approval_token']==i.digest(i.canonical(plan)),'publisher_resume_approval')
    policy=i.startup_observation_policy(seconds);i.need(policy['wait_ms']>0,'publisher_observation_policy')
    manifest=_publisher_target(system,plan)
    with i.checkpoint_observation(system.path(i.CONFIG/'install-transaction.json'),system) as state:
        binding=_publisher_subject(system,state,plan,manifest,initial=True)
    value=dict(schema=PUBLISHER_SCHEMA,executor=dict(manifest_sha256=executor_sha,evidence=copy.deepcopy(evidence)),
        target_plan=copy.deepcopy(plan),target_approval=target['review']['approval_token'],binding=binding,publisher_observation=policy)
    if postcommit_seconds is not None:
        value['postcommit_observation']=i.startup_observation_policy(postcommit_seconds)
    validate_publisher_plan(value)
    import setup
    return dict(plan=value,review=setup.review('Resume the original prepared publisher',
        'Qualified maintenance executor; immutable original target and request',
        ['Resume only the existing code transaction; do not resume the original native migration',
         'Use the explicitly approved finite publisher observation window; child deadlines remain unchanged']+
        (['Postcommit activation-status has its separately approved finite observation window; native inspection and startup deadlines remain unchanged.'] if 'postcommit_observation' in value else []),value))


def resume_publisher(system,value,approval,executor_sha,evidence):
    value=validate_publisher_plan(value)
    i.need(approval==i.digest(i.canonical(value)) and value['executor']==dict(manifest_sha256=executor_sha,evidence=evidence),
        'publisher_executor_binding')
    plan=value['target_plan'];manifest=_publisher_target(system,plan)
    with i.checkpoint_observation(system.path(i.CONFIG/'install-transaction.json'),system) as state:
        i.need(_publisher_subject(system,state,plan,manifest)==value['binding'],'publisher_resume_binding')
    i.need(getattr(system,'_publisher_observation',None) is None,'publisher_observation_nested')
    i.need(getattr(system,'_postcommit_observation',None) is None,'postcommit_observation_nested')
    system._publisher_observation=copy.deepcopy(value['publisher_observation'])
    system._postcommit_observation=copy.deepcopy(value.get('postcommit_observation'))
    try:return apply_code(plan,value['target_approval'],system)
    finally:
        system._publisher_observation=None
        system._postcommit_observation=None


def main(arguments=None):
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('action',choices=('plan','apply-code','plan-successor','apply-successor','resume-original','history-plan','history-compact','plan-publisher-resume','resume-publisher'))
    parser.add_argument('--manifest-sha256',required=True);parser.add_argument('--save-plan',type=Path)
    parser.add_argument('--plan-file',type=Path);parser.add_argument('--approve')
    parser.add_argument('--target-plan-file',type=Path);parser.add_argument('--publisher-wait-seconds',type=int)
    parser.add_argument('--postcommit-wait-seconds',type=int)
    parser.add_argument('--initial-ready-wait-seconds',type=int)
    args=parser.parse_args(arguments);system=i.System();package=Path(__file__).resolve().parent
    i.need(args.action in ('plan','plan-successor') or args.initial_ready_wait_seconds is None,'initial_ready_observation_frozen')
    i.need(args.action=='plan-publisher-resume' or args.target_plan_file is None,'publisher_observation_frozen')
    i.need(args.action in ('plan-publisher-resume','plan-successor') or (args.publisher_wait_seconds is None and args.postcommit_wait_seconds is None),'publisher_observation_frozen')
    # External trusted invocation is prerequisite. These checks stop mixed-image
    # imports/interpreters before installer lease, planning or service effects.
    locator=json.loads(i.file_bytes(system.path(i.CONFIG/'installation.json'),system,mode=0o644))
    purpose=locator.get('purpose','production')
    i.need(locator.get('schema')=='climax.installation-locator/1','installation_locator')
    system.allowed_owners=frozenset(set(system.allowed_owners)|{v['uid'] for v in locator['accounts'].values()})
    record=json.loads(i.file_bytes(system.path(Path(locator['layout']['host_root'])/'installation.json'),system,
        uid=locator['accounts']['host']['uid'],mode=0o600))
    i.need(record.get('purpose','production')==purpose,'installation_purpose_changed')
    with i.installed_code_verification(package,args.manifest_sha256) as held_manifest:
        from platform_contract import read_qualification,qualification_record
        envelope=read_qualification(package,args.manifest_sha256)
        manifest=i.validate_package(package,args.manifest_sha256,purpose=purpose,
            **({'qualification_sha256':envelope['sha256']} if envelope is not None else {}))
        i.need(manifest==held_manifest,'code_recovery_bootstrap_identity')
        i.need(Path(i.__file__).resolve().parent==package and Path(sys.executable).resolve()==(package/manifest['runtime_python']['path']).resolve(),
            'code_recovery_bootstrap_identity')
        supplied=envelope['record'] if envelope is not None else None
        evidence=qualification_record(manifest,args.manifest_sha256,args.manifest_sha256,None,purpose,supplied)
        system.privileged(manifest,purpose=purpose,qualification=supplied)
        import setup
        with system.lease():
            if args.action=='plan-publisher-resume':
                i.need(args.save_plan is not None and args.target_plan_file is not None and args.publisher_wait_seconds is not None
                    and args.plan_file is None and args.approve is None,'code_recovery_arguments')
                result=make_publisher_plan(system,setup.saved_plan(args.target_plan_file,system),args.manifest_sha256,evidence,args.publisher_wait_seconds,postcommit_seconds=args.postcommit_wait_seconds)
                setup.save_plan(args.save_plan,result,system)
            elif args.action=='resume-publisher':
                i.need(args.save_plan is None and args.plan_file is not None and args.approve is not None,'code_recovery_arguments')
                planned=setup.saved_plan(args.plan_file,system)
                i.need(planned['review']['approval_token']==args.approve,'publisher_resume_approval')
                result=resume_publisher(system,planned['plan'],args.approve,args.manifest_sha256,evidence)
            elif args.action=='history-plan':
                i.need(args.save_plan is not None and args.plan_file is None and args.approve is None,'code_recovery_arguments')
                result=history_plan(system,args.manifest_sha256)
                setup.save_plan(args.save_plan,result,system)
            elif args.action=='history-compact':
                i.need(args.save_plan is None and args.plan_file is not None and args.approve is not None,'code_recovery_arguments')
                planned=setup.saved_plan(args.plan_file,system)
                i.need(planned['review']['approval_token']==args.approve,'continuity_history_approval')
                result=apply_history_plan(system,planned['plan'],args.approve,args.manifest_sha256)
            elif args.action in ('plan','plan-successor'):
                i.need(args.save_plan is not None and args.plan_file is None and args.approve is None,'code_recovery_arguments')
                if args.action=='plan-successor':
                    result=make_successor_plan(package,system,initial_ready_wait_seconds=args.initial_ready_wait_seconds,
                        publisher_wait_seconds=args.publisher_wait_seconds,postcommit_wait_seconds=args.postcommit_wait_seconds)
                else:result=make_plan(package,system,initial_ready_wait_seconds=args.initial_ready_wait_seconds)
                i.need(result['plan']['code']['evidence']==evidence,'code_recovery_qualification_changed')
                setup.save_plan(args.save_plan,result,system)
            else:
                i.need(args.save_plan is None and args.plan_file is not None and args.approve is not None,'code_recovery_arguments')
                planned=setup.saved_plan(args.plan_file,system);plan=validate_plan(planned['plan'])
                i.need(planned['review']['approval_token']==args.approve==i.digest(i.canonical(plan))
                    and plan['code']['request']['current']==args.manifest_sha256,'code_recovery_approval')
                i.need(plan['code']['evidence']==evidence,'code_recovery_qualification_changed')
                if args.action=='apply-code':result=apply_code(plan,args.approve,system)
                elif args.action=='apply-successor':result=apply_successor(plan,args.approve,system)
                else:
                    with i.checkpoint_observation(system.path(i.CONFIG/'install-transaction.json'),system) as state:
                        code_slot(state,plan['code']['request'],plan['code']['package'],plan)
                    result=resume_original(system)
    print(json.dumps(result,sort_keys=True));return 0

if __name__=='__main__':raise SystemExit(main())
