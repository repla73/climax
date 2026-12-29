"""Versioned observation descriptors. Content validation is not execution permission.
Callers pin this module/assembly/native/validator to exact committed Git bytes.
"""
import copy
import os
import re
import stat
from pathlib import Path
import controller_observation_assembly as assembly
import controller_native_observation as native

ENVIRONMENT='climax.controller-environment/4'
LAUNCH='climax.root-controller-launch/5'
S0='climax.broker-controller-s0/5'
FIXTURE='climax.broker-controller-fixture/5'
PLAN='climax.controller-observation-plan/1'
SCHEMAS=(ENVIRONMENT,LAUNCH,S0,FIXTURE)
MAX_RECORD=1048576

def need(ok,code):
    if not ok:raise ValueError(code)
def active(value):return type(value) is dict and value.get('schema') in SCHEMAS

def digest(value,n=64):
    return type(value) is str and re.fullmatch('[0-9a-f]{%d}'%n,value) is not None and value!='0'*n

def subject(value):
    need(type(value) is dict and set(value)=={'head','tree'} and
         all(digest(value[k],40) for k in value),'observation_subject')

def reference(value):
    need(type(value) is dict and set(value)=={'path','sha256'} and digest(value['sha256']),
         'observation_reference')
    path=Path(value['path'])
    need(type(value['path']) is str and path.is_absolute() and str(path)==value['path'] and
         all(p not in ('.','..','') for p in value['path'].split('/')[1:]),'observation_reference_path')
    return path

def validate_reachability(cuts):
    """Conservative source-order contract, not proof that a native case passed.
    An irreversible publication cannot be rewound to cover its skipped sibling
    boundary. The final campaign may leave such siblings to distinct evidence.
    """
    paths=('paths_retention_rename','paths_retention_sync','paths_retention_resync',
           'paths_candidate_rename','paths_candidate_sync')
    operations=('pending_create','pending_reopen','pending_read','pending_seek',
                'prefix_write','remainder_write','file_sync','rename','directory_sync',
                'selected_file_sync','selected_directory_sync')
    seen=set();prior_rank=-1;retained=False;retention_sync=False
    published={'marker':False,'floor':False}
    for cut in cuts:
        site=cut['site'];timing=cut['timing'];context=cut['context']
        key=(site,timing,context)
        need(key not in seen,'observation_duplicate_boundary');seen.add(key)
        if site in paths:
            rank=paths.index(site)*2+(timing=='after')
            if site=='paths_retention_sync':
                need(not retained and not retention_sync,'observation_retention_sync_unreachable')
                retention_sync=True;retained=True
            if site=='paths_retention_rename' and timing=='after':retained=True
        else:
            kind='marker' if site.startswith('selection_marker_') else 'floor'
            op=site.removeprefix('selection_'+kind+'_')
            need(op in operations,'observation_reachability_site')
            recovered=context=='selected_recovered'
            need(not recovered or published[kind],'observation_recovered_without_publication')
            rank=100+(0 if kind=='marker' else 100)+operations.index(op)*2+(timing=='after')+(30 if recovered else 0)
            fresh_post=(op=='rename' and timing=='after') or op=='directory_sync' or context=='selected_fresh'
            if published[kind] and not recovered:
                raise ValueError('observation_selected_fresh_unreachable')
            if fresh_post:published[kind]=True
        need(rank>=prior_rank,'observation_stage_rewind');prior_rank=rank
    return True


def validate_startup_negatives(cases,used_attempts):
    """Finite declaration only; actual M6/custody/restore are runtime obligations."""
    need(type(cases) is list and 1<=len(cases)<=3,'startup_negative_count')
    seen=set(used_attempts);kinds=set()
    for case in cases:
        need(type(case) is dict and set(case)=={'kind','attempt','replacement'},'startup_negative_shape')
        need(case['kind'] in ('installation_release','activation_current','broker_floor_bridge')
             and case['kind'] not in kinds,'startup_negative_kind')
        need(digest(case['attempt'],32) and case['attempt'] not in seen,'startup_negative_attempt')
        need(digest(case['replacement']),'startup_negative_replacement')
        kinds.add(case['kind']);seen.add(case['attempt'])
    return cases


CONTROLLER_CUT_POINTS=(
    'archive.database_sync.after',
    'archive.original_database_sync.after',
    'archive.original_directory_sync.after',
    'archive.directory_sync.after',
    'archive.parent_sync.after',
    'candidate.database_sync.after',
    'candidate.directory_sync.after',
    'candidate.parent_sync.after',
)

def validate_controller_cuts(cases,used_attempts):
    """Finite ordered EIO-after declarations; not proof of reachability/recovery."""
    need(type(cases) is list and 1<=len(cases)<=len(CONTROLLER_CUT_POINTS),
         'controller_cut_count')
    seen=set(used_attempts);last=-1
    for case in cases:
        need(type(case) is dict and set(case)=={'attempt','point','mode'},'controller_cut_shape')
        need(type(case['point']) is str and case['point'] in CONTROLLER_CUT_POINTS,
             'controller_cut_point')
        rank=CONTROLLER_CUT_POINTS.index(case['point'])
        need(rank>last,'controller_cut_order')
        need(case['mode']=='EIO','controller_cut_mode')
        need(digest(case['attempt'],32) and case['attempt'] not in seen,'controller_cut_attempt')
        seen.add(case['attempt']);last=rank
    return cases

def validate_observation(plan,expected_subject):
    subject(expected_subject)
    need(type(plan) is dict and {'schema','source','compositions','cuts'}<=set(plan) and
         set(plan)<={'schema','source','compositions','cuts','startup_negatives','controller_cuts'} and
         plan['schema']==PLAN and plan['source']==expected_subject,'observation_plan_shape')
    need(type(plan['compositions']) is dict and set(plan['compositions'])=={'legacy','candidate'},
         'observation_plan_compositions')
    for ref in plan['compositions'].values():reference(ref)
    need(type(plan['cuts']) is list and 1<=len(plan['cuts'])<=128,'observation_plan_cuts')
    seen=set();prior_plans={}
    for cut in plan['cuts']:
        need(type(cut) is dict,'observation_cut')
        ordinary=dict(cut);predecessor=ordinary.pop('predecessor_attempt',None)
        native.validate_plan(ordinary)
        need(cut['source']==expected_subject and cut['composition_sha256']==
             plan['compositions']['candidate']['sha256'],'observation_cut_binding')
        attempt=cut['attempt']
        need(type(attempt) is str and re.fullmatch('[0-9a-f]{32}',attempt) and attempt not in seen,
             'observation_cut_attempt')
        site=cut['site'];pending=site.startswith('selection_') and not site.endswith(('_pending_create','_directory_sync','_selected_file_sync'))
        needs_prior=pending or (site.endswith('_selected_file_sync') and cut['context']=='selected_fresh')
        need(('predecessor_attempt' in cut)==needs_prior,'observation_cut_predecessor_required')
        if needs_prior:
            need(type(predecessor) is str and predecessor in seen,'observation_cut_predecessor')
            previous=prior_plans[predecessor];kind='marker' if site.startswith('selection_marker_') else 'floor'
            need(previous['site']=='selection_'+kind+'_pending_create' and previous['timing']=='after',
                 'observation_cut_predecessor_site')
        seen.add(attempt);prior_plans[attempt]=cut
    validate_reachability(plan['cuts'])
    if 'controller_cuts' in plan:
        validate_controller_cuts(plan['controller_cuts'],seen)
        seen.update(case['attempt'] for case in plan['controller_cuts'])
    if 'startup_negatives' in plan:validate_startup_negatives(plan['startup_negatives'],seen)
    return plan

def read_reference(ref,*,root_owned=True):
    path=reference(ref)
    need(path.resolve(strict=True)==path,'observation_reference_alias')
    # Existing producer/staging records may live below the owned workspace.
    # Do not relabel them root-owned: exact digest, no symlink, stable held/name
    # checks apply, plus non-group/world-writable ancestry. Caller pins workspace.
    for parent in path.parents:
        info=parent.lstat()
        need(stat.S_ISDIR(info.st_mode) and not info.st_mode&0o022,
             'observation_reference_parent')
    fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_CLOEXEC)
    try:
        before=os.fstat(fd)
        need(stat.S_ISREG(before.st_mode) and
             (not root_owned or (before.st_uid==0 and before.st_gid==0 and stat.S_IMODE(before.st_mode)==0o444)) and
             not before.st_mode&0o022 and before.st_nlink==1 and
             0<before.st_size<=MAX_RECORD,'observation_reference_custody')
        raw=b''
        while len(raw)<=MAX_RECORD:
            block=os.read(fd,min(65536,MAX_RECORD+1-len(raw)))
            if not block:break
            raw+=block
        after=os.fstat(fd);named=path.lstat()
        stamp=lambda s:(s.st_dev,s.st_ino,s.st_size,s.st_mtime_ns,s.st_ctime_ns,s.st_uid,s.st_gid,s.st_mode,s.st_nlink)
        need(stamp(before)==stamp(after)==stamp(named) and len(raw)==before.st_size and
             assembly.sha(raw)==ref['sha256'],'observation_reference_changed')
        need(assembly.canonical(assembly.decode(raw))==raw,'observation_reference_canonical')
        return raw
    finally:os.close(fd)

def authenticate_packages(plan,packages,source_repository,git,validator_path,validator_sha,*,validator_relative=None):
    """Caller MUST first independently pin validator_path/validator_sha and all
    imported helper bytes to committed Git under stable source/workspace locks.
    existing_contracts executes extracted function definitions; its later tracked
    comparison is defense in depth, NOT bootstrap authority for that code.
    """
    validate_observation(plan,plan['source'])
    need(type(packages) is dict and packages and set(packages)<= {'legacy','candidate'},
         'observation_package_subset')
    contracts=assembly.existing_contracts(validator_path,validator_sha)
    value={'source':plan['source']['head'],'tree':plan['source']['tree'],
           'source_repository':str(source_repository),'git':git}
    commit,tracked=contracts.controller_git_source(value)
    # Validator itself must be a tracked byte-identical member, not just any
    # externally supplied file that happens to implement the interface.
    relative=validator_relative or Path(validator_path).relative_to(Path(source_repository)).as_posix()
    need(relative in tracked and tracked[relative]['sha256']==validator_sha,
         'observation_validator_uncommitted')
    result={}
    for name,item in packages.items():
        need(type(item) is dict and set(item)=={'path','sha256','build_complete'},'observation_package_fields')
        reference({'path':item['path'],'sha256':item['sha256']})
        composition_raw=read_reference(plan['compositions'][name])
        composition=assembly.decode(composition_raw)
        if name=='candidate':
            need(all(cut['reader_sha256']==composition['reader']['sha256'] for cut in plan['cuts']),
                 'observation_cut_reader')
        need(composition['base_package']['build_complete']['sha256']==item['build_complete']['sha256'],
             'observation_completion_ref')
        complete_raw=read_reference(item['build_complete'],root_owned=False)
        actual=dict(value,package={'path':item['path'],'sha256':item['sha256']})
        assembly.verify_staged_composition(value=actual,package=Path(item['path']),
            composition_raw=composition_raw,expected_composition_sha256=plan['compositions'][name]['sha256'],
            original_complete_raw=complete_raw,contracts=contracts,commit=commit,tracked=tracked)
        result[name]=(item['sha256'],item['build_complete']['sha256'])
    return result

def stage_observation(plan,data_controller,logical_controller,save_bytes):
    validate_observation(plan,plan['source'])
    data_controller=Path(data_controller);logical_controller=Path(logical_controller)
    need(data_controller.is_absolute() and logical_controller.is_absolute(),'observation_staging_path')
    # All source reads succeed before the first staging write. Caller creates and
    # validates owned fixed observation-compositions directory under stable locks.
    records={name:read_reference(ref) for name,ref in plan['compositions'].items()}
    staged=copy.deepcopy(plan)
    for name,raw in records.items():
        suffix=Path('observation-compositions')/(name+'.json')
        save_bytes(data_controller/suffix,raw,0o444)
        staged['compositions'][name]={'path':str(logical_controller/suffix),
                                      'sha256':plan['compositions'][name]['sha256']}
    return staged

def verify_descriptor(request,descriptor,selection):
    """Structural chain ONLY; authenticate_packages must run before execution."""
    need(request.get('schema')==LAUNCH and selection in ('controller-s0','controller'),
         'observation_launch_chain')
    expected=S0 if selection=='controller-s0' else FIXTURE
    need(descriptor.get('schema')==expected,'observation_descriptor_chain')
    expected_subject=request['subject'];subject(expected_subject)
    need(request['driver']==expected_subject and request['package_subject']==expected_subject and
         descriptor['test_source']==expected_subject and
         {'head':descriptor['source'],'tree':descriptor['tree']}==expected_subject,
         'observation_descriptor_subject')
    validate_observation(request['observation'],expected_subject)
    validate_observation(descriptor['observation'],expected_subject)
    need(request['observation']==descriptor['observation'],'observation_descriptor_plan')
    return True
