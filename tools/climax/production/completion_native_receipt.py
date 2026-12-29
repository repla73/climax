"""Read and verify retained completion receipts from earlier releases."""
import hashlib
import json
from pathlib import Path
import re
import stat

import completion_storage as completion
from broker_migration_activation import absolute, canonical, identity, need


REQUEST='climax.completion-native-check-request/1'
RECEIPT='climax.completion-native-check-receipt/1'
LEGACY_REQUEST='climax.completion-native-check-request/2'
LEGACY_RECEIPT='climax.completion-native-check-receipt/2'
LEGACY_CASE='legacy-uncollected/1'
LEGACY_SCOPE='packaged-legacy-owner-maintenance-recovery/1'
OBSERVATION='climax.completion-native-check-observation/1'
LIMIT=4*1024*1024
ROLES={'broker','supervisor'}
FIXED_HOST=Path('/var/lib/climax/host')
ARTIFACTS=('request','isolation','manifest','source','before','checkpoint','repeat','after','checkpoint_request')
LEGACY_ARTIFACTS=ARTIFACTS+('selected_manifest','selected_compatibility')


def sha(value):return hashlib.sha256(canonical(value)).hexdigest()


def validate_request(value):
    legacy=type(value) is dict and value.get('schema')==LEGACY_REQUEST
    need(type(value) is dict and set(value)=={'schema','transaction_id','execution_authority','fixture_root',
         'isolation','package','source_sha256','native_images','platform','maximum_growth_bytes'}
         | ({'history_case','selected_release_sha256'} if legacy else set())
         and value['schema'] in (REQUEST,LEGACY_REQUEST),'completion_native_check_request')
    if legacy:
        need(value['history_case']==LEGACY_CASE and type(value['selected_release_sha256']) is str
             and re.fullmatch('[0-9a-f]{64}',value['selected_release_sha256']),
             'completion_native_check_history_case')
    need(type(value['transaction_id']) is str and re.fullmatch(r'completion-native-[0-9a-f]{32}',value['transaction_id'])
         and type(value['execution_authority']) is str and bool(value['execution_authority'].strip()),
         'completion_native_check_authority')
    root=absolute(value['fixture_root'])
    need(root!=Path('/') and len(root.parts)>=3,'completion_native_check_fixture')
    for key in ('isolation','package'):
        ref=value[key]
        need(type(ref) is dict and set(ref)=={'path','sha256'} and re.fullmatch('[0-9a-f]{64}',ref['sha256']),
             'completion_native_check_reference');absolute(ref['path'])
    need(Path(value['isolation']['path']).parent==root/'controller','completion_native_check_isolation')
    need(type(value['maximum_growth_bytes']) is int and 0<value['maximum_growth_bytes']<=1024**3,
         'completion_native_check_growth')
    need(type(value['source_sha256']) is str and re.fullmatch('[0-9a-f]{64}',value['source_sha256'])
         and type(value['native_images']) is dict and set(value['native_images'])=={
            'bin/climax-broker-service','bin/climax-supervisor-service','bin/climax-workload-launcher'}
         and all(type(v) is str and re.fullmatch('[0-9a-f]{64}',v) for v in value['native_images'].values()),
         'completion_native_check_subject')
    need(value['platform'] in ('linux-x86_64-glibc','linux-aarch64-glibc'),'completion_native_check_platform')
    return value


def _read(path,*,root_owned=False,canonical_required=True,limit=LIMIT):
    path=absolute(str(path));info=path.lstat()
    need(path.resolve(strict=True)==path,'completion_native_check_artifact_path')
    if root_owned:
        for parent in path.parents:
            row=parent.lstat()
            need(stat.S_ISDIR(row.st_mode) and row.st_uid==0
                 and (not row.st_mode&0o022 or row.st_mode&stat.S_ISVTX),
                 'completion_native_check_artifact_custody')
    need(stat.S_ISREG(info.st_mode) and not stat.S_ISLNK(info.st_mode) and info.st_nlink==1
         and stat.S_IMODE(info.st_mode) in (0o400,0o444) and 0<info.st_size<=limit
         and (not root_owned or info.st_uid==info.st_gid==0),'completion_native_check_artifact')
    raw=path.read_bytes();after=path.lstat()
    need(identity(info)==identity(after) and len(raw)==info.st_size,'completion_native_check_artifact_changed')
    value=json.loads(raw);need(not canonical_required or canonical(value)==raw,'completion_native_check_artifact_canonical')
    return value,raw


def _facts(report):
    need(type(report) is dict and report.get('schema')=='climax.store-inspection/1'
         and report.get('outcome')=='compatible' and report.get('proof',{}).get('floor')==report.get('floor')
         and type(report.get('completion_observation')) is dict
         and type(report.get('completion_bounds')) is dict,'completion_native_check_report')
    return {key:report[key] for key in ('owner','floor','completion_observation','completion_bounds')}


def legacy_history(originals,joined):
    """Old terminal receipts do not establish the new durable Broker EOF.

    This separate fixture case exercises first-policy maintenance on real old
    owners. Every uncollected original stays incomplete; no retirement is inferred.
    """
    terminal=nonterminal=0
    for row in originals:
        need(not row['completion'] and row['retirement'] is None
             and all(a['collection'] is None for a in row['attempts']),
             'completion_native_check_legacy_history')
        attempts=joined[sha(row['original'])]
        if row['terminal']:
            need(bool(row['attempts']) and all(all(a[k] for k in
                 ('permit_consumed','receipt_present','terminal','quiescent','output_proven'))
                 and a['attempt_id'] in attempts and all(attempts[a['attempt_id']][k] for k in
                 ('finished','permit_consumed','receipt_present','output_proven','cleanup_proven','residue_none'))
                 for a in row['attempts']), 'completion_native_check_legacy_history')
            terminal+=1
        elif any(a['permit_consumed'] and not a['finished'] for a in attempts.values()):
            nonterminal+=1
    need(terminal>=2 and nonterminal>=1,'completion_native_check_mixed_legacy_history_required')
    return {'history_case':LEGACY_CASE,'terminal_uncollected_originals_retained':terminal,
            'nonterminal_originals_retained':nonterminal,'native_retirement_qualified':False}


def legacy_selection(manifest,compatibility,expected,platform):
    need(sha(manifest)==expected and manifest.get('platform')==platform,
         'completion_native_check_legacy_selection')
    rows=[r for r in manifest['files'] if r['path']=='compatibility.json']
    need(len(rows)==1 and rows[0]['sha256']==sha(compatibility),
         'completion_native_check_legacy_selection')
    domains=compatibility['domains']
    need(domains['broker']['store_format']=='climax.broker-store/1'
         and domains['supervisor']['store_format']=='climax.production-physical-receipts/1'
         and not {'broker.output-collection/1','broker.completion-capacity/1'}
             .intersection(domains['broker']['writes'])
         and 'supervisor.completion-capacity/1' not in domains['supervisor']['writes'],
         'completion_native_check_legacy_selection')


def verify_observations(before,checkpoint,repeated,after,request,*,history_case=None):
    """Pure verification reused by the live producer and retained receipt reader."""
    need(before.get('schema')==after.get('schema')==OBSERVATION
         and before['subject']==after['subject'] and set(before['reports'])==set(after['reports'])==ROLES,
         'completion_native_check_observation')
    need(type(before['wal']['bytes']) is int and before['wal']['bytes']>0
         and type(before['wal']['sha256']) is str and re.fullmatch('[0-9a-f]{64}',before['wal']['sha256'])
         and after['wal']=={'bytes':0,'sha256':hashlib.sha256(b'').hexdigest()},
         'completion_native_check_wal_required')
    broker_before=before['reports']['broker'];broker_after=after['reports']['broker']
    completion.native_completion_bounds(before['reports'])
    native_originals,joined=completion.native_completion_bounds(after['reports'])
    completion.native_completion_bounds({'broker':broker_before,'supervisor':checkpoint})
    completion.native_completion_bounds({'broker':broker_before,'supervisor':repeated})
    completed=sum(row['retirement'] is not None for row in native_originals)
    unfinished=sum(not row['completion'] for row in native_originals)
    if history_case is None:
        need(completed>=2 and unfinished>=1,'completion_native_check_mixed_history_required')
        history={}
    else:
        need(history_case==LEGACY_CASE,'completion_native_check_history_case')
        history=legacy_history(native_originals,joined)
    need(_facts(broker_before)==_facts(broker_after) and broker_before['source']==broker_after['source'],
         'completion_native_check_broker_changed')
    first=before['reports']['supervisor'];last=after['reports']['supervisor']
    facts=_facts(first)
    need(facts==_facts(last)==_facts(checkpoint)==_facts(repeated)
         and facts['completion_observation']['used']['events']>0
         and facts['completion_observation']['used']['attempts']>0
         and len(facts['completion_observation']['originals'])>0,
         'completion_native_check_history_required')
    need(before['protected_floor']==request['floor_before'] and after['protected_floor']==request['floor_after']==facts['floor'],
         'completion_native_check_floor_changed')
    original_ids={sha(value) for value in broker_before['completion_observation']['originals']}
    need(all(value.get('route')=='ordinary' and sha(value) in original_ids
             for value in facts['completion_observation']['originals']),
         'completion_native_check_original_changed')
    for key in ('dev','ino','uid','gid','mode'):
        need(first['source']['root'][key]==last['source']['root'][key]
             and first['source']['files']['physical.sqlite3']['identity'][key]==last['source']['files']['physical.sqlite3']['identity'][key],
             'completion_native_check_owner_changed')
    for report,repeat in ((checkpoint,False),(repeated,True)):
        proof=report.get('checkpoint',{})
        need(proof.get('schema')=='climax.supervisor-checkpoint-result/1'
             and proof['transaction_id']==request['transaction_id'] and proof['request_sha256']==sha(request)
             and proof['floor_before']==request['floor_before'] and proof['floor_after']==request['floor_after']
             and proof['wal_before_bytes'] in ((0,) if repeat else (0,before['wal']['bytes']))
             and proof['wal_after_bytes']==0 and proof['database_reserved_bytes']>0
             and proof['native_identity_changed'] is False and proof['native_effects_replayed'] is False,
             'completion_native_check_checkpoint_changed')
    return {'owner_identity_preserved':True,'ordinary_originals_preserved':True,'history_floor_preserved':True,
            'nonempty_wal_recovered':True,'same_request_repeat_verified':True,'native_effects_replayed':False,
            'completed_originals_retained':completed,'unfinished_originals_retained':unfinished,**history}


def verify_receipt(path,source_sha256,native_images,platform,*,reader=None):
    """Verify retained artifacts; never accept a caller-supplied pass Boolean."""
    read=_read if reader is None else reader
    path=absolute(str(path));receipt,raw=read(path,root_owned=True)
    legacy=type(receipt) is dict and receipt.get('schema')==LEGACY_RECEIPT
    names=LEGACY_ARTIFACTS if legacy else ARTIFACTS
    need(type(receipt) is dict and set(receipt)=={'schema','request_sha256','source_sha256','platform','native_images',
         'artifacts','verification','scope'} and receipt['schema']==(LEGACY_RECEIPT if legacy else RECEIPT)
         and receipt['scope']==(LEGACY_SCOPE if legacy else 'packaged-owner-maintenance-recovery/1')
         and receipt['source_sha256']==source_sha256 and receipt['platform']==platform
         and receipt['native_images']==native_images and set(receipt['artifacts'])==set(names),
         'completion_native_check_receipt')
    values={}
    for name in names:
        ref=receipt['artifacts'][name]
        need(type(ref) is dict and set(ref)=={'path','sha256'} and ref['path']==name+'.json',
             'completion_native_check_artifact_path')
        value,encoded=read(path.parent/ref['path'],root_owned=True,canonical_required=name!='source',
                            limit=16*completion.LIMIT if name=='source' else LIMIT)
        need(hashlib.sha256(encoded).hexdigest()==ref['sha256'],'completion_native_check_artifact_changed');values[name]=value
    request=validate_request(values['request']);manifest=values['manifest'];checkpoint=values['checkpoint_request']
    need((request['schema']==LEGACY_REQUEST)==legacy,'completion_native_check_history_case')
    if legacy:
        legacy_selection(values['selected_manifest'],values['selected_compatibility'],
                         request['selected_release_sha256'],platform)
        need(values['before']['subject']['selected_release_sha256']==request['selected_release_sha256'],
             'completion_native_check_legacy_selection')
    need(sha(request)==receipt['request_sha256'] and request['source_sha256']==source_sha256
         and request['native_images']==native_images and request['platform']==platform
         and receipt['artifacts']['source']['sha256']==source_sha256 and sha(manifest)==request['package']['sha256']
         and manifest['platform']==platform and completion._native_assets(manifest,ROLES)==native_images,
         'completion_native_check_subject_changed')
    source_row=[row for row in manifest['files'] if row['path']=='provenance/source.json']
    need(len(source_row)==1 and source_row[0]['sha256']==source_sha256,'completion_native_check_subject_changed')
    isolation=values['isolation']
    need(isolation.get('schema') in ('climax.root-controller-isolation/1','climax.root-controller-isolation/2')
         and isolation['root']==request['fixture_root'] and isolation['execution_authority']==request['execution_authority']
         and sha(isolation)==request['isolation']['sha256'],'completion_native_check_isolation')
    subject=values['before']['subject']
    need(subject['request_sha256']==sha(request) and subject['package']==request['package']
         and checkpoint['transaction_id']==request['transaction_id'] and checkpoint['host_root']==str(FIXED_HOST)
         and checkpoint['installation_sha256']==subject['installation_sha256']
         and checkpoint['activation_sha256']==subject['activation_sha256']
         and checkpoint['enrollment_sha256']==subject['enrollment_sha256']
         and checkpoint['tool']['manifest']=={'path':request['package']['path']+'/manifest.json','sha256':request['package']['sha256']}
         and checkpoint['tool']['image_sha256']==native_images['bin/climax-supervisor-service'],
         'completion_native_check_binding')
    checks=verify_observations(values['before'],values['checkpoint'],values['repeat'],values['after'],checkpoint,
                              history_case=request.get('history_case'))
    need(checks==receipt['verification'],'completion_native_check_receipt')
    return [{'route':route,'result':'pass','artifact_sha256':hashlib.sha256(raw).hexdigest()} for route in ('maintenance','recovery')]
