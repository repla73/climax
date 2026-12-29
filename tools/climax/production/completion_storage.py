"""Stopped-installer completion provisioning, with no native identity creation.

A measured, approved root plan pins the existing data, prepared root reservation
directories and native quota owners. Native read-only replay supplies every
original and count. All original and maintenance allocations precede the fixed
runtime selector. A partial allocation remains owned by the same transaction.
"""
from contextlib import ExitStack,contextmanager
import argparse
import copy
import hashlib
import json
import os
from pathlib import Path
import stat
import subprocess
import time

from broker_migration_activation import RootRecord,absolute,canonical,identity,need,LEASE_ENV,INSTALLER_LOCK
from legacy_storage_maintenance import launcher

PLAN='climax.completion-install-plan/1'
EXTENSION='climax.completion-maintenance-extension/1'
EXTENSION_RESULT='climax.completion-maintenance-extension-result/1'
RUNTIME=Path('/etc/climax/completion-runtime.json')
GUARD=Path('/etc/climax-completion-install-in-progress.json')
LIMIT=1024*1024
RELEASE_PROFILE='climax.completion-release-profile/1'
PROFILE_ASSET='provenance/completion-profile.json'


def sha(value):return hashlib.sha256(canonical(value)).hexdigest()
def short(value):return {k:value[k] for k in ('path','sha256')}
def runtime_dependencies(activation,manifest,release_sha256):
    """Use only the activation-bound stopped-cohort measurement, if present."""
    receipt=activation.get('runtime_host')
    if receipt is None:return manifest['host_dependencies']
    contract=manifest.get('runtime_host_contract',{})
    need(type(receipt) is dict and receipt.get('schema')=='climax.linux-runtime-host/1'
         and receipt.get('manifest_sha256')==release_sha256
         and receipt.get('platform')==manifest.get('platform')
         and contract.get('schema')=='climax.linux-runtime-abi/1'
         and receipt.get('contract_sha256')==contract.get('sha256'), 'completion_runtime_receipt')
    from runtime_host import projection
    rows=projection(receipt)
    need(type(rows) is list and 0<len(rows)<=128 and len({r['path'] for r in rows})==len(rows),
         'completion_runtime_receipt')
    return rows

def present(path):return path.exists() or path.is_symlink()


def native_identity(info):
    """The native policy deliberately pins custody, not mutable file length."""
    return {k:identity(info)[k] for k in ('dev','ino','uid','gid','mode')}


def _digest(value,error='completion_profile_digest'):
    import re
    need(type(value) is str and re.fullmatch('[0-9a-f]{64}',value),error)
    return value


def _integer(value,minimum=0,maximum=2**63-1):
    need(type(value) is int and minimum<=value<=maximum,'completion_profile_bound')
    return value


def _runtime_contract(value):
    """Fields a code/activation handoff may never replace or reinitialize."""
    result=copy.deepcopy(value)
    for name in ('activation','release','launcher_sha256','host_runtime','requalification'):
        result.pop(name,None)
    for store in result['stores'].values():store['peer'].pop('image_sha256',None)
    return result


def _qualification(value):
    need(type(value) is dict and set(value)=={'source_sha256','release_sha256','measurement_sha256'},
         'completion_source_qualification')
    for digest in value.values():_digest(digest,'completion_source_qualification')
    return value


def _release_asset(release,manifest,name,*,limit=LIMIT):
    """Read an inventory-pinned regular asset; callers retain the code scope."""
    rows=[row for row in manifest['files'] if row['path']==name]
    need(len(rows)==1,'completion_profile_unavailable')
    path=release/name;info=path.lstat()
    need(stat.S_ISREG(info.st_mode) and info.st_nlink==1 and info.st_size<=limit,
         'completion_profile_custody')
    raw=path.read_bytes()
    need(len(raw)==info.st_size and hashlib.sha256(raw).hexdigest()==rows[0]['sha256'],
         'completion_profile_changed')
    return raw


def _native_assets(manifest,roles):
    assets={row['path']:row['sha256'] for row in manifest['files']}
    names=['bin/climax-workload-launcher']+[
        'bin/climax-admin-launcher' if name=='admin' else 'bin/climax-'+name+'-service'
        for name in sorted(roles)]
    need(all(name in assets for name in names),'completion_native_image_missing')
    return {name:assets[name] for name in names}


def physical_bounds(name,database_bytes,broker_format):
    """Conservative native file ceilings, explicitly not peak measurements.

    SQLite owners use 4096-byte pages, no cache spill, one transaction before
    checkpoint, and a 1 MiB SHM ceiling. Cover source plus independent recovery
    copy, both WALs, and the independently published floor/offline records.
    Per-original *logical* completion obligations still need native evidence;
    a filesystem or database ceiling cannot establish those obligations.
    """
    maximum={'broker':(2**32-2)*4096 if broker_format=='climax.broker-store/1' else 64*1024**2,
             'supervisor':128*1024**2,'admin':256*1024**2}[name]
    _integer(database_bytes,4096,maximum)
    need(database_bytes%4096==0,'completion_profile_database_bound')
    database={'broker':'broker.sqlite3','supervisor':'physical.sqlite3','admin':'helper.sqlite3'}[name]
    wal=(32+(database_bytes//4096)*(4096+24)+4095)//4096*4096
    if name=='broker' and broker_format=='climax.broker-store/2':wal=max(wal,72*1024**2)
    files={database:database_bytes,database+'-wal':wal,database+'-shm':1024**2,'writer.lock':0}
    if name!='admin':files['FORMAT']=64
    if name=='broker':files.update({'offline-lease.json':1024**2,'offline-lease.pending':1024**2})
    window=((2*(database_bytes+wal+1024**2)+4*1024**2+4095)//4096)*4096
    return {'files':files,'write_bytes':window,'write_inodes':6,
            'source_total_bytes':sum(files.values()),'database':database}


def validate_release_profile(value):
    """Check bounds for source defaults and retained evidence-backed packages."""
    import re
    fields = {'schema','source_sha256','native_images','broker_format','stores','profiles','max_owners'}
    need(type(value) is dict, 'completion_release_profile')
    calculated = value.get('schema') == 'climax.completion-release-profile/2'
    if calculated:
        need(set(value) == fields, 'completion_release_profile')
    else:
        need(value.get('schema') == RELEASE_PROFILE and set(value) == fields | {'evidence'},
             'completion_release_profile')
    _digest(value['source_sha256']);roles=set(value['stores'])
    need(roles in ({'broker','supervisor'},{'broker','supervisor','admin'}),'completion_profile_roles')
    need(value['broker_format'] in ('climax.broker-store/1','climax.broker-store/2'),'completion_profile_format')
    names={'bin/climax-workload-launcher'}|{'bin/climax-admin-launcher' if n=='admin'
        else 'bin/climax-'+n+'-service' for n in roles}
    need(type(value['native_images']) is dict and set(value['native_images'])==names,'completion_profile_images')
    for digest in value['native_images'].values():_digest(digest)
    evidence = value.get('evidence', [])
    need(type(evidence) is list and (calculated or 0 < len(evidence) <= 16), 'completion_profile_evidence_required')
    seen=set()
    for row in evidence:
        need(type(row) is dict and set(row)=={'path','sha256'} and type(row['path']) is str
             and row['path'].startswith('provenance/') and '..' not in Path(row['path']).parts
             and row['path'] not in seen and row['path']!=PROFILE_ASSET,'completion_profile_evidence')
        seen.add(row['path']);_digest(row['sha256'])
    _integer(value['max_owners'],len(roles)+1,4096)
    for name,spec in value['stores'].items():
        need(type(spec) is dict and set(spec)=={'limits','database','image_limit_bytes','write_bytes','write_inodes'},
             'completion_profile_store')
        need(type(spec['limits']) is dict and set(spec['limits'])=={'events','attempts','exchanges'},'completion_profile_limits')
        for number in spec['limits'].values():_integer(number)
        database=spec['database'];need(type(database) is dict and set(database)=={'max_bytes','write_bytes','allocation_model'},
                                     'completion_profile_database')
        physical=physical_bounds(name,database['max_bytes'],value['broker_format'])
        _integer(database['write_bytes'],0,database['max_bytes'])
        need(database['write_bytes']%4096==0,'completion_profile_database_bound')
        expected=('broker-legacy-append/1' if value['broker_format']=='climax.broker-store/1'
                  else 'broker-checkpoint-preallocated/1') if name=='broker' else None
        need(database['allocation_model']==expected,'completion_profile_database_model')
        need(database['write_bytes']>0 or expected=='broker-checkpoint-preallocated/1','completion_profile_database_bound')
        if expected=='broker-checkpoint-preallocated/1':
            need(database['max_bytes']==64*1024**2 and database['write_bytes']==0,'completion_profile_database_bound')
        if name=='broker':_integer(spec['image_limit_bytes'],1,16*1024**2)
        else:need(spec['image_limit_bytes'] is None,'completion_profile_image_bound')
        need(_integer(spec['write_bytes'],physical['write_bytes'])%4096==0
             and _integer(spec['write_inodes'],physical['write_inodes'],32),'completion_profile_write_bound')
    profiles=value['profiles'];need(type(profiles) is list and len(profiles)==len(roles)+(2 if 'admin' in roles else 1),
                                  'completion_profile_routes')
    names=set();routes={}
    for profile in profiles:
        route=profile.get('route');expected={'name','route','derivation_sha256','image_growth_bytes','parts'}
        if route in ('ordinary','admin'):expected.add('completion_minimum')
        need(set(profile)==expected and route in ('ordinary','admin','maintenance')
             and type(profile['name']) is str and re.fullmatch('[A-Za-z0-9][A-Za-z0-9_-]{0,63}',profile['name'])
             and profile['name'] not in names,'completion_profile_routes')
        names.add(profile['name']);_digest(profile['derivation_sha256']);_integer(profile['image_growth_bytes'])
        parts=profile['parts'];need(type(parts) is list and 0<len(parts)<=2,'completion_profile_parts')
        stores=set()
        for part in parts:
            need(set(part)=={'store','bytes','inodes','slots','database_growth_bytes'} and part['store'] in roles
                 and part['store'] not in stores,'completion_profile_parts')
            name=part['store'];stores.add(name);spec=value['stores'][name]
            need(_integer(part['bytes'],spec['write_bytes'])%4096==0,'completion_profile_write_bound')
            _integer(part['inodes'],spec['write_inodes'],32)
            need(type(part['slots']) is dict and set(part['slots'])=={'events','attempts','exchanges'},'completion_profile_slots')
            for key,number in part['slots'].items():_integer(number,0,spec['limits'][key])
            _integer(part['database_growth_bytes'],0,min(part['bytes'],spec['database']['max_bytes']))
            need(part['database_growth_bytes']%4096==0 and
                 (spec['database']['allocation_model']!='broker-checkpoint-preallocated/1' or part['database_growth_bytes']==0),
                 'completion_profile_database_bound')
        if route=='maintenance':
            need(len(stores)==1 and ('maintenance',next(iter(stores))) not in routes,'completion_profile_routes')
            routes[('maintenance',next(iter(stores)))]=profile
        else:
            need(stores=={'broker','supervisor' if route=='ordinary' else 'admin'} and route not in routes,
                 'completion_profile_routes');routes[route]=profile
            minimum=profile['completion_minimum']
            need(type(minimum) is dict and set(minimum)=={'image_growth_bytes','parts'}
                 and type(minimum['parts']) is list and len(minimum['parts'])==len(parts),'completion_profile_minimum')
            _integer(minimum['image_growth_bytes'],0,profile['image_growth_bytes']);seen_min=set()
            for part in minimum['parts']:
                need(set(part)=={'store','bytes','inodes','slots','database_growth_bytes'} and part['store'] in stores
                     and part['store'] not in seen_min,'completion_profile_minimum');seen_min.add(part['store'])
                bound=next(row for row in parts if row['store']==part['store']);spec=value['stores'][part['store']]
                for key in ('bytes','inodes','database_growth_bytes'):_integer(part[key],0 if key=='database_growth_bytes' else 1,bound[key])
                need(part['bytes']%4096==part['database_growth_bytes']%4096==0,'completion_profile_minimum')
                need(type(part['slots']) is dict and set(part['slots'])==set(bound['slots']),'completion_profile_minimum')
                for key,number in part['slots'].items():_integer(number,1 if key=='events' else 0,bound['slots'][key])
                # The first grant must leave the complete retained envelope.
                need(bound['bytes']>=spec['write_bytes']+part['bytes']
                     and bound['inodes']>=spec['write_inodes']+part['inodes']
                     and bound['database_growth_bytes']>=spec['database']['write_bytes']+part['database_growth_bytes'],
                     'completion_profile_grant_minimum')
    need('ordinary' in routes and ('admin' in routes)==('admin' in roles)
         and all(('maintenance',name) in routes for name in roles),'completion_profile_routes')
    need(len(canonical(value))<=LIMIT//2,'completion_profile_bounds')
    return value


def load_release_profile(release,manifest,*,administrative=False):
    """Read the native owners funded by this exact package."""
    if not any(row['path'] == PROFILE_ASSET for row in manifest['files']):
        import completion_profile_source as calculation
        source = _release_asset(Path(release), manifest, 'provenance/source.json', limit=16*LIMIT)
        policy = json.loads(_release_asset(Path(release), manifest, 'compatibility.json'))
        broker_format = policy['domains']['broker']['store_format']
        source_digest = hashlib.sha256(source).hexdigest()
        # Updated packages carry their own source-calculated defaults. An
        # installed reader checks their binding, structure and physical limits
        # without requiring a future release to contain the reader's own code.
        names = {row['path'] for row in manifest['files']}
        if 'storage_defaults' in manifest:
            value = validate_release_profile(manifest['storage_defaults'])
            if 'admin' in value['stores']:
                need('linux-host-root-profile.json' in names, 'completion_profile_images')
            need(value['schema'] == 'climax.completion-release-profile/2'
                 and value['source_sha256'] == source_digest
                 and value['native_images'] == _native_assets(manifest, set(value['stores']))
                 and value['broker_format'] == broker_format, 'completion_profile_source_changed')
            if not administrative or 'admin' in value['stores']:
                return value
        roles = {'broker', 'supervisor'}
        if administrative:
            need({'bin/climax-admin-launcher','linux-host-root-profile.json'}<=names,'completion_profile_images')
            roles.add('admin')
        images = _native_assets(manifest, roles)
        bounds = calculation.calculate(json.loads(source), source_digest, images,
                                       manifest['platform'], broker_format, profile=manifest['profile'])
        return validate_release_profile({
            'schema': 'climax.completion-release-profile/2', 'source_sha256': source_digest,
            'native_images': images, 'broker_format': broker_format, 'stores': bounds['stores'],
            'profiles': bounds['profiles'], 'max_owners': bounds['max_owners'],
        })
    raw=_release_asset(Path(release),manifest,PROFILE_ASSET)
    value=json.loads(raw);need(canonical(value)==raw,'completion_release_profile')
    validate_release_profile(value)
    source=_release_asset(Path(release),manifest,'provenance/source.json',limit=16*LIMIT)
    need(value['source_sha256']==hashlib.sha256(source).hexdigest()
         and value['native_images']==_native_assets(manifest,set(value['stores'])),'completion_profile_source_changed')
    # Recompute historical bounds with the exact source identities carried in
    # the authenticated package. The builder still verifies its own local pins.
    snapshot=json.loads(source)
    complete=[]
    for row in value['evidence']:
        evidence=_release_asset(Path(release),manifest,row['path'])
        need(hashlib.sha256(evidence).hexdigest()==row['sha256'],'completion_profile_evidence_changed')
        try:document=json.loads(evidence)
        except (ValueError,UnicodeError):continue
        if type(document) is dict and document.get('schema')=='climax.completion-qualification-evidence/1':
            need(canonical(document)==evidence,'completion_profile_evidence_changed')
            reader=evidence_artifact_reader(document,lambda name,limit:
                _release_asset(Path(release),manifest,name,limit=limit)) if 'native_artifacts' in document else None
            ordinary=[d for d in document.get('derivations',[]) if isinstance(d,dict) and d.get('route')=='ordinary']
            need(len(ordinary)==1 and isinstance(ordinary[0].get('calculation'),dict),
                 'completion_evidence_derivation_missing')
            pins=ordinary[0]['calculation'].get('source_pins')
            need(isinstance(pins,dict) and pins,'completion_calculation_source_changed')
            complete.append(release_profile_from_evidence(value['source_sha256'],value['native_images'],
                row,document,platform=manifest['platform'],source=snapshot,source_pins=pins,
                execution_profile=manifest.get('profile'),artifact_reader=reader))
    need(len(complete)==1 and complete[0]==value,'completion_profile_evidence_unqualified')
    compatibility=json.loads(_release_asset(Path(release),manifest,'compatibility.json'))
    need(compatibility['domains']['broker']['store_format']==value['broker_format'],'completion_profile_format')
    return value


def select_profile(profile,roles):
    """Use only configured native owners from the authenticated full evidence.

    Bundling the optional root helper does not enroll its store or select its
    route. Dropping its independent reservation recipe preserves every bound
    for the broker and supervisor; no numeric contract is weakened.
    """
    validate_release_profile(profile);roles=set(roles)
    need(roles in ({'broker','supervisor'},{'broker','supervisor','admin'})
         and roles<=set(profile['stores']),'completion_profile_roles')
    selected=copy.deepcopy(profile)
    selected['stores']={name:value for name,value in selected['stores'].items() if name in roles}
    selected['profiles']=[row for row in selected['profiles'] if
        all(part['store'] in roles for part in row['parts'])]
    images={'bin/climax-workload-launcher'}|{'bin/climax-admin-launcher' if name=='admin'
            else 'bin/climax-'+name+'-service' for name in roles}
    selected['native_images']={name:value for name,value in selected['native_images'].items() if name in images}
    return validate_release_profile(selected)


def evidence_artifact_index(evidence):
    """Validate the complete immutable native-artifact provenance index."""
    rows=evidence.get('native_artifacts');receipts=evidence.get('native_receipts')
    need(type(rows) is list and 1<=len(rows)<=256 and type(receipts) is dict
         and set(receipts)=={'ordinary','storage'},'completion_evidence_artifacts')
    indexed={};destinations=set()
    for row in rows:
        need(type(row) is dict and set(row)=={'path','sha256','original_path'},'completion_evidence_artifacts')
        name=row['path'];original=row['original_path']
        need(type(name) is str and name.startswith('provenance/completion-native/')
             and all(part not in ('','.','..') for part in name.split('/'))
             and type(original) is str and Path(original).is_absolute()
             and str(Path(original))==original and '..' not in Path(original).parts
             and original not in indexed and name not in destinations,'completion_evidence_artifact_path')
        _digest(row['sha256'],'completion_evidence_artifacts')
        indexed[original]=row;destinations.add(name)
    need(all(type(path) is str and path in indexed for path in receipts.values())
         and receipts['ordinary']!=receipts['storage'],'completion_evidence_artifacts')
    return indexed


def evidence_artifact_reader(evidence,read_asset):
    """Resolve retained native artifacts through their immutable package index.

    Recorded maintainer paths are provenance only. The installed reader reads
    only manifest-inventoried copies and never probes the original filesystem.
    The builder supplies its regular-file reader before the first manifest.
    """
    indexed=evidence_artifact_index(evidence)
    def reader(path,*,root_owned=True,canonical_required=True,limit=4*LIMIT):
        # root_owned remains part of the shared verifier API. Package custody
        # was already established by installed_code_scope and _release_asset.
        row=indexed.get(str(path));need(row is not None,'completion_evidence_artifact_missing')
        raw=read_asset(row['path'],limit)
        need(type(raw) is bytes and len(raw)<=limit
             and hashlib.sha256(raw).hexdigest()==row['sha256'],'completion_evidence_artifact_changed')
        try:value=json.loads(raw)
        except (ValueError,UnicodeError):
            need(not canonical_required,'completion_evidence_artifact_json');value=None
        if canonical_required:need(canonical(value)==raw,'completion_evidence_artifact_json')
        return value,raw
    return reader


def release_profile_from_evidence(source_sha256,native_images,evidence_ref,evidence,*,platform,
                                  source=None,execution_profile=None,artifact_reader=None,source_pins=None):
    """Maintainer build step over exact retained evidence, never user setup.

    The input is not a declaration that a development release is qualified.
    It must cover complete route obligations and carry successful native checks
    for the same source, target and executable bytes. Physical windows are
    recomputed from native ceilings; a measured sample cannot shrink them.
    """
    required={'schema','source_sha256','platform','native_images','broker_format','stores','profiles',
              'max_owners','derivations','native_checks','coverage'}
    optional={'native_artifacts','native_receipts'}
    need(type(evidence) is dict and set(evidence) in (required,required|optional)
         and evidence['schema']=='climax.completion-qualification-evidence/1'
         and evidence['source_sha256']==source_sha256 and evidence['platform']==platform
         and evidence['native_images']==native_images,'completion_evidence_subject_changed')
    _digest(source_sha256)
    need(type(evidence_ref) is dict and set(evidence_ref)=={'path','sha256'}
         and evidence_ref['sha256']==sha(evidence),'completion_evidence_digest')
    roles=set(evidence['stores']);routes={'ordinary','maintenance','recovery'}|({'admin'} if 'admin' in roles else set())
    need(evidence['coverage']=={'scope':'complete-unchanged-reservation-contract/1','routes':sorted(routes),
         'native_owner_identity':True,'database_headroom':True,'completion_minimum':True,
         'original_recovery':True},'completion_evidence_incomplete')
    checks=evidence['native_checks']
    need(type(checks) is list and checks and all(type(row) is dict and set(row)=={'route','result','artifact_sha256'}
         and row['route'] in routes and row['result']=='pass' for row in checks)
         and {row['route'] for row in checks}==routes,'completion_evidence_native_checks')
    for row in checks:_digest(row['artifact_sha256'])
    derivations=evidence['derivations'];need(type(derivations) is list and derivations,'completion_evidence_derivations')
    indexed={sha(row):row for row in derivations}
    for profile in evidence['profiles']:
        derivation=indexed.get(profile['derivation_sha256'])
        need(type(derivation) is dict and derivation.get('schema')=='climax.completion-bound-derivation/1'
             and derivation.get('source_sha256')==source_sha256 and derivation.get('native_images')==native_images
             and derivation.get('route')==profile['route'] and derivation.get('complete') is True
             and derivation.get('basis') in ('calculated_source_bound','calculated_source_bound_with_native_measurements')
             and type(derivation.get('calculation')) is dict and derivation['calculation'],
             'completion_evidence_derivation_missing')
    calculated=any(type(row.get('calculation')) is dict
                   and row['calculation'].get('schema')=='climax.completion-source-calculation/1'
                   for row in derivations)
    # There is no qualified historical profile needing a declaration-only
    # importer. Every published recipe must reproduce the implemented source
    # calculation and the retained real native artifacts.
    need(calculated and optional<=set(evidence) and type(source) is dict
         and type(execution_profile) is str and callable(artifact_reader),
         'completion_evidence_native_artifacts_required')
    evidence_artifact_index(evidence)
    import completion_profile_source as calculation
    from completion_profile_native import verify_receipt
    from completion_profile_qualify import verify_ordinary_receipt
    calculation.verify_calculation(evidence,source,profile=execution_profile,source_pins=source_pins)
    # The exact original reports and test outputs remain in the package.
    # A fresh PASS field or rehashed edited recipe cannot replace them.
    receipts=evidence['native_receipts']
    actual=verify_ordinary_receipt(receipts['ordinary'],source_sha256,native_images,platform,
                                  reader=artifact_reader,source_pins=source_pins)
    actual+=verify_receipt(receipts['storage'],source_sha256,native_images,platform,
                           reader=artifact_reader)
    need(sorted(actual,key=lambda row:(row['route'],row['artifact_sha256']))
         ==sorted(checks,key=lambda row:(row['route'],row['artifact_sha256'])),
         'completion_evidence_native_checks_changed')
    stores=copy.deepcopy(evidence['stores'])
    for name,spec in stores.items():
        physical=physical_bounds(name,spec['database']['max_bytes'],evidence['broker_format'])
        spec['write_bytes']=max(spec['write_bytes'],physical['write_bytes'])
        spec['write_inodes']=max(spec['write_inodes'],physical['write_inodes'])
    result={'schema':RELEASE_PROFILE,'source_sha256':source_sha256,'native_images':native_images,
            'broker_format':evidence['broker_format'],'evidence':[evidence_ref],
            'stores':stores,'profiles':copy.deepcopy(evidence['profiles']),'max_owners':evidence['max_owners']}
    return validate_release_profile(result)


def native_retirement(proof,original):
    fields={'original','terminal','stdout_eof','stderr_eof','cleanup_complete','floor_published',
            'uncertain','receipts_sha256'}
    need(type(proof) is dict and set(proof)==fields and proof['original']==original
         and proof['uncertain'] is False
         and all(proof[name] is True for name in fields-{'original','uncertain','receipts_sha256'}),
         'completion_native_retirement_required')
    _digest(proof['receipts_sha256'],'completion_native_retirement_required')
    return proof


def _funded_measurement(book,runtime,status):
    """Read the existing native status proof, including its refusal variant.

    Native database_existing_headroom checks the held /1 or /2 header, WAL,
    migrated pool blocks and live obligations. owner_occupancy verifies the
    journals and reverse inventory of extents, inode credits and retirements.
    """
    error='completion_candidate_funding_unverified'
    roles=set(runtime['stores'])
    occupancy=status.get('book_occupancy');proof=status.get('database_observation')
    need(type(occupancy) is dict and occupancy.get('owner_limit')==book['max_owners']
         and _integer(occupancy.get('occupied_owner_slots'))+_integer(occupancy.get('available_owner_slots'))==book['max_owners']
         and _integer(occupancy.get('retired_owner_slots'))<=occupancy['occupied_owner_slots']
         and type(proof) is dict and set(proof)=={'observed'} and type(proof['observed']) is dict
         and set(proof['observed'])==roles and status.get('floors_verified') is True,error)
    for store in book['stores']:
        name=store['name']
        if name not in roles:continue
        database=store['database'];row=proof['observed'][name]
        need(database.get('page_size')==4096 and type(database.get('identity')) is dict
             and type(row) is dict and type(row.get('actual')) is dict
             and row['actual'].get('identity')==database['identity'],error)
        size=_integer(row['actual']['bytes'],4096);remaining=_integer(row['remaining'])
        need(size%4096==remaining%4096==0 and size+remaining<=database['max_bytes'],error)
        if database.get('allocation_model') in ('broker-migrated-preallocated/1','broker-checkpoint-preallocated/1'):
            need(name=='broker' and size>=48*1024**2 and remaining==0,error)


def _covers_route(funded,required):
    """Never pool another role's grant, maintenance reserve or retained minimum."""
    error='completion_candidate_contract_unqualified'
    need(_integer(funded.get('image_growth_bytes'))>=required['image_growth_bytes'],error)
    parts={p['store']:p for p in funded['parts']}
    need(len(parts)==len(funded['parts'])==len(required['parts']) and
         set(parts)=={p['store'] for p in required['parts']},error)
    for required_part in required['parts']:
        paid=parts[required_part['store']]
        if required.get('route')=='maintenance':
            need(paid['database_growth_bytes']>=required_part['database_growth_bytes'],
                 'completion_candidate_maintenance_extension_required')
        for field in ('bytes','inodes','database_growth_bytes'):
            need(paid[field]>=required_part[field],error)
        need(all(paid['slots'][k]>=n for k,n in required_part['slots'].items()),error)


def profile_covers_book(profile,book,runtime,*,status=None):
    """Cover the selected immutable contract without rewriting past credits.

    setup_runtime has already authenticated the original Provision, any M6
    bridge and its two parents, and the native Book's inherited contracts.
    Migration-only stores remain in that Book, never as general headroom.
    """
    validate_release_profile(profile);roles=set(runtime['stores'])
    error='completion_candidate_contract_unqualified'
    migrated='predecessor' in book
    stores={s['name']:s for s in book['stores']}
    extra={'candidate','archive','inspection'} if migrated else set()
    need(len(stores)==len(book['stores']) and set(stores)==roles|extra
         and set(profile['stores'])==roles and book['max_owners']<=profile['max_owners'],error)
    need((stores['broker']['database'].get('allocation_model')=='broker-migrated-preallocated/1')==migrated,error)
    if migrated:need(status is not None and profile['broker_format']=='climax.broker-store/2',
                     'completion_migrated_candidate_evidence_required')
    if status is not None:_funded_measurement(book,runtime,status)
    measured={row['name']:row for row in profile['profiles']}
    funded={row['name']:row for row in book['profiles'] if row['route']!='migration'}
    need(len(funded)+int(migrated)==len(book['profiles']) and set(funded)==set(measured)
         and sum(row['route']=='migration' for row in book['profiles'])==int(migrated),error)
    for name,row in measured.items():
        old=funded[name]
        need(old['route']==row['route'],error)
        if not migrated:
            need(dict(old,derivation_sha256=row['derivation_sha256'])==row,error)
        _covers_route(old,row)
        if row['route']!='maintenance':
            _covers_route(old['completion_minimum'],row['completion_minimum'])
            if 'profiles' in runtime:need(runtime['profiles'][row['route']]==name,error)
    for name in roles:
        store=stores[name];target=profile['stores'][name];old=runtime['stores'][name]
        need(store['limits']==old['limits']==target['limits']
             and store.get('image_limit_bytes')==old['image_limit_bytes']==target['image_limit_bytes']
             and old['write_bytes']>=target['write_bytes'] and old['write_inodes']>=target['write_inodes'],error)
        for key in ('max_bytes','write_bytes','allocation_model'):
            if migrated and name=='broker' and key=='allocation_model':continue
            need(store['database'].get(key)==target['database'][key],error)
        maintenance=measured.get(old['maintenance']['profile'])
        need(maintenance is not None and maintenance['route']=='maintenance'
             and maintenance['parts'][0]['store']==name,error)
        if migrated or 'scratch' in old:
            physical=physical_bounds(name,target['database']['max_bytes'],profile['broker_format'])
            scratch=old.get('scratch',{});database=physical['database']
            need(scratch.get('database')==database
                 and scratch.get('source_total_bytes',0)>=physical['source_total_bytes']
                 and all(scratch['files'].get(key,0)>=physical['files'][key]
                         for key in (database,database+'-wal',database+'-shm'))
                 and all(scratch['source_files'].get(key,-1)>=n for key,n in physical['files'].items()),error)
            if migrated and name=='broker':
                need(scratch['source_files'].get('MIGRATION',0)>=16384,error)
    return True


def native_completion_bounds(reports):
    """Read only replay-derived metadata, preserving every original tuple.

    These siblings are emitted by the authenticated owner inspectors. They do
    not replace identities, floors, operation history or native retirement.
    The cardinality and order checks make omission of an old attempt visible.
    """
    import re
    need(type(reports) is dict and {'broker','supervisor'}<=set(reports),
         'completion_retained_bounds_required')
    broker=reports['broker'].get('completion_bounds');supervisor=reports['supervisor'].get('completion_bounds')
    need(type(broker) is dict and set(broker)=={'schema','originals'}
         and broker['schema']=='climax.broker-completion-bounds/1' and type(broker['originals']) is list
         and type(supervisor) is dict and set(supervisor)=={'schema','attempts'}
         and supervisor['schema']=='climax.supervisor-completion-bounds/1' and type(supervisor['attempts']) is list,
         'completion_retained_bounds_required')
    bfields={'original','commands','stdout_limit_bytes','stderr_limit_bytes','terminal','completion','retirement',
             'prestart_collected','attempts'}
    afields={'attempt_id','permit_consumed','receipt_present','terminal','quiescent','output_proven','collection'}
    sflags={'finished','permit_issued','permit_consumed','recovery_unknown','cancel_requested','truncated',
            'receipt_present','output_proven','cleanup_proven','residue_none','eof_collected'}
    snumbers={'commands','commands_started','commands_completed','retained_batches','uncollected_batches',
              'stdout_retained_bytes','stderr_retained_bytes','stdout_limit_bytes','stderr_limit_bytes'}
    sfields={'original','attempt_id','state','control_exchanges','successful_controls'}|sflags|snumbers
    actions={'prepare','start','status','cancel','collect','destroy'}
    def count(value):
        need(type(value) is int and 0<=value<=9007199254740991,'completion_retained_bounds_changed')
        return value
    def attempt_id(value):
        need(type(value) is str and re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9._:/+\-]{0,127}',value),
             'completion_retained_bounds_changed')
    for row in broker['originals']:
        need(type(row) is dict and set(row)==bfields and type(row['original']) is dict
             and type(row['attempts']) is list and all(type(row[key]) is bool
                 for key in ('terminal','completion','prestart_collected')),'completion_retained_bounds_changed')
        for name in ('commands','stdout_limit_bytes','stderr_limit_bytes'):count(row[name])
        need(row['commands']>0,'completion_retained_bounds_changed')
        if row['retirement'] is not None:
            need(row['completion'] and row['terminal'],'completion_native_retirement_required')
            native_retirement(row['retirement'],row['original'])
        seen=set()
        for attempt in row['attempts']:
            need(type(attempt) is dict and set(attempt)==afields and all(type(attempt[key]) is bool
                 for key in afields-{'attempt_id','collection'}),'completion_retained_bounds_changed')
            attempt_id(attempt['attempt_id']);need(attempt['attempt_id'] not in seen,'completion_retained_bounds_changed')
            seen.add(attempt['attempt_id']);collection=attempt['collection']
            if collection is not None:
                need(type(collection) is dict and set(collection)=={'evidence_kind','cursor','eof','stdout_bytes','stderr_bytes'}
                     and collection['evidence_kind'] in ('receipt','retry_fence') and type(collection['eof']) is bool,
                     'completion_retained_bounds_changed')
                for key in ('cursor','stdout_bytes','stderr_bytes'):count(collection[key])
    exchanges=0;seen=set()
    for row in supervisor['attempts']:
        need(type(row) is dict and set(row)==sfields and type(row['original']) is dict
             and all(type(row[key]) is bool for key in sflags),'completion_retained_bounds_changed')
        attempt_id(row['attempt_id']);key=(sha(row['original']),row['attempt_id'])
        need(key not in seen,'completion_retained_bounds_changed');seen.add(key)
        for name in snumbers:count(row[name])
        need(row['commands']>0 and row['commands_completed']<=row['commands_started']<=row['commands']
             and row['uncollected_batches']<=row['retained_batches']
             and all(row[stream+'_retained_bytes']<=row[stream+'_limit_bytes'] for stream in ('stdout','stderr'))
             and row['state'] in ('prepared','possible_start','running','exited','destroyed','unknown')
             and row['finished']==(row['state'] in ('exited','destroyed'))
             and (not row['permit_consumed'] or row['permit_issued']), 'completion_retained_bounds_changed')
        for name in ('control_exchanges','successful_controls'):
            need(type(row[name]) is dict and set(row[name])==actions,'completion_retained_bounds_changed')
            for value in row[name].values():count(value)
        need(all(row['successful_controls'][name]<=row['control_exchanges'][name] for name in actions),
             'completion_retained_bounds_changed')
        exchanges+=sum(row['control_exchanges'].values())
    bnative=reports['broker'].get('completion_observation',{});snative=reports['supervisor'].get('completion_observation',{})
    need([row['original'] for row in broker['originals']]==bnative.get('originals')
         and [row['original'] for row in supervisor['attempts']]==snative.get('originals')
         and len(supervisor['attempts'])==snative.get('used',{}).get('attempts')
         and exchanges==snative.get('used',{}).get('exchanges'),'completion_retained_bounds_changed')
    indexed={sha(row['original']):row for row in broker['originals']}
    need(len(indexed)==len(broker['originals']),'completion_retained_bounds_changed')
    joined={key:{} for key in indexed}
    for row in supervisor['attempts']:
        key=sha(row['original']);original=indexed.get(key)
        need(original is not None and all(row[name]==original[name]
             for name in ('commands','stdout_limit_bytes','stderr_limit_bytes')),'completion_retained_bounds_changed')
        joined[key][row['attempt_id']]=row
    for key,original in indexed.items():
        for attempt in original['attempts']:
            observed=joined[key].get(attempt['attempt_id']);collection=attempt['collection']
            need(observed is not None or not (attempt['permit_consumed'] or attempt['receipt_present']),
                 'completion_retained_bounds_changed')
            if observed is not None:
                need(not attempt['permit_consumed'] or observed['permit_consumed'],'completion_retained_bounds_changed')
                need(not attempt['receipt_present'] or observed['receipt_present'],'completion_retained_bounds_changed')
            if collection is not None and collection['evidence_kind']=='receipt':
                need(observed is not None and collection['cursor']<=observed['retained_batches']
                     and all(collection[stream+'_bytes']<=observed[stream+'_retained_bytes'] for stream in ('stdout','stderr'))
                     and (not collection['eof'] or collection['cursor']==observed['retained_batches']
                          and observed['output_proven']),'completion_retained_bounds_changed')
    return broker['originals'],joined


def source_retained_bounds(profile,manifest,enrollment,reports):
    """Admit the calculated recipe only for its actual stopped owner domain."""
    if not any(row['route']=='ordinary' and row['name']=='source-separated-ordinary-v1'
               for row in profile['profiles']):return
    import completion_profile_source as source
    from platform_contract import profile_row
    from upgrade import effective_enrollment
    effective=effective_enrollment(enrollment)
    identity=effective.get('identity',{}).get('profile',{});workload=effective.get('workload',{})
    need(manifest.get('profile')==source.EXECUTION_PROFILE and identity.get('ref')==source.EXECUTION_PROFILE
         and workload.get('schema')=='climax.workload-context/2','completion_retained_profile_unsupported')
    digest=profile_row(manifest)['sha256']
    need(identity.get('policy_digest')==workload.get('profile_sha256')==digest,'completion_retained_profile_unsupported')
    originals,joined=native_completion_bounds(reports);maximum=source.counts()['output_batches']
    for original in originals:
        need(original['original'].get('route')=='ordinary','completion_retained_profile_unsupported')
        key=sha(original['original']);supervisor=joined[key]
        # This is the existing native broker retirement predicate, including
        # durable output collection. A terminal receipt by itself is insufficient.
        if original['completion']:continue
        broker={row['attempt_id']:row for row in original['attempts']};closed=set()
        for index,row in enumerate(original['attempts']):
            collection=row['collection']
            if collection is not None and (collection['evidence_kind']=='retry_fence' and index+1<len(original['attempts'])
                or collection['evidence_kind']=='receipt' and row['quiescent'] and row['output_proven'] and collection['eof']):
                closed.add(row['attempt_id'])
        unresolved=(set(broker)|set(supervisor))-closed
        need(len(unresolved)<=1,'completion_retained_tail_unqualified')
        observed=None;collection=None
        if unresolved:
            attempt=next(iter(unresolved));observed=supervisor.get(attempt);owned=broker.get(attempt)
            if owned is not None:collection=owned['collection']
            else:
                # Native prepare precedes broker T1 issuance. It cannot hide a
                # previously consumed attempt that the broker has forgotten.
                need(observed['state']=='prepared' and not observed['permit_issued']
                     and not observed['permit_consumed'] and not observed['receipt_present']
                     and not observed['recovery_unknown'],'completion_retained_bounds_changed')
        terminal=observed is not None and observed['finished'] and observed['cleanup_proven'] and observed['residue_none']
        need(terminal or original['commands']<=source.COMMANDS,'completion_retained_tail_unqualified')
        need(all(original[stream+'_limit_bytes']<=source.STREAM for stream in ('stdout','stderr')),
             'completion_retained_tail_unqualified')
        retained=0;future=maximum
        if observed is not None:
            cursor=collection['cursor'] if collection is not None and collection['evidence_kind']=='receipt' else 0
            retained=observed['retained_batches']-cursor
            if observed['permit_consumed'] or observed['finished']:
                # This API runs under the stopped installer/launcher/lifecycle
                # leases. Supervisor::new (supervisor.rs) reconciles each old
                # consumed unfinished attempt and fences native admission; its
                # original effects are never relaunched. Unknown outcome stays
                # unknown. Full tail credit still funds reconciliation, status,
                # durable broker collection and settlement, not new execution.
                future=0
            else:
                remaining_commands=observed['commands']-observed['commands_completed']
                future=sum((observed[stream+'_limit_bytes']-observed[stream+'_retained_bytes']+source.CHUNK-1)//source.CHUNK
                           for stream in ('stdout','stderr'))+2*remaining_commands
        need(retained+future<=maximum,'completion_retained_tail_unqualified')


def lifecycle_layout(locator,context,transaction,*,admin_policy=None):
    """Derive internal paths from authenticated enrollment, never CLI paths.

    The caller creates these directories with the existing installer resource
    publisher, so its original pending-inode recovery and reservations apply.
    No native data directory is created, moved, initialized or replaced here.
    """
    import re
    need(type(transaction) is str and re.fullmatch('[A-Za-z0-9][A-Za-z0-9_-]{0,63}',transaction),
         'completion_original_transaction')
    root=absolute(locator['layout']['host_root']);uid=locator['accounts']['host']['uid'];gid=locator['native_group']['gid']
    stores={'broker':{'data':str(root/'state/broker'),'floor':str(root/'state/broker-floor.json')},
            'supervisor':{'data':str(absolute(context['root'])/'receipts'),'floor':str(root/'state/supervisor-floor.json')}}
    if admin_policy is not None:
        stores['admin']={'data':str(absolute(admin_policy['state_root'])),'floor':str(absolute(admin_policy['floor_path']))}
    directories=[];parents={};base=RUNTIME.parent/('completion-'+sha(transaction)[:32])
    for path in (base,base/'ledger',base/'usage'):
        directories.append({'path':str(path),'uid':0,'gid':0,'mode':0o711 if path==base else 0o700})
    inspection=base/'inspection';directories.append({'path':str(inspection),'uid':uid,'gid':gid,'mode':0o700})
    for name,store in stores.items():
        data=absolute(store['data']);info=data.lstat()
        need(stat.S_ISDIR(info.st_mode) and data.resolve(strict=True)==data,'completion_source_path')
        parent=data.parent
        while True:
            pin=parent.lstat()
            if pin.st_dev!=info.st_dev:raise ValueError('completion_reservation_root_unavailable')
            if pin.st_uid==pin.st_gid==0 and stat.S_ISDIR(pin.st_mode) and not pin.st_mode&0o022:break
            need(parent!=parent.parent,'completion_reservation_root_unavailable');parent=parent.parent
        container=parent/('climax-completion-'+sha([transaction,name])[:32])
        parents[str(parent)]=pin.st_dev
        directories.append({'path':str(container),'uid':0,'gid':0,'mode':0o711})
        reserve=container/'reserve';directories.append({'path':str(reserve),'uid':0,'gid':0,'mode':0o700})
        store['reserve']=str(reserve)
        peer_uid=0 if name=='admin' else uid;peer_gid=0 if name=='admin' else gid
        scratch=container/'snapshot'
        directories.append({'path':str(scratch),'uid':peer_uid,'gid':peer_gid,'mode':0o700})
        store['scratch']=str(scratch)
    parents[str(RUNTIME.parent)]=RUNTIME.parent.stat().st_dev
    return {'ledger':str(base/'ledger'),'usage':str(base/'usage/native-usage.journal'),
            'inspection':str(inspection),'stores':stores,'directories':directories,
            'reservation_parents':parents}


def lifecycle_capacity_plan(transaction,binding,profile,layout):
    """Real installation reservation for planning and the existing Provision.

    Snapshot copies are charged from actual regular-file sizes, with a second
    full copy allowance and the existing finite root-record budget. Admission
    uses installer_capacity.posix_fallocate; this observation is not admission.
    """
    validate_release_profile(profile);sources={};total=0
    need(set(layout['stores'])==set(profile['stores']),'completion_profile_roles')
    for name,location in layout['stores'].items():
        data=absolute(location['data']);rows={};allowed=physical_bounds(name,profile['stores'][name]['database']['max_bytes'],profile['broker_format'])['files']
        need(data.resolve(strict=True)==data,'completion_source_path')
        for path in sorted(data.iterdir()):
            need(path.name in allowed,'completion_source_files_unsupported');info=path.lstat()
            need(stat.S_ISREG(info.st_mode) and info.st_nlink==1 and info.st_size<=allowed[path.name],
                 'completion_source_custody')
            rows[path.name]=identity(info);total+=info.st_size
        sources[name]={'path':str(data),'identity':native_identity(data.lstat()),'files':rows}
    seed={'schema':'climax.completion-planning-inputs/1','transaction_id':transaction,
          'binding_sha256':sha(binding),'profile_sha256':sha(profile),'sources':sources}
    filesystems=[];devices=set()
    for parent,device in sorted(layout['reservation_parents'].items()):
        path=absolute(parent);pin=path.lstat()
        need(stat.S_ISDIR(pin.st_mode) and pin.st_uid==pin.st_gid==0 and not pin.st_mode&0o022
             and pin.st_dev==device,'completion_reservation_root_changed')
        if device in devices:continue
        devices.add(device)
        steps=[]
        for name in ('capacity-root','capacity-inspection','capacity-finish'):
            size=32*1024**2+(2*total if name=='capacity-inspection' else 0)
            steps.append({'name':name,'bytes':size,'inodes':128,'derivation_sha256':sha([seed,name,size,128])})
        filesystems.append({'key':'completion-'+str(device),'directory':str(path),'device':device,'steps':steps})
    result={'schema':'climax.installer-capacity/1','transaction':transaction,'binding_sha256':sha(seed),
            'filesystems':filesystems}
    from installer_capacity import validate_plan
    validate_plan(result)
    return result


def _measured_store(location,spec,report,name,broker_format):
    data=absolute(location['data']);data_pin=native_identity(data.lstat())
    physical=physical_bounds(name,spec['database']['max_bytes'],broker_format)
    files={};total=0
    need(data.resolve(strict=True)==data and data_pin['mode']==stat.S_IFDIR|0o700,'completion_source_custody')
    for path in sorted(data.iterdir()):
        need(path.name in physical['files'],'completion_source_files_unsupported');info=path.lstat()
        need(stat.S_ISREG(info.st_mode) and info.st_nlink==1 and info.st_uid==data_pin['uid']
             and info.st_gid==data_pin['gid'] and not info.st_mode&0o022
             and info.st_size<=physical['files'][path.name],'completion_source_custody')
        if path.name.endswith('-wal'):need(info.st_size==0,'completion_original_checkpoint_required')
        files[path.name]={'identity':identity(info),'allocated_bytes':info.st_blocks*512};total+=info.st_size
    database=data/physical['database'];info=database.lstat()
    with database.open('rb') as source:header=source.read(100)
    need(info.st_size>=4096 and info.st_size%4096==0 and len(header)==100 and header[:16]==b'SQLite format 3\0'
         and header[16:18]==b'\x10\x00' and header[24:28]==header[92:96]
         and int.from_bytes(header[28:32],'big')*4096==info.st_size,'completion_database_checkpoint_required')
    if name!='admin':
        native=report['source']
        need(all(native['root'][k]==v for k,v in data_pin.items())
             and set(native['files'])==set(files),'completion_native_source_changed')
        for filename,row in files.items():
            need(all(native['files'][filename]['identity'].get(k)==v for k,v in row['identity'].items()),
                 'completion_native_source_changed')
    floor=absolute(location['floor']);raw=floor.read_bytes();pin=floor.lstat()
    need(stat.S_ISREG(pin.st_mode) and pin.st_nlink==1 and pin.st_uid==data_pin['uid']
         and pin.st_gid==data_pin['gid'] and stat.S_IMODE(pin.st_mode)==0o600
         and raw==canonical(report['floor']),'completion_native_floor')
    if name=='broker':
        marker=(data/'FORMAT').read_bytes()
        need(marker==(broker_format+'\n').encode(),'completion_profile_format')
        if broker_format=='climax.broker-store/2':
            need(info.st_size>=48*1024**2 and info.st_blocks*512>=info.st_size,'completion_checkpoint_pool_unprepared')
    return {'data_identity':data_pin,'files':files,'source_bytes':total,'database_identity':native_identity(info),
            'database_bytes':info.st_size,'physical':physical}


def lifecycle_plan(transaction,locator,binding,release,manifest,activation,enrollment,profile,layout,
                   installer_capacity,reports,allocators):
    """Build a first policy from held native replay and real allocator probes.

    This function is read-only. The caller must keep inspect_owners and all
    stopped leases alive through persistence. Provision repeats native replay
    and exact source/floor checks before making any reservation authoritative.
    """
    validate_release_profile(profile)
    target_sha=sha(manifest)
    need(sha(activation)==binding['activation_digest']
         and installer_capacity['transaction']==transaction,'completion_activation_binding')
    roles=set(profile['stores']);need(set(reports)==set(layout['stores'])==roles,'completion_native_observations')
    source_retained_bounds(profile,manifest,enrollment,reports)
    uid=locator['accounts']['host']['uid'];gid=locator['native_group']['gid'];release=Path(release)
    assets=_native_assets(manifest,roles);need(assets==profile['native_images'],'completion_profile_source_changed')
    host={key:enrollment['identity'][key] for key in ('host_ref','host_generation')}
    broker=reports['broker']['owner'];need(broker==enrollment['components']['broker'],'completion_native_owner_changed')
    measurement={'schema':'climax.completion-lifecycle-measurement/1','basis':'authenticated-native-replay-and-source-ceilings',
                 'profile_sha256':sha(profile),'reports':reports,'allocators':allocators,'stores':{}}
    stores=[];runtime_stores={}
    def mount(path):
        value=allocators.get(str(path));need(type(value) is dict and set(value)=={'filesystem_uuid','device','filesystem_type','allocation_unit'},
                                           'completion_allocator_observation_required')
        need(value['device']==Path(path).stat().st_dev and type(value['filesystem_uuid']) is str
             and len(value['filesystem_uuid'])==32 and int(value['filesystem_uuid'],16)>0,'completion_allocator_changed')
        unit=_integer(value['allocation_unit'],1)
        need(unit&(unit-1)==0,'completion_allocator_changed')
        return value
    ledger=absolute(layout['ledger']);ledger_pin=native_identity(ledger.lstat())
    need(ledger_pin['uid']==ledger_pin['gid']==0 and ledger_pin['mode']==stat.S_IFDIR|0o700,'completion_ledger_custody')
    gate=ledger/'writer.lock';gate_pin=native_identity(gate.lstat())
    need(gate_pin['uid']==gate_pin['gid']==0 and gate_pin['mode']==stat.S_IFREG|0o600
         and gate.stat().st_size==0 and gate.stat().st_nlink==1,'completion_ledger_custody')
    for name in sorted(roles):
        location=layout['stores'][name];spec=profile['stores'][name];report=reports[name]
        measured=_measured_store(location,spec,report,name,profile['broker_format']);measurement['stores'][name]=measured
        data=absolute(location['data']);reserve=absolute(location['reserve']);reserved=native_identity(reserve.lstat())
        need(reserved['uid']==reserved['gid']==0 and reserved['mode']==stat.S_IFDIR|0o700,'completion_reserve_custody')
        allocator=mount(reserve);need(allocator==mount(data),'completion_reserve_filesystem')
        unit=allocator['allocation_unit'];need(spec['write_bytes']%unit==0,'completion_profile_allocation_unit')
        for profile_row in profile['profiles']:
            for part in profile_row['parts']:
                if part['store']==name:need(part['bytes']%unit==0,'completion_profile_allocation_unit')
            for part in profile_row.get('completion_minimum',{}).get('parts',[]):
                if part['store']==name:need(part['bytes']%unit==0,'completion_profile_allocation_unit')
        owner=report['owner'];peer_uid=0 if name=='admin' else uid;peer_gid=0 if name=='admin' else gid
        need(measured['data_identity']['uid']==peer_uid and measured['data_identity']['gid']==peer_gid,
             'completion_native_owner_changed')
        if name in enrollment['components']:need(owner==enrollment['components'][name],'completion_native_owner_changed')
        floor=absolute(location['floor'])
        floor_files=[floor,floor.with_suffix('.pending')]
        if name=='admin':
            floor_files=[floor,*[floor.with_name('.'+floor.name+suffix) for suffix in ('.pending','.replacement')]]
        auxiliary=[{'path':str(path),'parent_identity':native_identity(path.parent.lstat()),
                  'uid':peer_uid,'gid':peer_gid,'mode':stat.S_IFREG|0o600} for path in floor_files]
        database=dict(spec['database']);database.update(file=measured['physical']['database'],page_size=4096,identity=measured['database_identity'])
        if database['allocation_model'] is None:database.pop('allocation_model')
        store={'name':name,'directory':str(reserve),'identity':reserved,'mount':allocator,
               'allocation_owner':{'uid':peer_uid,'gid':peer_gid},'data':str(data),'data_identity':measured['data_identity'],
               'files':sorted(measured['physical']['files']),'limits':spec['limits'],
               'protected':{'bytes':max(unit,1024**2),'inodes':1},'database':database,
               'inode_model':'native-peak-inodes/1','auxiliary_files':auxiliary}
        if name=='broker':store['image_limit_bytes']=spec['image_limit_bytes']
        if name in ('broker','supervisor','admin') and profile['broker_format']=='climax.broker-store/2':
            store['bounded_execution']=True
        maintenance=next(p for p in profile['profiles'] if p['route']=='maintenance' and p['parts'][0]['store']==name)
        original={'host':host,'broker':broker,'operation_id':'completion-'+sha([transaction,name])[:40],
                  'request_digest':sha([transaction,name,owner,'maintenance']),
                  'retry_digest':sha([transaction,name,owner,'original-maintenance']),
                  'route':'maintenance','generation':1,'native_owner':owner}
        asset='bin/climax-admin-launcher' if name=='admin' else 'bin/climax-'+name+'-service'
        runtime={'owner':owner,'peer':{'uid':peer_uid,'gid':peer_gid,'asset':asset,'image_sha256':assets[asset]},
                 'limits':spec['limits'],'image_limit_bytes':spec['image_limit_bytes'],
                 'write_bytes':spec['write_bytes'],'write_inodes':spec['write_inodes'],
                 'maintenance':{'original':original,'profile':maintenance['name']}}
        scratch=absolute(location['scratch']);scratch_pin=native_identity(scratch.lstat());scratch_gate=scratch/'writer.lock'
        need(scratch_pin['uid']==peer_uid and scratch_pin['gid']==peer_gid and scratch_pin['mode']==stat.S_IFDIR|0o700
             and mount(scratch)==allocator,'completion_scratch_custody')
        for filename in (measured['physical']['database'],measured['physical']['database']+'-wal',measured['physical']['database']+'-shm','writer.lock'):
            auxiliary.append({'path':str(scratch/filename),'parent_identity':scratch_pin,
                              'uid':peer_uid,'gid':peer_gid,'mode':stat.S_IFREG|0o600})
        runtime['scratch']={'source':{'path':str(data),'identity':measured['data_identity']},
            'directory':{'path':str(scratch),'identity':scratch_pin},
            'gate':{'path':str(scratch_gate),'identity':native_identity(scratch_gate.lstat())},
            'database':measured['physical']['database'],'filesystem':allocator,
            'source_files':measured['physical']['files'],'source_total_bytes':measured['physical']['source_total_bytes'],
            'files':{key:value for key,value in measured['physical']['files'].items()
                     if key in (measured['physical']['database'],measured['physical']['database']+'-wal',measured['physical']['database']+'-shm')}}
        stores.append(store);runtime_stores[name]=runtime
    policy={'schema':'climax.completion-capacity/1','host':host,'broker':broker,
            'ledger':{'path':str(ledger),'identity':ledger_pin,'mount':mount(ledger),
                      'protected':{'bytes':max(mount(ledger)['allocation_unit'],1024**2),'inodes':1}},
            'gate':{'path':str(gate),'identity':gate_pin},'stores':stores,
            'profiles':profile['profiles'],'qualification':{'source_sha256':profile['source_sha256'],
                'release_sha256':target_sha,'measurement_sha256':sha(measurement)},'max_owners':profile['max_owners']}
    runtime={'schema':'climax.completion-runtime/1','book':None,'host':host,'broker':broker,
             'launcher_sha256':assets['bin/climax-workload-launcher'],
             'activation':{'path':str(Path(locator['layout']['host_root'])/'lifecycle/activation.json'),
                           'sha256':binding['activation_digest'],'uid':uid},
             'release':{'manifest_path':str(release/'manifest.json'),'sha256':target_sha},
             'host_runtime':runtime_dependencies(activation if target_sha==binding['release'] else {},manifest,target_sha),'stores':runtime_stores,
             'profiles':{route:next((p['name'] for p in profile['profiles'] if p['route']==route),None) for route in ('ordinary','admin')}}
    observed=observations(policy,runtime,reports)
    _profile_headroom(profile,measurement,observed)
    # The full originals proof contains the usage proof's payload. Its fixed
    # /etc/climax reference, digests and bounded transaction ID fit in 4 KiB.
    need(len(canonical(reports))<=LIMIT and len(canonical(observed))<LIMIT-4096,
         'completion_original_inventory_bound')
    if profile['broker_format']=='climax.broker-store/1':
        selected=next(store for store in stores if store['name']=='broker');marker=Path(selected['data'])/'FORMAT'
        broker_bounds=measurement['stores']['broker']['physical']
        minima=[next(part['bytes'] for part in p['completion_minimum']['parts'] if part['store']=='broker')
                for p in profile['profiles'] if p['route'] in ('ordinary','admin')]
        policy['legacy']={'schema':'climax.legacy-storage-qualification/1','initial_mode':'legacy_controlled',
            'format':{'path':str(marker),'identity':native_identity(marker.lstat()),'sha256':hashlib.sha256(marker.read_bytes()).hexdigest()},
            'initial_floor_sha256':sha(reports['broker']['floor']),'history_sha256':sha(reports['broker']),
            'measurement_sha256':sha(measurement),'bounds':{'image_bytes':profile['stores']['broker']['image_limit_bytes'],
                'wal_bytes':broker_bounds['files']['broker.sqlite3-wal'],'inspection_bytes':broker_bounds['source_total_bytes'],
                'write_bytes':profile['stores']['broker']['write_bytes'],'checkpoint_bytes':broker_bounds['write_bytes'],
                'settlement_bytes':min(minima),'new_margin_bytes':selected['mount']['allocation_unit']}}
    usage_parent=absolute(layout['usage']).parent
    plan={'schema':PLAN,'transaction_id':transaction,'expected_binding':sha(binding),
          'expected_activation':binding['activation_digest'],'native_observation_sha256':sha(reports),
          'policy':policy,'runtime':runtime,'usage':{'path':layout['usage'],'parent_identity':native_identity(usage_parent.lstat()),
          'floors':{name:location['floor'] for name,location in layout['stores'].items()}},
          'scratch':{'path':layout['inspection'],'identity':native_identity(Path(layout['inspection']).lstat())},
          'installer_capacity':installer_capacity}
    return {'plan':validate(plan),'measurement':measurement}


def _profile_headroom(profile,measurement,observed):
    """Bound genuine admission peaks without funding all closed history at once.

    The existing Book still allocates and retains each completed original's
    entry. Native admission retires/releases those one at a time, before it
    holds every unfinished original's completion credits concurrently.
    """
    routes={p['route']:p for p in profile['profiles'] if p['route']!='maintenance'}
    maintenance=[p for p in profile['profiles'] if p['route']=='maintenance']
    completed={sha(native_retirement(row,row.get('original') if type(row) is dict else None)['original'])
               for row in observed.get('retirements',[])}
    need(len(completed)==len(observed.get('retirements',[]))
         and completed<={sha(row) for row in observed['originals']},'completion_native_retirement_required')
    unfinished=[];closed=[]
    for original in observed['originals']:
        need(original['route'] in routes,'completion_original_route_unqualified')
        (closed if sha(original) in completed else unfinished).append(routes[original['route']])
    def part_value(rows,name,field):
        return [part['slots'][field] if field in ('events','attempts','exchanges') else part[field]
                for row in rows for part in row['parts'] if part['store']==name]
    def peak(name,field):
        return sum(part_value(maintenance,name,field))+max(sum(part_value(unfinished,name,field)),
                                                          max(part_value(closed,name,field),default=0))
    for name,spec in profile['stores'].items():
        for field,limit in spec['limits'].items():
            need(observed['usage'][name]['used'][field]+peak(name,field)<=limit,
                 'completion_native_logical_headroom')
        need(measurement['stores'][name]['database_bytes']+peak(name,'database_growth_bytes')
             <=spec['database']['max_bytes'],'completion_native_database_headroom')
    image=sum(p['image_growth_bytes'] for p in maintenance)+max(sum(p['image_growth_bytes'] for p in unfinished),
                                                              max((p['image_growth_bytes'] for p in closed),default=0))
    need(observed['usage']['broker']['head_bytes']+image
         <=profile['stores']['broker']['image_limit_bytes'],'completion_native_image_headroom')


def validate(value):
    import re
    from installer_capacity import validate_plan
    fields={'schema','transaction_id','expected_binding','expected_activation',
        'policy','runtime','usage','scratch','installer_capacity'}
    need(type(value) is dict and set(value) in (fields,fields|{'native_observation_sha256'}),'completion_plan_shape')
    if 'native_observation_sha256' in value:_digest(value['native_observation_sha256'],'completion_native_observations')
    need(value['schema']==PLAN and type(value['transaction_id']) is str
        and re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9_-]{0,63}',value['transaction_id']),'completion_plan_shape')
    for name in ('expected_binding','expected_activation'):
        need(type(value[name]) is str and re.fullmatch('[0-9a-f]{64}',value[name]),'completion_plan_digest')
    need(type(value['policy']) is dict and value['policy'].get('schema')=='climax.completion-capacity/1'
        and 'native_usage' not in value['policy'] and 'predecessor' not in value['policy'],'completion_first_policy_required')
    need(type(value['runtime']) is dict and value['runtime'].get('schema')=='climax.completion-runtime/1'
        and value['runtime'].get('book') is None,'completion_runtime_template')
    usage=value['usage'];need(set(usage)=={'path','parent_identity','floors'},'completion_usage_plan')
    absolute(usage['path']);need(type(usage['floors']) is dict,'completion_usage_plan')
    for path in usage['floors'].values():absolute(path)
    need(set(value['scratch'])=={'path','identity'},'completion_scratch_plan');absolute(value['scratch']['path'])
    plan=value['installer_capacity'];validate_plan(plan)
    need(plan['transaction']==value['transaction_id'],'completion_original_transaction')
    for member in plan['filesystems']:
        steps=member['steps']
        need(len(steps)==3 and {s['name'] for s in steps}=={'capacity-root','capacity-inspection','capacity-finish'},
            'completion_installer_capacity')
        need(all(s['bytes']>=32*1024*1024 and s['inodes']>=128 for s in steps),'completion_installer_capacity')
    need(len(canonical(value))<=LIMIT//2,'completion_plan_bounds');return value


def _completion_helper(release,request,fd,*,seconds,failure):
    """Bound the existing helper exchange and expose only closed diagnostics."""
    import host
    import selectors
    command=[str(Path(release)/'bin/climax-workload-launcher'),'--completion-installer']
    pending=memoryview(canonical(request));need(0<len(pending)<=LIMIT,'completion_native_request')
    try:
        child=subprocess.Popen(command,stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.PIPE,
            user=0,group=0,extra_groups=[],pass_fds=(fd,),
            env={'PATH':'/usr/bin:/bin','LANG':'C','LC_ALL':'C',LEASE_ENV[0]:str(fd)})
    except OSError:raise ValueError(failure) from None
    output=bytearray();deadline=time.monotonic()+seconds
    try:
        with host.child_diagnostics(child,'owner','completion-inspection') as phase:
            try:
                with selectors.DefaultSelector() as selected:
                    for stream,event in ((child.stdin,selectors.EVENT_WRITE),(child.stdout,selectors.EVENT_READ)):
                        os.set_blocking(stream.fileno(),False);selected.register(stream,event)
                    while selected.get_map():
                        remaining=deadline-time.monotonic()
                        if remaining<=0:raise subprocess.TimeoutExpired(command,seconds)
                        for key,event in selected.select(min(1,remaining)):
                            if key.fileobj is child.stdin:
                                try:written=os.write(key.fd,pending[:65536])
                                except BlockingIOError:continue
                                need(written>0,'frame_write_incomplete');pending=pending[written:]
                                if not pending:
                                    selected.unregister(child.stdin);child.stdin.close();phase.value='read'
                            else:
                                try:raw=os.read(key.fd,min(65536,LIMIT+1-len(output)))
                                except BlockingIOError:continue
                                if not raw:selected.unregister(child.stdout)
                                else:output.extend(raw);need(len(output)<=LIMIT,'child_output_limit')
                phase.value='exit'
                remaining=deadline-time.monotonic()
                if remaining<=0:raise subprocess.TimeoutExpired(command,seconds)
                need(child.wait(timeout=remaining)==0,'child_failed')
            finally:host.finish_child(child,1)
    except host.StartupFailure as error:
        code=error.climax_diagnostic.get('context',{}).get('native_code')
        if code in host.COMPLETION_CODES:raise ValueError(code) from None
        raise ValueError(failure) from None
    need(0<len(output)<=LIMIT,failure)
    return bytes(output)


class Provision:
    def __init__(self,system,plan,stack,fd):
        self.system,self.plan,self.stack,self.fd=system,plan,stack,fd
        self.value=validate(plan.value);self.tx=self.value['transaction_id']
        self.base=Path('/etc/climax')/('completion-install-'+self.tx+'.json')
        self.token='completion-'+sha(self.tx)[:32]
        self.check_native=lambda:None

    def check(self):
        self.plan.check();self.system.installer_lease_check()
        if hasattr(self,'code'):need(self.code.check(self.release,self.binding['release'])==self.manifest,'installed_code_changed')
        self.check_native()

    def record(self,suffix,value):
        import install as i
        raw=canonical(value);need(0<len(raw)<=LIMIT,'completion_record_bounds');self.check()
        i.atomic_new_file(self.base.with_suffix(suffix),raw,0o444,self.system,token=self.token)
        record=RootRecord(self.base.with_suffix(suffix),value['schema'],self.stack)
        need(record.value==value,'completion_original_record_changed');self.check();return record

    def native(self,action,book=None,runtime=None,proof=None,provision=None):
        record=self.record('.call-'+action+'.json',{'schema':'climax.completion-installer/1',
            'transaction_id':self.tx,'lease':{'path':str(INSTALLER_LOCK),'identity':identity(os.fstat(self.fd))},
            'book':short(book.reference) if book else None,'runtime':short(runtime.reference) if runtime else None,
            'proof':short(proof.reference) if proof else None,'provision':provision})
        self.check()
        raw=_completion_helper(self.release,{'record':short(record.reference),'action':action},self.fd,
                               seconds=300,failure='completion_original_recovery_required')
        self.check()
        value=json.loads(raw);need(canonical(value)==raw,'completion_native_response');return value

    def check_inventory(self,reports):
        # Lifecycle plans already bind the complete replay. Earlier plans may
        # rely on their separately published inventory to pin it across retries.
        if 'native_observation_sha256' in self.value:
            need(sha(reports)==self.value['native_observation_sha256'],'completion_native_source_changed')
            if not present(self.base.with_suffix('.inventory.json')):return
        self.record('.inventory.json',dict(schema='climax.completion-install-inventory/1',
            transaction_id=self.tx,plan=self.plan.reference,reports=reports))

    def proof(self,suffix,book,value):
        return self.record(suffix,{'schema':'climax.completion-native-proof/1','transaction_id':self.tx,
            'book':short(book.reference),'producer':{'release_sha256':self.binding['release'],
                'image_sha256':self.assets['bin/climax-broker-service']},'value':value})

    def finish(self,ready,*,selected_runtime=None):
        from installer_capacity import consume_capacity,release_capacity
        import install as i
        self.check();ready.check()
        need(ready.value['plan']==self.plan.reference,'completion_original_plan_changed')
        runtime=RootRecord(ready.value['runtime']['path'],'climax.completion-runtime/1',self.stack)
        selected=i.file_bytes(RUNTIME,self.system,mode=0o444,limit=LIMIT)
        need(runtime.reference==ready.value['runtime'] and
            (hashlib.sha256(selected).hexdigest()==runtime.digest if selected_runtime is None else
             selected==canonical(selected_runtime) and _runtime_contract(selected_runtime)==_runtime_contract(runtime.value)),
            'completion_selected_runtime_changed')
        value={'schema':'climax.completion-install-result/1','transaction_id':self.tx,
            'plan':self.plan.reference,'ready':ready.reference,'book':ready.value['book'],
            'runtime':runtime.reference,'native_identity_changed':False,'native_effects_replayed':False}
        try:result=RootRecord(self.base.with_suffix('.result.json'),value['schema'],self.stack)
        except FileNotFoundError:
            for member in self.value['installer_capacity']['filesystems']:
                consume_capacity(self.value['installer_capacity'],member['key'],'capacity-finish',self.check,owner_uid=0)
            result=self.record('.result.json',value)
        need(result.value==value,'completion_original_result_changed')
        def terminal():
            self.check();result.check()
            return {'transaction':self.tx,'binding_sha256':self.value['installer_capacity']['binding_sha256'],
                'terminal_sha256':result.digest,'reservation_retired':True}
        release_capacity(self.value['installer_capacity'],self.check,terminal,owner_uid=0)
        self.remove_guard()
        return {'result':result.value,'receipt':result.reference,'readiness':'not_observed'}

    def remove_guard(self):
        if not present(GUARD):return
        guard=RootRecord(GUARD,'climax.completion-install-guard/1',self.stack)
        need(guard.value=={'schema':'climax.completion-install-guard/1','transaction_id':self.tx,
            'plan':self.plan.reference,'installer_lease':identity(os.fstat(self.fd))},'completion_original_guard_changed')
        with self.system.directory(GUARD.parent) as parent:
            self.check();guard.check();os.unlink(GUARD.name,dir_fd=parent);os.fsync(parent)
        self.system.installer_lease_check()

    def apply(self,locator,binding,release,manifest,code):
        import install as i
        import host
        from installer_state_adapter import require_storage_command_contract
        require_storage_command_contract(manifest)
        self.binding,self.release,self.manifest,self.code=binding,release,manifest,code
        self.assets={r['path']:r['sha256'] for r in manifest['files']}
        try:result=RootRecord(self.base.with_suffix('.result.json'),'climax.completion-install-result/1',self.stack)
        except FileNotFoundError:result=None
        if result is not None:
            need(result.value['plan']==self.plan.reference,'completion_original_plan_changed')
            # A historical receipt is not a claim about the current activation.
            # Never restore its runtime selector after a later cohort update.
            from installer_capacity import release_capacity
            def terminal():
                self.check();result.check()
                return {'transaction':self.tx,'binding_sha256':self.value['installer_capacity']['binding_sha256'],
                    'terminal_sha256':result.digest,'reservation_retired':True}
            release_capacity(self.value['installer_capacity'],self.check,terminal,owner_uid=0)
            self.remove_guard()
            return {'result':result.value,'receipt':result.reference,'historical':True,'readiness':'not_observed'}
        if present(RUNTIME):
            # Selector publication is irreversible. Owners may already have
            # written; finish from the immutable ready proof, never reinitialize.
            ready=RootRecord(self.base.with_suffix('.ready.json'),'climax.completion-install-ready/1',self.stack)
            return self.finish(ready)
        need(sha(binding)==self.value['expected_binding'] and binding['activation_digest']==self.value['expected_activation'],
            'completion_expected_installation_changed')
        template=self.value['runtime'];policy=copy.deepcopy(self.value['policy'])
        activation_path=Path(locator['layout']['host_root'])/'lifecycle/activation.json'
        activation_raw=i.file_bytes(activation_path,self.system,uid=locator['accounts']['host']['uid'],mode=0o600)
        need(hashlib.sha256(activation_raw).hexdigest()==binding['activation_digest'],'completion_activation_binding')
        activation=json.loads(activation_raw)
        need(template['release']=={'manifest_path':str(release/'manifest.json'),'sha256':binding['release']}
            and template['launcher_sha256']==self.assets['bin/climax-workload-launcher']
            and template['host_runtime']==runtime_dependencies(activation,manifest,binding['release'])
            and policy['qualification']['release_sha256']==binding['release'],'completion_source_qualification')
        root=Path(locator['layout']['host_root']);uid=locator['accounts']['host']['uid'];gid=locator['native_group']['gid']
        self.system.allowed_owners=frozenset({0,uid})
        need(template['activation']=={'path':str(root/'lifecycle/activation.json'),
            'sha256':binding['activation_digest'],'uid':uid},'completion_activation_binding')
        roles=set(template['stores']);need(roles in ({'broker','supervisor'},{'broker','supervisor','admin'}),'completion_stores')
        need(set(self.value['usage']['floors'])==roles and {s['name'] for s in policy['stores']}==roles,'completion_stores')
        need(present(Path('/etc/climax/admin-launcher.json'))==('admin' in roles),'completion_admin_selection')
        for name,store in template['stores'].items():
            need(store['peer']['image_sha256']==self.assets[store['peer']['asset']],'completion_native_image_changed')
        raw=canonical(binding)
        def stopped():
            need(i.file_bytes(root/'installation.json',self.system,uid=uid,mode=0o600)==raw
                and hashlib.sha256(i.file_bytes(root/'lifecycle/activation.json',self.system,uid=uid,mode=0o600)).hexdigest()
                    ==self.value['expected_activation'],'completion_expected_installation_changed')
            for name in i.OWNED_UNITS:host._stopped_unit(name)
        # Root retains the exact existing launcher/lifecycle descriptions. The
        # control-owner host API cannot be called as root: its private-owner
        # checks intentionally require the native UID. Do not relax that API.
        with stopped_leases(self.system,locator,stopped) as (_,lease):
            self.check_native=lease
            return self.provision_stopped(locator,root,uid,gid,policy,template,lease)

    def provision_stopped(self,locator,root,uid,gid,policy,template,lease,*,select_runtime=True,admin_genesis=None):
        import install as i
        from installer_capacity import admit_capacity,consume_capacity
        self.check()
        plan=self.value['installer_capacity'];admit_capacity(plan,self.check,owner_uid=0)
        for member in plan['filesystems']:
            consume_capacity(plan,member['key'],'capacity-root',self.check,owner_uid=0)
        i.atomic_new_file(GUARD,canonical({'schema':'climax.completion-install-guard/1','transaction_id':self.tx,
            'plan':self.plan.reference,'installer_lease':identity(os.fstat(self.fd))}),0o444,self.system,token=self.token)
        self.check()
        parent=absolute(self.value['usage']['path']).parent
        need({k:identity(parent.lstat())[k] for k in ('dev','ino','uid','gid','mode')}==self.value['usage']['parent_identity'],
            'completion_usage_parent_changed')
        scratch=absolute(self.value['scratch']['path']);m=scratch.lstat()
        need({k:identity(m)[k] for k in ('dev','ino','uid','gid','mode')}==self.value['scratch']['identity']
            and stat.S_ISDIR(m.st_mode) and m.st_uid==uid and stat.S_IMODE(m.st_mode)==0o700
            and scratch.resolve(strict=True)==scratch,'completion_scratch_changed')
        # Checkpointed source only at first provisioning. A pending WAL/floor is
        # original recovery, never permission to infer a new empty baseline.
        source_bytes=0
        for store in policy['stores']:
            data=absolute(store['data']);need(data.resolve(strict=True)==data,'completion_source_path')
            for name in store['files']:
                file=data/name
                if not present(file):continue
                info=file.lstat();need(stat.S_ISREG(info.st_mode) and info.st_nlink==1,'completion_source_custody')
                if name.endswith('-wal'):need(info.st_size==0,'completion_original_checkpoint_required')
                source_bytes+=info.st_size
        member=next((s for s in plan['filesystems'] if s['device']==m.st_dev),None)
        need(member is not None and next(s['bytes'] for s in member['steps'] if s['name']=='capacity-inspection')
            >=2*source_bytes+32*1024*1024,'completion_inspection_reserve')
        need({self.base.parent.stat().st_dev,parent.stat().st_dev,m.st_dev}<={s['device'] for s in plan['filesystems']},
            'completion_unfunded_mount')
        for member in plan['filesystems']:
            consume_capacity(plan,member['key'],'capacity-inspection',self.check,owner_uid=0)
        with inspect_owners(root,self.release,self.manifest,locator,set(template['stores']),scratch,lease,
                            admin_genesis=admin_genesis) as (reports,unchanged):
            self.check_native=lambda:(lease(),unchanged())
            observed=observations(policy,template,reports)
            need(len(canonical(observed))<LIMIT-4096,'completion_original_inventory_bound')
            self.check_inventory(reports)
            reference=self.native('provision_usage',provision={'path':self.value['usage']['path']})
            need(reference['parent_identity']==self.value['usage']['parent_identity'],'completion_usage_parent_changed')
            reference['floors']=self.value['usage']['floors'];policy['native_usage']=reference
            book=self.record('.book.json',policy)
            runtime=copy.deepcopy(template);runtime['book']=short(book.reference)
            runtime=self.record('.runtime.json',runtime)
            proof=self.proof('.usage-proof.json',book,observed['usage'])
            self.native('initialize_usage',book=book,proof=proof)
            maintenance=self.native('admit_maintenance',book=book,runtime=runtime,proof=proof)
            proof=self.proof('.originals-proof.json',book,observed)
            originals=self.native('admit_originals',book=book,runtime=runtime,proof=proof)
            ready=self.record('.ready.json',{'schema':'climax.completion-install-ready/1',
                'transaction_id':self.tx,'plan':self.plan.reference,'book':book.reference,'runtime':runtime.reference,
                'initial_usage_sha256':sha(observed['usage']),'originals':originals,'maintenance':maintenance})
            self.check()
            if not select_runtime:
                self.check_native=lease
                return {'ready':ready.reference,'runtime':runtime.value,'plan':self.plan.reference,
                        'selected':False,'readiness':'not_observed'}
            i.atomic_new_file(RUNTIME,canonical(runtime.value),0o444,self.system,token=self.token)
            self.check();result=self.finish(ready)
        self.check_native=lease;return result



@contextmanager
def stopped_leases(system,locator,stopped,*,include_lifecycle=False):
    """Borrow no identities: hold the two existing native locks as root.

    Unit/cgroup inspection and immutable binding checks are supplied by the
    caller; native store inspection separately holds each original writer.
    """
    import fcntl
    from broker_migration_activation import directory_stamp
    root=Path(locator['layout']['host_root']);uid=locator['accounts']['host']['uid'];gid=locator['native_group']['gid']
    with launcher(system,root,uid,gid) as (launcher_fd,check_launcher):
        path=root/'lifecycle/writer.lock'
        with system.directory(path.parent) as parent_fd:
            parent=directory_stamp(path.parent);meta=os.fstat(parent_fd)
            need(meta.st_uid==uid and meta.st_gid==gid and stat.S_IMODE(meta.st_mode)==0o700,
                 'completion_lifecycle_custody')
            fd=os.open(path.name,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK|os.O_CLOEXEC,dir_fd=parent_fd)
            try:
                pin=identity(os.fstat(fd))
                need(pin['uid']==uid and pin['gid']==gid and pin['mode']==stat.S_IFREG|0o600
                     and pin['links']==1 and pin['bytes']==0,'completion_lifecycle_custody')
                fcntl.flock(fd,fcntl.LOCK_EX|fcntl.LOCK_NB)
                def check():
                    check_launcher();system.installer_lease_check()
                    need(directory_stamp(path.parent)==parent and identity(path.lstat())==identity(os.fstat(fd))==pin,
                         'completion_lifecycle_changed')
                    stopped()
                check()
                yield (launcher_fd,fd,check) if include_lifecycle else (launcher_fd,check)
                check()
            finally:os.close(fd)


def observations(policy,runtime,reports):
    roles=set(runtime['stores']);need(set(reports)==roles,'completion_native_observations')
    originals={};usage={}
    for name in sorted(roles):
        report=reports[name];native=report if name=='admin' else report['completion_observation']
        need(report['owner']==runtime['stores'][name]['owner'],'completion_native_owner_changed')
        if name!='admin':need(report['outcome']=='compatible' and report['proof']['floor']==report['floor'],'completion_native_floor')
        usage[name]={'used':native['used'],'limits':runtime['stores'][name]['limits'],'floor_sha256':sha(report['floor'])}
        if name=='broker':
            need(type(native['head_bytes']) is int and native['head_bytes']>0,'completion_native_image')
            usage[name]['head_bytes']=native['head_bytes']
            for original in native['originals']:
                key=sha([original['host'],original['broker'],original['operation_id']])
                need(key not in originals and original['host']==runtime['host'] and original['broker']==runtime['broker'],
                    'completion_original_identity')
                originals[key]=original
    for name in roles-{'broker'}:
        native=reports[name] if name=='admin' else reports[name]['completion_observation']
        for original in native['originals']:
            key=sha([original['host'],original['broker'],original['operation_id']])
            need(originals.get(key)==original,'completion_unmatched_native_original')
    need(len(originals)+len(roles)<=policy['max_owners'],'completion_owner_limit')
    if 'legacy' in policy:
        need(policy['legacy']['initial_floor_sha256']==usage['broker']['floor_sha256']
            and policy['legacy']['history_sha256']==sha(reports['broker']),'completion_legacy_history_changed')
    result={'usage':usage,'originals':[originals[k] for k in sorted(originals)]}
    if reports['broker'].get('completion_bounds') is not None:
        rows,_=native_completion_bounds(reports)
        # Copy the native inspector's authenticated receipt digest verbatim.
        # Root supplies no terminal/EOF Boolean and invents no native receipt.
        result['retirements']=[copy.deepcopy(native_retirement(row['retirement'],row['original']))
                               for row in rows if row['retirement'] is not None]
    return result


def supervisor_context(release,manifest,enrollment_path,enrollment,uid,gid):
    """Use the native owner's actual custody checks for supervisor context."""
    python=release/manifest['runtime_python']['path']
    program=("import sys;from pathlib import Path;"
             "sys.path.insert(0,sys.argv[1]);import host;"
             "path=Path(sys.argv[2]);value=host.load(path);"
             "upgrade=host.upgrade_api();"
             "context=upgrade.context(upgrade.effective_enrollment(value),path);"
             "assert host.load(path)==value;"
             "sys.stdout.buffer.write(host.canonical({'enrollment_sha256':"
             "host.sha(path),'context':context}))")
    result=subprocess.run([str(python),'-I','-B','-c',program,str(release),str(enrollment_path)],
        stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,timeout=20,
        user=uid,group=gid,extra_groups=[],
        env={'PATH':'/usr/bin:/bin','LANG':'C','LC_ALL':'C'})
    need(result.returncode==0 and 0<len(result.stdout)<=1024*1024,
         'completion_supervisor_context_unavailable')
    value=json.loads(result.stdout)
    need(canonical(value)==result.stdout and set(value)=={'enrollment_sha256','context'}
         and value['enrollment_sha256']==sha(enrollment)
         and type(value['context']) is dict,'completion_supervisor_context_changed')
    return value['context']


@contextmanager
def inspect_owners(root,release,manifest,locator,roles,scratch,check,*,admin_genesis=None):
    import host
    upgrade=host.upgrade_api()
    children=[];reports={};assets={r['path']:r['sha256'] for r in manifest['files']}
    enrollment_path=root/'config/enrollment.json'
    enrollment=json.loads(enrollment_path.read_text())
    compatibility=json.loads((release/'compatibility.json').read_text())
    uid=locator['accounts']['host']['uid'];gid=locator['native_group']['gid'];deadline=time.monotonic()+180
    check()
    context=supervisor_context(release,manifest,enrollment_path,enrollment,uid,gid) if 'supervisor' in roles else None
    check()
    with ExitStack() as stack:
        try:
            for name in sorted(roles):
                check()
                if name=='admin' and admin_genesis is not None:
                    # The installed initializer already authenticated empty
                    # genesis under this exact exclusive writer description.
                    reports[name]=admin_genesis
                    continue
                environment={'PATH':'/usr/bin:/bin','LANG':'C','LC_ALL':'C','TMPDIR':str(scratch)}
                if name=='admin':
                    policy=Path('/etc/climax/admin-launcher.json');raw=policy.read_bytes();value=json.loads(raw)
                    need(value['release']=={'manifest_path':str(release/'manifest.json'),'sha256':sha(manifest)}
                        and value['launcher_sha256']==assets['bin/climax-admin-launcher'],'completion_admin_image_changed')
                    command=['/usr/libexec/climax/climax-admin-launcher','--inspect-completion',hashlib.sha256(raw).hexdigest()]
                    owner,group=0,0;config=None
                else:
                    asset='bin/climax-'+name+'-service';online=name=='supervisor' and enrollment.get('schema') in upgrade.NATIVE
                    command=[str(release/asset),'--inspect-store-online' if online else '--inspect-store'];owner,group=uid,gid
                    config={'state':str(root/'state'),'image':assets[asset],'compatibility':compatibility}
                    if name=='broker':config['enrollment']=str(root/'config/enrollment.json')
                    else:config['context']=context
                child=subprocess.Popen(command,stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.PIPE,
                    user=owner,group=group,extra_groups=[],cwd=root,env=environment)
                children.append((name,child));stack.enter_context(host.child_diagnostics(child,name,'completion-inspection'))
                if config is not None:host.inspection_frame_write(child.stdin,config,deadline=deadline)
                reports[name]=host.frame_read(child.stdout,seconds=max(0,deadline-time.monotonic()));check()
            def unchanged():
                check()
                for _,child in children:
                    host.inspection_frame_write(child.stdin,{'action':'check'},deadline=time.monotonic()+20)
                    need(host.frame_read(child.stdout,seconds=20)=={'unchanged':True},'completion_native_source_changed')
                check()
            unchanged();yield reports,unchanged;unchanged()
        finally:
            for _,child in reversed(children):host.finish_child(child,10)


def recover_supervisor_stopped(system,locator,binding,release,manifest,transaction,stack,installer_fd,
                              launcher_fd,lifecycle_fd,check,*,scratch):
    """Checkpoint the existing authenticated owner before its first policy.

    The candidate primitive replays DB+WAL, retains both native locks, allocates
    actual checkpoint/floor bytes, and advances only the authenticated floor.
    An existing request is resumed verbatim; a changed floor never creates a
    replacement recovery transaction.
    """
    import install as i
    import host
    need(not present(RUNTIME) and not present(GUARD),'completion_funded_recovery_required')
    root=Path(locator['layout']['host_root']);uid=locator['accounts']['host']['uid'];gid=locator['native_group']['gid']
    enrollment_path=root/'config/enrollment.json';enrollment_raw=i.file_bytes(enrollment_path,system,uid=uid,mode=0o600)
    enrollment=json.loads(enrollment_raw);context=supervisor_context(release,manifest,enrollment_path,enrollment,uid,gid)
    request_path=RUNTIME.parent/('completion-supervisor-checkpoint-'+sha(transaction)[:32]+'.json')
    try:record=RootRecord(request_path,'climax.supervisor-checkpoint/1',stack)
    except FileNotFoundError:
        check()
        floor_path=root/'state/supervisor-floor.json';before=json.loads(i.file_bytes(floor_path,system,uid=uid,mode=0o600))
        with inspect_owners(root,release,manifest,locator,{'supervisor'},scratch,check) as (reports,unchanged):
            report=reports['supervisor'];need(report.get('outcome')=='compatible'
                and report['owner']==context['writer'] and report['proof']['floor']==report['floor'],
                'completion_supervisor_recovery_unverified')
            after=report['floor'];unchanged()
        assets=_native_assets(manifest,{'supervisor'})
        compatibility=json.loads(_release_asset(release,manifest,'compatibility.json'))
        value={'schema':'climax.supervisor-checkpoint/1','transaction_id':transaction,'host_root':str(root),
            'installation_sha256':sha(binding),'activation_sha256':binding['activation_digest'],
            'enrollment_sha256':hashlib.sha256(enrollment_raw).hexdigest(),
            'tool':{'manifest':{'path':str(release/'manifest.json'),'sha256':sha(manifest)},
                    'image_sha256':assets['bin/climax-supervisor-service'],'compatibility_sha256':sha(compatibility)},
            'context_sha256':sha(context),'floor_before':before,'floor_after':after,
            'leases':{'installer':{'path':str(INSTALLER_LOCK),'identity':identity(os.fstat(installer_fd))},
                      'lifecycle':{'path':str(root/'lifecycle/writer.lock'),'identity':identity(os.fstat(lifecycle_fd))}}}
        i.atomic_new_file(request_path,canonical(value),0o444,system,token=transaction)
        record=RootRecord(request_path,'climax.supervisor-checkpoint/1',stack)
    expected=record.value
    need(expected['transaction_id']==transaction and expected['host_root']==str(root)
         and expected['installation_sha256']==sha(binding) and expected['activation_sha256']==binding['activation_digest']
         and expected['enrollment_sha256']==hashlib.sha256(enrollment_raw).hexdigest()
         and expected['context_sha256']==sha(context)
         and expected['tool']['manifest']=={'path':str(release/'manifest.json'),'sha256':sha(manifest)},
         'completion_original_recovery_changed')
    compatibility=json.loads(_release_asset(release,manifest,'compatibility.json'))
    check();record.check()
    child=subprocess.Popen([str(release/'bin/climax-supervisor-service'),'--recover-store'],
        stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.PIPE,user=uid,group=gid,extra_groups=[],cwd=root,
        pass_fds=(installer_fd,launcher_fd,lifecycle_fd),
        env={'PATH':'/usr/bin:/bin','LANG':'C','LC_ALL':'C','TMPDIR':str(scratch),
             LEASE_ENV[0]:str(installer_fd),'CLIMAX_HOST_CUSTODY_FD':str(launcher_fd),
             'CLIMAX_LIFECYCLE_WRITER_FD':str(lifecycle_fd)})
    with host.child_diagnostics(child,'supervisor','completion-checkpoint'):
        try:
            host.inspection_frame_write(child.stdin,{'record':short(record.reference),'context':context,
                                        'compatibility':compatibility},deadline=time.monotonic()+30)
            result=host.frame_read(child.stdout,seconds=180);check();record.check()
            need(result.get('schema')=='climax.store-inspection/1' and result.get('outcome')=='compatible'
                 and result['owner']==context['writer'] and result['floor']==expected['floor_after']
                 and result['proof']['floor']==result['floor'],'completion_supervisor_recovery_unverified')
            host.inspection_frame_write(child.stdin,{'action':'check'},deadline=time.monotonic()+20)
            need(host.frame_read(child.stdout,seconds=20)=={'unchanged':True},'completion_native_source_changed')
            check();record.check()
        finally:host.finish_child(child,10)
    return result


def _lifecycle_marker(system):
    """Observe authoritative current root only, without replaying its pending write."""
    import install as i
    path=system.path(i.CONFIG/'install-transaction.json')
    raw=i.file_bytes(path,system,uid=system.journal_uid,mode=0o600,limit=16*LIMIT)
    if i.root_storage_selected(path,system,raw):
        from installer_storage import Store,StorageError
        from installer_storage_migration import DATABASE
        from installer_state_adapter import selected_state
        try:
            with Store.open_readonly(path.with_name(DATABASE),owner_uid=system.journal_uid) as store:
                state=selected_state(store,raw);marker=copy.deepcopy(state.get('completion_lifecycle'))
        except StorageError as error:
            # This is the root installer's rollback journal, not the native
            # supervisor WAL. The completion plan does not authenticate that
            # journal's origin; acquiring a guard cannot authorize its replay.
            if error.code=='storage_recovery_required':
                raise ValueError('completion_installer_checkpoint_recovery_required') from None
            raise
    else:
        state=json.loads(raw);need(canonical(state)==raw,'completion_lifecycle_root_changed')
        marker=copy.deepcopy(state.get('completion_lifecycle'))
    return marker


@contextmanager
def lifecycle_lease(system,*,administrative=False,admit_replayed_state=None):
    """Only lifecycle entrypoints may resume their exact retained Provision guard."""
    import install as i
    owners=('admin',) if administrative else ('setup','cohort')
    marker=None;transaction=None;pending_checkpoint=False
    path=system.path(i.CONFIG/'install-transaction.json')
    pending=path.with_name(path.name+'.pending')
    with ExitStack() as stack:
        if present(system.path(GUARD)):
            guard=RootRecord(system.path(GUARD),'climax.completion-install-guard/1',stack)
            plan=RootRecord(guard.value['plan']['path'],PLAN,stack);validate(plan.value)
            pending_checkpoint=present(pending)
            if pending_checkpoint:
                import installer_checkpoint
                raw=i.file_bytes(path,system,uid=system.journal_uid,mode=0o600,limit=16*LIMIT)
                need(i.root_storage_selected(path,system,raw),'completion_original_lifecycle_required')
                intent=installer_checkpoint.read_intent(path,system,raw)
                need(intent['scope']['completion_guard']==guard.value
                     and guard.value['transaction_id']==plan.value['transaction_id']
                     and guard.value['plan']==plan.reference,'completion_original_lifecycle_required')
                transaction=guard.value['transaction_id']
            else:
                marker=_lifecycle_marker(system)
                need(type(marker) is dict and marker.get('transaction')==guard.value['transaction_id']==plan.value['transaction_id']
                     and marker.get('plan')==guard.value['plan']==plan.reference
                     and marker.get('owner') in owners,'completion_original_lifecycle_required')
                transaction=marker['transaction']
            guard.check();plan.check()
        prior=getattr(system,'completion_transaction',None)
        need(prior in (None,transaction),'completion_original_lifecycle_required')
        system.completion_transaction=transaction
        try:
            with (system.lease() if transaction is None else system.lease(migration=transaction)):
                if pending_checkpoint:
                    # Admission on the authenticated copy must precede the
                    # first write to the original, even with a valid guard.
                    need(callable(admit_replayed_state) and present(pending),'completion_original_lifecycle_required')
                    def admit(observed):
                        guard.check();plan.check()
                        funding=observed.get('completion_lifecycle')
                        need(type(funding) is dict and funding.get('transaction')==transaction
                             and funding.get('plan')==guard.value['plan']
                             and funding.get('owner') in owners,'completion_original_lifecycle_required')
                        admit_replayed_state(observed)
                        guard.check();plan.check()
                    i.recover_checkpoint(path,system,admit_replayed_state=admit)
                    marker=_lifecycle_marker(system)
                    need(type(marker) is dict and marker.get('transaction')==transaction
                         and marker.get('plan')==guard.value['plan']
                         and marker.get('owner') in owners,'completion_original_lifecycle_required')
                    guard.check();plan.check()
                elif marker is not None:
                    need(not present(pending) and _lifecycle_marker(system)==marker,'completion_lifecycle_root_changed')
                elif present(pending) and present(path):
                    # Guard retirement can precede the outer owner's last
                    # checkpoint. Admit that owner before load_state replays it.
                    raw=i.file_bytes(path,system,uid=system.journal_uid,mode=0o600,limit=16*LIMIT)
                    selected=i.root_storage_selected(path,system,raw)
                    if selected or admit_replayed_state is not None:
                        need(selected and callable(admit_replayed_state),'completion_original_lifecycle_required')
                        i.recover_checkpoint(path,system,admit_replayed_state=admit_replayed_state)
                yield
        finally:system.completion_transaction=prior


@contextmanager
def _persistent_installer_lease(system,transaction):
    """Reuse the existing persistent installer OFD under the outer installer lease."""
    import fcntl
    system.installer_lease_check()
    with system.directory(INSTALLER_LOCK.parent) as parent:
        try:fd=os.open(INSTALLER_LOCK.name,os.O_RDONLY|os.O_NOFOLLOW|os.O_CLOEXEC|os.O_NONBLOCK,dir_fd=parent)
        except FileNotFoundError:
            need(not present(GUARD),'completion_original_lease_missing')
            fd=os.open(INSTALLER_LOCK.name,os.O_RDONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW|os.O_CLOEXEC,0o600,dir_fd=parent)
        try:
            pin=identity(os.fstat(fd));need(pin['uid']==pin['gid']==0 and pin['mode']==stat.S_IFREG|0o600
                and pin['links']==1 and pin['bytes']==0,'completion_installer_lease_custody')
            fcntl.flock(fd,fcntl.LOCK_EX|fcntl.LOCK_NB);os.fsync(fd);os.fsync(parent)
            def check():
                system.installer_lease_check()
                need(identity(os.fstat(fd))==identity(INSTALLER_LOCK.lstat())==pin,'completion_original_lease_changed')
                if present(GUARD):
                    with ExitStack() as stack:
                        guard=RootRecord(GUARD,'climax.completion-install-guard/1',stack)
                        need(guard.value['transaction_id']==transaction and guard.value['installer_lease']==pin,
                             'completion_original_lease_changed')
            check();yield fd,check;check()
        finally:os.close(fd)


def _allocator_observations(system,release,transaction,paths,stack,fd,check):
    import install as i
    path=RUNTIME.parent/('completion-allocators-'+sha(transaction)[:32]+'.json')
    value={'schema':'climax.completion-installer/1','transaction_id':transaction,
           'lease':{'path':str(INSTALLER_LOCK),'identity':identity(os.fstat(fd))},
           'book':None,'runtime':None,'proof':None,'provision':{'paths':sorted(set(map(str,paths)))}}
    need(0<len(value['provision']['paths'])<=16,'completion_allocator_paths')
    check();i.atomic_new_file(path,canonical(value),0o444,system,token=transaction)
    record=RootRecord(path,value['schema'],stack);need(record.value==value,'completion_original_plan_changed')
    raw=_completion_helper(release,{'record':short(record.reference),'action':'allocators'},fd,
                           seconds=30,failure='completion_allocator_unavailable')
    check();record.check()
    observed=json.loads(raw);need(canonical(observed)==raw and set(observed)==set(value['provision']['paths']),
                                         'completion_allocator_observation_required')
    return observed


ADMIN_DATABASE_FILES={'writer.lock','helper.sqlite3','helper.sqlite3-wal','helper.sqlite3-shm','helper.sqlite3-journal'}


def _admin_store_snapshot(system):
    """Pin the inspected physical owner. Never copy the helper key into a plan."""
    import install as i
    owner=system.path(i.ADMIN_OWNER)
    with system.directory(owner):
        pins={name:i.admin_store_pin(system,owner/name,name) for name in i.ADMIN_STORE_FILES}
        need({name for name,pin in pins.items() if pin is not None}==set(i.ADMIN_STORE_FILES[:3]),
             'admin_maintenance_original_store_required')
        with system.directory(owner/'state') as directory:
            names=set(os.listdir(directory))
            need({'helper.sqlite3','writer.lock'}<=names<=ADMIN_DATABASE_FILES,'admin_maintenance_unowned')
            files={}
            for name in ['journal.key','floor.json']+['state/'+n for n in sorted(names)]:
                path=owner/name
                pin=i.admin_store_pin(system,path,path.name)
                info=path.lstat()
                need(pin==[info.st_dev,info.st_ino],'admin_maintenance_store_changed')
                files[name]=dict(identity(info),mtime_ns=info.st_mtime_ns,ctime_ns=info.st_ctime_ns)
            need(files['journal.key']['bytes']==32 and files['state/writer.lock']['bytes']==0,
                 'admin_maintenance_store_custody')
            floor=i.file_bytes(owner/'floor.json',system,mode=0o600,limit=4096)
    return dict(pins=pins,files=files,floor_sha256=hashlib.sha256(floor).hexdigest())


def prepare_admin_rebind(system,state,saved,locator,stopped):
    """Authenticate existing history under the old helper, before changing its pins."""
    import install as i
    row=saved['administrative'];policy=row['previous'];successor=row['successor']
    need((successor is None)==(saved['operation']=='retain'),'admin_maintenance_authority_changed')
    if successor is not None:
        # Only code and runtime measurements move. Preserve the installation,
        # ceiling, target, material authorities, fixed paths and peer IDs.
        expected=dict(policy,release=successor['release'],launcher_sha256=successor['launcher_sha256'],
            host_runtime=successor['host_runtime'],
            activation=dict(policy['activation'],sha256=saved['request']['expected_activation']),
            broker_peer=dict(policy['broker_peer'],image_sha256=successor['broker_peer']['image_sha256']))
        need(canonical(successor)==canonical(expected),'admin_maintenance_authority_changed')
    stopped()
    first=row['store'] is None
    if first:
        # The installed helper borrows shared activation and exclusive store
        # custody itself. Do not acquire the exclusive activation lock first.
        need(row['selected'] and saved['operation']!='reactivate','admin_maintenance_original_store_required')
        release=system.path(i.RELEASES/saved['old']['release'])
        root=system.path(locator['layout']['host_root'])
        with i.installed_code_scope(release,saved['old']['release']) as code:
            manifest=code.check(release,saved['old']['release'])
            snapshot=_admin_store_snapshot(system)
            def current():
                stopped()
                need(code.check(release,saved['old']['release'])==manifest
                     and i.file_bytes(system.path(i.ADMIN_POLICY),system,mode=0o640,limit=LIMIT)==canonical(policy),
                     'admin_maintenance_old_binding')
                selector,helper,_=i.admin_cohort_paths(locator)
                image=i.admin_cohort_read(system,helper)
                need(i.admin_cohort_read(system,selector)==i.admin_selector(policy)
                     and image is not None and i.digest(image)==policy['launcher_sha256'],
                     'admin_maintenance_old_binding')
            with inspect_owners(root,release,manifest,locator,{'admin'},system.path(i.ADMIN_OWNER),current) as (reports,held):
                proof=reports['admin'];held()
                need(proof.get('schema')=='climax.admin-completion-inspection/1'
                     and proof['owner']==policy['installation']['helper']
                     and _admin_store_snapshot(system)==snapshot
                     and sha(proof['floor'])==snapshot['floor_sha256'],'admin_maintenance_store_changed')
                prepared=dict(preserved=snapshot,inspection_sha256=sha(proof),policy_sha256=sha(policy))
    else:
        prepared=row['store']
    # Close the handoff gap before committing the original proof. An
    # interrupted publication and retained reinstall use these same pins.
    with stopped_leases(system,locator,stopped) as (_,held):
        if first:row['store']=prepared
        need('preserved' in prepared,'admin_maintenance_original_store_required')
        verify_admin_successor(system,saved,held)
        if first:
            i.checkpoint(system.path(i.CONFIG/'install-transaction.json'),state,system)


def prepare_admin_successor(system,state,saved,locator,release,manifest,stopped):
    """Stage an empty owner before funding, keeping the old tuple fenced."""
    import fcntl
    import host
    import install as i
    row=saved['administrative'];transaction=saved['transaction'];policy=row['successor']
    journal=system.path(i.CONFIG/'install-transaction.json')
    location=i.ADMIN_OWNER;owner=system.path(location)
    staged=owner/('.successor-'+transaction);retired=owner/('.retired-'+transaction)
    root=system.path(locator['layout']['host_root']);uid=locator['accounts']['host']['uid']
    fence=canonical(host.activation_api().replacement_fence(saved['request']))
    def fenced():
        stopped()
        need(i.file_bytes(root/'lifecycle/transition.json',system,uid=uid,mode=0o600)==fence,
             'replacement_fence_changed')
    with stopped_leases(system,locator,fenced,include_lifecycle=True) as (_,_,check), ExitStack() as stack:
        check()
        for directory in (retired,staged) if policy is not None else (retired,):
            i.resource_directory(state,journal,system,location/directory.name,0,0,0o700)
            check()
        paths=i.ADMIN_STORE_FILES
        if row['store'] is None:
            before={name:i.admin_store_pin(system,owner/name,name) for name in paths}
            need(row['selected'] or not any(before.values()),'admin_maintenance_unowned')
            need(not any(present(retired/name) for name in paths),'admin_maintenance_retired_changed')
            if before['state'] is not None:
                with system.directory(owner/'state') as directory:
                    need(set(os.listdir(directory))<=ADMIN_DATABASE_FILES,'admin_maintenance_unowned')
                    for name in os.listdir(directory):i.admin_store_pin(system,owner/'state'/name,name)
            row['store']=dict(before=before,after=None,genesis=None,record=None)
            i.checkpoint(journal,state,system)
        progress=row['store']
        if progress['after'] is None:
            if policy is None:
                progress['after']=dict.fromkeys(paths)
            else:
                installer,gate=stack.enter_context(_persistent_installer_lease(system,transaction))
                record_path=i.CONFIG/('admin-successor-'+transaction+'.json')
                value=dict(schema='climax.completion-installer/1',transaction_id=transaction,
                    lease=dict(path=str(INSTALLER_LOCK),identity=identity(os.fstat(installer))),
                    book=None,runtime=None,proof=None,provision=dict(release=sha(manifest),
                    installation=policy['installation'],directory=i.admin_store_pin(system,staged,'state')))
                check();gate()
                i.atomic_new_file(system.path(record_path),canonical(value),0o444,system,token=transaction)
                record=RootRecord(system.path(record_path),value['schema'],stack)
                need(record.value==value,'admin_maintenance_original_plan_changed')
                raw=_completion_helper(release,{'record':short(record.reference),'action':'prepare_admin_successor'},
                    installer,seconds=30,failure='admin_maintenance_prepare_failed')
                check();gate();record.check()
                genesis=json.loads(raw)
                need(raw==canonical(genesis) and set(genesis)=={'owner','floor','used','originals'}
                     and genesis['owner']==policy['installation']['helper']
                     and genesis['used']==dict(events=0,attempts=0,exchanges=0) and genesis['originals']==[]
                     and set(genesis['floor'])=={'sequence','digest'} and genesis['floor']['sequence']==0,
                     'admin_maintenance_genesis')
                _digest(genesis['floor']['digest'],'admin_maintenance_genesis')
                progress.update(genesis=genesis,record=short(record.reference),
                    after={name:i.admin_store_pin(system,staged/name,name) for name in paths})
                need(set(name for name,pin in progress['after'].items() if pin is not None)==set(paths[:3]),
                     'admin_maintenance_genesis')
                progress['files']={name:identity((staged/name).lstat()) for name in (
                     'journal.key','floor.json','state/helper.sqlite3','state/writer.lock')}
            i.checkpoint(journal,state,system)
        def move(source,target):
            check()
            with system.directory(source.parent) as old, system.directory(target.parent) as new:
                i.rename_new(old,source.name,new,target.name);os.fsync(old);os.fsync(new)
        for name in paths:
            source=owner/name;archive=retired/name;successor=staged/name
            before=progress['before'][name];after=progress['after'][name]
            if before is not None and not present(archive):
                need(i.admin_store_pin(system,source,name)==before,'admin_maintenance_store_changed')
                if name=='state' and present(source/'writer.lock'):
                    # The lifecycle lease stops entrants. Also prove the old
                    # physical writer description is no longer held.
                    pin=i.admin_store_pin(system,source/'writer.lock','writer.lock')
                    fd=os.open(source/'writer.lock',os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK|os.O_CLOEXEC)
                    try:
                        current=os.fstat(fd)
                        need([current.st_dev,current.st_ino]==pin and current.st_size==0,'admin_maintenance_store_changed')
                        try:fcntl.flock(fd,fcntl.LOCK_EX|fcntl.LOCK_NB)
                        except BlockingIOError:raise ValueError('admin_maintenance_owner_live') from None
                        move(source,archive)
                    finally:os.close(fd)
                else:move(source,archive)
            need(i.admin_store_pin(system,archive,name)==before,'admin_maintenance_retired_changed')
            if after is not None and not present(source):
                need(i.admin_store_pin(system,successor,name)==after,'admin_maintenance_genesis')
                move(successor,source)
            need(not present(successor),'admin_maintenance_genesis')
        for directory in (owner,retired,staged) if policy is not None else (owner,retired):
            with system.directory(directory) as fd:os.fsync(fd)
        verify_admin_successor(system,saved,check)
    return progress['genesis']


def verify_admin_successor(system,saved,check):
    import install as i
    check();row=saved['administrative']['store'];owner=system.path(i.ADMIN_OWNER)
    if 'preserved' in row:
        _digest(row['inspection_sha256'],'admin_maintenance_store_changed')
        need(row['policy_sha256']==sha(saved['administrative']['previous'])
             and _admin_store_snapshot(system)==row['preserved'],'admin_maintenance_store_changed')
        check();return
    need(all(i.admin_store_pin(system,owner/name,name)==pin for name,pin in row['after'].items()),
         'admin_maintenance_genesis')
    if row['genesis'] is not None:
        need(all(identity((owner/name).lstat())==pin for name,pin in row['files'].items())
             and i.file_bytes(owner/'floor.json',system,mode=0o600,limit=4096)==canonical(row['genesis']['floor']),
             'admin_maintenance_genesis')
    check()


def _prepared_handoff(marker,stack,*,runtime_host=None,manifest=None):
    plan=RootRecord(marker['plan']['path'],PLAN,stack);validate(plan.value)
    ready=RootRecord(marker['ready']['path'],'climax.completion-install-ready/1',stack)
    runtime=RootRecord(ready.value['runtime']['path'],'climax.completion-runtime/1',stack)
    need(plan.reference==marker['plan'] and ready.reference==marker['ready']
         and ready.value['plan']==plan.reference and ready.value['runtime']==runtime.reference
         and ready.value['transaction_id']==marker['transaction'],'completion_original_plan_changed')
    successor=copy.deepcopy(runtime.value)
    if runtime_host is not None:
        need(type(manifest) is dict and sha(manifest)==successor['release']['sha256'],
             'completion_original_runtime_host_changed')
        successor['host_runtime']=runtime_dependencies({'runtime_host':runtime_host},manifest,sha(manifest))
    return {'before_hex':None,'identity':None,'successor':successor,
            'qualification':plan.value['policy']['qualification'],
            'original_qualification':plan.value['policy']['qualification'],
            'provision':{'plan':plan.reference,'ready':ready.reference}}


def lifecycle_prepare_stopped(system,state,saved,locator,binding,current_release,current_manifest,
                              target_release,target_manifest,stopped,*,admin_genesis=None):
    """Prepare capacity for the selected stopped lifecycle.

    The original installer's selected root owns its marker, directories and
    interrupted plan. Existing native Provision owns allocations and receipts.
    A new fixed runtime is selected only by the existing authenticated cohort
    exchange, after every prerequisite and genuine allocation has succeeded.
    """
    import install as i
    from installer_capacity import admit_capacity,consume_capacity
    journal=system.path(i.CONFIG/'install-transaction.json');target_release=Path(target_release)
    target_sha=sha(target_manifest);owner=saved['transaction'];marker=state.get('completion_lifecycle')
    administrative=saved.get('administrative')
    borrowed_admin_custody=admin_genesis is not None and administrative is None
    active=type(marker) is dict and marker.get('phase')!='complete'
    need(not (type(marker) is dict and marker.get('phase')=='complete' and not present(system.path(RUNTIME))),
         'completion_retained_selector_missing')
    if administrative is not None and 'preserved' in (administrative.get('store') or {}):
        need(admin_genesis is None and not active and present(system.path(RUNTIME)),
             'completion_admin_original_runtime')
        verify_admin_successor(system,saved,stopped)
    if present(system.path(RUNTIME)) and not active and admin_genesis is None:
        stopped()
        handoff=setup_runtime_transition(system,locator,binding,current_release,current_manifest,
             target_release,target_manifest,runtime_host=saved.get('runtime_host'))
        if administrative is not None:
            helper=administrative['previous']['installation']['helper']
            need('preserved' in (administrative.get('store') or {})
                 and handoff['successor']['stores'].get('admin',{}).get('owner')==helper,
                 'completion_admin_original_runtime')
            verify_admin_successor(system,saved,stopped)
        stopped();return handoff
    if active:
        need(marker['owner_transaction']==owner and marker['target_sha256']==target_sha,
             'completion_original_lifecycle_required')
        if marker.get('ready') is not None:
            with ExitStack() as stack:
                return _prepared_handoff(marker,stack,runtime_host=saved.get('runtime_host'),manifest=target_manifest)
    admin_selected=present(system.path('/etc/climax/admin-launcher.json'))
    root=Path(locator['layout']['host_root']);uid=locator['accounts']['host']['uid'];gid=locator['native_group']['gid']
    system.allowed_owners=frozenset(set(system.allowed_owners)|{0,uid});stopped()
    activation_raw=i.file_bytes(root/'lifecycle/activation.json',system,uid=uid,mode=0o600)
    need(hashlib.sha256(activation_raw).hexdigest()==binding['activation_digest'],'completion_activation_binding')
    activation=json.loads(activation_raw);enrollment_path=root/'config/enrollment.json'
    enrollment=json.loads(i.file_bytes(enrollment_path,system,uid=uid,mode=0o600))
    context=supervisor_context(target_release,target_manifest,enrollment_path,enrollment,uid,gid)
    admin=None
    if administrative is not None:
        admin=administrative['successor']
        need((admin is None)==(admin_genesis is None)
             and (admin is None or admin['installation']['helper']==admin_genesis['owner']),
             'completion_admin_genesis')
    elif admin_selected:
        raw=i.file_bytes(system.path('/etc/climax/admin-launcher.json'),system,uid=0,mode=0o640,limit=LIMIT)
        admin=json.loads(raw)
        need(canonical(admin)==raw and admin.get('schema') in ('climax.admin-launcher-policy/1','climax.admin-launcher-policy/2'),
             'completion_admin_policy_changed')
        need(target_sha==binding['release'],'completion_admin_first_policy_update_unsupported')
    profile=select_profile(load_release_profile(target_release,target_manifest,administrative=admin is not None),
                           {'broker','supervisor'}|({'admin'} if admin is not None else set()))
    if not active:
        transaction='completion-'+sha([owner,target_sha])[:40]
        layout=lifecycle_layout(locator,context,transaction,admin_policy=admin)
        capacity=lifecycle_capacity_plan(transaction,binding,profile,layout)
        owner_kind='admin' if borrowed_admin_custody else 'setup' if saved.get('setup_phase') else 'cohort'
        marker={'schema':'climax.lifecycle-completion-preparation/1','owner':owner_kind,
                'owner_transaction':owner,'transaction':transaction,'target_sha256':target_sha,
                'expected_binding':sha(binding),'profile_sha256':sha(profile),'layout':layout,
                'capacity':capacity,'phase':'planning','plan':None,'ready':None}
        state['completion_lifecycle']=marker;i.checkpoint(journal,state,system)
    else:
        need(marker['expected_binding']==sha(binding) and marker['profile_sha256']==sha(profile),
             'completion_original_plan_changed')
    transaction=marker['transaction'];system.completion_transaction=transaction
    layout=marker['layout'];capacity=marker['capacity']
    # The stopped-lease finalizer verifies the package again on exit.
    with i.installed_code_scope(target_release,target_sha) as code, ExitStack() as stack:
        installer_fd,installer_check=stack.enter_context(_persistent_installer_lease(system,transaction))
        def unchanged():
            installer_check();stopped()
            need(code.check(target_release,target_sha)==target_manifest,'installed_code_changed')
            need(i.file_bytes(root/'installation.json',system,uid=uid,mode=0o600)==canonical(binding)
                 and i.file_bytes(root/'lifecycle/activation.json',system,uid=uid,mode=0o600)==activation_raw,
                 'completion_expected_installation_changed')
        unchanged();admit_capacity(capacity,unchanged,owner_uid=0)
        for member in capacity['filesystems']:
            consume_capacity(capacity,member['key'],'capacity-root',unchanged,owner_uid=0)
        for directory in layout['directories']:
            i.resource_directory(state,journal,system,directory['path'],directory['uid'],directory['gid'],directory['mode'])
        for directory,owner_uid,owner_gid in [(layout['ledger'],0,0)]+[
            (location['scratch'],0 if name=='admin' else uid,0 if name=='admin' else gid)
            for name,location in layout['stores'].items()]:
            i.atomic_new_file(Path(directory)/'writer.lock',b'',0o600,system,owner_uid,owner_gid,token=transaction)
        for member in capacity['filesystems']:
            consume_capacity(capacity,member['key'],'capacity-inspection',unchanged,owner_uid=0)
        if not borrowed_admin_custody:
            launcher_fd,lifecycle_fd,lease=stack.enter_context(stopped_leases(system,locator,unchanged,include_lifecycle=True))
        else:
            # The enclosing authenticated native cohort holds both existing
            # exclusive locks until root acknowledges this publication.
            lease=unchanged
        if administrative is not None:
            original_lease=lease
            lease=lambda:verify_admin_successor(system,saved,original_lease)
        if marker.get('plan') is None:
            # The supervisor's WAL is authenticated and checkpointed by its
            # actual owner. A pre-existing broker/admin WAL has no such first-
            # policy bootstrap primitive and is an explicit supported refusal.
            for name,location in layout['stores'].items():
                database=physical_bounds(name,profile['stores'][name]['database']['max_bytes'],profile['broker_format'])['database']
                wal=Path(location['data'])/(database+'-wal')
                if name!='supervisor':
                    need(not present(wal) or wal.lstat().st_size==0,'completion_'+name+'_original_checkpoint_required')
            supervisor=layout['stores']['supervisor'];wal=Path(supervisor['data'])/'physical.sqlite3-wal'
            floor=json.loads(Path(supervisor['floor']).read_bytes())
            with inspect_owners(root,target_release,target_manifest,locator,{'supervisor'},Path(layout['inspection']),lease) as (reports,check):
                observed=reports['supervisor'];check()
                recover=(present(wal) and wal.lstat().st_size>0 or observed.get('floor')!=floor
                         or present(Path(supervisor['floor']).with_suffix('.pending')))
            if recover:
                need(not borrowed_admin_custody,'completion_supervisor_original_checkpoint_required')
                recover_supervisor_stopped(system,locator,binding,target_release,target_manifest,transaction,
                    stack,installer_fd,launcher_fd,lifecycle_fd,lease,scratch=Path(layout['inspection']))
            paths=[layout['ledger']]
            for location in layout['stores'].values():
                paths.extend(location[key] for key in ('data','reserve','scratch') if key in location)
            allocators=_allocator_observations(system,target_release,transaction,paths,stack,installer_fd,lease)
            with inspect_owners(root,target_release,target_manifest,locator,set(profile['stores']),
                                Path(layout['inspection']),lease,admin_genesis=admin_genesis) as (reports,check):
                produced=lifecycle_plan(transaction,locator,binding,target_release,target_manifest,activation,enrollment,
                                         profile,layout,capacity,reports,allocators)
                base=RUNTIME.parent/('completion-install-'+transaction+'.json')
                check();i.atomic_new_file(base.with_suffix('.measurement.json'),canonical(produced['measurement']),0o444,system,token=transaction)
                i.atomic_new_file(base,canonical(produced['plan']),0o444,system,token=transaction);check()
                plan=RootRecord(base,PLAN,stack);marker['plan']=plan.reference
                marker['phase']='provisioning';i.checkpoint(journal,state,system);check()
        else:
            plan=RootRecord(marker['plan']['path'],PLAN,stack)
            need(plan.reference==marker['plan'],'completion_original_plan_changed')
        provision=Provision(system,plan,stack,installer_fd)
        provision.binding=dict(binding,release=target_sha);provision.release=target_release;provision.manifest=target_manifest
        provision.code=code;provision.assets={r['path']:r['sha256'] for r in target_manifest['files']};provision.check_native=lease
        staged=provision.provision_stopped(locator,root,uid,gid,copy.deepcopy(plan.value['policy']),plan.value['runtime'],
                                            lease,select_runtime=False,admin_genesis=admin_genesis)
        marker['ready']=staged['ready'];marker['phase']='prepared';i.checkpoint(journal,state,system)
        result=_prepared_handoff(marker,stack,runtime_host=saved.get('runtime_host'),manifest=target_manifest)
        lease();return result


def lifecycle_finish_stopped(system,state,saved,locator,release,manifest,stopped):
    """Complete only the original staged provisioning after native selection."""
    original=saved.get('completion_runtime',{});provision=original.get('provision')
    if provision is None:return
    import install as i
    marker=state.get('completion_lifecycle')
    owner=saved['transaction']
    linked=saved.get('corrects') is not None
    if linked:
        # Only the same provisioning, preserved in the approved original
        # SQLite snapshot, may finish behind this committed corrective child.
        from installer_state_adapter import admit_completion,corrective_original_funding
        from setup import corrective_result
        old=corrective_original_funding(state,saved);link=state['corrective_transaction']
        guided=state.get('guided_configuration',{})
        previous=state.store.root_at(link['original']['revision'])['metadata']['value']['completion_lifecycle']
        need(type(marker) is dict and previous==marker and old['transaction']==saved['corrects']==marker.get('owner_transaction')
             and guided.get('phase')=='complete' and guided.get('completed',{}).get('publication')==corrective_result(link,sha(manifest))
             and saved.get('phase')=='complete' and marker.get('owner')=='cohort'
             and state.get('storage_completion',{}).get('transaction')==owner,
             'completion_original_lifecycle_required')
        owner=old['transaction']
        # A cold entry can reach the committed two-owner checkpoint before
        # Provision removes the guard. Reopen only this saved physical plan.
        admit_completion(system,state,saved,None)
    need(type(marker) is dict and marker['plan']==provision['plan'] and marker['ready']==provision['ready']
         and marker['owner_transaction']==owner,'completion_original_lifecycle_required')
    system.completion_transaction=marker['transaction'];root=Path(locator['layout']['host_root']);uid=locator['accounts']['host']['uid']
    active=json.loads(i.file_bytes(root/'lifecycle/activation.json',system,uid=uid,mode=0o600))
    binding=json.loads(i.file_bytes(root/'installation.json',system,uid=uid,mode=0o600))
    need(binding['activation_digest']==sha(active)==saved['activation_digest'] and binding['release']==sha(manifest),
         'completion_activation_binding')
    _,after,certificate=_handoff_documents(original,binding['activation_digest'])
    need(i.file_bytes(RUNTIME,system,mode=0o444,limit=LIMIT)==after,'completion_selected_runtime_changed')
    if certificate is not None:need(i.file_bytes(certificate[0],system,mode=0o444,limit=LIMIT)==certificate[1],
                                  'completion_runtime_requalification_changed')
    with i.installed_code_scope(release,binding['release']) as code, ExitStack() as stack:
        fd,check=stack.enter_context(_persistent_installer_lease(system,marker['transaction']))
        plan=RootRecord(provision['plan']['path'],PLAN,stack);ready=RootRecord(provision['ready']['path'],'climax.completion-install-ready/1',stack)
        need(plan.reference==provision['plan'] and ready.reference==provision['ready'],'completion_original_plan_changed')
        engine=Provision(system,plan,stack,fd);engine.binding=binding;engine.release=release;engine.manifest=manifest;engine.code=code
        engine.check_native=lambda:(check(),stopped())
        engine.finish(ready,selected_runtime=json.loads(after))
    marker['phase']='complete'
    if linked:state.capacity_step='provision-complete'
    try:i.checkpoint(system.path(i.CONFIG/'install-transaction.json'),state,system)
    finally:
        if linked:state.capacity_step=None


def fund_disabled_admin(system,state,saved,locator,binding,release,manifest,receipt,stopped):
    """Fund authenticated empty genesis before the first administrative selection."""
    import install as i

    stopped()
    journal=system.path(i.CONFIG/'install-transaction.json')
    path=system.path(RUNTIME)
    base=saved.get('completion_base')
    if base is None:
        before=setup_runtime(system,locator,binding,release,manifest)
        ordinary=json.loads(bytes.fromhex(before['before_hex']))
        need(set(ordinary['stores'])=={'broker','supervisor'},'completion_admin_original_runtime')
        current=state.get('completion_lifecycle')
        need(current is None or current.get('phase')=='complete','completion_original_lifecycle_required')
        base={'before_hex':before['before_hex'],'identity':before['identity'],
              'layout':current.get('layout') if current is not None else None}
        saved['completion_base']=base
        i.checkpoint(journal,state,system)
    before=bytes.fromhex(base['before_hex'])
    activation=binding['activation_digest']
    policy=saved['review']['policy']
    owner=policy['installation']['helper']
    need(receipt['enabled'] is False and receipt['floor']['sequence']==0
         and receipt['policy_sha256']==saved['review']['policy_sha256'],'completion_admin_genesis')
    genesis={'owner':owner,'used':{'events':0,'attempts':0,'exchanges':0},
             'floor':receipt['floor'],'originals':[]}
    original=saved.get('completion_runtime')
    transaction=dict(transaction=saved['review']['transaction_id'],activation_digest=activation)
    if original is None:
        need(i.file_bytes(path,system,mode=0o444,limit=LIMIT)==before
             and identity(path.lstat())==base['identity'],'completion_setup_runtime_changed')
        original=lifecycle_prepare_stopped(system,state,transaction,locator,binding,release,manifest,
                                           release,manifest,stopped,admin_genesis=genesis)
        saved['completion_runtime']=original
        i.checkpoint(journal,state,system)
    transaction['completion_runtime']=original
    _,after,certificate=_handoff_documents(original,activation)
    need(certificate is not None and json.loads(after)['stores']['admin']['owner']==owner,
         'completion_admin_genesis')
    def selected():
        stopped()
        raw=i.file_bytes(path,system,mode=0o444,limit=LIMIT)
        need(raw in (before,after),'completion_setup_runtime_changed')
        if raw==before:need(identity(path.lstat())==base['identity'],'completion_setup_runtime_replaced')
        return raw
    if selected()==before:
        i.atomic_new_file(system.path(certificate[0]),certificate[1],0o444,system,token=transaction['transaction'])
        i.replace_managed_file(path,before,after,system,token=transaction['transaction'],check=selected,mode=0o444)
    need(selected()==after,'completion_setup_runtime_unpublished')
    marker=state['completion_lifecycle']
    if marker['phase']!='complete':
        lifecycle_finish_stopped(system,state,transaction,locator,release,manifest,stopped)
    # First role admission does not authorize destroying predecessor funding.
    # Retain its original Book, files and credits for separate reconciliation.
    stopped()


def lifecycle_prepare_setup(system,state):
    """Prepare first management startup using its already selected activation."""
    import install as i
    locator,binding,release,manifest=i.installed_inputs(system)
    if present(system.path(RUNTIME)) and state.get('completion_lifecycle',{}).get('phase') in (None,'complete'):
        return setup_runtime(system,locator,binding,release,manifest)
    need(state['setup']['phase']=='management_start','completion_setup_phase')
    saved={'transaction':'setup-completion-'+sha(state['plan']['transaction'])[:32],
           'setup_phase':'management_start','runtime_host':state['setup'].get('runtime_host')}
    def stopped():
        system.installer_lease_check()
        need(all(system.inactive(name,allow_missing=True) for name in i.OWNED_UNITS),'completion_stop_cohort_required')
    original=lifecycle_prepare_stopped(system,state,saved,locator,binding,release,manifest,release,manifest,stopped)
    saved.update(completion_runtime=original,activation_digest=binding['activation_digest'])
    # No activation is changed at this boundary. It is already selected by the
    # completed management cohort, and every original admission is funded.
    def current(phase,digest):
        need(phase in ('publish','verify') and digest==binding['activation_digest'],'completion_activation_binding')
        root=Path(locator['layout']['host_root']);uid=locator['accounts']['host']['uid']
        need(i.file_bytes(root/'installation.json',system,uid=uid,mode=0o600)==canonical(binding),
             'completion_expected_installation_changed');stopped()
    publish=setup_runtime_handoff(system,saved,current,stopped)
    publish('publish',binding['activation_digest']);publish('verify',binding['activation_digest'])
    lifecycle_finish_stopped(system,state,saved,locator,release,manifest,stopped)
    return setup_runtime(system,locator,binding,release,manifest)



def _provisioned_runtime_origin(system,book,stack):
    """Read the original completed funding receipt without changing its Book."""
    import re
    need(book.path.parent==system.path(RUNTIME.parent) and
         re.fullmatch(r'completion-install-[A-Za-z0-9][A-Za-z0-9_-]{0,63}\.book\.json',book.path.name),
         'completion_original_provisioning_required')
    base=book.path.with_name(book.path.name[:-len('.book.json')])
    result=RootRecord(base.with_name(base.name+'.result.json'),'climax.completion-install-result/1',stack)
    ready=RootRecord(result.value['ready']['path'],'climax.completion-install-ready/1',stack)
    original=RootRecord(result.value['runtime']['path'],'climax.completion-runtime/1',stack)
    need(result.value['ready']==ready.reference and result.value['runtime']==original.reference
         and result.value['book']==ready.value['book']==book.reference
         and result.value['plan']==ready.value['plan']
         and result.value['transaction_id']==ready.value['transaction_id']
         and ready.value['runtime']==original.reference,'completion_original_provisioning_changed')
    return copy.deepcopy(original.value),[result,ready,original]


def _funded_runtime_origin(system,book,stack):
    """Resolve existing first funding and the supported completed migration.

    Native Book remains the semantic validator for its two-step predecessor
    chain, bridge, profiles and retained obligations. This read only follows
    that bounded chain to require the original finished Provision and genuine
    M6 runtime publication; it neither selects nor retires a migration.
    """
    records=[];chain=[];current=book;seen={book.reference['sha256']}
    def referenced(reference,schema):
        record=RootRecord(reference['path'],schema,stack)
        need(record.reference==reference,'completion_runtime_origin_changed')
        records.append(record);return record
    while 'predecessor' in current.value:
        need(len(chain)<2,'completion_runtime_origin_changed')
        predecessor=current.value['predecessor']
        need(type(predecessor) is dict and set(predecessor)=={'policy','transition'},
             'completion_runtime_origin_changed')
        parent=referenced(predecessor['policy'],'climax.completion-capacity/1')
        transition=referenced(predecessor['transition'],'climax.completion-contract-transition/1')
        need(parent.reference['sha256'] not in seen,'completion_runtime_origin_changed')
        seen.add(parent.reference['sha256'])
        projection=copy.deepcopy(current.value);projection.pop('predecessor')
        need(transition.value['contract_sha256']==sha(projection),'completion_runtime_origin_changed')
        chain.append(transition);current=parent
    original,provision_records=_provisioned_runtime_origin(system,current,stack);records+=provision_records
    if not chain:return original,records
    need(len(chain)==2 and [record.value['kind'] for record in chain]==['select_migration','prepare_migration'],
         'completion_completed_migration_required')
    selected,prepared=(record.value for record in chain);transaction=selected['transaction_id']
    intent_path=system.path(RUNTIME.parent/('broker-migration-'+transaction+'.json'))
    need(selected['intent_path']==prepared['intent_path']==str(intent_path)
         and prepared['transaction_id']==transaction and prepared['bridge'] is None,
         'completion_runtime_origin_changed')
    completion=RootRecord(intent_path.with_suffix('.completion.json'),'climax.broker-storage-migration-result/1',stack)
    records.append(completion);completed=completion.value
    intent=referenced(completed['intent'],'climax.broker-migration-intent/1')
    bridge=referenced(completed['bridge'],'climax.broker-store-migration-bridge/1')
    plan=referenced(completed['plan'],'climax.broker-storage-migration-plan/1')
    activation=RootRecord(intent_path.with_suffix('.activation.json'),'climax.broker-migration-activation/1',stack)
    template=RootRecord(intent_path.with_suffix('.runtime-template.json'),'climax.completion-runtime/1',stack)
    records.extend((activation,template))
    need(completed['phase']=='M6' and completed['old_history_retained'] is True
         and completed['transaction_id']==intent.value['transaction_id']==plan.value['transaction_id']==transaction
         and completed['book']==book.reference and completed['bridge']==selected['bridge']==bridge.reference
         and intent.path==intent_path and intent.value['capacity']['policy']==book.value['predecessor']['policy']
         and plan.value['expected']['book']==short(current.reference)
         and plan.value['qualification']==book.value['qualification']
         and activation.value['intent']==intent.reference and activation.value['bridge']==bridge.reference
         and completed['result']['transaction_id']==transaction
         and completed['result']['activation_digest']==completed['activation_sha256']
         and completed['result']['release']==activation.value['request']['current']==book.value['qualification']['release_sha256']
         and completed['native_receipt_sha256']==sha({'request':activation.value['request'],'result':completed['result']}),
         'completion_completed_migration_changed')
    from broker_migration_controller import selected_runtime
    expected=selected_runtime(plan.value['runtime'],bridge.value);expected['book']=short(book.reference)
    need(template.value==expected,'completion_completed_migration_changed')
    expected['activation']=dict(expected['activation'],sha256=completed['activation_sha256'])
    need(sha(expected)==completed['runtime_sha256'],'completion_completed_migration_changed')
    return expected,records


def setup_runtime(system,locator,binding,release,manifest,*,funding=None):
    """Authenticate the funded fixed selector before setup starts native owners.

    Finished original funding, any selected migration's retained M6 proof and
    native read-only Book/floor verification are all required. A ready proof
    alone can still have an unfinished installer reservation.
    """
    import install as i
    from legacy_storage_maintenance import status
    from installer_state_adapter import require_storage_command_contract
    require_storage_command_contract(manifest)
    need(not present(system.path(GUARD)),'completion_original_provisioning_required')
    with ExitStack() as stack:
        runtime=RootRecord(system.path(RUNTIME),'climax.completion-runtime/1',stack)
        value=runtime.value;book=RootRecord(value['book']['path'],'climax.completion-capacity/1',stack)
        need(short(book.reference)==value['book'],'completion_selected_book_changed')
        original,origin_records=_funded_runtime_origin(system,book,stack)
        assets={row['path']:row['sha256'] for row in manifest['files']}
        activation={'path':str(Path(locator['layout']['host_root'])/'lifecycle/activation.json'),
                    'sha256':binding['activation_digest'],'uid':locator['accounts']['host']['uid']}
        activation_raw=i.file_bytes(system.path(activation['path']),system,uid=activation['uid'],mode=0o600)
        need(hashlib.sha256(activation_raw).hexdigest()==activation['sha256'],'completion_activation_binding')
        activation_value=json.loads(activation_raw)
        need(_runtime_contract(value)==_runtime_contract(original)
             and value['activation']==activation
             and value['release']=={'manifest_path':str(release/'manifest.json'),'sha256':binding['release']}
             and value['launcher_sha256']==assets['bin/climax-workload-launcher']
             and value['host_runtime']==runtime_dependencies(activation_value,manifest,binding['release']),'completion_setup_runtime_changed')
        for name,store in value['stores'].items():
            need(store['peer']['image_sha256']==assets.get(store['peer']['asset']),
                 'completion_native_image_changed')
        requalification=None
        if 'requalification' in value:
            requalification=RootRecord(value['requalification']['path'],'climax.completion-requalification/1',stack)
            projected=dict(value);projected.pop('requalification')
            proof=requalification.value
            need(short(requalification.reference)==value['requalification']
                 and set(proof)=={'schema','book','original_qualification','runtime_sha256','coverage','qualification'}
                 and proof['book']==value['book'] and proof['original_qualification']==book.value['qualification']
                 and proof['runtime_sha256']==sha(projected)
                 and proof['coverage']=='unchanged-reservation-contract/1'
                 and _qualification(proof['qualification'])['release_sha256']==binding['release'],
                 'completion_runtime_requalification_changed')
        else:
            need(book.value['qualification']['release_sha256']==binding['release']
                 and value==dict(original,activation=activation),'completion_runtime_requalification_required')
        with i.installed_code_scope(release,binding['release']) as code:
            def check():
                system.installer_lease_check()
                for record in (runtime,book,*origin_records):record.check()
                if requalification is not None:requalification.check()
                need(code.check(release,binding['release'])==manifest,'installed_code_changed')
                need(hashlib.sha256(i.file_bytes(system.path(activation['path']),system,
                     uid=activation['uid'],mode=0o600)).hexdigest()==activation['sha256'],
                     'completion_activation_binding')
            observed=status(system,release,manifest,check)
            need(observed['runtime']==runtime.reference and observed['book']==book.reference
                 and observed['floors_verified'] is True,'completion_native_funding_unverified')
            if funding is not None:funding.update(observed)
            check()
        saved={'before_hex':canonical(value).hex(),'identity':identity(runtime.path.lstat())}
        # A requalification binds the activation too. Reconfiguration must
        # issue its exact successor proof instead of retaining a stale digest.
        if requalification is not None:
            saved.update(successor=copy.deepcopy(value),qualification=requalification.value['qualification'],
                         original_qualification=book.value['qualification'])
        return saved


def setup_runtime_transition(system,locator,binding,release,manifest,candidate_release,candidate_manifest,
                             *,runtime_host=None):
    """Freeze a candidate handoff while the original policy remains selected.

    Native byte identity proves a code-only reuse of the already authenticated
    contract. Changed native owners require complete packaged profile coverage.
    Neither path changes an owner, ledger, floor, credit or original receipt.
    """
    funding={}
    saved=setup_runtime(system,locator,binding,release,manifest,funding=funding)
    before=json.loads(bytes.fromhex(saved['before_hex']));roles=set(before['stores'])
    candidate_release=Path(candidate_release);target_sha=sha(candidate_manifest)
    old_assets=_native_assets(manifest,roles);new_assets=_native_assets(candidate_manifest,roles)
    with ExitStack() as stack:
        book=RootRecord(before['book']['path'],'climax.completion-capacity/1',stack)
        need(short(book.reference)==before['book'],'completion_selected_book_changed')
        source_sha=hashlib.sha256(_release_asset(candidate_release,candidate_manifest,'provenance/source.json',limit=16*LIMIT)).hexdigest()
        if old_assets==new_assets:
            evidence={'schema':'climax.completion-code-reuse/1','book':before['book'],
                'original_qualification':book.value['qualification'],'native_images':new_assets,
                'prior_runtime_sha256':sha(before),'candidate_release_sha256':target_sha}
        else:
            if 'predecessor' in book.value:
                need('database_observation' in funding and 'book_occupancy' in funding,
                     'completion_migrated_candidate_evidence_required')
            profile=select_profile(load_release_profile(candidate_release,candidate_manifest,
                                   administrative='admin' in roles),roles)
            profile_covers_book(profile,book.value,before,status=funding)
            evidence={'schema':'climax.completion-profile-coverage/1','book':before['book'],
                'original_qualification':book.value['qualification'],'profile_sha256':sha(profile),
                'funding_sha256':sha(funding),
                'prior_runtime_sha256':sha(before),'candidate_release_sha256':target_sha}
        book.check()
        qualification={'source_sha256':source_sha,'release_sha256':target_sha,'measurement_sha256':sha(evidence)}
        original_qualification=copy.deepcopy(book.value['qualification'])
    successor=copy.deepcopy(before);successor.pop('requalification',None)
    successor['release']={'manifest_path':str(candidate_release/'manifest.json'),'sha256':target_sha}
    successor['launcher_sha256']=new_assets['bin/climax-workload-launcher']
    successor['host_runtime']=runtime_dependencies({'runtime_host':runtime_host} if runtime_host is not None else {},
                                                   candidate_manifest,target_sha)
    for store in successor['stores'].values():store['peer']['image_sha256']=new_assets[store['peer']['asset']]
    need(_runtime_contract(successor)==_runtime_contract(before),'completion_reservation_contract_changed')
    saved.update(successor=successor,qualification=qualification,original_qualification=original_qualification)
    return saved


def _handoff_documents(original,activation_digest):
    """The successor preserves every owner, original, limit and reservation."""
    import re
    fields={'before_hex','identity','successor','qualification','original_qualification'}
    need(type(original) is dict and set(original) in ({'before_hex','identity'},fields,fields|{'provision'})
         and type(activation_digest) is str and re.fullmatch('[0-9a-f]{64}',activation_digest),
         'completion_setup_original_required')
    if original['before_hex'] is None:
        need('provision' in original and original['identity'] is None,'completion_setup_original_required')
        raw=None;value=original['successor']
    else:
        raw=bytes.fromhex(original['before_hex']);value=json.loads(raw)
        need(0<len(raw)<=LIMIT and canonical(value)==raw and value['schema']=='climax.completion-runtime/1',
             'completion_setup_original_required')
    successor=copy.deepcopy(original.get('successor',value));successor.pop('requalification',None)
    if 'successor' in original:
        need(_runtime_contract(successor)==_runtime_contract(value),'completion_reservation_contract_changed')
    successor['activation']=dict(value['activation'],sha256=activation_digest)
    certificate=None
    if 'successor' in original:
        qualification=_qualification(original['qualification'])
        need(qualification['release_sha256']==successor['release']['sha256'],'completion_source_qualification')
        proof={'schema':'climax.completion-requalification/1','book':successor['book'],
               'original_qualification':_qualification(original['original_qualification']),
               'runtime_sha256':sha(successor),'coverage':'unchanged-reservation-contract/1',
               'qualification':qualification}
        path=RUNTIME.parent/('completion-requalification-'+proof['runtime_sha256']+'.json')
        successor['requalification']={'path':str(path),'sha256':sha(proof)}
        certificate=(path,canonical(proof))
    else:
        need('requalification' not in value,'completion_runtime_requalification_required')
    after=canonical(successor)
    need(0<len(after)<=LIMIT and (certificate is None or len(certificate[1])<=LIMIT),
         'completion_setup_runtime_bound')
    return raw,after,certificate


def setup_handoff_bytes(original,activation_digest):
    before,after,_=_handoff_documents(original,activation_digest)
    return before,after


def setup_handoff_bound(bound,saved):
    """Fund this fixed root replacement in the existing cohort reservation."""
    original=saved['completion_runtime']
    before,after,certificate=_handoff_documents(original,saved['request']['expected_activation'])
    value=copy.deepcopy(bound)
    records=[('completion-runtime',len(after))]
    if certificate is not None:records.append(('completion-requalification',len(certificate[1])))
    for label,size in records:
        value['record_count']+=1;value['payload_bytes']+=size;value['successor_inodes']+=1
        value['max_record_bytes']=max(value['max_record_bytes'],size)
        value['writes'].append(dict(label=label,parent=str(RUNTIME.parent),
            temporary_parent=str(RUNTIME.parent),max_bytes=size))
    value['new_directories']+=1
    value['directories'].append(str(RUNTIME.parent/('.climax-publish-'+saved['transaction'])))
    return value


def setup_runtime_handoff(system,saved,exchange,stopped):
    """Extend the existing authenticated native publisher, never an activation API.

    The base exchange validates the actual transition request/digest and its
    stopped cohort. Publication is forward-only; verify cannot perform a write.
    """
    import install as i
    original=saved['completion_runtime']
    def handoff(phase,activation_digest):
        before,after,certificate=_handoff_documents(original,activation_digest);path=system.path(RUNTIME)
        def check():
            system.installer_lease_check();stopped()
            actual=i.file_bytes(path,system,mode=0o444,limit=LIMIT) if present(path) else None
            need(actual in (before,after),'completion_setup_runtime_changed')
            if actual==before and before is not None:
                need(identity(path.lstat())==original['identity'],'completion_setup_runtime_replaced')
        check()
        if phase=='verify':
            need(present(path) and i.file_bytes(path,system,mode=0o444,limit=LIMIT)==after,
                 'completion_setup_runtime_unpublished')
            if certificate is not None:
                need(i.file_bytes(system.path(certificate[0]),system,mode=0o444,limit=LIMIT)==certificate[1],
                     'completion_runtime_requalification_changed')
        # Refuse a changed selector before the root publisher's first write;
        # retain the same checks again at the actual selector publication.
        exchange(phase,activation_digest)
        check()
        if phase=='publish':
            if certificate is not None:
                i.atomic_new_file(system.path(certificate[0]),certificate[1],0o444,system,token=saved['transaction'])
                check()
            if before is None:i.atomic_new_file(path,after,0o444,system,token=saved['transaction'])
            else:i.replace_managed_file(path,before,after,system,token=saved['transaction'],check=check,mode=0o444)
        else:
            need(phase=='verify' and present(path) and i.file_bytes(path,system,mode=0o444,limit=LIMIT)==after,
                 'completion_setup_runtime_unpublished')
            if certificate is not None:
                need(i.file_bytes(system.path(certificate[0]),system,mode=0o444,limit=LIMIT)==certificate[1],
                     'completion_runtime_requalification_changed')
        i.sync_verified_file(path,after,0o444,system)
        stopped()
    return handoff


def extend_maintenance(system, plan, stack, fd, locator, binding, release, manifest, code):
    """Fund existing maintenance originals through the admitted native launcher."""
    import install as i
    import host
    from installer_state_adapter import require_storage_command_contract

    require_storage_command_contract(manifest)
    need(not present(GUARD), 'completion_original_provisioning_required')
    value = plan.value
    need(set(value) == {'schema', 'transaction_id', 'book', 'runtime', 'usage_sha256', 'stores'},
         'completion_extension_shape')
    runtime = RootRecord(system.path(RUNTIME), 'climax.completion-runtime/1', stack)
    root = Path(locator['layout']['host_root'])
    role = locator['accounts']['host']
    assets = {row['path']: row['sha256'] for row in manifest['files']}
    activation_path = root / 'lifecycle/activation.json'
    installed = system.path(activation_path)
    expected = {'path': str(activation_path), 'sha256': binding['activation_digest'], 'uid': role['uid']}
    need(runtime.reference == value['runtime'] and runtime.value['book'] == short(value['book'])
         and runtime.value['activation'] == expected
         and runtime.value['release'] == {'manifest_path': str(release / 'manifest.json'), 'sha256': binding['release']}
         and runtime.value['launcher_sha256'] == assets['bin/climax-workload-launcher'],
         'completion_extension_selection')
    book = RootRecord(absolute(value['book']['path']), 'climax.completion-capacity/1', stack)
    need(book.reference == value['book'], 'completion_extension_selection')

    def check():
        system.installer_lease_check()
        plan.check()
        runtime.check()
        book.check()
        need(code.check(release, binding['release']) == manifest, 'installed_code_changed')
        need(hashlib.sha256(i.file_bytes(installed, system, uid=role['uid'], mode=0o600)).hexdigest()
             == binding['activation_digest'], 'completion_activation_binding')

    transaction = value['transaction_id']
    base = system.path(RUNTIME.parent / ('completion-extension-' + transaction + '.json'))
    token = 'extend-' + sha(transaction)[:32]
    result_path = base.with_suffix('.result.json')
    check()
    if present(result_path):
        receipt = RootRecord(result_path, EXTENSION_RESULT, stack)
        need(receipt.value['plan'] == plan.reference, 'completion_extension_original_required')
        return {'result': receipt.value, 'receipt': receipt.reference, 'historical': True}

    def stopped():
        check()
        need(all(system.inactive(unit, allow_missing=True) for unit in i.OWNED_UNITS),
             'completion_extension_stop_required')
        need(i.file_bytes(root / 'installation.json', system, uid=role['uid'], mode=0o600)
             == canonical(binding), 'completion_expected_installation_changed')
        for unit in i.OWNED_UNITS:
            host._stopped_unit(unit)

    # As in provisioning, root holds both locks. The host's private reader
    # requires its own UID and cannot establish custody for the installer.
    with stopped_leases(system, locator, stopped) as (_, unchanged):
        call = {
            'schema': 'climax.completion-installer/1', 'transaction_id': transaction,
            'lease': {'path': str(INSTALLER_LOCK), 'identity': identity(os.fstat(fd))},
            'book': short(book.reference), 'runtime': short(runtime.reference),
            'proof': short(plan.reference), 'provision': None,
        }
        call_path = base.with_suffix('.call.json')
        i.atomic_new_file(call_path, canonical(call), 0o444, system, token=token)
        record = RootRecord(call_path, call['schema'], stack)
        need(record.value == call, 'completion_extension_original_required')
        unchanged()
        native = subprocess.run(
            [str(release / 'bin/climax-workload-launcher'), '--completion-installer'],
            input=canonical({'record': short(record.reference), 'action': 'extend_maintenance'}),
            stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, timeout=300, user=0, group=0,
            extra_groups=[], pass_fds=(fd,),
            env={'PATH': '/usr/bin:/bin', 'LANG': 'C', 'LC_ALL': 'C', LEASE_ENV[0]: str(fd)},
        )
        stopped()
        unchanged()
        record.check()
        need(native.returncode == 0 and 0 < len(native.stdout) <= LIMIT,
             'completion_extension_original_recovery_required')
        result = json.loads(native.stdout)
        need(canonical(result) == native.stdout and result['schema'] == EXTENSION_RESULT
             and result['plan'] == plan.reference and set(result['stores']) == set(value['stores']),
             'completion_extension_result_changed')
        for name, approved in value['stores'].items():
            observed = result['stores'][name]
            need(observed['original'] == approved['original']
                 and observed['added'] == approved['add']
                 and observed['remaining_bytes'] == approved['before_remaining'] + approved['add']['bytes']
                 and observed['allocated_bytes'] >= observed['remaining_bytes'],
                 'completion_extension_result_changed')
        i.atomic_new_file(result_path, native.stdout, 0o444, system, token=token)
        receipt = RootRecord(result_path, EXTENSION_RESULT, stack)
        need(receipt.value == result, 'completion_extension_result_changed')
        unchanged()
        stopped()
        return {'result': receipt.value, 'receipt': receipt.reference}


def main(arguments=None):
    import install as i
    parser=argparse.ArgumentParser(prog='climax storage capacity')
    parser.add_argument('action',choices=('status','apply','resume','extend'))
    parser.add_argument('--plan-file',type=Path);parser.add_argument('--approve')
    args=parser.parse_args(arguments);need(os.getuid()==os.geteuid()==0,'privileged_install_required')
    system=i.System()
    with ExitStack() as stack:
        if args.action=='status' and present(GUARD):
            need(args.plan_file is None and args.approve is None,'completion_status_arguments')
            guard=RootRecord(GUARD,'climax.completion-install-guard/1',stack);guard.check()
            print(canonical({'schema':'climax.storage-status/1','admission':'closed',
                'reason':'completion_original_provisioning_required','transaction_id':guard.value['transaction_id'],
                'pending':guard.reference,'native_identity_changed':False}).decode());return 0
        plan=None;fd=None
        if args.action!='status':
            need(args.plan_file is not None and args.approve is not None,'completion_plan_required')
            schema = EXTENSION if args.action == 'extend' else PLAN
            plan=RootRecord(absolute(str(args.plan_file)),schema,stack)
            need(plan.digest==args.approve,'completion_plan_changed')
            if args.action != 'extend':validate(plan.value)
            fd,_=stack.enter_context(system.broker_migration_lease(plan.value['transaction_id']))
        with i.installed_inputs_scope(system) as (locator,binding,release,manifest):
            with i.installed_code_scope(release,binding['release']) as code:
                if args.action=='status':
                    need(args.plan_file is None and args.approve is None,'completion_status_arguments')
                    from installer_state_adapter import require_storage_command_contract
                    require_storage_command_contract(manifest)
                    def check():need(code.check(release,binding['release'])==manifest,'installed_code_changed')
                    if present(RUNTIME):
                        from legacy_storage_maintenance import status
                        result=status(system,release,manifest,check,standalone=True)
                    else:result={'schema':'climax.storage-status/1','mode':'legacy_operator_action_required',
                        'reason':'completion_policy_missing','admission':'closed','native_identity_changed':False}
                    check()
                elif args.action == 'extend':
                    result=extend_maintenance(system,plan,stack,fd,locator,binding,release,manifest,code)
                else:
                    result=Provision(system,plan,stack,fd).apply(locator,binding,release,manifest,code)
                print(canonical(result).decode());return 0
