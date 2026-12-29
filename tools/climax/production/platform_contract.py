"""Fixed Linux target/profile selection shared with the native IPC consumers.

Declaration is not target qualification. Historical ARM inputs remain immutable;
Windows and macOS are future work and are deliberately absent from admission.
This module has only stdlib dependencies so the exact same bytes can be included
in both the release root and the private material-management wheel.
"""
import hashlib
import json
import os
import stat
from pathlib import Path
import platform
import re


def need(ok, error):
    if not ok:
        raise ValueError(error)


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(',', ':'), ensure_ascii=False, allow_nan=False).encode()


def digest(raw):
    return hashlib.sha256(raw).hexdigest()


def _registry_path():
    here = Path(__file__).absolute()
    sibling = here.with_name('linux-targets.json')
    if sibling.is_file():
        return sibling
    # The source layout is fixed. Installed modules must carry their sibling
    # registry; there is no environment, cwd, or user-selected import fallback.
    need(here.parent.name == 'production' and here.parent.parent.name == 'climax'
         and here.parent.parent.parent.name == 'tools', 'target_registry_missing')
    return here.parents[3] / 'schemas/climax/v1/linux-targets.json'


REGISTRY_RAW = _registry_path().read_bytes()
REGISTRY = json.loads(REGISTRY_RAW)
need(canonical(REGISTRY) == REGISTRY_RAW and REGISTRY.get('schema') == 'climax.linux-targets/1', 'target_registry')
REGISTRY_SHA256 = digest(REGISTRY_RAW)


def target(name):
    need(isinstance(name, str) and name in REGISTRY['targets'], 'unsupported_platform')
    return REGISTRY['targets'][name]


def select(system, machine, libc):
    matches = [name for name, row in REGISTRY['targets'].items()
               if (row['system'], row['machine'], row['libc']) == (system, machine, libc)]
    need(len(matches) == 1, 'unsupported_platform')
    return matches[0]


def require_host(expected=None):
    actual = select(platform.system(), platform.machine(), platform.libc_ver()[0])
    need(expected is None or expected == actual, 'release_host_target_mismatch')
    return actual


def separated_profile_name(name):
    return target(name)['separated_profile']['file']


def require_profile(raw, name):
    selected = target(name)['separated_profile']
    need(digest(raw) == selected['sha256'], 'target_profile_identity')
    value = json.loads(raw)
    need(canonical(value) == raw and value['platform'] == name and value['ref'] == selected['ref'], 'target_profile_identity')
    return value


def profile_row(manifest):
    selected = target(manifest['platform'])['separated_profile']
    matches = [row for row in manifest['files'] if row['path'].endswith('/' + selected['file'])]
    need(len(matches) == 1 and matches[0]['sha256'] == selected['sha256'], 'target_profile_identity')
    return matches[0]


def require_target_build(manifest):
    """Bind reviewed, freshly built target inputs; never promote an old bundle."""
    selected = target(manifest['platform'])
    value = manifest.get('target_build')
    fields = {'schema', 'registry_sha256', 'build_lock_sha256', 'runtime_lock_sha256', 'sqlite_contract_sha256'}
    need(isinstance(value, dict) and set(value) == fields and value['schema'] == 'climax.native-target-build/1', 'target_build_required')
    need(value['registry_sha256'] == REGISTRY_SHA256 and value['runtime_lock_sha256'] == selected['runtime_inputs']['sha256'], 'target_build_contract')
    need(all(isinstance(value[key], str) and re.fullmatch('[0-9a-f]{64}', value[key])
             for key in fields - {'schema'}), 'target_build_digest')
    inventory = {row['path']: row for row in manifest['files']}
    for name, field in [('provenance/native-target-build-lock.json', 'build_lock_sha256'),
                        ('provenance/sqlite-target-contract.json', 'sqlite_contract_sha256'),
                        ('provenance/runtime-inputs.json', 'runtime_lock_sha256')]:
        need(inventory.get(name, {}).get('sha256') == value[field], 'target_build_asset')
    need(inventory.get('linux-targets.json', {}).get('sha256') == REGISTRY_SHA256, 'target_registry_identity')
    profile_row(manifest)
    need(manifest.get('profile') == selected['separated_profile']['ref'], 'unsupported_profile')
    return value


CANDIDATE = 'native_target_candidate'
QUALIFICATION_CHECKS = tuple(REGISTRY['qualification_checks'])


def require_runtime_manifest(manifest, expected_sha256, *, purpose='production', host=True, qualification=None):
    """Continue only the caller's already selected, custody-verified exact bytes.

    This does not select an installation or authorize a new candidate. Callers
    must bind expected_sha256 to the installed/root plan or held activation.
    """
    return _admit_artifact(manifest, expected_sha256, purpose, host, qualification, 'runtime_manifest_identity')


def require_retained_manifest(manifest, expected_sha256, *, host=False):
    """Historical immutable code only. This function never admits execution."""
    need(digest(canonical(manifest)) == expected_sha256 and manifest.get('schema') == 'climax.linux-release/1', 'runtime_manifest_identity')
    selected = target(manifest.get('platform'))
    if host:require_host(manifest['platform'])
    state=manifest.get('qualification')
    need(state in (CANDIDATE,'qualified') or state is None and selected['legacy_host_profile'], 'retained_artifact_class')
    need(manifest.get('profile') == selected['separated_profile']['ref']
         or selected['legacy_host_profile'] and manifest.get('profile') == 'climax-host-user-verity-v1', 'retained_profile')
    if state == CANDIDATE:
        need('target_build' in manifest and 'target_qualification' not in manifest, 'retained_provenance_required')
    return manifest


def require_test_qualification(record, selection, manifest):
    """Truthful pre-test metadata inside the existing exact activation envelope."""
    need(selection.get('purpose', 'production') == 'qualification', 'candidate_test_purpose')
    need(manifest.get('qualification') == CANDIDATE, 'candidate_test_record_requires_candidate')
    expected = {'schema': 'climax.disposable-target-test/1',
                'current': selection['current'], 'candidate': selection['candidate'],
                'fallback': selection['fallback'], 'platform': manifest['platform'],
                'purpose': 'qualification_in_progress', 'result': 'not_qualified'}
    need(record == expected, 'candidate_test_selection')
    need(digest(canonical(manifest)) == selection['current'], 'candidate_test_manifest')
    require_target_build(manifest)
    return record


def require_target_provenance(package, manifest):
    """Reject development input locks hidden behind a renamed manifest marker.

    The normal inventory verifier authenticates these exact files first. Runtime
    hosts verify their own manifest host-dependency closure, not build tools.
    """
    require_target_build(manifest)
    return _target_provenance(package,manifest,REGISTRY_SHA256)


# Registry used by the last guided /1 writers, including the integrated
# predecessor. Its profiles and ABI match /2, its private Node and wheels do
# not. This pin is only for reads of an already selected installation.
PREDECESSOR_REGISTRY = '085588deccf7d8e3242604efe0035bb3714c259876085444005c80d45a46e909'


def predecessor_registry(manifest):
    build = manifest.get('target_build')
    return isinstance(build, dict) and build.get('registry_sha256') == PREDECESSOR_REGISTRY


def require_predecessor(package, manifest, expected, *, purpose, qualification):
    """Verify a held original for maintenance. Never admit a new selection."""
    need(purpose == 'production' and qualification is None and predecessor_registry(manifest)
         and manifest.get('qualification') == CANDIDATE and manifest.get('runtime_host_contract')
         and isinstance(manifest.get('guided_update_contract'), dict)
         and manifest['guided_update_contract'].get('schema') == 'climax.guided-update-reader/1',
         'predecessor_contract')
    require_retained_manifest(manifest, expected, host=True)
    profile_row(manifest)
    _target_provenance(package, manifest, PREDECESSOR_REGISTRY)
    predecessor_target(package, manifest)


def predecessor_target(package, manifest):
    need(predecessor_registry(manifest), 'target_registry_identity')
    raw = (Path(package) / 'linux-targets.json').read_bytes()
    need(digest(raw) == PREDECESSOR_REGISTRY, 'target_registry_identity')
    selected = json.loads(raw)['targets'][manifest['platform']]
    current = target(manifest['platform'])
    need(dict(selected, runtime_inputs=current['runtime_inputs'],
              node_image_sha256=current['node_image_sha256']) == current, 'target_build_contract')
    return selected


def require_retained_provenance(package,manifest):
    """Verify the artifact's original internal evidence, never current host tools."""
    return _target_provenance(package,manifest,manifest['target_build']['registry_sha256'])


def _target_provenance(package,manifest,registry_sha256):
    value = manifest['target_build']
    need(isinstance(value,dict) and set(value)=={'schema','registry_sha256','build_lock_sha256','runtime_lock_sha256','sqlite_contract_sha256'}
         and value['schema']=='climax.native-target-build/1','target_build_required')
    package = Path(package)
    def read(name, expected):
        raw = (package/name).read_bytes()
        need(digest(raw) == expected, 'target_provenance_identity')
        return json.loads(raw)
    inventory = {row['path']:row for row in manifest['files']}
    for name,key in [('linux-targets.json','registry_sha256'),('provenance/native-target-build-lock.json','build_lock_sha256'),
                     ('provenance/runtime-inputs.json','runtime_lock_sha256'),('provenance/sqlite-target-contract.json','sqlite_contract_sha256')]:
        _sha(value[key]);need(inventory.get(name,{}).get('sha256')==value[key],'target_build_asset')
    original=read('linux-targets.json',registry_sha256)
    need(original.get('schema')=='climax.linux-targets/1' and manifest['platform'] in original.get('targets',{}),'target_registry')
    target_row=original['targets'][manifest['platform']]
    need(target_row['runtime_inputs']['sha256']==value['runtime_lock_sha256'],'target_build_contract')
    profile=target_row['separated_profile']
    matches=[row for row in manifest['files'] if row['path'].endswith('/'+profile['file'])]
    need(len(matches)==1 and matches[0]['sha256']==profile['sha256'] and manifest['profile']==profile['ref'],'target_profile_identity')
    lock = read('provenance/native-target-build-lock.json', value['build_lock_sha256'])
    need(lock.get('schema') == 'climax.native-target-build-inputs/2'
         and lock.get('qualification') == 'candidate_inputs_only'
         and lock.get('target') == manifest['platform']
         and lock.get('registry_sha256') == registry_sha256
         and lock.get('runtime_lock_sha256') == value['runtime_lock_sha256'], 'target_provenance_contract')
    sqlite = read('provenance/sqlite-target-contract.json', value['sqlite_contract_sha256'])
    need(sqlite == lock.get('sqlite') and sqlite.get('schema') == 'climax.sqlite-target-contract/1'
         and sqlite.get('source_contract_sha256') == lock.get('sqlite_source_sha256'), 'target_provenance_sqlite')
    inventory = {row['path']: row for row in manifest['files']}
    need('provenance/build-inputs.json' in inventory and 'provenance/source.json' in inventory, 'target_build_proof_required')
    proof = read('provenance/build-inputs.json', inventory['provenance/build-inputs.json']['sha256'])
    need(proof.get('schema') == 'climax.native-target-build-proof/1' and proof.get('build_lock') == lock
         and proof.get('source_manifest_sha256') == inventory['provenance/source.json']['sha256'], 'target_build_proof_contract')
    runtime = read('provenance/runtime-inputs.json', value['runtime_lock_sha256'])
    need(runtime.get('target') == manifest['platform'], 'target_provenance_runtime')
    return lock


def require_artifact(manifest, expected_sha256, *, purpose='production', host=True, qualification=None):
    """One reviewed plan's exact artifact, with an explicit lifecycle purpose.

    Runtime consumers obtain purpose and identity from protected installation /
    held activation state. Desired configuration cannot supply this admission.
    """
    return _admit_artifact(manifest, expected_sha256, purpose, host, qualification, 'artifact_identity')


def _admit_artifact(manifest, expected_sha256, purpose, host, qualification, identity_error):
    need(purpose in ('production', 'qualification'), 'installation_purpose')
    need(digest(canonical(manifest)) == expected_sha256, identity_error)
    if manifest.get('qualification') == CANDIDATE and qualification is not None:
        if purpose == 'production' and qualification != {} or qualification.get('schema') == SIDECAR_SCHEMA:
            require_qualification_artifact(qualification, manifest, expected_sha256)
    need(manifest.get('schema') == 'climax.linux-release/1', 'release_format')
    selected = target(manifest.get('platform'))
    if host:
        require_host(manifest['platform'])
    need(manifest.get('profile') == selected['separated_profile']['ref'], 'qualified_separated_package_required')
    state = manifest.get('qualification')
    need(state != 'qualified', 'immutable_candidate_sidecar_required')
    need(state == CANDIDATE, 'qualified_release_required')
    need('target_qualification' not in manifest, 'candidate_claims_qualification')
    require_target_build(manifest)
    return manifest


SIDECAR_SCHEMA = 'climax.native-release-qualification/1'
SIDECAR_FIELDS = {'schema','current','candidate','fallback','artifacts','checks',
                  'interrupted_transition','post_expansion','evidence_sha256'}


def _sha(value, error='qualification_digest'):
    need(isinstance(value,str) and re.fullmatch('[0-9a-f]{64}',value),error)
    return value


def _qualified_shape(record):
    need(isinstance(record,dict) and set(record)==SIDECAR_FIELDS and record['schema']==SIDECAR_SCHEMA,
         'qualification_record')
    current=_sha(record['current']);candidate=_sha(record['candidate'])
    fallback=record['fallback']
    if fallback is not None:_sha(fallback)
    need(current==candidate if fallback is None else candidate!=fallback and current in [candidate,fallback],
         'qualification_selection')
    identities={current,candidate}|({fallback} if fallback is not None else set())
    need(isinstance(record['artifacts'],dict) and set(record['artifacts'])==identities,'qualification_artifacts')
    for row in record['artifacts'].values():
        need(isinstance(row,dict) and set(row)=={'platform','build_lock_sha256','profile_sha256'},'qualification_artifact')
        target(row['platform']);_sha(row['build_lock_sha256']);_sha(row['profile_sha256'])
    need(record['checks']=={name:'passed' for name in QUALIFICATION_CHECKS}
         and record['interrupted_transition']=='passed'
         and record['post_expansion']==('not_applicable' if fallback is None else 'passed'),
         'qualification_incomplete')
    _sha(record['evidence_sha256'])
    return identities


def require_qualification_artifact(record, manifest, expected):
    """Validate one actual artifact; pair validation must check every selected one."""
    identities=_qualified_shape(record)
    need(expected in identities and digest(canonical(manifest))==expected,'qualification_artifact_identity')
    build=require_target_build(manifest)
    selected=target(manifest['platform'])
    need(record['artifacts'][expected]=={'platform':manifest['platform'],
        'build_lock_sha256':build['build_lock_sha256'],
        'profile_sha256':selected['separated_profile']['sha256']},'qualification_artifact_contract')
    return record


def qualification_record(manifest,current,candidate,fallback,purpose,supplied_record=None,*,manifests=None):
    """Return exact accepted evidence or truthful in-progress metadata.

    An accepted receipt is never produced by this function. Its digest must be
    explicitly bound by the caller's root-reviewed plan/activation. Every pair
    member must be provided as an independently authenticated manifest.
    """
    need(purpose in ('production','qualification'),'installation_purpose')
    selection={'current':current,'candidate':candidate,'fallback':fallback,'purpose':purpose}
    _sha(current);_sha(candidate)
    if fallback is not None:_sha(fallback)
    need(current==candidate if fallback is None else candidate!=fallback and current in [candidate,fallback],
         'qualification_selection')
    need(digest(canonical(manifest))==current,'qualification_current_manifest')
    if isinstance(supplied_record,dict) and supplied_record.get('schema')=='climax.disposable-target-test/1':
        # Retaining exact in-progress evidence must not promote its qualification.
        return require_test_qualification(supplied_record,selection,manifest)
    if purpose == 'production' and (supplied_record is None or supplied_record == {}):
        # Historical journals carry an evidence slot. An empty object makes no
        # certification claim. Validate each selected release using the same
        # independently supplied identities used by the activation reader.
        if manifests is None:
            need(fallback is None, 'qualification_pair_manifests_required')
            manifests = {current: manifest}
        members = {candidate} if fallback is None else {candidate, fallback}
        need(set(manifests) == members and manifests[current] == manifest, 'qualification_manifests')
        for identity, member in manifests.items():
            require_artifact(member, identity, purpose=purpose, host=False)
        return {}
    if supplied_record is None:
        need(purpose=='qualification','qualification_evidence_required')
        record={'schema':'climax.disposable-target-test/1','current':current,'candidate':candidate,
                'fallback':fallback,'platform':manifest['platform'],
                'purpose':'qualification_in_progress','result':'not_qualified'}
        return require_test_qualification(record,selection,manifest)
    identities=_qualified_shape(supplied_record)
    need(all(supplied_record[name]==selection[name] for name in ['current','candidate','fallback']),
         'qualification_selection')
    if manifests is None:
        need(fallback is None,'qualification_pair_manifests_required')
        manifests={current:manifest}
    need(isinstance(manifests,dict) and set(manifests)==identities and manifests[current]==manifest,
         'qualification_manifests')
    for identity,value in manifests.items():require_qualification_artifact(supplied_record,value,identity)
    return supplied_record


def read_qualification(package,expected,*,expected_sha256=None):
    """Discover exact adjacent evidence; the filename itself grants no authority.

    Staging allows the actual caller's protected files. Installed consumers also
    establish root release-store custody and compare the protected pinned digest.
    Retry uses its already recorded envelope, not a newly selected adjacent file.
    """
    _sha(expected)
    if expected_sha256 is not None:_sha(expected_sha256)
    package=Path(package).absolute();path=package.parent/(expected+'.qualification.json')
    if not path.exists() and not path.is_symlink():
        need(expected_sha256 is None,'qualification_evidence_missing')
        return None
    for item in [path,*path.parents]:
        m=item.lstat()
        sticky=item!=path and m.st_uid==0 and stat.S_ISDIR(m.st_mode) and m.st_mode&stat.S_ISVTX
        need(not item.is_symlink() and m.st_uid in [0,os.geteuid()]
             and (m.st_mode&0o022==0 or sticky),'qualification_custody')
    before=path.lstat()
    need(stat.S_ISREG(before.st_mode) and before.st_nlink==1 and before.st_size<=1024*1024,'qualification_file')
    fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_CLOEXEC|os.O_NONBLOCK)
    def identity(m):return (m.st_dev,m.st_ino,m.st_uid,m.st_gid,m.st_mode,m.st_nlink,m.st_size,m.st_mtime_ns,m.st_ctime_ns)
    try:
        need(identity(os.fstat(fd))==identity(before),'qualification_changed')
        with os.fdopen(fd,'rb',closefd=False) as f:raw=f.read(1024*1024+1)
        need(len(raw)==before.st_size and identity(os.fstat(fd))==identity(before)
             and identity(path.lstat())==identity(before),'qualification_changed')
    finally:os.close(fd)
    record=json.loads(raw)
    need(canonical(record)==raw,'qualification_canonical')
    _qualified_shape(record)
    need(record['current']==expected,'qualification_selection')
    sha=digest(raw);need(expected_sha256 is None or sha==expected_sha256,'qualification_changed')
    return {'sha256':sha,'record':record}
