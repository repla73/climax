"""HOST-ONLY DRAFT. Test observation composition, never package qualification.

No CLI and no build command execution. authenticate_inputs must complete before
assemble_into is called under the coordinator's existing stable source locks.
The caller must supply original, digest-pinned build records from the real
managed producer and observer build, not fabricate a normalized receipt.
"""
from dataclasses import dataclass
import ast
import hashlib
import json
import os
from pathlib import Path
import shutil
import stat
import subprocess
import types

FEATURE = 'migration-fault-observation'
READER = 'bin/climax-broker-service'
BASE_MEMBER = 'provenance/observation/base-manifest.json'
BUILD_MEMBER = 'provenance/observation/observer-build.json'
ABI_MEMBER = 'runtime-host-contract.json'
CAPABILITY_MEMBER = 'provenance/compiled-capabilities.json'
IDENTITY_MEMBERS = (ABI_MEMBER, CAPABILITY_MEMBER)
CAPABILITY_FRAMES = tuple(f'provenance/{domain}-reader-capabilities.frame'
                          for domain in ('authority','broker','supervisor'))
MAX_RECORD = 1048576
MAX_BUILD_INPUTS = 4 * 1048576

def read_build_inputs_reference(reference, observer_reference):
    """Read only the observer's digest-bound, sibling build proof.

    The generic controller record cap stays 1 MiB. Real toolchain inventories
    exceed it; this dedicated proof reader has a fixed 4 MiB streaming bound.
    No source/feature/schema/closure validation is replaced by this reader.
    """
    need(type(reference) is dict and set(reference)=={'path','sha256'},
         'observation_build_reference')
    digest=reference['sha256'];name=reference['path']
    need(type(digest) is str and len(digest)==64 and
         all(c in '0123456789abcdef' for c in digest) and type(name) is str,
         'observation_build_reference')
    path=Path(name);parent=Path(observer_reference['path']).parent
    need(path.is_absolute() and str(path)==name and path.resolve(strict=True)==path
         and path.parent==parent and path.name=='observer-build-inputs.json',
         'observation_build_path')
    fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_CLOEXEC|os.O_NONBLOCK)
    def identity(info):
        return (info.st_dev,info.st_ino,info.st_mode,info.st_uid,info.st_gid,
                info.st_nlink,info.st_size,info.st_mtime_ns,info.st_ctime_ns)
    try:
        before=os.fstat(fd)
        need(stat.S_ISREG(before.st_mode) and before.st_nlink==1 and
             before.st_uid in (0,os.geteuid()) and not before.st_mode&0o022 and
             0<=before.st_size<=MAX_BUILD_INPUTS,'observation_build_custody')
        parts=[];total=0;observed=hashlib.sha256()
        while True:
            raw=os.read(fd,min(65536,MAX_BUILD_INPUTS+1-total))
            if not raw:break
            total+=len(raw)
            need(total<=MAX_BUILD_INPUTS,'observation_build_bound')
            parts.append(raw);observed.update(raw)
        need(identity(before)==identity(os.fstat(fd))==identity(path.lstat())
             and total==before.st_size,'observation_build_changed')
        need(observed.hexdigest()==digest,'observation_build_digest')
        return b''.join(parts)
    finally:os.close(fd)


def need(ok, code):
    if not ok: raise ValueError(code)
def sha(raw): return hashlib.sha256(raw).hexdigest()
def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(',', ':'),
                      ensure_ascii=False, allow_nan=False).encode()
def decode(raw):
    def unique(pairs):
        value={}
        for k,v in pairs:
            need(k not in value,'observation_duplicate_key');value[k]=v
        return value
    return json.loads(raw,object_pairs_hook=unique,
        parse_constant=lambda _: (_ for _ in ()).throw(ValueError('observation_number')))
def row_map(manifest):
    rows={}
    for row in manifest['files']:
        need(set(row)=={'path','mode','bytes','sha256'},'observation_member_fields')
        name=row['path'];p=Path(name)
        need(type(name) is str and name==str(p) and not p.is_absolute()
             and '..' not in p.parts and name not in rows,'observation_member_path')
        need(type(row['mode']) is int and row['mode'] in (0o444,0o555)
             and type(row['bytes']) is int and 0<=row['bytes']<2**63,
             'observation_member_metadata')
        digest=row['sha256']
        need(type(digest) is str and len(digest)==64 and
             all(c in '0123456789abcdef' for c in digest),'observation_member_digest')
        rows[name]=row
    return rows

class _SameOwnerSubprocess:
    """Reuse controller_git_source without unnecessary setgroups as nonroot.
    No privilege escalation, credential substitution, or safe.directory bypass.
    """
    PIPE=subprocess.PIPE
    DEVNULL=subprocess.DEVNULL
    def _kwargs(self,kwargs):
        value=dict(kwargs)
        if os.geteuid()!=0:
            need(value.pop('user')==os.geteuid() and value.pop('group')==os.getegid()
                 and value.pop('extra_groups')==[], 'observation_git_owner')
        return value
    def run(self,*args,**kwargs):return subprocess.run(*args,**self._kwargs(kwargs))
    def Popen(self,*args,**kwargs):return subprocess.Popen(*args,**self._kwargs(kwargs))

def existing_contracts(source_file,expected_sha):
    """Load only the existing fixed validator functions/retained-row table.
    The source file itself must be pinned to the final committed input set.
    No fixture main, root action, package constructor, or test executes here.
    """
    raw=Path(source_file).read_bytes();need(sha(raw)==expected_sha,'observation_validator_source')
    names={'source_json','source_rows','controller_checkout_membership',
           'controller_source_contract','controller_git_source'}
    selected=[]
    for node in ast.parse(raw).body:
        if isinstance(node,(ast.FunctionDef,ast.AsyncFunctionDef)) and node.name in names:
            selected.append(node)
        elif isinstance(node,ast.Assign):
            def table(t):
                return isinstance(t,ast.Name) and t.id=='CONTROLLER_RETAINED_NON_INPUTS' or (
                    isinstance(t,ast.Subscript) and isinstance(t.value,ast.Name)
                    and t.value.id=='CONTROLLER_RETAINED_NON_INPUTS')
            if any(table(t) for t in node.targets):selected.append(node)
    need({n.name for n in selected if isinstance(n,ast.FunctionDef)}==names,
         'observation_validator_membership')
    scope={'Path':Path,'hashlib':hashlib,'json':json,'stat':stat,
           'subprocess':_SameOwnerSubprocess()}
    exec(compile(ast.Module(body=selected,type_ignores=[]),str(source_file),'exec'),scope)
    return types.SimpleNamespace(**{n:scope[n] for n in names})

def require_committed_same_source(observer_source,subject):
    need(type(subject) is dict and set(subject)=={'head','tree','source_manifest_sha256','checkout_manifest_sha256'},
         'observation_source_fields')
    for key,n in (('head',40),('tree',40),('source_manifest_sha256',64),('checkout_manifest_sha256',64)):
        value=subject[key]
        need(type(value) is str and len(value)==n and all(c in '0123456789abcdef' for c in value)
             and value!='0'*n,'observation_compile_only_source')
    need(observer_source==subject,'observation_mixed_source')

@dataclass(frozen=True)
class VerifiedInputs:
    source:dict
    package:Path
    base_manifest:dict
    base_manifest_raw:bytes
    completion_raw:bytes
    observer_raw:bytes
    observer:dict
    reader:Path
    base_item:dict
    observer_reference:dict


def authenticate_inputs(*, value, base_item, observer_reference,
                        observer_reader, environment_module, contracts):
    """Real existing source and full-package validators remain authoritative.
    environment_module is the exact committed qualification_controller_environment,
    not a caller supplied JSON success flag. contracts are existing_contracts above.
    """
    package,inventory,complete_raw=environment_module.package_inventory(base_item)
    base_raw=(package/'manifest.json').read_bytes();base=decode(base_raw)
    rows=row_map(base)
    source_raw=(package/'provenance/source.json').read_bytes()
    checkout_raw=(package/'provenance/development-checkout.json').read_bytes()
    build_raw=(package/'provenance/build-inputs.json').read_bytes()
    source_value=dict(value,package={'path':str(package),'sha256':sha(base_raw)})
    need(base_item['sha256']==sha(base_raw),'observation_base_manifest')
    commit,tracked=contracts.controller_git_source(source_value)
    attempt=contracts.controller_source_contract(source_value,
        {'source':source_raw,'checkout':checkout_raw,'build':build_raw,'complete':complete_raw},commit,tracked)
    need(Path(base_item['build_complete']['path']).parent.name==attempt,
         'observation_original_attempt')
    # Same pinned read helper used by package_inventory, retaining actual original
    # observer build receipt. This file must come from the reviewed real recipe.
    _,observer_raw=environment_module.dispatch._controller_read(observer_reference)
    observer=decode(observer_raw)
    need(set(observer)=={'schema','source','features','command','environment','binary',
         'cargo_ran','artifact_reuse','compile_log','build_inputs'},'observation_build_fields')
    need(observer['schema']=='climax.controller-observer-build/1' and
         observer['cargo_ran'] is True and observer['artifact_reuse'] is False,
         'observation_real_build_required')
    subject={'head':value['source'],'tree':value['tree'],
       'source_manifest_sha256':sha(source_raw),'checkout_manifest_sha256':sha(checkout_raw)}
    require_committed_same_source(observer['source'],subject)
    need(observer['features']==[FEATURE] and observer['environment']=={
         'CLIMAX_OBSERVATION_SOURCE_HEAD':subject['head'],
         'CLIMAX_OBSERVATION_SOURCE_TREE':subject['tree']},'observation_build_features')
    need(observer['command']==['cargo','build','--release','--frozen','--offline',
         '-p','climax-broker','--bin','climax-broker-service','--features',FEATURE],
         'observation_build_command')
    # Actual compilation/toolchain and log records are independently digest-pinned,
    # not strings reconstituted from a package manifest.
    environment_module.dispatch._controller_read(observer['compile_log'])
    observer_inputs_raw=read_build_inputs_reference(observer['build_inputs'],observer_reference)
    observer_inputs=decode(observer_inputs_raw);base_inputs=decode(build_raw)
    workspace=observer_inputs.get('development_workspace',{})
    need(observer_inputs.get('schema')=='climax.native-target-build-proof/1' and
         observer_inputs.get('source_manifest_sha256')==subject['source_manifest_sha256'] and
         workspace.get('checkout_manifest_sha256')==subject['checkout_manifest_sha256'] and
         workspace.get('cargo_ran_in_this_assembly') is True and
         workspace.get('artifact_reuse') is False and workspace.get('attempt')!=attempt,
         'observation_build_input_subject')
    need(observer_inputs.get('cargo_command')==['<rust>/bin/cargo',*observer['command'][1:]] and
         observer_inputs.get('cargo')==base_inputs['cargo'] and
         observer_inputs.get('build_lock')==base_inputs['build_lock'],
         'observation_build_input_closure')
    reader=Path(observer_reader)
    info=reader.lstat()
    need(reader.is_absolute() and reader.resolve(strict=True)==reader and stat.S_ISREG(info.st_mode)
         and info.st_nlink==1 and not info.st_mode&0o022 and info.st_size<=268435456,
         'observation_reader_custody')
    data=reader.read_bytes()
    need(observer['binary']=={'path':READER,'sha256':sha(data),'bytes':len(data),'mode':0o555},
         'observation_reader_bytes')
    need(BASE_MEMBER not in rows and BUILD_MEMBER not in rows,'observation_recomposition_forbidden')
    return VerifiedInputs(subject,package,base,base_raw,complete_raw,observer_raw,observer,
                          reader,dict(base_item),dict(observer_reference))


def _metadata_row(name, raw):
    return {'path':name,'mode':0o444,'bytes':len(raw),'sha256':sha(raw)}


def _composition_rows(verified):
    rows={name:dict(row) for name,row in row_map(verified.base_manifest).items()}
    rows[READER]=dict(verified.observer['binary'])
    rows[BASE_MEMBER]=_metadata_row(BASE_MEMBER,verified.base_manifest_raw)
    rows[BUILD_MEMBER]=_metadata_row(BUILD_MEMBER,verified.observer_raw)
    return rows


def _identity_members(base):
    if 'runtime_host_contract' in base:
        need(all(name in row_map(base) for name in IDENTITY_MEMBERS + CAPABILITY_FRAMES),
             'observation_missing_identity_records')
        return IDENTITY_MEMBERS
    need('target_build' not in base and not set(IDENTITY_MEMBERS).intersection(row_map(base)),
         'observation_missing_runtime_contract')
    return ()


def proposed_manifest(verified, regenerated=None):
    regenerated={} if regenerated is None else regenerated
    rows=_composition_rows(verified)
    rows.update({name:_metadata_row(name,raw) for name,raw in regenerated.items()})
    result=dict(verified.base_manifest,files=[rows[n] for n in sorted(rows)])
    if ABI_MEMBER in regenerated:
        result['runtime_host_contract']=dict(result['runtime_host_contract'],sha256=rows[ABI_MEMBER]['sha256'])
    verify_delta(verified.base_manifest,result,verified.observer,
                 verified.base_manifest_raw,verified.observer_raw,regenerated)
    return result


def _verify_regenerated_identity(old, new, regenerated):
    previous=old[READER]['sha256']
    reader=new[READER]['sha256']
    for name,raw in regenerated.items():
        value=decode(raw)
        need(_metadata_row(name,raw)==new[name] and canonical(value)==raw,
             'observation_identity_record')
        if name==ABI_MEMBER:
            elfs=[row for row in value['elfs'] if row['path']==READER]
            probes=[row for row in value['probes'] if row['name']=='native_broker']
            need(len(elfs)==len(probes)==1 and elfs[0]['sha256']==probes[0]['image_sha256']==reader,
                 'observation_runtime_broker_identity')
            elfs[0]['sha256']=previous
            probes[0]['image_sha256']=previous
        else:
            need(value['images']['broker']==reader,'observation_capability_broker_identity')
            value['images']['broker']=previous
        # Restoring only the old broker identity must recover the exact
        # authenticated base record, including all other ABI and probe fields.
        need(_metadata_row(name,canonical(value))==old[name],'observation_identity_record_delta')


def verify_delta(base,composed,observer,base_raw,observer_raw,regenerated=None):
    """Admit only the observer, its provenance, and exact broker-identity changes."""
    regenerated={} if regenerated is None else regenerated
    names=_identity_members(base)
    need(set(regenerated)==set(names),'observation_regenerated_members')
    old=row_map(base);new=row_map(composed)
    need(set(new)==set(old)|{BASE_MEMBER,BUILD_MEMBER} and
         BASE_MEMBER not in old and BUILD_MEMBER not in old,'observation_composition_membership')
    header={k:v for k,v in base.items() if k!='files'}
    if names:
        pointer=base['runtime_host_contract']
        need(pointer['path']==ABI_MEMBER and pointer['sha256']==old[ABI_MEMBER]['sha256'],
             'observation_runtime_contract_pointer')
        header['runtime_host_contract']=dict(pointer,sha256=new[ABI_MEMBER]['sha256'])
        _verify_regenerated_identity(old,new,regenerated)
    need(header=={k:v for k,v in composed.items() if k!='files'},'observation_manifest_header_changed')
    for name,row in old.items():
        if name!=READER and name not in names:
            need(new[name]==row,'observation_unrelated_member_changed')
    need(new[READER]==observer['binary'],'observation_observer_member')
    for name,raw in ((BASE_MEMBER,base_raw),(BUILD_MEMBER,observer_raw)):
        need(new[name]==_metadata_row(name,raw),'observation_composition_provenance')


def _regenerate_identity_records(destination, base):
    # Use the same producers as an ordinary package build. The read-only
    # native capability verb is run against the actual staged observer.
    import release_assembly
    import runtime_host

    release_assembly.bind_compiled_capabilities(destination)
    contract=runtime_host.build_contract(destination,base['platform'])
    _,dependencies=runtime_host._resolve(destination,contract,sorted(runtime_host.FEATURES))
    need([{'path':row['path'],'sha256':row['sha256']} for row in dependencies]==base['host_dependencies'],
         'observation_runtime_dependencies_changed')
    with (destination/ABI_MEMBER).open('xb') as stream:
        stream.write(canonical(contract))
    records={}
    rows=row_map(base)
    for name in IDENTITY_MEMBERS + CAPABILITY_FRAMES:
        with (destination/name).open('rb') as stream:
            raw=stream.read(MAX_RECORD+1)
            need(len(raw)<=MAX_RECORD,'observation_identity_record_bound')
            os.fchmod(stream.fileno(),0o444)
            os.fsync(stream.fileno())
        if name in IDENTITY_MEMBERS:
            records[name]=raw
        else:
            need(_metadata_row(name,raw)==rows[name],'observation_capability_frame_changed')
    return records


def _copy_exact(source,destination,row):
    fd=os.open(source,os.O_RDONLY|os.O_NOFOLLOW|os.O_CLOEXEC)
    try:
        before=os.fstat(fd)
        need(stat.S_ISREG(before.st_mode) and before.st_nlink==1 and before.st_size==row['bytes'],
             'observation_copy_source')
        out=os.open(destination,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW|os.O_CLOEXEC,0o600)
        try:
            h=hashlib.sha256();count=0
            while True:
                raw=os.read(fd,1048576)
                if not raw:break
                count+=len(raw);need(count<=row['bytes'],'observation_copy_overflow');h.update(raw)
                offset=0
                while offset<len(raw):offset+=os.write(out,raw[offset:])
            need(count==row['bytes'] and h.hexdigest()==row['sha256'],'observation_copy_digest')
            os.fchmod(out,row['mode']);os.fsync(out)
        finally:os.close(out)
        after=os.fstat(fd)
        need((before.st_dev,before.st_ino,before.st_size,before.st_mtime_ns,before.st_ctime_ns)==
             (after.st_dev,after.st_ino,after.st_size,after.st_mtime_ns,after.st_ctime_ns),
             'observation_copy_source_changed')
    finally:os.close(fd)

def verify_inventory(path,manifest,manifest_raw):
    rows=row_map(manifest)
    rows['manifest.json']={'path':'manifest.json','mode':0o444,'bytes':len(manifest_raw),'sha256':sha(manifest_raw)}
    actual=set()
    for item in path.rglob('*'):
        info=item.lstat();need(not stat.S_ISLNK(info.st_mode),'observation_inventory_symlink')
        if stat.S_ISDIR(info.st_mode):continue
        name=str(item.relative_to(path));need(name in rows,'observation_inventory_extra')
        row=rows[name]
        need(stat.S_ISREG(info.st_mode) and info.st_nlink==1 and info.st_size==row['bytes']
             and stat.S_IMODE(info.st_mode)==row['mode'],'observation_inventory_metadata')
        digest=hashlib.sha256()
        with item.open('rb') as stream:
            while raw:=stream.read(1048576):digest.update(raw)
        need(digest.hexdigest()==row['sha256'],'observation_inventory_digest');actual.add(name)
    need(actual==set(rows),'observation_inventory_membership')

def immutable_input_trees(verified):
    # Receipt/log/proof directories are immutable input trees too, not merely
    # their currently named leaves. Resolve first to reject ancestor aliases.
    paths=[verified.package, verified.reader.parent,
           Path(verified.base_item['build_complete']['path']).parent,
           Path(verified.observer_reference['path']).parent,
           Path(verified.observer['compile_log']['path']).parent,
           Path(verified.observer['build_inputs']['path']).parent]
    return tuple(path.resolve(strict=True) for path in paths)


def validate_output_paths(verified,destination,receipt_path):
    destination=Path(destination);receipt_path=Path(receipt_path)
    need(destination.is_absolute() and receipt_path.is_absolute(), 'observation_output_absolute')
    roots=immutable_input_trees(verified)
    dest=destination.resolve(strict=False);receipt=receipt_path.resolve(strict=False)
    # Check resolved descendants before checking parents or doing ANY writes.
    need(not receipt.is_relative_to(dest), 'observation_receipt_inside_destination')
    for root in roots:
        need(not receipt.is_relative_to(root), 'observation_receipt_inside_input')
        need(not dest.is_relative_to(root) and not root.is_relative_to(dest),
             'observation_destination_alias')
    need(not destination.exists() and not destination.is_symlink() and
         not receipt_path.exists() and not receipt_path.is_symlink(),
         'observation_destination_exists')
    need(destination.parent.resolve(strict=True)==destination.parent and
         receipt_path.parent.resolve(strict=True)==receipt_path.parent,
         'observation_destination_parent')
    return destination,receipt_path


def sync_directory(path):
    fd=os.open(path,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
    try:os.fsync(fd)
    finally:os.close(fd)


def assemble_into(verified,destination,receipt_path,*,free_floor=8_000_000_000):
    """Assemble the verified fixture and regenerate its broker identity records.
    No overwrite/hardlinks/delete or mutation of base/complete/observer inputs.
    Partial failures remain owned and preserved, never masquerade as completion.
    """
    need(isinstance(verified,VerifiedInputs),'observation_unverified_inputs')
    destination,receipt_path=validate_output_paths(verified,destination,receipt_path)
    rows=_composition_rows(verified)
    identities=_identity_members(verified.base_manifest)
    generated=set(identities + CAPABILITY_FRAMES) if identities else set()
    total=sum(r['bytes'] for r in rows.values())+len(generated)*MAX_RECORD
    need(shutil.disk_usage(destination.parent).free>=free_floor+total,'observation_assembly_space')
    destination.mkdir(mode=0o700)
    for name,row in rows.items():
        if name in generated:
            continue
        target=destination/name;target.parent.mkdir(parents=True,exist_ok=True,mode=0o755)
        if name in (BASE_MEMBER,BUILD_MEMBER):
            raw=verified.base_manifest_raw if name==BASE_MEMBER else verified.observer_raw
            with target.open('xb') as file:file.write(raw);file.flush();os.fchmod(file.fileno(),0o444);os.fsync(file.fileno())
        else:_copy_exact(verified.reader if name==READER else verified.package/name,target,row)
    regenerated=_regenerate_identity_records(destination,verified.base_manifest) if identities else {}
    manifest=proposed_manifest(verified,regenerated)
    raw=canonical(manifest)
    with (destination/'manifest.json').open('xb') as file:
        file.write(raw);file.flush();os.fchmod(file.fileno(),0o444);os.fsync(file.fileno())
    for directory in sorted((p for p in destination.rglob('*') if p.is_dir()),key=lambda p:len(p.parts),reverse=True):
        fd=os.open(directory,os.O_RDONLY|os.O_DIRECTORY);os.fsync(fd);os.close(fd)
    fd=os.open(destination,os.O_RDONLY|os.O_DIRECTORY);os.fsync(fd);os.close(fd)
    verify_inventory(destination,manifest,raw)
    verify_inventory(verified.package,verified.base_manifest,verified.base_manifest_raw)
    need(Path(verified.base_item['build_complete']['path']).read_bytes()==verified.completion_raw,
         'observation_original_completion_changed')
    receipt={'schema':'climax.controller-observation-composition/1','source':verified.source,
       'features':[FEATURE],'base_package':verified.base_item,
       'base_manifest_sha256':sha(verified.base_manifest_raw),
       'original_complete_sha256':sha(verified.completion_raw),
       'observer_build':verified.observer_reference,'reader':verified.observer['binary'],
       'fixture_package':{'path':str(destination),'sha256':sha(raw)},
       'source_matched_composition':True,'original_package_qualification':False}
    # Commit the new directory entry before publishing external completion.
    sync_directory(destination.parent)
    with receipt_path.open('xb') as file:
        file.write(canonical(receipt));file.flush();os.fchmod(file.fileno(),0o444);os.fsync(file.fileno())
    fd=os.open(receipt_path.parent,os.O_RDONLY|os.O_DIRECTORY);os.fsync(fd);os.close(fd)
    return receipt


def verify_staged_composition(*, value, package, composition_raw,
                              expected_composition_sha256, original_complete_raw,
                              contracts, commit, tracked):
    """Runtime content verifier AFTER root-owned descriptor/receipt custody checks.
    Never opens original base/observer build paths, which may be outside fixture.
    The root descriptor pins composition SHA; copied base manifest and original
    completion authenticate the unchanged source/build rows via existing policy.
    No return from this function alone grants descriptor or root custody authority.
    """
    need(sha(composition_raw)==expected_composition_sha256,
         'observation_staged_composition_digest')
    composition=decode(composition_raw)
    need(set(composition)=={'schema','source','features','base_package',
        'base_manifest_sha256','original_complete_sha256','observer_build','reader',
        'fixture_package','source_matched_composition','original_package_qualification'},
        'observation_staged_composition_fields')
    need(composition['schema']=='climax.controller-observation-composition/1' and
         composition['features']==[FEATURE] and
         composition['source_matched_composition'] is True and
         composition['original_package_qualification'] is False,
         'observation_staged_composition_scope')
    package=Path(package)
    raw=(package/'manifest.json').read_bytes();final=decode(raw)
    need(sha(raw)==value['package']['sha256']==composition['fixture_package']['sha256'],
         'observation_staged_manifest_digest')
    # Paths in the original receipt are provenance, not namespace-local locators.
    verify_inventory(package,final,raw)
    base_raw=(package/BASE_MEMBER).read_bytes();base=decode(base_raw)
    observer_raw=(package/BUILD_MEMBER).read_bytes();observer=decode(observer_raw)
    need(sha(base_raw)==composition['base_manifest_sha256']==composition['base_package']['sha256'],
         'observation_staged_base_digest')
    need(sha(original_complete_raw)==composition['original_complete_sha256']==
         composition['base_package']['build_complete']['sha256'],
         'observation_staged_completion_digest')
    need(sha(observer_raw)==composition['observer_build']['sha256'] and
         observer['schema']=='climax.controller-observer-build/1' and
         observer['features']==[FEATURE] and observer['cargo_ran'] is True and
         observer['artifact_reuse'] is False and observer['binary']==composition['reader'],
         'observation_staged_observer_digest')
    source_raw=(package/'provenance/source.json').read_bytes()
    checkout_raw=(package/'provenance/development-checkout.json').read_bytes()
    build_raw=(package/'provenance/build-inputs.json').read_bytes()
    subject={'head':value['source'],'tree':value['tree'],
        'source_manifest_sha256':sha(source_raw),'checkout_manifest_sha256':sha(checkout_raw)}
    require_committed_same_source(observer['source'],subject)
    need(composition['source']==subject and observer['environment']=={
        'CLIMAX_OBSERVATION_SOURCE_HEAD':subject['head'],
        'CLIMAX_OBSERVATION_SOURCE_TREE':subject['tree']},'observation_staged_source')
    need(observer['command']==['cargo','build','--release','--frozen','--offline',
        '-p','climax-broker','--bin','climax-broker-service','--features',FEATURE],
        'observation_staged_command')
    regenerated={}
    for name in _identity_members(base):
        with (package/name).open('rb') as stream:
            metadata=stream.read(MAX_RECORD+1)
        need(len(metadata)<=MAX_RECORD,'observation_identity_record_bound')
        regenerated[name]=metadata
    verify_delta(base,final,observer,base_raw,observer_raw,regenerated)
    base_value=dict(value,package={'path':str(package),'sha256':sha(base_raw)})
    attempt=contracts.controller_source_contract(base_value,
        {'source':source_raw,'checkout':checkout_raw,'build':build_raw,
         'complete':original_complete_raw},commit,tracked)
    need(Path(composition['base_package']['build_complete']['path']).parent.name==attempt,
         'observation_staged_original_attempt')
    return {'source':subject,'reader':composition['reader'],
            'composition_sha256':expected_composition_sha256,
            'fixture_manifest_sha256':sha(raw),'original_package_qualification':False}
