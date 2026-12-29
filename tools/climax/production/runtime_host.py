"""Portable Linux ABI requirements and stopped-cohort host measurements.

The supported root-owned OS is trusted. A receipt is dispatch-time evidence,
not a promise that future dlopen uses immutable OS bytes. This module never
publishes admission, starts a service, repairs paths, or modifies native state.
"""
from contextlib import contextmanager, ExitStack
import json
import os
from pathlib import Path
import re
import selectors
import stat
import struct
import subprocess
import time

import elf_contract
import platform_contract as platform
from platform_contract import canonical,digest,need

SCHEMA='climax.linux-runtime-abi/1'
RECEIPT='climax.linux-runtime-host/1'
ASSET='runtime-host-contract.json'
FEATURES={'core','openai','cloudflare','tailscale'}
PYTHON='runtime/python/bin/python3.13'
from runtime_contract import NODE, LEGACY_NODE
NATIVE={'authority':'bin/climax-authority','broker':'bin/climax-broker-service','supervisor':'bin/climax-supervisor-service'}
ADMIN='bin/climax-admin-launcher'
ROOTS={'core':sorted([PYTHON,NODE,'bin/climax','bin/climax-admin','bin/climax-workload-launcher',*NATIVE.values()]),
       'openai':['runtime/openai/tunnel-client-runtime'],'cloudflare':['runtime/cloudflared'],'tailscale':[]}
IDENTITY={'dev','ino','uid','gid','mode','bytes','mtime_ns','ctime_ns'}
DECIMAL_IDENTITY={'dev','ino','mtime_ns','ctime_ns'}
ENV={'PATH':'/usr/bin:/bin','LANG':'C','LC_ALL':'C','PYTHONDONTWRITEBYTECODE':'1','PYTHONNOUSERSITE':'1','LD_BIND_NOW':'1'}
CACHE='/etc/ld.so.cache'
PRELOAD='/etc/ld.so.preload'
LIMIT=1024*1024


def features(values):
    need(isinstance(values,list) and values==sorted(set(values)) and 'core' in values
         and set(values)<=FEATURES,'runtime_features')
    return values


def identity(m):
    # Nanosecond stamps and inode/device numbers can exceed the canonical JSON
    # safe-integer range. Exact decimal strings keep all languages lossless.
    return {'dev':str(m.st_dev),'ino':str(m.st_ino),'uid':m.st_uid,'gid':m.st_gid,'mode':m.st_mode,
            'bytes':m.st_size,'mtime_ns':str(m.st_mtime_ns),'ctime_ns':str(m.st_ctime_ns)}


def relative(value):
    need(isinstance(value,str) and value and '\x00' not in value and '\n' not in value
         and not Path(value).is_absolute() and str(Path(value))==value
         and all(part not in ['.','..'] for part in Path(value).parts),'runtime_asset_path')
    return value


def _file(path,*,root_owned):
    """Hash a held regular inode and recheck the canonical path after reading."""
    path=Path(path);need(path.is_absolute() and path.resolve(strict=True)==path,'runtime_dependency_path')
    for parent in path.parents:
        m=parent.lstat();sticky=not root_owned and m.st_uid==0 and m.st_mode&stat.S_ISVTX
        need(stat.S_ISDIR(m.st_mode) and not parent.is_symlink() and (m.st_uid==0 if root_owned else m.st_uid in [0,os.geteuid()])
             and (not m.st_mode&0o022 or sticky),'runtime_dependency_custody')
    # Trusted OS packages may provide multiple names for one root-owned inode.
    # Extra links grant no write access; held-inode/path stamps still detect
    # replacement or mutation. Private package/evidence inputs stay single-link.
    before=path.lstat();need(stat.S_ISREG(before.st_mode) and (before.st_nlink>0 if root_owned else before.st_nlink==1)
         and (before.st_uid==0 if root_owned else before.st_uid in [0,os.geteuid()])
         and not before.st_mode&0o022 and before.st_size<=elf_contract.MAX_IMAGE,'runtime_dependency_custody')
    fd=os.open(path,os.O_RDONLY|os.O_CLOEXEC|os.O_NOFOLLOW|os.O_NONBLOCK)
    try:
        need(identity(os.fstat(fd))==identity(before),'runtime_dependency_race')
        with os.fdopen(fd,'rb',closefd=False) as f:raw=f.read(elf_contract.MAX_IMAGE+1)
        need(len(raw)==before.st_size and identity(os.fstat(fd))==identity(before)
             and identity(path.lstat())==identity(before),'runtime_dependency_race')
    finally:os.close(fd)
    return raw,identity(before)


def _alias(value,abi):
    path=Path(value)
    need(isinstance(value,str) and path.is_absolute() and '\x00' not in value and '\n' not in value
         and '..' not in path.parts,'runtime_dependency_path')
    # Distribution-owned /lib aliases are expected. Every traversed component
    # must be root-owned; no unprivileged search directory may steer the loader.
    for item in [path,*path.parents]:
        m=item.lstat()
        need(m.st_uid==0 and (stat.S_ISLNK(m.st_mode) or not m.st_mode&0o022),'runtime_dependency_custody')
    resolved=path.resolve(strict=True)
    need(value==CACHE or any(resolved.is_relative_to(root) for root in map(Path,abi['library_roots'])),
         'runtime_dependency_unsupported')
    return resolved


def _run(argv,*,timeout=30):
    command=[str(v) for v in argv]
    try:child=subprocess.Popen(command,env=ENV,cwd='/',stdin=subprocess.DEVNULL,
                               stdout=subprocess.PIPE,stderr=subprocess.PIPE)
    except OSError as error:
        raise _context_error(error,image=command[0],command=command,phase='probe_start') from error
    outputs={'stdout':bytearray(),'stderr':bytearray()};deadline=time.monotonic()+timeout
    try:
        with selectors.DefaultSelector() as events:
            for stream,name in [(child.stdout,'stdout'),(child.stderr,'stderr')]:events.register(stream,selectors.EVENT_READ,name)
            while events.get_map():
                ready=events.select(max(0,deadline-time.monotonic()))
                need(ready,'runtime_probe_timeout')
                for key,_ in ready:
                    data=os.read(key.fileobj.fileno(),65536)
                    if not data:events.unregister(key.fileobj);continue
                    outputs[key.data].extend(data)
                    need(sum(map(len,outputs.values()))<=LIMIT,'runtime_probe_limit')
            code=child.wait(timeout=max(.01,deadline-time.monotonic()))
        need(code==0,'runtime_probe_failed')
        return bytes(outputs['stdout']),bytes(outputs['stderr'])
    except (ValueError,OSError,subprocess.TimeoutExpired) as error:
        raise _context_error(error,image=command[0],command=command,phase='probe',returncode=child.poll(),
            **{name:bytes(value[:8192]).decode('utf-8',errors='backslashreplace') for name,value in outputs.items()},
            **{name+'_bytes':len(value) for name,value in outputs.items()}) from error
    finally:
        if child.poll() is None:child.kill()
        child.wait();child.stdout.close();child.stderr.close()


def _core_script(*, exact_patch=False):
    from runtime_contract import CURRENT_RELEASE_MODULES,CURRENT_IMPORTS,IMPORTS
    imports=sorted(set(IMPORTS+CURRENT_IMPORTS+['ssl','sqlite3','ctypes','asyncio','bz2','lzma','zlib','hashlib']))
    # No executable input from a plan. Supported imports and their loaded ELF
    # extension identities are compiled into this installed module.
    return ('import importlib,json,platform,sys;from pathlib import Path;'
        'root=Path(sys.argv[1]).resolve();sys.path.insert(0,str(root));'
        + ('assert platform.python_version()=="3.13.16";' if exact_patch else 'assert sys.version_info[:2]==(3,13);')
        + ''.join(f'm=importlib.import_module({name!r});assert Path(m.__file__).resolve()==root/{(name+".py")!r};' for name in CURRENT_RELEASE_MODULES)
        + ''.join(f'importlib.import_module({name!r});' for name in imports)
        + 'mods=sorted({str(Path(m.__file__).resolve().relative_to(root)) for m in list(sys.modules.values()) if getattr(m,"__file__",None) and str(m.__file__).endswith(".so")});'
        'mappings=[line.split(None,5) for line in Path("/proc/self/maps").read_text().splitlines()];maps=[{"path":p,"device":d,"inode":i} for p,d,i in sorted({(v[5].strip(),v[3],v[4]) for v in mappings if len(v)==6 and v[5].startswith("/")})];'
        'print(json.dumps({"modules":mods,"maps":maps},sort_keys=True,separators=(",",":")))')


def _probe_specs(selected, broker_store_format='climax.broker-store/1', *, contract=None):
    from release_compatibility import capability_arguments
    core=[PYTHON,'-I','-B','-c',_core_script(),'@package']
    if contract is not None:
        # Retained packages can pin the original exact Python patch probe. Both
        # commands are compiled here. The contract supplies only the identity.
        legacy=[PYTHON,'-I','-B','-c',_core_script(exact_patch=True),'@package']
        if any(row.get('name')=='core_imports' and row.get('command_sha256')==digest(canonical(legacy))
               for row in contract.get('probes',[]) if isinstance(row,dict)):
            core=legacy
    node = LEGACY_NODE if contract and any(row['path'] == LEGACY_NODE for row in contract.get('elfs', ())) else NODE
    specs=[('core_imports',core),
           ('python_packages',[PYTHON,'-I','-B','-m','pip','check']),
           ('node_version',[node,'--version']),('facade_version',['bin/climax','--version'])]
    for domain,name in sorted(NATIVE.items()):
        specs.append(('native_'+domain,[name,*capability_arguments(domain,broker_store_format)]))
    for name in ['arch_gpt.configuration_cli','arch_gpt.native_bootstrap']:
        specs.append(('help_'+name,[PYTHON,'-I','-B','-m',name,'--help']))
    if 'openai' in selected:specs.append(('openai_version',[ROOTS['openai'][0],'--version']))
    if 'cloudflare' in selected:specs.append(('cloudflare_version',[ROOTS['cloudflare'][0],'--version']))
    return specs


def _runtime_versions(package, inventory):
    """Bind version expectations to the release-manifested runtime inputs.

    Native assembly retains the original lock bytes, even when not canonical.
    An alternative version must have its own reviewed lock, artifact hashes,
    target-registry binding and native qualification.
    """
    from release_closure import regular
    name = 'provenance/runtime-inputs.json'
    row = inventory.get(name)
    need(isinstance(row, dict) and type(row.get('bytes')) is int
         and isinstance(row.get('sha256'), str)
         and row.get('mode') == 0o444, 'runtime_input_identity')
    path, info = regular(package, name, maximum=LIMIT)
    raw = path.read_bytes()
    need(len(raw) == row['bytes'] == info.st_size
         and stat.S_IMODE(info.st_mode) == row['mode']
         and digest(raw) == row['sha256'], 'runtime_input_identity')
    lock = json.loads(raw)
    need(isinstance(lock, dict)
         and lock.get('schema') == 'climax.portable-runtime-inputs/1'
         and isinstance(lock.get('target'), str)
         and lock['target'] in platform.REGISTRY['targets']
         and lock.get('qualification') == 'development_only'
         and digest(raw) == platform.target(lock['target'])['runtime_inputs']['sha256'],
         'runtime_input_identity')
    for name in ('node', 'openai', 'cloudflared'):
        entry = lock.get(name)
        need(isinstance(entry, dict) and isinstance(entry.get('version'), str)
             and re.fullmatch(r'[0-9]+\.[0-9]+\.[0-9]+', entry['version']) is not None,
             'runtime_input_identity')
    return {'node_version': ('v' + lock['node']['version']).encode(),
            'openai_version': lock['openai']['version'].encode(),
            'cloudflare_version': ('cloudflared version ' + lock['cloudflared']['version']).encode()}


def _probe_timeout(name):
    return 180 if name in ('core_imports','python_packages') else 30


def capture_wait_seconds(selected):
    # The lock owner waits for full inventory, ELF resolution and two dependency
    # observations as well as all sequential probes. Bound both parts.
    filesystem_seconds = 15 * 60
    return filesystem_seconds + sum(_probe_timeout(name) for name,_ in _probe_specs(features(selected)))


def _probes(package,selected,inventory,*,contract=None):
    from release_compatibility import require_native_capabilities,validate_policy
    policy=validate_policy(json.loads((package/'compatibility.json').read_bytes()),allow_legacy=False)
    specs=_probe_specs(selected,policy['domains']['broker']['store_format'],contract=contract)
    versions=_runtime_versions(package,inventory)
    results=[];core=None
    for name,command in specs:
        args=[str(package/command[0]),*[str(package) if value=='@package' else value for value in command[1:]]]
        stdout=stderr=b''
        try:
            # Cold imports load the full private Python application and its shared libraries.
            stdout,stderr=_run(args,timeout=_probe_timeout(name))
            if name=='core_imports':
                core=json.loads(stdout);need(set(core)=={'modules','maps'} and all(isinstance(v,list) for v in core.values()),'runtime_import_probe')
            elif name=='node_version':need(stdout.strip()==versions['node_version'],'runtime_node_version')
            elif name=='openai_version':need(versions['openai_version'] in stdout+stderr,'runtime_openai_version')
            elif name=='cloudflare_version':need(versions['cloudflare_version'] in stdout+stderr,'runtime_cloudflare_version')
            elif name.startswith('native_'):
                need(len(stdout)>=4 and struct.unpack('!I',stdout[:4])[0]==len(stdout)-4,'runtime_native_probe')
                value=json.loads(stdout[4:]);need(canonical(value)==stdout[4:],'runtime_native_probe')
                require_native_capabilities(policy,name.removeprefix('native_'),value)
            results.append({'name':name,'command':command,'image_sha256':inventory[command[0]]['sha256'],
                            'stdout_sha256':digest(stdout),'stderr_sha256':digest(stderr),'result':'passed'})
        except (ValueError,OSError) as failure:
            details={'phase':'probe_validation','probe':name,'image':command[0],'command':command}
            if stdout or stderr:details.update(stdout=stdout[:8192].decode('utf-8',errors='backslashreplace'),stderr=stderr[:8192].decode('utf-8',errors='backslashreplace'))
            raise _context_error(failure,**details) from failure
    return results,core


def _elfs(package,manifest=None):
    paths=sorted(row['path'] for row in manifest['files']) if manifest is not None else sorted(str(p.relative_to(package)) for p in package.rglob('*') if p.is_file())
    result=[]
    for name in paths:
        path=package/relative(name)
        try:
            with path.open('rb', buffering=0) as stream:
                if stream.read(4) != b'\x7fELF':
                    continue
                before = os.fstat(stream.fileno())
                need(stat.S_ISREG(before.st_mode) and before.st_size <= elf_contract.MAX_IMAGE, 'runtime_elf_file')
                stream.seek(0)
                raw = stream.read(before.st_size)
                need(len(raw) == before.st_size and identity(before) == identity(os.fstat(stream.fileno()))
                     == identity(path.lstat()), 'runtime_elf_file')
            result.append({'path': name, 'sha256': digest(raw), **elf_contract.describe(raw)})
            del raw
        except ValueError as error:
            raise _elf_error(str(error),name) from error
    need(result,'runtime_elf_inventory')
    return result


_SETUP_RUNTIME_CODES=frozenset({
    'root_code_custody','system_code_directory_mode',
    'runtime_abi_architecture','runtime_abi_contract','runtime_abi_contract_identity',
    'runtime_abi_contract_required','runtime_abi_extensions','runtime_abi_features',
    'runtime_abi_inventory','runtime_abi_probes','runtime_abi_provider_ambiguous',
    'runtime_abi_provider_name','runtime_abi_roots','runtime_abi_rpath','runtime_abi_symbol_version',
    'runtime_abi_unresolved','runtime_abi_version_provider','runtime_asset_path',
    'runtime_capture_artifact','runtime_capture_root_required','runtime_cloudflare_version',
    'runtime_dependency_custody','runtime_dependency_io','runtime_dependency_limit',
    'runtime_dependency_path','runtime_dependency_race','runtime_dependency_unsupported',
    'runtime_elf_file','runtime_elf_inventory','runtime_features','runtime_import_probe',
    'runtime_input_identity','runtime_node_archive_version',
    'runtime_loader_architecture','runtime_loader_preload_unsupported','runtime_loader_report',
    'runtime_native_probe','runtime_node_version','runtime_openai_version',
    'runtime_probe_failed','runtime_probe_limit','runtime_probe_map_inventory',
    'runtime_probe_map_record','runtime_probe_timeout','runtime_resolution_inventory',
    'runtime_unexpected_import','runtime_unexpected_loaded_image'})
_SETUP_RUNTIME_PROBES=frozenset({'core_imports','python_packages','node_version','facade_version',
    'native_authority','native_broker','native_supervisor','help_arch_gpt.configuration_cli',
    'help_arch_gpt.native_bootstrap','openai_version','cloudflare_version'})


class _SetupRuntimeDiagnostic:
    __slots__=('code','probe')

    def __init__(self,code,probe):
        self.code=code;self.probe=probe


def setup_runtime_diagnostic(error):
    """Bounded root-setup metadata, separate from the retained exception text.

    No service envelope, provider path, output or parsed exception suffix is
    trusted here. Existing runtime/child consumers keep exactly their old error.
    """
    value=getattr(error,'_climax_setup_runtime',None)
    if type(value) is not _SetupRuntimeDiagnostic:return None
    if value.code is not None and (not isinstance(value.code,str) or value.code not in _SETUP_RUNTIME_CODES):return None
    if value.probe is not None and (not isinstance(value.probe,str) or value.probe not in _SETUP_RUNTIME_PROBES):return None
    return {key:field for key,field in [('code',value.code),('probe',value.probe)] if field is not None}


def _context_error(error,**details):
    # Keep the existing error-code prefix and merge nested context. JSON
    # escaping makes exact image/provider/report values safe on one line.
    code=str(error);context={}
    if not isinstance(error,(str,ValueError)):
        code='runtime_dependency_io';context={'error_type':type(error).__name__,'error':str(error)}
    else:
        prefix,separator,raw=code.partition(':')
        if separator:
            try:prior=json.loads(raw)
            except ValueError:prior=None
            if isinstance(prior,dict):code=prefix;context=prior
    result=ValueError(code+':'+json.dumps({**context,**details},sort_keys=True,separators=(',',':')))
    prior=setup_runtime_diagnostic(error) or {}
    public_code=prior.get('code')
    if public_code is None:
        if not isinstance(error,(str,ValueError)):public_code='runtime_dependency_io'
        elif str(error) in _SETUP_RUNTIME_CODES:public_code=str(error)
    probe=details.get('probe')
    if not isinstance(probe,str) or probe not in _SETUP_RUNTIME_PROBES:probe=prior.get('probe')
    result._climax_setup_runtime=_SetupRuntimeDiagnostic(public_code,probe)
    return result


def _elf_error(code,image,**details):
    return _context_error(code,image=image,**details)


def _require_elf(row,package,abi):
    if row['machine']!=abi['elf_machine'] or row['interpreter'] not in [None,abi['interpreter']]:
        raise _elf_error('runtime_abi_architecture',row['path'],machine=row['machine'],interpreter=row['interpreter'])
    if row['path']==ADMIN:
        need(not row['rpath'] and not row['runpath'],'admin_runtime_binding')
    for tag in ['rpath','runpath']:
        for value in row[tag]:
            # Package-local origin lookup only. System dependencies use the trusted
            # OS loader's normal supported roots, never an arbitrary packaged RPATH.
            if not (value.startswith(('$ORIGIN/','${ORIGIN}/')) or value in ['$ORIGIN','${ORIGIN}']):
                raise _elf_error('runtime_abi_rpath',row['path'],tag=tag.upper(),value=value,reason='origin_required')
            tail=value.replace('${ORIGIN}','$ORIGIN',1)[len('$ORIGIN'):].lstrip('/')
            path=(package/row['path']).parent/tail
            if not path.resolve().is_relative_to(package):
                raise _elf_error('runtime_abi_rpath',row['path'],tag=tag.upper(),value=value,reason='package_escape')


def _probe_contract(inventory, broker_store_format='climax.broker-store/1', *, contract=None, selected=FEATURES):
    return [{'name':name,'feature':'openai' if name=='openai_version' else 'cloudflare' if name=='cloudflare_version' else 'core',
             'command_sha256':digest(canonical(command)),'image_sha256':inventory[command[0]]['sha256']}
            for name,command in _probe_specs(sorted(selected),broker_store_format,contract=contract)]


def build_contract(package,target,*,selected=FEATURES):
    package=Path(package).absolute()
    abi=platform.target(target)['runtime_abi']
    from release_compatibility import validate_policy
    policy=validate_policy(json.loads((package/'compatibility.json').read_bytes()),allow_legacy=False)
    elfs=_elfs(package)
    for row in elfs:_require_elf(row,package,abi)
    out,_=_run([package/PYTHON,'-I','-B','-c',_core_script(),package]);loaded=json.loads(out)
    extensions=loaded['modules'];need(extensions==sorted(set(extensions)),'runtime_import_probe')
    names={row['path'] for row in elfs}
    need(set(extensions)<=names and all(set(ROOTS[name])<=names for name in selected),'runtime_abi_roots')
    roots={**ROOTS,'core':sorted([*ROOTS['core'], ADMIN]) if ADMIN in names else ROOTS['core']}
    return {'schema':SCHEMA,'platform':target,'registry_sha256':platform.REGISTRY_SHA256,'baseline':abi['baseline'],
            'elfs':elfs,'probes':_probe_contract({row['path']:row for row in elfs},policy['domains']['broker']['store_format'],selected=selected),'features':{name:{'roots':roots[name],'python_extensions':extensions if name=='core' else []} for name in sorted(selected)}}


def verify_contract(package,manifest,*,predecessor=False):
    package=Path(package).absolute();pointer=manifest.get('runtime_host_contract')
    need(isinstance(pointer,dict) and set(pointer)=={'schema','path','sha256'} and pointer['schema']==SCHEMA and pointer['path']==ASSET,'runtime_abi_contract_required')
    inventory={row['path']:row for row in manifest['files']}
    raw=(package/ASSET).read_bytes();need(len(raw)<=16*LIMIT and digest(raw)==pointer['sha256']==inventory.get(ASSET,{}).get('sha256'),'runtime_abi_contract_identity')
    value=json.loads(raw);need(canonical(value)==raw and set(value)=={'schema','platform','registry_sha256','baseline','elfs','features','probes'},'runtime_abi_contract')
    abi=platform.target(manifest['platform'])['runtime_abi']
    registry=platform.PREDECESSOR_REGISTRY if predecessor else platform.REGISTRY_SHA256
    if predecessor:need(platform.predecessor_registry(manifest),'runtime_abi_contract')
    need(value['schema']==SCHEMA and value['platform']==manifest['platform'] and value['registry_sha256']==registry
         and value['baseline']==abi['baseline'],'runtime_abi_contract')
    need(value['elfs']==_elfs(package,manifest),'runtime_abi_inventory')
    from release_compatibility import validate_policy
    policy=validate_policy(json.loads((package/'compatibility.json').read_bytes()),allow_legacy=False)
    from runtime_contract import tunnel_clients
    selected={'core','tailscale',*tunnel_clients(manifest)}
    need(value['probes']==_probe_contract(inventory,policy['domains']['broker']['store_format'],contract=value,selected=selected),'runtime_abi_probes')
    names={row['path'] for row in value['elfs']}
    for row in value['elfs']:_require_elf(row,package,abi)
    need(set(value['features'])==selected,'runtime_abi_features')
    need((NODE in names) != (LEGACY_NODE in names), 'runtime_abi_roots')
    node = NODE if NODE in names else LEGACY_NODE
    need(manifest.get('runtime_node', {}).get('path', node) == node, 'runtime_abi_roots')
    for name,row in value['features'].items():
        roots = sorted(node if path == NODE else path for path in ROOTS[name])
        permitted=[roots]
        if name=='core' and ADMIN in names:
            permitted.append(sorted([*roots, ADMIN]))
        need(set(row)=={'roots','python_extensions'} and row['roots'] in permitted and set(row['roots'])<=names,'runtime_abi_roots')
        modules=row['python_extensions'];need(isinstance(modules,list) and modules==sorted(set(modules)) and set(modules)<=names
             and all(v.endswith('.so') for v in modules) and (name=='core' or modules==[]),'runtime_abi_extensions')
    return value


def administrative_projection(manifest, receipt):
    """Project the authenticated activation receipt for administrative policy."""
    if 'runtime_host_contract' not in manifest:
        need(receipt is None, 'admin_runtime_binding')
        return manifest.get('host_dependencies')
    need(isinstance(receipt, dict) and receipt.get('schema') == RECEIPT
         and receipt.get('manifest_sha256') == digest(canonical(manifest))
         and receipt.get('contract_sha256') == manifest['runtime_host_contract']['sha256']
         and any(row.get('image') == ADMIN and all(
             item['path'].startswith('/') for item in row['needed'])
             for row in receipt.get('resolutions', [])), 'admin_runtime_binding')
    return projection(receipt)


def _bind_provider(providers,image,path,label,soname):
    # A loader display path is not a SONAME. Only names evidenced by the
    # actual loaded object may enter the existing slash-free receipt format.
    names=[]
    for kind,name in [('label',label),('soname',soname)]:
        if name is None or kind=='label' and isinstance(name,str) and name.startswith('/'):continue
        if not isinstance(name,str) or not re.fullmatch(r'[^\s/\x00]+',name) or name in ['.','..']:
            raise _elf_error('runtime_abi_provider_name',image,provider=path,label=label,soname=soname)
        names.append(name)
    if not names:raise _elf_error('runtime_abi_provider_name',image,provider=path,label=label,soname=soname)
    for name in sorted(set(names)):
        if name in providers and providers[name]!=path:
            raise _elf_error('runtime_abi_provider_ambiguous',image,library=name,providers=sorted([providers[name],path]))
        providers[name]=path


def _resolution(package,image,abi,dependencies):
    context={'image':image,'phase':'loader','loader':abi['interpreter']}
    try:
        loader=_alias(abi['interpreter'],abi)
        raw,_=_file(loader,root_owned=True);need(elf_contract.ELF(raw).machine==abi['elf_machine'],'runtime_loader_architecture')
        context['phase']='loader_report'
        out,err=_run([loader,'--list',package/image])
        if b'not found' in out+err:
            raise _elf_error('runtime_abi_unresolved',image,stdout=out[:8192].decode('utf-8',errors='backslashreplace'),
                stderr=err[:8192].decode('utf-8',errors='backslashreplace'),stdout_bytes=len(out),stderr_bytes=len(err))
        providers={}
        lines=[line.strip() for line in out.decode().splitlines() if line.strip()]
        for index,line in enumerate(lines):
            context.update(phase='provider',line=line)
            # glibc may print the inspected main object's unnamed load address
            # before its dependencies (separately from the named kernel vDSO).
            # This first-row header grants no provider name or filesystem path.
            main=re.fullmatch(r'\(0x([0-9a-fA-F]{1,16})\)',line)
            if main:
                need(index==0 and int(main.group(1),16)>0,'runtime_loader_report')
                continue
            if line.startswith('linux-vdso.so.'):continue
            match=re.fullmatch(r'([^\s]+) => (/.+) \(0x[0-9a-fA-F]+\)',line)
            if match:label,path=match.groups()
            else:
                match=re.fullmatch(r'(/.+) \(0x[0-9a-fA-F]+\)',line)
                need(match is not None,'runtime_loader_report');path=match.group(1);label=path
            context.update(label=label,provider=path)
            absolute=Path(path).resolve(strict=True);local=absolute.is_relative_to(package)
            aliases=[path]+([label] if label.startswith('/') else [])
            if local:
                need(all(Path(alias).resolve(strict=True)==absolute for alias in aliases),'runtime_loader_report')
                target='@package/'+absolute.relative_to(package).as_posix()
            else:
                need(all(_alias(alias,abi)==absolute for alias in aliases),'runtime_loader_report');target=str(absolute)
            raw,stamp=_file(absolute,root_owned=not local)
            obj=elf_contract.ELF(raw);need(obj.machine==abi['elf_machine'],'runtime_abi_architecture')
            soname=obj.string(obj.one(14)) if obj.one(14) is not None else None
            if not local:
                existing=dependencies.get(target);entry={'path':target,'sha256':digest(raw),'identity':stamp,'aliases':[]}
                if existing is not None:need({k:v for k,v in existing.items() if k!='aliases'}=={k:v for k,v in entry.items() if k!='aliases'},'runtime_dependency_race');entry=existing
                entry['aliases']=sorted(set(entry['aliases']+aliases));dependencies[target]=entry
            _bind_provider(providers,image,target,label,soname)
        return {'image':image,'needed':[{'name':name,'path':path} for name,path in sorted(providers.items())]}
    except (ValueError,OSError) as error:raise _context_error(error,**context) from error


def _resolve(package,contract,selected):
    need(set(selected)<=set(contract['features']),'runtime_provider_not_packaged')
    context={'phase':'loader_cache','image':None,'provider':CACHE}
    try:
        abi=platform.target(contract['platform'])['runtime_abi'];need(not Path(PRELOAD).exists() and not Path(PRELOAD).is_symlink(),'runtime_loader_preload_unsupported')
        dependencies={};cache=_alias(CACHE,abi);raw,stamp=_file(cache,root_owned=True)
        dependencies[str(cache)]={'path':str(cache),'sha256':digest(raw),'identity':stamp,'aliases':[CACHE]}
        rows={r['path']:r for r in contract['elfs']}
        images=sorted({name for feature in selected for key in ['roots','python_extensions'] for name in contract['features'][feature][key]})
        resolutions=[]
        for image in images:
            context={'phase':'image_resolution','image':image};row=rows[image]
            resolutions.append(_resolution(package,image,abi,dependencies) if row['needed'] or row['interpreter'] else {'image':image,'needed':[]})
        # --list is a diagnostic mode: a zero exit alone is not version proof.
        # Keep the loader's unresolved checks and bind each explicit strong
        # version to the uniquely measured provider, never a basename guess.
        definitions={}
        for resolution in resolutions:
            image=resolution['image'];providers={r['name']:r['path'] for r in resolution['needed']}
            for needed in rows[image]['version_needs']:
                name=needed['library'];context={'phase':'version_provider','image':image,'library':name}
                if name not in providers:raise _elf_error('runtime_abi_version_provider',image,library=name,available_providers=providers)
                target=providers[name];local=target.startswith('@package/');path=package/target.removeprefix('@package/') if local else Path(target)
                context['provider']=str(path)
                if target not in definitions:
                    raw,stamp=_file(path,root_owned=not local)
                    if not local:need(stamp==dependencies[target]['identity'] and digest(raw)==dependencies[target]['sha256'],'runtime_dependency_race')
                    definitions[target]=elf_contract.ELF(raw).definitions()
                missing=[v['name'] for v in needed['versions'] if not v['weak'] and v['name'] not in definitions[target]]
                if missing:raise _elf_error('runtime_abi_symbol_version',image,library=name,provider=str(path),missing_versions=missing)
        context={'phase':'resolved_closure','image':None};need(1<=len(dependencies)<=128,'runtime_dependency_limit')
        return resolutions,[dependencies[name] for name in sorted(dependencies)]
    except (ValueError,OSError) as error:raise _context_error(error,**context) from error


def _verify_probe_maps(package,contract,resolutions,dependencies,core):
    """Complete static loader evidence with the fixed probe's observed OS ELFs.

    Trusted OS facilities such as NSS use dlopen and are absent from --list.
    Only the actual mapped inode under supported, root-owned library paths may
    extend the existing Python resolution. This is not a path/name exemption:
    all observed provider names, needed edges and strong versions must close.
    Selected package images remain immutable and cannot be extended by a probe.
    """
    context={'phase':'probe_maps','image':PYTHON}
    try:
        need(isinstance(core,dict) and set(core)=={'modules','maps'} and isinstance(core['maps'],list)
             and 0<len(core['maps'])<=256,'runtime_import_probe')
        expected=contract['features']['core']['python_extensions']
        if core['modules']!=expected:
            raise _elf_error('runtime_unexpected_import',PYTHON,expected=expected,observed=core['modules'])
        abi=platform.target(contract['platform'])['runtime_abi']
        elfs={row['path']:row for row in contract['elfs']}
        selected={row['image'] for row in resolutions}
        selected.update(item['path'].removeprefix('@package/') for row in resolutions for item in row['needed'] if item['path'].startswith('@package/'))
        deps={row['path']:{**row,'aliases':list(row['aliases'])} for row in dependencies}
        observed={};seen=[]
        for row in core['maps']:
            context={'phase':'probe_maps','image':PYTHON,'mapping':row}
            need(isinstance(row,dict) and set(row)=={'path','device','inode'},'runtime_probe_map_record')
            path=row['path'];context['path']=path
            need(isinstance(path,str) and path.startswith('/') and not path.endswith(' (deleted)'),
                 'runtime_unexpected_loaded_image')
            need(isinstance(row['device'],str) and re.fullmatch('[0-9a-f]+:[0-9a-f]+',row['device'])
                 and isinstance(row['inode'],str) and re.fullmatch('0|[1-9][0-9]{0,19}',row['inode'])
                 and int(row['inode'])<2**64,'runtime_probe_map_record')
            seen.append((path,row['device'],row['inode']))
            absolute=Path(path).resolve(strict=True);context['provider']=str(absolute)
            local=absolute.is_relative_to(package)
            if local:
                name=absolute.relative_to(package).as_posix()
                need(name in selected and name in elfs,'runtime_unexpected_loaded_image')
                target='@package/'+name
            else:
                need(_alias(path,abi)==absolute,'runtime_dependency_path');target=str(absolute)
            raw,stamp=_file(absolute,root_owned=not local)
            need(tuple(int(v,16) for v in row['device'].split(':'))==(os.major(int(stamp['dev'])),os.minor(int(stamp['dev'])))
                 and row['inode']==stamp['ino'],'runtime_dependency_race')
            sha=digest(raw)
            if target==CACHE:
                # The already-pinned loader cache is data, not a provider ELF.
                need(target in deps and deps[target]['sha256']==sha and deps[target]['identity']==stamp,'runtime_dependency_race')
                continue
            obj=elf_contract.ELF(raw);description=obj.descriptor()
            need(description['machine']==abi['elf_machine'] and description['interpreter'] in [None,abi['interpreter']],
                 'runtime_abi_architecture')
            if local:need(sha==elfs[name]['sha256'],'runtime_dependency_race')
            else:
                entry={'path':target,'sha256':sha,'identity':stamp,'aliases':[path]}
                if target in deps:
                    old=deps[target]
                    need(old['sha256']==sha and old['identity']==stamp,'runtime_dependency_race')
                    entry['aliases']=sorted(set(old['aliases']+[path]))
                deps[target]=entry
            value={'path':absolute,'local':local,'sha256':sha,'identity':stamp,'descriptor':description}
            need(target not in observed or observed[target]==value,'runtime_dependency_race')
            observed[target]=value
        need(seen==sorted(set(seen)),'runtime_probe_map_inventory')
        # A static loader name is usable only for that exact mapped provider.
        # Add measured SONAMEs, never basename guesses or arbitrary definitions.
        providers={}
        for row in resolutions:
            for item in row['needed']:
                if item['path'] in observed:
                    context={'phase':'mapped_names','image':PYTHON,'provider':item['path'],'library':item['name']}
                    _bind_provider(providers,PYTHON,item['path'],item['name'],None)
        for target,value in observed.items():
            soname=value['descriptor']['soname']
            if soname is not None:
                context={'phase':'mapped_names','image':PYTHON,'provider':str(value['path']),'library':soname}
                _bind_provider(providers,PYTHON,target,None,soname)
        definitions={}
        for target,value in observed.items():
            description=value['descriptor'];context={'phase':'mapped_provider','image':PYTHON,'requester':str(value['path'])}
            missing=sorted(set(description['needed'])-providers.keys())
            if missing:raise _elf_error('runtime_abi_unresolved',PYTHON,requester=str(value['path']),missing_libraries=missing)
            for needed in description['version_needs']:
                name=needed['library'];context['library']=name
                need(name in providers,'runtime_abi_version_provider')
                provider=providers[name];item=observed[provider];context['provider']=str(item['path'])
                if provider not in definitions:
                    raw,stamp=_file(item['path'],root_owned=not item['local'])
                    need(digest(raw)==item['sha256'] and stamp==item['identity'],'runtime_dependency_race')
                    definitions[provider]=elf_contract.ELF(raw).definitions()
                missing=[v['name'] for v in needed['versions'] if not v['weak'] and v['name'] not in definitions[provider]]
                if missing:raise _elf_error('runtime_abi_symbol_version',PYTHON,requester=str(value['path']),library=name,provider=str(item['path']),missing_versions=missing)
        complete=[{'image':row['image'],'needed':[dict(item) for item in row['needed']]} for row in resolutions]
        additional=set(deps)-{row['path'] for row in dependencies}
        if additional:
            python=next((row for row in complete if row['image']==PYTHON),None)
            need(python is not None,'runtime_resolution_inventory')
            names={item['name']:item['path'] for item in python['needed']}
            for target in sorted(additional):
                soname=observed[target]['descriptor']['soname']
                context={'phase':'mapped_names','image':PYTHON,'provider':target,'library':soname}
                _bind_provider(names,PYTHON,target,None,soname)
            python['needed']=[{'name':name,'path':path} for name,path in sorted(names.items())]
        need(1<=len(deps)<=128,'runtime_dependency_limit')
        return complete,[deps[name] for name in sorted(deps)]
    except (ValueError,OSError) as failure:raise _context_error(failure,**context) from failure

def _measure(package,manifest,features):
    """Fixed read-only probes after exact root-custodied package verification."""
    need(os.getuid()==os.geteuid()==0,'runtime_capture_root_required')
    from release_closure import verify_installed_code
    package=Path(package).absolute();expected=digest(canonical(manifest))
    need(verify_installed_code(package,expected)==manifest,'runtime_capture_artifact')
    selected=globals()['features'](features);contract=verify_contract(package,manifest)
    return _probe_observation(package,manifest,selected,contract)


def _probe_observation(package,manifest,selected,contract):
    expected=digest(canonical(manifest))
    resolutions,dependencies=_resolve(package,contract,selected)
    probes,core=_probes(package,selected,{row['path']:row for row in manifest['files']},contract=contract)
    resolutions,dependencies=_verify_probe_maps(package,contract,resolutions,dependencies,core)
    # Detect an OS package/loader replacement during probes; no raced result is
    # returned as an admissible receipt. Caller journals only this completed value.
    repeated=_verify_probe_maps(package,contract,*_resolve(package,contract,selected),core)
    need(repeated==(resolutions,dependencies),'runtime_dependency_race')
    receipt={'schema':RECEIPT,'manifest_sha256':expected,'platform':manifest['platform'],
        'contract_sha256':manifest['runtime_host_contract']['sha256'],'features':selected,
        'dependencies':dependencies,'resolutions':resolutions,'probes':probes}
    _receipt_contract(package,manifest,receipt,selected,contract=contract)
    return receipt


def preflight(package,manifest,features):
    """Observe compatibility before installer effects; return no admission receipt.

    Uses the same fixed probes, environment and provider/version validation as
    capture. The later stopped cohort must independently measure again. This
    summary cannot be used by validate or published as activation.runtime_host.
    """
    try:measured=_measure(package,manifest,features)
    except (ValueError,OSError) as error:
        if setup_runtime_diagnostic(error) is None:
            code=str(error) if str(error) in _SETUP_RUNTIME_CODES else None
            error._climax_setup_runtime=_SetupRuntimeDiagnostic(code,None)
        raise
    return {'compatible':True,'manifest_sha256':measured['manifest_sha256'],
        'contract_sha256':measured['contract_sha256'],'features':measured['features'],
        'admission':'requires_stopped_cohort_remeasurement'}


def _capacity_measurement(measured):
    """Exact producer-size evidence, deliberately not a runtime receipt."""
    raw=canonical(measured);projected=canonical(projection(measured))
    return {'schema':'climax.runtime-capacity-observation/1',
        'manifest_sha256':measured['manifest_sha256'],
        'contract_sha256':measured['contract_sha256'],'features':measured['features'],
        'receipt_sha256':digest(raw),'receipt_bytes':len(raw),
        'projection_sha256':digest(projected),'projection_bytes':len(projected),
        'admission':'requires_stopped_cohort_remeasurement'}


def capacity_preflight(package,manifest,features):
    """Use the existing readonly producer; expose sizes/binding, never admission.

    Unlike a guessed frame ceiling, this includes every alias and resolution
    produced by the actual current closure. A later stopped measurement must
    match exactly; changing OS inputs cannot silently consume a different budget.
    """
    return _capacity_measurement(_measure(package,manifest,features))


def require_capacity_measurement(receipt,observation):
    need(type(observation) is dict and observation==_capacity_measurement(receipt),
         'runtime_capacity_inputs_changed')
    return receipt


def capture(package,manifest,features):
    """Read-only root measurement. Caller owns stopped-cohort authorization."""
    return _measure(package,manifest,features)


def _receipt_contract(package,manifest,receipt,features,*,contract=None):
    """Verify immutable activation evidence without opening historical OS paths."""
    package=Path(package).absolute();selected=globals()['features'](features)
    need(isinstance(receipt,dict) and set(receipt)=={'schema','manifest_sha256','platform','contract_sha256','features','dependencies','resolutions','probes'},'runtime_host_receipt')
    need(receipt['schema']==RECEIPT and receipt['manifest_sha256']==digest(canonical(manifest))
         and receipt['platform']==manifest['platform'] and receipt['features']==selected
         and receipt['contract_sha256']==manifest.get('runtime_host_contract',{}).get('sha256'),'runtime_host_binding')
    if contract is None:contract=verify_contract(package,manifest)
    abi=platform.target(manifest['platform'])['runtime_abi']
    need(not Path(PRELOAD).exists() and not Path(PRELOAD).is_symlink(),'runtime_loader_preload_unsupported')
    rows=receipt['dependencies'];need(isinstance(rows,list) and 1<=len(rows)<=128,'runtime_dependency_limit')
    names=[]
    for row in rows:
        need(isinstance(row,dict) and set(row)=={'path','sha256','identity','aliases'} and set(row['identity'])==IDENTITY,'runtime_dependency_record')
        need(all(isinstance(v,str) and re.fullmatch('0|[1-9][0-9]{0,19}',v) and int(v)<2**64
                 if k in DECIMAL_IDENTITY else type(v) is int and 0<=v<=9007199254740991
                 for k,v in row['identity'].items()),'runtime_dependency_identity')
        names.append(row['path']);platform._sha(row['sha256'])
        aliases=row['aliases'];need(isinstance(aliases,list) and aliases==sorted(set(aliases)) and aliases,'runtime_dependency_aliases')
        for name in [row['path'],*aliases]:
            need(isinstance(name,str) and Path(name).is_absolute() and '..' not in Path(name).parts
                 and '\x00' not in name and '\n' not in name,'runtime_dependency_path')
        need(row['path']==CACHE or any(Path(row['path']).is_relative_to(root) for root in abi['library_roots']),
             'runtime_dependency_unsupported')
    need(names==sorted(set(names)) and CACHE in names,'runtime_dependency_inventory')
    expected_images=sorted({name for feature in selected for key in ['roots','python_extensions'] for name in contract['features'][feature][key]})
    resolutions=receipt['resolutions'];need(isinstance(resolutions,list) and [r['image'] for r in resolutions]==expected_images,'runtime_resolution_inventory')
    all_images={row['path']:row for row in contract['elfs']};used=set()
    for row in resolutions:
        need(set(row)=={'image','needed'} and isinstance(row['needed'],list),'runtime_resolution_record')
        need([r['name'] for r in row['needed']]==sorted({r['name'] for r in row['needed']}),'runtime_resolution_record')
        need(set(all_images[row['image']]['needed'])<={r['name'] for r in row['needed']},'runtime_resolution_incomplete')
        for item in row['needed']:
            need(set(item)=={'name','path'} and isinstance(item['name'],str) and '/' not in item['name'],'runtime_resolution_record')
            need(item['path'] in names or item['path'].startswith('@package/') and item['path'][9:] in all_images,'runtime_resolution_dependency')
            if item['path'] in names:used.add(item['path'])
    need(used==set(names)-{CACHE},'runtime_resolution_dependency')
    from release_compatibility import validate_policy
    policy=validate_policy(json.loads((package/'compatibility.json').read_bytes()),allow_legacy=False)
    specs=_probe_specs(selected,policy['domains']['broker']['store_format'],contract=contract);probes=receipt['probes'];need(isinstance(probes,list) and len(probes)==len(specs),'runtime_probe_inventory')
    inventory={row['path']:row for row in manifest['files']}
    for row,(name,command) in zip(probes,specs):
        need(set(row)=={'name','command','image_sha256','stdout_sha256','stderr_sha256','result'} and row['name']==name
             and row['command']==command and row['image_sha256']==inventory[command[0]]['sha256'] and row['result']=='passed','runtime_probe_binding')
        platform._sha(row['stdout_sha256']);platform._sha(row['stderr_sha256'])
    return contract


# One process-local observation. Its metadata is checked on every reuse and it
# never becomes part of the original activation or a lifecycle transaction.
_last_compatible=None

def _admit(package,manifest,receipt,features):
    global _last_compatible
    contract=_receipt_contract(package,manifest,receipt,features)
    abi=platform.target(manifest['platform'])['runtime_abi']
    credentials=(os.getpid(),os.getuid(),os.geteuid(),os.getgid(),os.getegid(),tuple(os.getgroups()))
    key=(credentials,package,receipt['manifest_sha256'],digest(canonical(receipt)))
    previous=_last_compatible
    candidates=[receipt]
    if previous is not None and previous[0]==key:
        candidates.insert(0,previous[1])
    for observation in candidates:
        try:
            before=_scope_dependency_snapshot(observation,abi)
        except (FileNotFoundError,NotADirectoryError):
            continue
        except ValueError as failure:
            if str(failure) in ('runtime_host_refresh_required','runtime_dependency_path'):
                continue
            raise
        if previous is not None and observation is previous[1] and before==previous[2]:
            return observation,before
        for row in observation['dependencies']:
            raw,stamp=_file(Path(row['path']),root_owned=True)
            need(stamp==row['identity'] and digest(raw)==row['sha256'],'runtime_dependency_race')
        need(_scope_dependency_snapshot(observation,abi)==before,'runtime_dependency_race')
        return observation,before
    # Only execute the fixed packaged probes after checking the installed code.
    # This path is also used by the unprivileged installed connection service.
    from release_closure import verify_installed_code
    need(verify_installed_code(package,receipt['manifest_sha256'])==manifest,'runtime_capture_artifact')
    current=_probe_observation(package,manifest,features,contract)
    snapshot=_scope_dependency_snapshot(current,abi)
    _last_compatible=(key,current,snapshot)
    return current,snapshot


def validate(package,manifest,receipt,*,features):
    _admit(Path(package).absolute(),manifest,receipt,features)
    return receipt


def _scope_stamp(info):
    # Ancestor directories can have unrelated children. Their inode/custody is
    # fixed, while file and alias stamps include ctime and link count.
    stamp=(info.st_dev,info.st_ino,info.st_uid,info.st_gid,info.st_mode)
    return stamp if stat.S_ISDIR(info.st_mode) else stamp+(info.st_nlink,info.st_size,info.st_mtime_ns,info.st_ctime_ns)


def _scope_package_snapshot(package):
    # The explicit caller's package_check owns admission/custody policy for a
    # non-system activation. Also bind the exact inventory, including new paths.
    result={}
    for path in [package,*package.parents,*package.rglob('*')]:
        info=path.lstat()
        result[path]=(identity(info)|{'nlink':info.st_nlink}
                      if path==package or package in path.parents else _scope_stamp(info))
    return result


def _scope_dependency_snapshot(receipt,abi):
    """Pin one OS observation, including every link traversed by the loader."""
    need(not Path(PRELOAD).exists() and not Path(PRELOAD).is_symlink(),'runtime_loader_preload_unsupported')
    need(isinstance(receipt,dict) and isinstance(receipt.get('dependencies'),list),'runtime_host_receipt')
    paths={}
    def pin(path):
        for item in [path,*path.parents]:
            if item in paths:continue
            info=item.lstat()
            paths[item]=(_scope_stamp(info),os.readlink(item) if stat.S_ISLNK(info.st_mode) else None)
    def pin_alias(path):
        # Pin intermediate symlink hops too: replacing A -> B -> provider at B
        # must not be hidden by unchanged A and final provider metadata.
        current=Path(path.anchor);remaining=list(path.parts[1:]);links=0
        while remaining:
            name=remaining.pop(0)
            if name in ['', '.']:continue
            if name=='..':current=current.parent;continue
            current=current/name;pin(current)
            info=current.lstat();target=paths[current][1]
            need(info.st_uid==0 and (stat.S_ISLNK(info.st_mode) or not info.st_mode&0o022),
                 'runtime_dependency_custody')
            if target is not None:
                links+=1;need(links<=40,'runtime_dependency_path')
                value=Path(target)
                remaining=list(value.parts[1:] if value.is_absolute() else value.parts)+remaining
                current=Path(value.anchor) if value.is_absolute() else current.parent
        return current
    for row in receipt['dependencies']:
        need(isinstance(row,dict) and isinstance(row.get('path'),str)
             and isinstance(row.get('aliases'),list) and isinstance(row.get('identity'),dict),'runtime_dependency_record')
        path=Path(row['path'])
        need(path.is_absolute() and path.resolve(strict=True)==path,'runtime_dependency_path')
        info=path.lstat()
        need(identity(info)==row['identity'],'runtime_host_refresh_required')
        need(stat.S_ISREG(info.st_mode) and info.st_uid==0 and info.st_nlink>0
             and not info.st_mode&0o022,'runtime_dependency_custody')
        for parent in path.parents:
            meta=parent.lstat()
            need(stat.S_ISDIR(meta.st_mode) and meta.st_uid==0 and not meta.st_mode&0o022,
                 'runtime_dependency_custody')
        pin(path)
        for alias in row['aliases']:
            need(str(_alias(alias,abi))==row['path'],'runtime_host_refresh_required')
            need(pin_alias(Path(alias))==path,'runtime_host_refresh_required')
    pin(Path(PRELOAD).parent)
    return paths


class _RuntimeVerification:
    def __init__(self,package,manifest,receipt,selected,code,package_check):
        from release_closure import _verification_identity
        self._identity=_verification_identity();self._closed=False
        self._package=package;self._code=code;self._package_check=package_check
        self._inputs=(manifest,receipt,selected)
        self._values=tuple(canonical(value) for value in self._inputs)
        self._expected=digest(self._values[0])
        self._abi=platform.target(manifest['platform'])['runtime_abi']
        self._package_snapshot=_scope_package_snapshot(package) if code is None else None
        self._dependencies=None

    def __reduce__(self):
        raise TypeError('runtime_verification_not_serializable')

    def _live(self):
        from release_closure import _verification_identity
        need(not self._closed,'runtime_verification_closed')
        need(_verification_identity()==self._identity,'runtime_verification_identity_changed')

    @property
    def manifest(self):
        self._live();return json.loads(self._values[0])

    @property
    def receipt(self):
        self._live();return json.loads(self._values[1])

    @property
    def features(self):
        self._live();return json.loads(self._values[2])

    def _check_inputs(self,package=None,manifest=None,receipt=None,features=None):
        self._live()
        need(package is None or Path(package).absolute()==self._package,'runtime_host_refresh_required')
        for original,optional,expected in zip(self._inputs,(manifest,receipt,features),self._values):
            need(canonical(original)==expected and (optional is None or canonical(optional)==expected),
                 'runtime_host_refresh_required')

    def _check_package(self):
        if self._code is not None:
            need(canonical(self._code.check(self._package,self._expected))==self._values[0],
                 'runtime_host_refresh_required')
        else:
            self._package_check()
            need(_scope_package_snapshot(self._package)==self._package_snapshot,'runtime_host_refresh_required')

    def check(self,package=None,manifest=None,receipt=None,*,features=None):
        """Bind a strict consumer to these exact inputs without content rehash.

        Call before and after each consumer/publication. Original mutable JSON
        inputs must remain equal to private serialized values; optional inputs
        additionally bind a consumer's current arguments. Results are copies.
        """
        self._check_inputs(package,manifest,receipt,features)
        self._check_package()
        need(_scope_dependency_snapshot(self._observation,self._abi)==self._dependencies,
             'runtime_host_refresh_required')
        self._check_inputs(package,manifest,receipt,features)
        return self.receipt


@contextmanager
def runtime_verification(package,manifest,receipt,*,features,code=None,package_check=None):
    """One invocation-local runtime admission with explicit boundary checks.

    A supplied installed_code_scope binds root code without another hash pass.
    Non-system activation may instead supply its already-verified artifact
    guard. With neither, a fresh installed code scope is owned here. validate
    independently verifies the selected receipt for standalone admission.
    """
    from release_closure import installed_code_scope
    package=Path(package).absolute()
    need(code is None or package_check is None,'runtime_verification_package_scope')
    with ExitStack() as scopes:
        if code is None and package_check is None:
            code=scopes.enter_context(installed_code_scope(package,digest(canonical(manifest))))
        scope=_RuntimeVerification(package,manifest,receipt,features,code,package_check)
        try:
            scope._check_inputs();scope._check_package()
            scope._observation,scope._dependencies=_admit(package,scope.manifest,scope.receipt,scope.features)
            scope.check()
            yield scope
            scope.check()
        finally:scope._closed=True


def projection(receipt):
    need(isinstance(receipt,dict) and receipt.get('schema')==RECEIPT,'runtime_host_receipt')
    return [{'path':row['path'],'sha256':row['sha256']} for row in receipt['dependencies']]
