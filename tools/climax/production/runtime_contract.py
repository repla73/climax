"""Independent executable closure contract for the private-runtime/1 layout.

A package's own required_files list cannot weaken these requirements. This probe
uses only admitted local images and read-only version/import operations. It does
not initialize native stores, contact providers or admit a fallback writer.
"""
import csv
import email.parser
import io
import json
import math
from pathlib import Path
import re
import subprocess

from release_compatibility import V3, need, validate_policy

# The registry selects exact versions. A new lock cannot silently remove
# required imports or add an unreviewed runtime dependency.
RUNTIME = {'attrs', 'cffi', 'click', 'cryptography', 'h11', 'jsonschema',
           'jsonschema-specifications', 'pycparser', 'pyjwt', 'pyyaml',
           'referencing', 'rpds-py', 'uvicorn'}
IMPORTS = ['attrs','cffi','click','cryptography','h11','jsonschema','jsonschema_specifications',
           'pycparser','jwt','yaml','referencing','rpds','uvicorn']
PYTHON = 'runtime/python/bin/python3.13'
SHARE = 'runtime/python/share/climax'
LEGACY_SHARE = 'runtime/python/share/arch-gpt'
NODE_SUFFIX = '/packages/ingress/bundle/node'
NODE = SHARE + NODE_SUFFIX
LEGACY_NODE = LEGACY_SHARE + NODE_SUFFIX
OPENAI = 'runtime/openai/tunnel-client-runtime'
CLOUDFLARED = 'runtime/cloudflared'
SITE = 'runtime/python/lib/python3.13/site-packages'
TUNNEL_IMAGES = {'cloudflare': CLOUDFLARED, 'openai': OPENAI}


def tunnel_clients(manifest):
    # Earlier manifests always contained both private clients.
    clients = manifest.get('tunnel_clients', sorted(TUNNEL_IMAGES))
    need(type(clients) is list and all(type(name) is str and name in TUNNEL_IMAGES for name in clients)
         and clients == sorted(set(clients)), 'runtime_tunnel_clients')
    return clients


REQUIRED = [PYTHON,'runtime/provenance.json','provenance/runtime-inputs.json',
            'provenance/native-dependencies.json','application/provider-bridge.mjs',
            SITE+'/arch_gpt/configuration.py',SITE+'/arch_gpt/production_runner.py',
            SITE+'/arch_gpt/_climax_verity/provision.py',SITE+'/arch_gpt/_climax_verity/store.py',
            SITE+'/arch_gpt/_climax_verity/canonical.py','runtime/python/lib/python3.13/os.py',
            'runtime/python/lib/python3.13/encodings/__init__.py']

# These are the fixed core entrypoints copied by both private builders. Optional
# Pi/Direct modules are not part of this list; their selected execution profiles
# carry separate payload and qualification obligations.
CURRENT_RELEASE_MODULES = ['host', 'upgrade', 'activation', 'native_setup',
                           'release_compatibility', 'release_closure', 'runtime_contract',
                           'install', 'collection', 'facade', 'platform_contract', 'elf_contract', 'runtime_host',
                           'setup', 'setup_questions', 'material_volume', 'local_cli', 'guided_connections',
                           'operator_service', 'provider_enrollment', 'guided_access']
CURRENT_IMPORTS = ['arch_gpt.configuration_cli', 'arch_gpt.native_bootstrap',
                   'arch_gpt.connection_runtime', 'arch_gpt.connection_launch_policy',
                   'arch_gpt.connection_process', 'arch_gpt.provider_ingress',
                   'arch_gpt.personal_chatgpt']
# These additions belong only to the new reader. Retained /1..6 packages keep
# their original closure; importing a successor must not rewrite that contract.
READER7_MODULES = ['release_delivery', 'broker_migration_activation', 'broker_migration_controller',
                   'broker_migration_publication', 'broker_history', 'completion_storage',
                   'legacy_storage_maintenance', 'storage_cli', 'guided_update_abort', 'continuity_recovery',
                   'installer_storage', 'installer_capacity', 'installer_state_adapter',
                   'installer_storage_migration', 'installer_storage_recovery', 'installer_checkpoint',
                   'completion_profile_source', 'completion_profile_qualify', 'completion_profile_native',
                   'qualification_controller_dispatch']


PORTABLE_MODULES = ['portable', 'portable_backup', 'portable_cli']
PORTABLE_FILES = [name + '.py' for name in PORTABLE_MODULES] + ['product-version.json']


def has_portable_files(manifest):
    # Previous releases have none of these files and keep their original closure.
    return any(row['path'] in PORTABLE_FILES for row in manifest.get('files', ()))


def lifecycle_modules(manifest):
    readers = manifest.get('guided_update_contract', {}).get('read', [])
    if 'climax.guided-update/7' not in readers:return []
    if 'tunnel_clients' in manifest:
        return [name for name in READER7_MODULES if name != 'qualification_controller_dispatch']
    return READER7_MODULES

def runtime_share(manifest):
    """Select the immutable release's own assets, never a path from the host."""
    return SHARE if has_portable_files(manifest) else LEGACY_SHARE


CURRENT_BINARIES = ['bin/climax', 'bin/climax-admin', 'bin/climax-workload-launcher',
                    'bin/climax-broker-service', 'bin/climax-supervisor-service', 'bin/climax-authority']
CURRENT_REQUIRED = ['linux-targets.json', 'application/local-cli.mjs', SITE + '/arch_gpt/_climax_verity/platform_contract.py',
                    SITE + '/arch_gpt/_climax_verity/linux-targets.json', *CURRENT_BINARIES, *[name + '.py' for name in CURRENT_RELEASE_MODULES],
                    *[SITE + '/' + name.replace('.', '/') + '.py' for name in CURRENT_IMPORTS],
                    *['services/climax-' + name + '.service.in' for name in ['authority', 'host', 'connections']],
                    SHARE + '/schemas/climax-configuration-v3.schema.json',
                    SHARE + '/schemas/climax-authentication-config.schema.json',
                    SHARE + '/schemas/climax/v1/control-read.schema.json',
                    SHARE + '/schemas/climax/v1/linux-separated-workload-profile.json',
                    SHARE + '/schemas/climax/v1/linux-separated-workload-profile.x86_64.json',
                    SHARE + '/schemas/climax/v1/linux-targets.json',
                    SHARE + '/schemas/climax/production-activation.schema.json',
                    SHARE + '/packages/ingress/bundle/personal-bridge.mjs',
                    SHARE + '/packages/ingress/bundle/provider-bridge.mjs']


PYTHON_SELECTION='climax.private-python-selection/1'
PYTHON_OMITTED_COMPONENTS=['auxiliary-tools','embedding-sdk','tk-gui']


def python_runtime_component(name):
    """Components outside the fixed private CLI/provider Python contract.

    These are component families, shared by assembly and installed verification;
    they are not exceptions to ELF validation. Every retained image is checked.
    """
    parts=name.split('/')
    if len(parts)>=2 and parts[0]=='bin' and parts[1]!='python3.13':return 'auxiliary-tools'
    if parts[0]=='include':return 'embedding-sdk'
    if len(parts)>=2 and parts[0]=='lib':
        if re.fullmatch(r'libpython[^/]*\.so[^/]*',parts[1]):return 'embedding-sdk'
        if (re.fullmatch(r'(?:tcl|tk|itcl|thread)[0-9]+(?:\.[0-9]+)*',parts[1])
            or re.fullmatch(r'lib(?:tcl|tk)(?:[0-9]+(?:\.[0-9]+)*)?(?:tk[0-9]+(?:\.[0-9]+)*)?\.so(?:\.[0-9]+)*',parts[1])):return 'tk-gui'
    if len(parts)>=3 and parts[:2]==['lib','python3.13']:
        if parts[2] in ['tkinter','idlelib','turtle.py','turtledemo']:return 'tk-gui'
        if len(parts)>=4 and parts[2]=='lib-dynload' and re.fullmatch(r'_tkinter(?:\.[^/]+)?\.so',parts[3]):return 'tk-gui'
        if len(parts)>=4 and parts[2]=='__pycache__' and re.fullmatch(r'turtle\.[^/]+\.pyc',parts[3]):return 'tk-gui'
    return None


def require_python_selection(package,files,lock,selection):
    """Check the declared deterministic selection and its physical absence.

    The unchanged upstream archive digest authenticates the original input.
    Removed-byte hashes describe assembly, not publisher signature authority;
    the release manifest binds this proof and every retained output byte.
    """
    from release_closure import relative_path
    need(isinstance(selection,dict) and set(selection)=={'schema','profile','source_archive_sha256','omitted_components','removed'}
         and selection['schema']==PYTHON_SELECTION and selection['profile']=='headless-cli'
         and selection['source_archive_sha256']==lock['python']['sha256']
         and selection['omitted_components']==PYTHON_OMITTED_COMPONENTS,'runtime_python_selection')
    rows=selection['removed'];need(isinstance(rows,list) and 0<len(rows)<=100000,'runtime_python_selection')
    seen=[];components=set()
    for row in rows:
        need(isinstance(row,dict) and set(row)=={'path','bytes','sha256','component'},'runtime_python_selection_row')
        name=relative_path(row['path']);component=python_runtime_component(name)
        need(component is not None and row['component']==component and type(row['bytes']) is int and 0<=row['bytes']<=1024*1024*1024
             and isinstance(row['sha256'],str) and re.fullmatch('[0-9a-f]{64}',row['sha256']),'runtime_python_selection_row')
        seen.append(name);components.add(component);path=Path(package)/'runtime/python'/name
        need('runtime/python/'+name not in files and not path.exists() and not path.is_symlink(),'runtime_python_selection_present:'+name)
    need(seen==sorted(set(seen)) and components==set(PYTHON_OMITTED_COMPONENTS),'runtime_python_selection_inventory')
    for name in files:
        if name.startswith('runtime/python/'):
            need(python_runtime_component(name.removeprefix('runtime/python/')) is None,'runtime_python_unselected_component:'+name)
    return selection


def require_current_payload(package, manifest):
    """Bind required /3 core assets; this is not an execution-profile check."""
    from release_closure import code_modes, file_digest, load, regular
    import stat
    package = Path(package).absolute()
    files = {row['path']: row for row in manifest['files']}
    def bound(name):
        need(name in files, 'current_payload_asset_missing:' + name)
        row = files[name]
        path, info = regular(package, name)
        reason = 'current_payload_asset_changed:' + name
        need(info.st_size == row['bytes'] and stat.S_IMODE(info.st_mode) == row['mode'], reason)
        if name == 'compatibility.json':
            return load(path, expected=row['sha256'], identity_error=reason)
        need(file_digest(path, info.st_size) == row['sha256'], reason)
    policy = validate_policy(bound('compatibility.json'))
    if policy['schema'] != V3:
        return {'schema': policy['schema'], 'current_payload_checked': False}
    share = runtime_share(manifest)
    other = LEGACY_SHARE if share == SHARE else SHARE
    need(not any(path.startswith(other + '/') for path in files), 'runtime_asset_layout_mixed')
    for name in CURRENT_REQUIRED:
        bound(name.replace(SHARE + '/', share + '/', 1))
    for name in lifecycle_modules(manifest):
        bound(name + '.py')
    if has_portable_files(manifest):
        for name in PORTABLE_FILES:
            bound(name)
    for name in CURRENT_BINARIES:
        need(files[name]['mode'] == code_modes(manifest)[1], 'current_payload_executable:' + name)
    return {'schema': V3, 'current_payload_checked': True}


def probe_current_payload(package, manifest, run):
    """Import fixed installed entrypoints and parse help, without launching them."""
    package = Path(package).absolute()
    modules = CURRENT_RELEASE_MODULES + lifecycle_modules(manifest)
    if has_portable_files(manifest):
        modules += PORTABLE_MODULES
    script = ('import importlib,sys;from pathlib import Path;'
        'root=Path(sys.argv[1]);sys.path.insert(0,str(root));'
        + ''.join(f'm=importlib.import_module({name!r});assert Path(m.__file__).resolve()==root/{(name+".py")!r};' for name in modules)
        + ''.join(f'm=importlib.import_module({name!r});assert Path(m.__file__).resolve().is_relative_to(root/{SITE!r});' for name in CURRENT_IMPORTS))
    run([package / PYTHON, '-I', '-B', '-c', script, package])
    for name in ['arch_gpt.configuration_cli', 'arch_gpt.native_bootstrap']:
        run([package / PYTHON, '-I', '-B', '-m', name, '--help'])


def normalized(name):
    return re.sub(r'[-_.]+','-',name).lower()


def elf_dependencies(package):
    """Resolve the admitted ELF images on this host; no network or store access."""
    from release_closure import file_digest
    package=Path(package)
    dependencies={}
    for path in sorted(package.rglob('*')):
        if not path.is_file():continue
        with path.open('rb') as handle:
            if handle.read(4)!=b'\x7fELF':continue
        report=subprocess.run(['/usr/bin/ldd',str(path)],capture_output=True,text=True,
            stdin=subprocess.DEVNULL,timeout=15,env={'PATH':'/usr/bin:/bin','LANG':'C','LC_ALL':'C'})
        result=report.stdout+report.stderr
        need('not found' not in result and (report.returncode==0 or
             'not a dynamic executable' in result or 'statically linked' in result),'runtime_contract_linker')
        for name in re.findall(r'(?:=>\s*)?(/[^\s()]+)',result):
            dependency=Path(name)
            if dependency.resolve().is_relative_to(package):continue
            need(dependency.is_file(),'runtime_contract_host_library')
            dependencies[str(dependency)]=file_digest(dependency)
    return [{'path':name,'sha256':sha} for name,sha in sorted(dependencies.items())]


def read_runtime_inputs(package,files):
    """Parse the exact byte-pinned input, not a canonical control record.

    Native assembly preserves the reviewed source file verbatim. Its raw
    inventory digest/size remain authoritative; formatting is not rewritten.
    All control, manifest and generated-proof readers still require canonical
    JSON through release_closure.load.
    """
    from release_closure import regular,digest
    import stat
    name='provenance/runtime-inputs.json';limit=16*1024*1024
    need(name in files,'runtime_inputs_missing:'+name)
    path,info=regular(Path(package),name,limit)
    with path.open('rb') as stream:raw=stream.read(limit+1)
    row=files[name]
    need(isinstance(row,dict) and type(row.get('bytes')) is int
         and len(raw)==info.st_size==row['bytes'] and digest(raw)==row.get('sha256')
         and stat.S_IMODE(info.st_mode)==row.get('mode'),'runtime_inputs_identity:'+name)
    def invalid(_=None):raise ValueError('runtime_inputs_json:'+name)
    def unique(pairs):
        result={}
        for key,value in pairs:
            if key in result:invalid()
            result[key]=value
        return result
    def finite(value):
        number=float(value)
        if not math.isfinite(number):invalid()
        return number
    try:value=json.loads(raw,object_pairs_hook=unique,parse_constant=invalid,parse_float=finite)
    except (json.JSONDecodeError,UnicodeDecodeError):invalid()
    need(isinstance(value,dict),'runtime_inputs_json:'+name)
    return value


def selected_versions(lock, target, lock_sha256):
    # read_runtime_inputs already compared the inventoried digest with the file.
    # Consult the trusted registry, never an adjacent package-supplied version table.
    import platform_contract
    return _selected_versions(lock, target, lock_sha256, platform_contract.target(target))


def _selected_versions(lock, target, lock_sha256, selected):
    need(lock_sha256 == selected['runtime_inputs']['sha256'] and lock['target'] == target,
         'runtime_contract_lock_identity')
    runtime = {normalized(row['name']): row['version'] for row in lock['wheels']
               if row['purpose'] == 'runtime'}
    backend = [row for row in lock['wheels'] if row['purpose'] == 'build']
    need(runtime.keys() == RUNTIME and len(lock['wheels']) == len(runtime) + 1,
         'runtime_contract_wheel_set')
    need(len(backend) == 1 and normalized(backend[0]['name']) == 'setuptools',
         'runtime_contract_build_backend')
    return runtime, backend[0]['version']


def runtime_contract(package, manifest, *, probe=True, features=None, predecessor=False):
    need(not predecessor or not probe, 'predecessor_probe_forbidden')
    from release_closure import load, code_modes
    package=Path(package).absolute();files={row['path']:row for row in manifest['files']}
    node = runtime_share(manifest) + NODE_SUFFIX
    need(node in files and all(path in files for path in REQUIRED),'runtime_contract_asset_missing')
    current = require_current_payload(package, manifest)
    clients=tunnel_clients(manifest)
    images={'python':PYTHON,'node':node}
    for name,path in TUNNEL_IMAGES.items():
        need((path in files)==(name in clients),'runtime_tunnel_inventory')
        if name in clients:images['cloudflared' if name=='cloudflare' else name]=path
    if 'openai' in clients:
        need({'runtime/openai/LICENSE','runtime/openai/NOTICE'}<=files.keys(),'runtime_contract_asset_missing')
    for path in images.values():
        need(files[path]['mode']==code_modes(manifest)[1],'runtime_contract_executable')
        with (package/path).open('rb') as handle:
            need(handle.read(4)==b'\x7fELF','runtime_contract_native_image')
    lock=read_runtime_inputs(package,files)
    proof=load(package/'runtime/provenance.json', expected=files['runtime/provenance.json']['sha256'],
               identity_error='runtime_contract_provenance')
    need(lock.get('schema')=='climax.portable-runtime-inputs/1' and lock.get('runtime_layout')=='climax.private-runtime/1'
         and lock.get('target')==manifest['platform'],'runtime_contract_layout')
    need(proof.get('schema')=='climax.portable-runtime-proof/1' and proof.get('inputs')==lock
         and proof.get('runtime_layout')=='climax.private-runtime/1','runtime_contract_provenance')
    require_python_selection(package,files,lock,proof.get('python_selection'))
    import platform_contract
    selected = (platform_contract.predecessor_target(package, manifest) if predecessor
                else platform_contract.target(manifest['platform']))
    versions, backend = _selected_versions(lock, manifest['platform'], files['provenance/runtime-inputs.json']['sha256'], selected)
    need(files[node]['sha256'] == selected['node_image_sha256'],
         'runtime_contract_image_binding')
    for key,path in images.items():
        need(proof[key]['path']==path and proof[key]['sha256']==files[path]['sha256'],'runtime_contract_image_binding')
    need(manifest.get('runtime_python')==proof['python'] and manifest.get('runtime_node')==proof['node'],'runtime_contract_launcher_binding')
    distributions={}
    for path in sorted((package/SITE).glob('*.dist-info/METADATA')):
        metadata=email.parser.BytesParser().parsebytes(path.read_bytes())
        name=normalized(metadata['Name']);need(name not in distributions,'runtime_contract_duplicate_distribution')
        distributions[name]=metadata['Version']
        if name not in {*RUNTIME,'setuptools','arch-gpt'}:
            continue
        record=path.with_name('RECORD');relative=record.relative_to(package).as_posix()
        need(relative in files,'runtime_contract_record_missing')
        # RECORD is not authority over hashes (the release manifest is); it is an
        # independently specified completeness list for every installed wheel.
        for row in csv.reader(io.StringIO(record.read_text())):
            need(len(row)==3 and row[0] and not Path(row[0]).is_absolute(),'runtime_contract_record')
            destination=(package/SITE/row[0]).resolve()
            need(destination.is_relative_to(package) and destination.relative_to(package).as_posix() in files,
                 'runtime_contract_wheel_payload_missing')
    need(all(distributions.get(name)==version for name,version in versions.items())
         and distributions.get('arch-gpt')=='0.10.0' and distributions.get('setuptools')==backend,'runtime_contract_distribution')
    notices=load(package/'provenance/native-dependencies.json', expected=files['provenance/native-dependencies.json']['sha256'],
                 identity_error='native_notices_identity')
    need(notices.get('schema')=='climax.native-dependency-notices/1' and notices.get('packages'),'native_notices_missing')
    for row in notices['packages']:
        need(row['license'] and row['notices'] and all(path in files for path in row['notices']),'native_notices_incomplete')
    if manifest.get('runtime_host_contract') is not None:
        import runtime_host
        contract=runtime_host.verify_contract(package,manifest,predecessor=predecessor)
        if probe:
            selected=runtime_host.features(['core'] if features is None else features)
            resolutions,dependencies=runtime_host._resolve(package,contract,selected)
            _,core=runtime_host._probes(package,selected,files,contract=contract)
            runtime_host._verify_probe_maps(package,contract,resolutions,dependencies,core)
        return {'layout':'climax.private-runtime/1','wheel_distributions':len(RUNTIME),'executable_probes':probe,
                'current_payload_checked':current['current_payload_checked'],'runtime_abi_contract':manifest['runtime_host_contract']['sha256']}
    if probe:
        need(manifest.get('host_dependencies')==elf_dependencies(package),'runtime_contract_host_closure_changed')
        env={'PATH':'/usr/bin:/bin','LANG':'C','LC_ALL':'C','PYTHONDONTWRITEBYTECODE':'1','PYTHONNOUSERSITE':'1'}
        def run(args):
            result=subprocess.run([str(a) for a in args],env=env,cwd='/',stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE,stderr=subprocess.PIPE,timeout=30)
            need(result.returncode==0 and len(result.stdout)+len(result.stderr)<=1048576,'runtime_contract_probe_failed')
            return result.stdout.decode().strip()
        script='import importlib,platform,sys;assert platform.python_version()==sys.argv[1];'+''.join(f'importlib.import_module({name!r});' for name in IMPORTS+['arch_gpt.configuration','arch_gpt.production_runner','arch_gpt._climax_verity.provision'])
        run([package/PYTHON,'-I','-B','-c',script,lock['python']['version']])
        if current['current_payload_checked']:
            # Fixed installed paths only, never the checkout, ambient Python
            # packages or an operator-selected module. Importing these modules
            # and parsing help performs no account/native/provider operation.
            probe_current_payload(package, manifest, run)
        run([package/PYTHON,'-I','-B','-m','pip','check'])
        need(run([package/node,'--version'])=='v'+lock['node']['version'],'runtime_contract_node_version')
        if 'cloudflare' in clients:need('cloudflared version '+lock['cloudflared']['version'] in run([package/CLOUDFLARED,'--version']),'runtime_contract_cloudflared_version')
        if 'openai' in clients:need(lock['openai']['version'] in run([package/OPENAI,'--version']),'runtime_contract_openai_version')
    return {'layout':'climax.private-runtime/1','wheel_distributions':len(RUNTIME),'executable_probes':probe,
            'current_payload_checked':current['current_payload_checked']}
