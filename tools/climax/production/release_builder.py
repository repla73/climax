"""Closed offline assembler shared by explicit development/native entrypoints.

Only build-native accepts a separately captured exact native target lock. It
emits a fresh unqualified target candidate; development output retains its
non-installable class. Neither path installs, signs or claims qualification.
"""
import argparse
import importlib.util
import json
import os
from pathlib import Path
import platform
import shutil
import subprocess

from release_closure import canonical, digest, file_digest, relative_path, verify_release, ROOT_READABLE
from release_compatibility import need
from runtime_payload import assemble, install_wheel, selected_lock
import inputs
import private_modules
from release_assembly import inventory, bind_compiled_capabilities, selected_compatibility
from completion_profile_source import RUST_COMPILE_INPUTS, SOURCE_PINS, verify_source

DISTRIBUTION_NOTICES = ('LICENSE', 'NOTICE', 'THIRD_PARTY.md')
ROOT_FILES = {*DISTRIBUTION_NOTICES,'Cargo.toml','Cargo.lock','rust-toolchain.toml','pyproject.toml','requirements-runtime.txt','package.json','package-lock.json','tsconfig.json','tsconfig.base.json'}
PREFIXES = ('crates/','packages/','schemas/','profiles/','src/','tools/climax/')
# Only explicitly pinned compiler inputs may extend the existing source roots.
REQUIRED_TEST_FIXTURES = frozenset(name for name in RUST_COMPILE_INPUTS
                                   if name.startswith('tests/'))
REQUIRED_SOURCE_FILES = ROOT_FILES | SOURCE_PINS.keys()
EXCLUDED = {'node_modules','dist','dist-real','.validation','.build-direct','__pycache__','build','arch_gpt.egg-info'}


def source_file(name):
    relative_path(name)
    need((name in ROOT_FILES or name in REQUIRED_TEST_FIXTURES or name.startswith(PREFIXES))
         and not EXCLUDED.intersection(Path(name).parts) and not name.endswith(('.pyc','.tsbuildinfo')), 'unbound_source_file:' + name)


def source_snapshot(raw, expected):
    need(digest(raw) == expected, 'source_snapshot_identity')
    value = json.loads(raw)
    need(set(value) == {'schema','base_revision','files'} and value['schema'] == 'climax.development-source/1', 'source_snapshot_format')
    seen = set()
    for row in value['files']:
        need(set(row) == {'path','sha256'}, 'source_snapshot_file')
        name = row['path']; source_file(name)
        need(name not in seen, 'duplicate_source_file'); seen.add(name)
    need(REQUIRED_SOURCE_FILES <= seen, 'source_snapshot_incomplete')
    verify_source(value)
    return value


def copy_snapshot(root, destination, manifest, expected):
    value = source_snapshot(manifest.read_bytes(), expected)
    copy_sources(root, destination, value)
    return value


def copy_sources(root, destination, value):
    destination.mkdir(mode=0o700)
    for row in value['files']:
        name = row['path']
        path = root/name
        need(path.is_file() and not path.is_symlink() and path.resolve().is_relative_to(root), 'source_file_type')
        raw = path.read_bytes()
        need(digest(raw) == row['sha256'], 'source_changed:' + name)
        target = destination/name
        target.parent.mkdir(parents=True,exist_ok=True,mode=0o700)
        target.write_bytes(raw)


def verify_build_lock(lock, roots):
    need(set(lock) == {'schema','target','qualification','files','rust_version','node_version','compiler','archiver','sqlite_source_sha256'}, 'development_build_lock')
    need(lock['schema'] == 'climax.development-build-inputs/1' and lock['target'] == 'linux-x86_64-glibc' and lock['qualification'] == 'development_only', 'development_build_target')
    from target_build import selected_node
    need(lock['rust_version'] == '1.98.1' and lock['node_version'] == selected_node(lock['target'])['version'], 'development_toolchain_version')
    need(set(roots) == {'rust','node','sqlite'}, 'development_toolchain_roots')
    records = []
    for row in lock['files']:
        need(set(row) == {'root','path','sha256'}, 'development_toolchain_file')
        path = Path(row['path']) if row['root'] == 'system' else Path(roots[row['root']])/relative_path(row['path'])
        need(path.is_file() and file_digest(path) == row['sha256'], 'development_toolchain_changed:' + str(path))
        records.append(path)
    need(Path(roots['rust'])/'bin/rustc' in records and Path(roots['rust'])/'bin/cargo' in records and Path(roots['node'])/'bin/node' in records and Path(lock['compiler']) in records and Path(lock['archiver']) in records, 'development_toolchain_incomplete')
    return lock


def build_environment(args, roots, lock, *, rust_target=None):
    """Exact offline compiler environment, including cache relocation inputs."""
    tools = lock['tools'] if rust_target is not None else lock
    env = {
        'PATH': f"{roots['rust']}/bin:{roots['node']}/bin:/usr/bin:/bin",
        'HOME': str(args.scratch/'home'), 'TMPDIR': str(args.scratch), 'LANG': 'C', 'LC_ALL': 'C',
        'CARGO_HOME': str(args.cargo_home), 'CARGO_TARGET_DIR': str(args.scratch/'cargo'),
        'CARGO_NET_OFFLINE': 'true', 'CARGO_INCREMENTAL': '0',
        'CARGO_BUILD_JOBS': str(lock['cargo_jobs']) if rust_target is not None else '2',
        'RUSTC': roots['rust']+'/bin/rustc', 'RUSTDOC': roots['rust']+'/bin/rustdoc',
        'RUSTFLAGS': (f"--sysroot={roots['rust']} --remap-path-prefix={args.scratch}=/climax-build"
                      f" --remap-path-prefix={args.source}=/climax-source"),
        'SQLITE3_LIB_DIR': roots['sqlite']+'/lib', 'SQLITE3_INCLUDE_DIR': roots['sqlite']+'/include',
        'SQLITE3_STATIC': '1', 'CC': tools['compiler'], 'AR': tools['archiver'],
        'SOURCE_DATE_EPOCH': '315532800', 'PYTHONDONTWRITEBYTECODE': '1', 'PYTHONNOUSERSITE': '1',
    }
    if rust_target is not None:
        env['CARGO_TARGET_' + rust_target.upper().replace('-', '_') + '_LINKER'] = tools['compiler']
    return env


def main(*, native=False, development=None):
    from runtime_contract import TUNNEL_IMAGES, elf_dependencies, tunnel_clients
    p = argparse.ArgumentParser(description=('Build a fresh native-separated target candidate.' if native else 'Build a non-installable development bundle.'))
    for name in ['source','source-manifest','build-lock','toolchain-roots','runtime-lock','archive-cache','npm-cache','cargo-home','scratch','out']:
        p.add_argument('--'+name,required=True,type=Path)
    p.add_argument('--source-manifest-sha256',required=True)
    p.add_argument('--code-layout',choices=[ROOT_READABLE],default=ROOT_READABLE if native else None,
                   help='Shared code requires root custody at install; does not imply qualification.')
    if native:
        p.add_argument('--tunnel-client',choices=sorted(TUNNEL_IMAGES),action='append',
                       help='Bundle this private tunnel client. Repeat for both clients or omit for a local installation.')
        p.add_argument('--include-administrative-helper',action='store_true',
                       help='Include inactive administrative helper candidate assets; never install, enable, or grant host-root authority.')
        p.add_argument('--build-lock-sha256',required=True)
        p.add_argument('--runtime-lock-sha256',required=True)
        p.add_argument('--broker-store-format',choices=['climax.broker-store/1','climax.broker-store/2'],
                       default='climax.broker-store/2',
                       help='Fresh native installations default to /2; explicitly select /1 for a matching legacy update/repair package. Never a migration.')
        p.add_argument('--native-reuse',type=Path,help='Exact reviewed prior native-build evidence bundle; all other assembly runs fresh.')
        p.add_argument('--native-reuse-sha256',help='Reviewed SHA256 of the bundle manifest; required with --native-reuse.')
        p.add_argument('--stage-reuse',type=Path,help='Exact stage for the fixed Authority/lifecycle or isolated-Python correction.')
        p.add_argument('--stage-reuse-python-only',action='store_true',help='Fixed isolated Python entry correction; preserve every native image and receipt-bound origin evidence.')
        p.add_argument('--stage-reuse-sha256',help='Reviewed original manifest SHA256; required with --stage-reuse.')
        p.add_argument('--stage-reuse-receipt',type=Path,help='Retained original stage build receipt.')
        p.add_argument('--stage-reuse-receipt-sha256',help='Reviewed SHA256 of that original receipt.')
        p.add_argument('--cargo-cache',type=Path,help='Pinned trusted Cargo cache inventory; copied privately before a normal build.')
        p.add_argument('--cargo-cache-sha256',help='Exact inventory SHA256; required with --cargo-cache.')
    args = p.parse_args()
    clients=sorted(TUNNEL_IMAGES) if not native else sorted(set(args.tunnel_client or []))
    if native and args.stage_reuse is not None:
        need(args.tunnel_client is None,'stage_reuse_preserves_provider_payload')
    need(platform.system() == 'Linux' and (native or platform.machine() == 'x86_64') and os.getuid() == os.geteuid() != 0, 'development_build_platform')
    args.source = args.source.resolve(); args.out = args.out.absolute(); args.scratch = args.scratch.absolute()
    if development is not None:
        need(native, 'development_workspace_native_only')
        development.configure(args)
    else:
        need(not args.out.exists() and not args.scratch.exists() and not args.out.is_relative_to(args.scratch) and not args.scratch.is_relative_to(args.out), 'development_build_directories')
    # Use one admitted set of bytes for parsing, reuse decisions and provenance.
    admitted = {name: getattr(args, name).read_bytes() for name in
                ('build_lock', 'runtime_lock', 'toolchain_roots', 'source_manifest')}
    build_raw = admitted['build_lock']
    runtime_raw = admitted['runtime_lock']
    source_raw = admitted['source_manifest']
    if native:
        need(digest(build_raw) == args.build_lock_sha256, 'target_build_lock_identity')
        need(digest(runtime_raw) == args.runtime_lock_sha256, 'target_runtime_lock_identity')
    build_lock = json.loads(build_raw)
    roots = json.loads(admitted['toolchain_roots'])
    if development is not None:
        development.record_inputs(admitted, roots, PREFIXES)
    if native:
        import target_build
        import platform_contract
        need((args.native_reuse is None)==(args.native_reuse_sha256 is None),'native_reuse_arguments')
        need(not args.include_administrative_helper or args.native_reuse is None and args.stage_reuse is None,
             'administrative_helper_requires_fresh_candidate_build')
        stage_options=[args.stage_reuse,args.stage_reuse_sha256,args.stage_reuse_receipt,args.stage_reuse_receipt_sha256]
        need(all(value is None for value in stage_options) or all(value is not None for value in stage_options),'stage_reuse_arguments')
        need(not args.stage_reuse_python_only or args.stage_reuse is not None and args.cargo_cache is None,'stage_reuse_python_arguments')
        need(args.stage_reuse is None or args.native_reuse is None and (args.stage_reuse_python_only or args.cargo_cache is not None),'stage_reuse_requires_cache_not_native_reuse')
        need(args.stage_reuse is None or build_lock['cargo_jobs']==2,'stage_reuse_jobs')
        need((args.cargo_cache is None)==(args.cargo_cache_sha256 is None),'cargo_cache_arguments')
        need(args.cargo_cache is None or args.native_reuse is None,'cargo_cache_not_binary_reuse')
        target_build.verify(build_lock,roots,args.source,runtime_lock=args.runtime_lock,scratch=args.scratch.parent)
    else:
        verify_build_lock(build_lock,roots)
    lock = selected_lock(runtime_raw)
    need(lock['target'] == build_lock['target'], 'runtime_build_target_mismatch')
    snapshot = source_snapshot(source_raw, args.source_manifest_sha256)
    if development is None:
        args.scratch.mkdir(mode=0o700)
        source = args.scratch/'source'
        copy_sources(args.source, source, snapshot)
    else:
        source = args.source
        development.verify_source(snapshot)
    selected_format = args.broker_store_format if native else 'climax.broker-store/1'
    compatibility_bytes = selected_compatibility(source, selected_format)
    need(digest((source/'tools/climax/sqlite.json').read_bytes()) == build_lock['sqlite_source_sha256'], 'sqlite_source_changed')
    import platform_contract
    selected=platform_contract.target(lock['target'])
    npm_target={'os':'linux','cpu':selected['npm_cpu'],'libc':'glibc'}
    npm = inputs.verify_npm(args.source,args.npm_cache,npm_target)
    cargo = inputs.verify_cargo(source,args.cargo_home)
    if development is None:
        (source/'node_modules').symlink_to(args.source/'node_modules',target_is_directory=True)
    env = build_environment(args, roots, build_lock, rust_target=selected['rust_target'] if native else None)
    if native:
        for ancestor in [source, *source.parents]:
            need(not any((ancestor/'.cargo'/name).exists() for name in ['config','config.toml']), 'ambient_cargo_config')
    if development is not None:
        from development_workspace import GIT_ENV
        env.update(GIT_ENV)
    (args.scratch/'home').mkdir(mode=0o700,exist_ok=development is not None)
    def run(command,**kwargs):
        if development is not None:
            return development.run(command,cwd=source,env=env,**kwargs)
        return subprocess.run([str(item) for item in command],cwd=source,env=env,check=True,**kwargs)
    binaries=['climax-broker-service','climax-supervisor-service','climax-authority','climax-admin']
    packages=['climax-broker','climax-supervisor','climax-coordinator']
    if (source/'crates/helper/src/bin/climax-workload-launcher.rs').exists():
        binaries.append('climax-workload-launcher');packages.append('climax-helper')
    if native and args.include_administrative_helper:
        need((source/'crates/helper/src/bin/climax-admin-launcher.rs').is_file(), 'administrative_helper_source_missing')
        binaries.append('climax-admin-launcher')
        if 'climax-helper' not in packages: packages.append('climax-helper')
    cargo_command=[roots['rust']+'/bin/cargo','build','--release','--frozen','--offline']
    for name in packages: cargo_command += ['-p',name]
    for name in binaries: cargo_command += ['--bin',name]
    if development is not None:
        development.bind_cache(build_lock=build_raw,runtime_lock=runtime_raw,
            roots=admitted['toolchain_roots'],cargo=cargo,npm={k:v for k,v in npm.items() if k!='members'},
            command=cargo_command,environment=env,snapshot=snapshot)
    stage=None; selected_out=args.out
    python_refresh=native and args.stage_reuse_python_only
    if native and args.stage_reuse is not None:
        import stage_reuse
        stage=stage_reuse.prepare(args.stage_reuse,args.stage_reuse_sha256,
            args.stage_reuse_receipt,args.stage_reuse_receipt_sha256,source_raw=source_raw,
            build_lock_raw=build_raw,runtime_lock_raw=runtime_raw,
            cargo=cargo,npm={k:v for k,v in npm.items() if k!='members'},
            command=cargo_command,environment=env,compatibility=compatibility_bytes,python_only=python_refresh)
        # No partially assembled directory occupies the selected stage name.
        # The same-filesystem rename occurs only after the common final verifier.
        args.out=stage_reuse.construction(selected_out,stage['stage'])
    cache_proof=None
    if native and args.cargo_cache is not None:
        import cargo_cache
        cache=cargo_cache.validate(args.cargo_cache,args.cargo_cache_sha256,
            target=lock['target'],build_lock_raw=build_raw,
            cargo_lock_raw=(source/'Cargo.lock').read_bytes(),cargo=cargo,
            environment=env,command=cargo_command)
        cache_proof=cargo_cache.seed(cache,args.scratch/'cargo')
        cache_proof['local_packages_cleaned']=cargo_cache.clean_local_packages(run,roots['rust']+'/bin/cargo',source,snapshot)
    if stage is None:
        args.out.mkdir(mode=0o700)
        for name in ['bin','provenance','licenses','application']:
            (args.out/name).mkdir(mode=0o700)
    else:
        stage_reuse.copy_stage(stage,args.out)
    for name in DISTRIBUTION_NOTICES:
        shutil.copyfile(source/name, args.out/'licenses'/name)
    shutil.copyfile(source/'tools/climax/production/native-notices/GPL-3.0.txt',
                    args.out/'licenses/GPL-3.0.txt')
    # Resolve the complete verified dependency notice closure before expensive
    # runtime assembly or compilation; missing notices remain a hard failure.
    if not python_refresh:
        native_metadata=json.loads(run([roots['rust']+'/bin/cargo','metadata','--frozen','--offline','--format-version','1','--filter-platform',selected['rust_target']],capture_output=True,text=True).stdout)
    if stage is not None:
        if python_refresh:
            graph=stage['native_evidence']
            cargo_command=[]
        else:
            graph=stage_reuse.verify_graph(native_metadata,source,snapshot,
                json.loads((args.out/'provenance/native-dependencies.json').read_bytes()))
            cargo_command=stage_reuse.authority_command(roots['rust']+'/bin/cargo')
        clients=tunnel_clients(stage['manifest'])
        proof=json.loads((args.out/'runtime/provenance.json').read_bytes())
        private_module_proof=stage['old_proof']['private_modules']
        application_wheel=stage['old_proof']['application_wheel']
    else:
        notice_spec=importlib.util.spec_from_file_location('climax_native_notices',source/'tools/climax/production/native-notices.py')
        notice_module=importlib.util.module_from_spec(notice_spec);notice_spec.loader.exec_module(notice_module)
        notice_module.collect(source,args.cargo_home,args.out,native_metadata)
        proof = assemble(lock,args.archive_cache,args.out/'runtime',source/'requirements-runtime.txt',clients=clients)
    python = args.out/'runtime/python/bin/python3.13'; node = args.out/'runtime/node/bin/node'
    native_compile=None
    if native and args.native_reuse is not None:
        import native_reuse
        native_compile=native_reuse.import_binaries(args.native_reuse,args.native_reuse_sha256,
            source=source,snapshot=snapshot,source_manifest_sha256=args.source_manifest_sha256,
            build_lock_raw=build_raw,runtime_sha=args.runtime_lock_sha256,cargo=cargo,
            command=cargo_command,environment=env,
            locations={'source':str(args.source),'scratch':str(args.scratch),'cargo_home':str(args.cargo_home)},
            binaries=binaries,output=args.out)
    elif not (stage is not None and stage.get('python_only')):
        run(cargo_command)
        for name in (['climax-authority'] if stage is not None else binaries):
            shutil.copyfile(args.scratch/'cargo/release'/name,args.out/'bin'/name)
            (args.out/'bin'/name).chmod(0o700)
    if stage is not None:
        derivation=stage_reuse.record(stage,args.out,source,graph,cargo_command,env)
        native_compile={'mode':'python-only' if python_refresh else 'authority-only',
                        'cargo_ran_in_this_assembly':not python_refresh,
                        'rebuilt':[] if python_refresh else derivation['authority'],
                        'reused_native':derivation['reused_native']}
    else:
        run([node,'tools/climax/m08-build.mjs','packages/ingress/bundle',node,
             'linux-'+selected['machine']+'-candidate' if native else 'linux-x86_64-development'])
        need((source/'packages/ingress/bundle/provider-bridge.mjs').is_file(), 'provider_bridge_not_built')
        need((source/'packages/ingress/bundle/local-cli.mjs').is_file(), 'local_cli_not_built')
        private_module_proof=private_modules.prepare(source)
        wheel_directory=args.scratch/'wheel';wheel_directory.mkdir(mode=0o700)
        run([python,'-I','-B','-c',"import setuptools.build_meta as b,sys,sysconfig; print(b.build_wheel(sys.argv[1], config_settings={'--build-option':['--plat-name='+sysconfig.get_platform().replace('-','_').replace('.','_')]}))",wheel_directory])
        wheels=list(wheel_directory.glob('*.whl'));need(len(wheels)==1,'application_wheel')
        app=install_wheel(wheels[0],args.out/'runtime/python')
        application_wheel=dict(app,sha256=file_digest(wheels[0]))
    python = args.out/'runtime/python/bin/python3.13'
    run([python,'-I','-B','-m','pip','check'],stdout=subprocess.PIPE)
    # Installed package imports prove it is usable without this checkout/cache.
    run([python,'-I','-B','-c','import sys; from pathlib import Path; import arch_gpt.configuration, arch_gpt.production_runner, arch_gpt._climax_verity.provision, uvicorn, cryptography, jsonschema; from arch_gpt.runtime_root import resolve_runtime_root; assert resolve_runtime_root() == Path(sys.prefix)/"share/climax"; assert Path(arch_gpt.configuration.__file__).is_relative_to(Path(sys.prefix))'],stdout=subprocess.PIPE)
    # Maintained provider code already resolves this admitted private Node.
    # With Pi/Direct unselected, keeping a second standalone Node is redundant.
    from runtime_contract import NODE as node_relative
    need(file_digest(args.out/node_relative) == proof['node']['sha256'],'private_node_binding')
    if stage is None:
        (args.out/node_relative).chmod(0o700)
        proof['node']['path']=node_relative
        shutil.rmtree(args.out/'runtime/node')
        (args.out/'runtime/provenance.json').write_bytes(canonical(proof))
        shutil.copyfile(source/'packages/ingress/bundle/provider-bridge.mjs',args.out/'application/provider-bridge.mjs')
        shutil.copyfile(source/'packages/ingress/bundle/local-cli.mjs',args.out/'application/local-cli.mjs')
        from runtime_contract import PORTABLE_FILES
        for name in ['host.py','upgrade.py','activation.py','broker_migration_activation.py','broker_migration_publication.py','broker_migration_controller.py','broker_history.py','completion_storage.py','installer_checkpoint.py','completion_profile_source.py','legacy_storage_maintenance.py','storage_cli.py','native_setup.py','release_compatibility.py','release_closure.py','runtime_contract.py','compatibility.json','install.py','collection.py','facade.py','platform_contract.py','elf_contract.py','runtime_host.py','setup.py','setup_questions.py','guided_update_abort.py','continuity_recovery.py','installer_storage.py','installer_capacity.py','installer_state_adapter.py','installer_storage_migration.py','installer_storage_recovery.py','material_volume.py','local_cli.py','guided_connections.py','operator_service.py','provider_enrollment.py','guided_access.py',*PORTABLE_FILES,'release_delivery.py']:
            shutil.copyfile(source/'tools/climax/production'/name,args.out/name)
        # The historic module names are part of the /7 reader contract. Only
        # their read-only receipt implementations are needed by the application.
        for reader,installed in [('completion_ordinary_receipt.py','completion_profile_qualify.py'),
                                 ('completion_native_receipt.py','completion_profile_native.py')]:
            shutil.copyfile(source/'tools/climax/production'/reader,args.out/installed)
        if clients==sorted(TUNNEL_IMAGES):
            # P2 requires this exact module name when validating its successor.
            name='qualification_controller_dispatch.py'
            shutil.copyfile(source/'tools/climax/production'/name,args.out/name)
        # The exact selected declaration was chosen before compilation; both closed
        # declarations are compiled into the native owner. Never synthesize metadata.
        (args.out/'compatibility.json').write_bytes(compatibility_bytes)
        shutil.copyfile(source/'schemas/climax/v1/linux-targets.json',args.out/'linux-targets.json')
        if native and args.include_administrative_helper:
            shutil.copyfile(source/'schemas/climax/v1/linux-host-root-profile.json',args.out/'linux-host-root-profile.json')
            shutil.copyfile(source/'tools/climax/production/admin_installation.py',args.out/'admin_installation.py')
        shutil.copytree(source/'tools/climax/production/services',args.out/'services')
        run([env['CC'],'-std=c11','-O2','-Wall','-Wextra','-Werror','-fPIE','-pie','-Wl,-z,relro,-z,now',
             'tools/climax/production/climax.c','-o',args.out/'bin/climax'])
    # Exercise the actual shipped interpreter and installer after copying
    # or reusing the stage. Import success alone does not verify its SQLite.
    run([python,'-I','-B','-c','import sys; sys.path.insert(0,sys.argv[1]); '
         'from installer_storage import capacity_runtime; capacity_runtime()',args.out])
    run([args.out/'bin/climax','--help'],stdout=subprocess.PIPE)
    run([args.out/'bin/climax','--version'],stdout=subprocess.PIPE)
    # Do not silently enable unsupported Pi/Direct modules. Their retained-image
    # closures are assembled by the qualified production path when selected.
    bind_compiled_capabilities(args.out)
    abi_contract=None
    if native:
        import runtime_host
        abi_contract=runtime_host.build_contract(args.out,lock['target'],selected={'core','tailscale',*clients})
        (args.out/runtime_host.ASSET).write_bytes(canonical(abi_contract))
        _,host_rows=runtime_host._resolve(args.out,abi_contract,sorted(abi_contract['features']))
        deps=[{'path':row['path'],'sha256':row['sha256']} for row in host_rows]
    else:
        deps=elf_dependencies(args.out)
    required=['bin/'+name for name in binaries]+['runtime/python/bin/python3.13',node_relative,
        'application/provider-bridge.mjs','application/local-cli.mjs',*[TUNNEL_IMAGES[name] for name in clients]]
    providers={name:{'artifacts':['application/provider-bridge.mjs']+([TUNNEL_IMAGES[name]] if name in TUNNEL_IMAGES else []),
                     'host_shared':['tailscaled-localapi'] if name=='tailscale' else [],'credential_policy':'external-scoped-reference'}
               for name in [*clients,'tailscale']}
    (args.out/'runtime-closure.json').write_bytes(canonical({'schema':'climax.runtime-closure/2','layout':'climax.private-runtime/1','platform':lock['target'],'required_files':required,'host_dependencies':deps,'unresolved':[],'providers':providers}))
    (args.out/'provenance/source.json').write_bytes(source_raw if native else canonical(snapshot))
    (args.out/'provenance/runtime-inputs.json').write_bytes(runtime_raw)
    build_proof={'schema':'climax.native-target-build-proof/1' if native else 'climax.development-build-proof/1','build_lock':build_lock,'source_manifest_sha256':args.source_manifest_sha256,
        'npm':{k:v for k,v in npm.items() if k!='members'},'cargo':cargo,'private_modules':private_module_proof,'application_wheel':application_wheel,
        'cargo_command':[word.replace(roots['rust'],'<rust>') for word in cargo_command]}
    if stage is not None:build_proof['stage_reuse']={'path':stage.get('prefix',stage_reuse.PREFIX)+'derivation.json','sha256':digest(canonical(derivation))}
    if native_compile is not None:build_proof['native_compile']=native_compile
    if cache_proof is not None:build_proof['cargo_cache']=cache_proof
    if development is not None:
        build_proof['development_workspace']=development.proof()
        development.write_provenance(args.out)
    (args.out/'provenance/build-inputs.json').write_bytes(canonical(build_proof))
    if native:
        target_build.verify(build_lock,roots,args.source,runtime_lock=args.runtime_lock,scratch=args.scratch)
    else:
        verify_build_lock(build_lock,roots)
    need(inputs.verify_cargo(source,args.cargo_home)==cargo,'cargo_input_drift')
    need(inputs.verify_npm(args.source,args.npm_cache,npm_target) == npm,'npm_input_drift')
    for row in snapshot['files']:
        need(file_digest(args.source/row['path']) == row['sha256'],'source_input_drift')
    if development is not None:
        development.verify_source(snapshot)
    for name, raw in admitted.items():
        need(getattr(args, name).read_bytes() == raw, 'build_input_drift:' + name)
    if native:
        (args.out/'provenance/native-target-build-lock.json').write_bytes(build_raw)
        (args.out/'provenance/sqlite-target-contract.json').write_bytes(canonical(build_lock['sqlite']))
    manifest={'schema':'climax.linux-release/1','platform':lock['target'],'qualification':'development_only','profile':'climax-source-development-no-execution',
              'trust':'exact_reviewed_manifest_digest_required',
              'runtime_python':proof['python'],'runtime_node':proof['node'],'installer':{'schema':'climax.installer-assets/1','entrypoint':'bin/climax',
              'native_bootstrap':(args.out/'runtime/python/lib/python3.13/site-packages/arch_gpt/native_bootstrap.py').is_file()},
              'host_dependencies':deps,'files':inventory(args.out,args.code_layout)}
    if native and (stage is None or 'tunnel_clients' in stage['manifest']):manifest['tunnel_clients']=clients
    from installer_state_adapter import STORAGE_CONTRACT
    manifest['installer_storage_contract']=STORAGE_CONTRACT
    from install import guided_update_reader_contract,guided_reactivation_reader_contract
    manifest['guided_update_contract']=guided_update_reader_contract(manifest)
    manifest['guided_reactivation_contract']=guided_reactivation_reader_contract(manifest)
    if native:
        manifest['runtime_host_contract']={'schema':runtime_host.SCHEMA,'path':runtime_host.ASSET,'sha256':digest(canonical(abi_contract))}
        manifest['qualification']=platform_contract.CANDIDATE
        manifest['profile']=selected['separated_profile']['ref']
        manifest['target_build']={'schema':'climax.native-target-build/1',
            'registry_sha256':platform_contract.REGISTRY_SHA256,'build_lock_sha256':args.build_lock_sha256,
            'runtime_lock_sha256':args.runtime_lock_sha256,'sqlite_contract_sha256':digest(canonical(build_lock['sqlite']))}
        platform_contract.require_target_build(manifest)
        platform_contract.require_target_provenance(args.out,manifest)
        from completion_storage import load_release_profile
        if args.include_administrative_helper:
            load_release_profile(args.out, manifest, administrative=True)
        manifest['storage_defaults'] = load_release_profile(args.out, manifest)

    if args.code_layout is not None:
        manifest['code_layout']=args.code_layout
        if stage is None:args.out.chmod(0o755)
    raw=canonical(manifest);(args.out/'manifest.json').write_bytes(raw);(args.out/'manifest.json').chmod(0o444 if args.code_layout == ROOT_READABLE else 0o400)
    identity=digest(raw);verify_release(args.out,identity)
    from release_closure import require_runtime_closure
    require_runtime_closure(args.out,manifest)
    if stage is not None:
        stage_reuse.verify_result(stage,args.out,manifest)
        args.out.chmod(0o755)
        stage_reuse.select(args.out,selected_out)
        args.out=selected_out
    if development is not None:
        development.complete(identity)
    print(json.dumps({'manifest_sha256':identity,'qualified':False,'artifact_class':manifest['qualification'],'platform':lock['target'],'files':len(manifest['files']),'bytes':sum(row['bytes'] for row in manifest['files']),'unresolved':[]}))


if __name__=='__main__':
    main()
