"""Package-relative command facade over the existing control/lifecycle owners."""
import json
import os
from pathlib import Path
import sys
import subprocess
from contextlib import contextmanager

PACKAGE=Path(__file__).absolute().parent
sys.path.insert(0,str(PACKAGE))


def _installed_records():
    from install import System, CONFIG, file_bytes
    from release_compatibility import need
    system=System();locator_raw=file_bytes(CONFIG/'installation.json',system,mode=0o644)
    locator=json.loads(locator_raw)
    need(locator.get('schema')=='climax.installation-locator/1','installation_locator')
    roles=locator['accounts'];need(os.getuid()==os.geteuid()==roles['host']['uid'],'native_control_owner_required')
    system.allowed_owners=frozenset({0,roles['host']['uid']})
    root=Path(locator['layout']['host_root'])
    record_raw=file_bytes(root/'installation.json',system,uid=roles['host']['uid'],mode=0o600)
    from install import staged_dispatch_record
    record=staged_dispatch_record(locator,json.loads(record_raw))
    need(record['hostname']==locator['hostname'] and record.get('release_store')==locator['layout']['release_store'],
         'installation_binding')
    release=Path(record['release_store'])/record['release']
    return locator,record,release,(locator_raw,record_raw)


def _require_installed_manifest(locator,record,release,manifest):
    from release_compatibility import need
    from platform_contract import require_runtime_manifest
    need(locator.get('purpose','production')==record.get('purpose','production'),'installation_purpose_changed')
    from platform_contract import read_qualification
    evidence=read_qualification(release,record['release'],expected_sha256=record['qualification_sha256']) if record.get('qualification_sha256') else None
    require_runtime_manifest(manifest,record['release'],purpose=record.get('purpose','production'),qualification=evidence['record'] if evidence else None)


def installed():
    from release_closure import verify_installed_code
    locator,record,release,_=_installed_records()
    manifest=verify_installed_code(release,record['release'])
    _require_installed_manifest(locator,record,release,manifest)
    return locator,record,release,manifest


def _checked_installed_selection(code,release,records,*,preparing_cancel=False):
    from release_compatibility import need
    # Reject a fork/credential change before rereading mutable records.
    code._live()
    locator,record,current,current_records=_installed_records()
    need(current==release and current_records==records,'installation_binding_changed')
    if preparing_cancel:
        # The facade just hashed the complete release and checked its snapshot.
        # This copy is for endpoint preparation only. invoke() rechecks every
        # member under the cancellation lease before sending any bytes.
        need(current==code._package and record['release']==code._expected,'installed_code_changed')
        manifest=code.manifest
    else:
        manifest=code.check(current,record['release'])
    _require_installed_manifest(locator,record,current,manifest)
    control_session(locator)
    return locator,record,current,manifest


@contextmanager
def _installed_policy_read_scope():
    from release_closure import installed_code_scope
    locator,record,release,records=_installed_records()
    with installed_code_scope(release,record['release']) as code:
        manifest=code.manifest
        _require_installed_manifest(locator,record,release,manifest)
        context=None
        if release==PACKAGE:
            # Import selected client code only after its full hash/custody pass.
            # A retained old facade redirects without importing its own client.
            from local_cli import _PolicyReadScope
            context=_PolicyReadScope(code,release,records)
        try:
            yield context,(locator,record,release,manifest)
            if context is None:_checked_installed_selection(code,release,records)
            else:context.inputs()
        finally:
            if context is not None:context._closed=True


def _policy_json_current(arguments):
    """Only the exact ordinary readonly command may share this live scope."""
    if arguments!=['policy','--json'] or not os.getuid()==os.geteuid()>0:return None
    from install import System, CONFIG
    if not System().path(CONFIG/'installation.json').exists():return None
    command=None
    try:
        with _installed_policy_read_scope() as (context,inputs):
            _,_,release,manifest=inputs
            if release!=PACKAGE:
                python=str(release/manifest['runtime_python']['path'])
                command=[python,'-I','-B',str(release/'facade.py'),*arguments]
            else:
                from local_cli import _policy_catalog_from_scope
                result=_policy_catalog_from_scope(context)
        # Neither output nor a selected-release exec can outlive unchecked
        # custody. A new process independently establishes its own full scope.
        if command is not None:
            os.execv(command[0],command)
            raise AssertionError('selected release exec returned')
        print(json.dumps(result,sort_keys=True));return 0
    except (ValueError,OSError,KeyError,TypeError) as exc:
        print(json.dumps({'error':getattr(exc,'code',str(exc)) or 'unavailable'},sort_keys=True))
        return 2


def control_session(locator):
    """Configuration must use the installed account in a refreshed login session."""
    from release_compatibility import need
    role=locator['accounts']['operator'];group=locator['native_group']
    need(os.getuid()==os.geteuid()==role['uid'],'native_control_owner_required')
    need(group['name']=='climax-api' and group['members']==[role['name']], 'installation_group_changed')
    if group['gid'] not in {os.getgid(),os.getegid(),*os.getgroups()}:
        raise SystemExit('CLImax control group is not active in this shell. Sign out and start a new login session as '+role['name']+', then retry. Installation does not change existing shell groups.')


def configuration_session(*, materials=False):
    from install import System, CONFIG, file_bytes
    system=System();locator=json.loads(file_bytes(CONFIG/'installation.json',system,mode=0o644))
    control_session(locator)
    if materials and os.getegid()!=locator['native_group']['gid']:
        raise SystemExit('CLImax material custody requires the installed control API group as the effective group. Use the privileged, fixed climax install materials COMMAND --checkpoint PATH workflow; it selects the installed control identity. Existing login-shell primary groups are not changed.')


def dispatch_current(arguments,system=None):
    """Resolve the existing installed binding before running a normal command.

    The PATH launcher is a projection updated in the stopped cohort. There is no
    second current pointer. Code selection verifies the current
    immutable package without treating dispatch as native execution admission;
    each command still uses its existing tuple/lease/permission checks. This also
    keeps a stopped update/recovery reachable after external OS-library changes.
    """
    from install import System, CONFIG, installed_inputs
    system=system or System()
    if not system.path(CONFIG/'installation.json').exists():return
    if os.getuid()==os.geteuid()==0:
        locator,record,release,manifest=installed_inputs(system,dispatch=True)
    else:locator,record,release,manifest=installed()
    if release==PACKAGE:return
    python=release/manifest['runtime_python']['path']
    os.execv(str(python),[str(python),'-I','-B',str(release/'facade.py'),*arguments])


def _execution_current(arguments):
    """Hold one full code proof through ordinary execution-client dispatch."""
    if not arguments or arguments[0] not in ('run','operation','files') or not os.getuid()==os.geteuid()>0:
        return None
    from install import System, CONFIG
    if not System().path(CONFIG/'installation.json').exists():return None
    from release_closure import installed_code_scope
    context=None
    try:
        locator,record,release,records=_installed_records()
        with installed_code_scope(release,record['release']) as code:
            _require_installed_manifest(locator,record,release,code.manifest)
            if release==PACKAGE:
                # Selected client code is imported only after its full proof.
                from local_cli import _ExecutionScope, main as local_main, render, report_refusal, transport_failure
                context=_ExecutionScope(code,release,records)
                try:result,args=local_main(arguments,_execution=context)
                finally:context._closed=True
            else:
                _,_,_,manifest=_checked_installed_selection(code,release,records)
                python=str(release/manifest['runtime_python']['path'])
                command=[python,'-I','-B',str(release/'facade.py'),*arguments]
        if context is not None:
            render(result,args)
            return 2 if 'error' in result else 0
        # A scope never crosses exec; the selected process verifies afresh.
        os.execv(python,command)
        raise AssertionError('selected release exec returned')
    except (ValueError,OSError,KeyError,TypeError) as exc:
        result=transport_failure(context._mutation_id,True) if context is not None and context._mutation_id is not None else \
               {'error':getattr(exc,'code',str(exc)) or 'unavailable'}
        if arguments[0]=='files' and 'operation_id' in result:
            from local_cli import file_guidance
            result['request_id']=result.pop('operation_id')
            result['guidance']=file_guidance(result['request_id'])
        if context is not None:
            report_refusal(result, '--json' in arguments)
        else:
            print(json.dumps(result,sort_keys=True),
                  file=sys.stdout if '--json' in arguments else sys.stderr)
        return 2


def _readonly_current(arguments):
    """Trusted-install observation only for exact terminal readonly commands.

    No selection or verification token leaves this function. Held selected
    manifest, code-entrypoint and mutable binding custody encloses computation;
    output and any selected-release exec happen only after all scopes exit.
    Ordinary owner subprocesses independently prove their own readonly custody.
    Legacy activation-status remains the full forensic route when guided setup
    has no public progress projection; it is outside this latency contract.
    """
    status_args=[['status'],['status','--json']]
    connection_args=[['configure','status'],['configure','status','--json']]
    if arguments not in status_args+connection_args:return None
    from install import System, CONFIG, installed_observation_scope
    system=System()
    if not system.path(CONFIG/'installation.json').exists():return None
    if arguments[0]=='status' and not system.path(CONFIG/'setup-status.json').exists():return None
    root=os.getuid()==os.geteuid()==0
    # configure status is privileged; its existing parser/lease refusal remains
    # the route for ordinary users, unusual options and all effectful commands.
    if arguments in connection_args and not root:return None
    command=None
    with installed_observation_scope(system) as inputs:
        locator,_,release,manifest=inputs
        if release!=PACKAGE:
            python=str(release/manifest['runtime_python']['path'])
            command=[python,'-I','-B',str(release/'facade.py'),*arguments]
        elif arguments in connection_args:
            import guided_connections as connections
            try:
                result=connections._connection_status(system,lambda state:
                    system.setup_observation(release,manifest,locator,'connections-readiness'))
                blocked=False
            except (ValueError,OSError,subprocess.SubprocessError) as error:
                result={'status':'blocked','error':connections.ConnectionError(getattr(error,'code',str(error).split(':',1)[0])).code}
                blocked=True
        else:
            import setup
            result=setup._status(system,lambda state: system.setup_observation(release,manifest,locator,'readiness')
                if root else setup.observe_readiness(locator))
    if command is not None:
        os.execv(command[0],command)
        raise AssertionError('selected release exec returned')
    if arguments in connection_args:
        if blocked:
            return connections._blocked(result['error'], '--json' in arguments)
        return connections._render_result(result,json_output='--json' in arguments,status=True)
    return setup._render_result(result,json_output='--json' in arguments)


def _yield_to_cancel(args):
    """Let an in-flight stop finish before ordinary probes compete for CPU."""
    if not os.getuid() or os.getuid()!=os.geteuid():
        return
    if args not in (['status'], ['status','--json']):
        if (args[:2] not in (['operation','status'], ['operation','collect'],
                             ['operation','list'], ['operation','generation'])
                or any(a.startswith('-') and a.partition('=')[0] not in ('--json','--cursor','--profile')
                       for a in args[2:])):
            return
    # This is only a scheduling hint for the fixed installed layout. No
    # creation, control client import, acquisition across work or grant.
    # Never wait indefinitely on an abandoned or malicious holder.
    import fcntl, stat, time
    lane=Path('/var/lib/climax/host/local-attempts/.execution-cancel.lock')
    try:
        if lane.resolve(strict=True)!=lane:
            return
        fd=os.open(lane,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
        try:
            st=os.fstat(fd)
            if not (stat.S_ISREG(st.st_mode) and st.st_uid==os.getuid()
                    and st.st_nlink==1 and stat.S_IMODE(st.st_mode)==0o600):
                return
            end=time.monotonic()+3
            while time.monotonic()<end:
                try:
                    fcntl.flock(fd,fcntl.LOCK_SH|fcntl.LOCK_NB)
                    return
                except BlockingIOError:
                    time.sleep(.02)
        finally:
            os.close(fd)
    except (OSError,RuntimeError):
        # Status remains available without execution, or with a broken journal.
        pass


def main(arguments=None):
    args=list(sys.argv[1:] if arguments is None else arguments)
    _yield_to_cancel(args)
    # This terminal metadata probe describes the invoked package. Installed
    # dispatch validates its selected package by running this same probe, so it
    # must not consult the installation binding or dispatch to another release.
    if args in (['--version'], ['--version','--json']):
        version=json.loads((PACKAGE/'product-version.json').read_text())['version']
        if len(args)==1:
            print('CLImax '+version)
        else:
            print(json.dumps({'product':'CLImax','version':version,
                'compatibility':json.loads((PACKAGE/'compatibility.json').read_text())['version']}))
        return 0
    # Metadata remains usable while the selected installation needs repair.
    if not args or args in [['-h'],['--help']]:
        print("""CLImax
  climax status                                  Check this installation
  sudo climax configure                          Manage connections, people and access
  sudo climax configure execution                Finish a deferred installation
  sudo climax configure export FILE              Save preferences without credentials
  climax configure validate FILE                 Check a portable file
  sudo climax configure import FILE [--plan]     Adopt on a fresh installation
  sudo climax backup create FILE                 Encrypt preferences and provider credentials
  climax backup {inspect,verify} FILE             Check an encrypted backup
  climax run --shell COMMAND                     Start a command once
  climax operation {status,collect,cancel} ID    Follow that original command
  sudo climax update --archive-sha256 DIGEST     Update the selected clients
  sudo climax repair                             Resume or repair the original change
  sudo climax reinstall                          Restore retained data
  sudo climax uninstall                          Remove services and keep data
  climax --version                               Show product version
  climax --help --advanced                       Show technical commands""")
        return 0
    if args==['--help','--advanced']:
        print("""Commands and access
  climax run --profile NAME -- PROGRAM [ARG...]
  climax run --script --interpreter PATH -- SOURCE [ARG...]
  climax operation {list,generation}
  climax operation collect ID [--cursor NUMBER] [--json]
  climax files --help
  climax session logs --help
  climax access [authorize-profile PROFILE|resume ID|status ID]
  climax users
  climax policy

Configuration
  sudo climax configure {status,resume,replan,cancel}
  sudo climax configure timeout --connection NAME --request-timeout-ms NUMBER [--plan]
  sudo climax configure local {enable,disable,resume,replan,status}
  sudo climax configure import FILE --plan [--key-file FILE]
  climax configure --advanced --help
  climax materials --help

Installation and recovery
  sudo climax setup {status,resume,replan-access}
  sudo climax setup plan --artifact PATH --manifest-sha256 HEX
  sudo climax update --archive-sha256 HEX [--release TAG] [--plan]
  sudo climax update --resume
  sudo climax repair --help
  sudo climax uninstall --plan
  sudo climax reinstall --help
  sudo climax continuity --help
  sudo climax storage {migration,legacy,capacity,history} --help
  climax recovery --help
  climax install --help""")
        return 0
    if args[0]=='repair' and any(word in ('--artifact','--original-change') or word.startswith(('--artifact=','--original-change=')) for word in args):
        # Explicit new-package recovery must remain reachable when selected old
        # code lacks the repair reader. The repair entry authenticates its own
        # complete package and the immutable original committed transaction.
        from release_compatibility import need
        need(os.getuid()==os.geteuid()==0,'privileged_install_required')
        from setup import repair_main
        return repair_main(args[1:])
    readonly=_readonly_current(args)
    if readonly is not None:return readonly
    policy=_policy_json_current(args)
    if policy is not None:return policy
    # Explicit owner-only log maintenance is usable without native execution
    # readiness. Like the existing diagnostic reader it imports this package's
    # local data tools; it cannot select code or assume another OS identity.
    if args[:2] == ['session', 'logs'] and any(word == '--path' or word.startswith('--path=') for word in args):
        from local_cli import main as local_main
        return local_main(args)
    if args[0]=='reconfigure':args[0]='configure'
    execution=_execution_current(args)
    if execution is not None:return execution
    dispatch_current(args)
    action=args.pop(0)
    if args in (['--help'], ['-h']):
        if action == 'status':
            print('climax status [--json]\nCheck installation progress and service readiness.\n'
                  'Use sudo climax configure status for connections and climax access for permissions.')
            return 0
        if action == 'configure':
            print("""sudo climax configure                            Review setup, connections and access
sudo climax configure status                     Check connection status
sudo climax configure resume                     Continue the original change
sudo climax configure execution                  Finish deferred setup
sudo climax configure local {status,enable,disable}
sudo climax configure export FILE                Save preferences without credentials
climax configure validate FILE                   Check a portable file
sudo climax configure import FILE --plan         Preview settings before importing
sudo climax backup create FILE                   Save an encrypted backup

Use climax configure connections --help for provider options.
Use climax configure import --help for encrypted files and unattended setup.""")
            return 0
        if action == 'recovery':
            print('climax recovery {status,resume-activation,abort-activation,recover-upgrade,recover-cutover}\n'
                  'Check progress with sudo climax setup status. Resume interrupted work with sudo climax repair.')
            return 0
    if action=='configure' and args in (['execution','--help'], ['execution','-h']):
        print('sudo climax configure execution [--json]\n'
              'Review and enable execution after installing with --skip-setup.\n'
              'Use climax setup --help for advanced timing and approval options.')
        return 0
    if action=='backup':
        import portable_cli
        return portable_cli.main(args,backup_mode=True)
    if action=='storage':
        from storage_cli import main as storage_main
        return storage_main(args)
    if action in ['run','operation','files','session']:
        from local_cli import main as local_main
        return local_main([action,*args])
    if action in ['access','users','policy']:
        if not args and os.getuid()==os.geteuid()==0:
            from install import System,installed_inputs
            system=System()
            with system.lease():
                locator,_,release,manifest=installed_inputs(system)
                return system.access_menu(release,manifest,locator,action)
        from guided_access import main as access_main
        return access_main([action,*args])
    if action=='setup':
        from setup import main as setup_main
        return setup_main(args)
    if action=='install' and any(word.split('=',1)[0] in ['--artifact','--plan-file','--choices'] for word in args):
        from setup import main as setup_main
        return setup_main(args)
    if action=='configure' and (not args or args[0]!='--advanced'):
        from operator_service import configuration_main as connection_main
        return connection_main(args)
    if action in ['configure','materials']:
        if action=='configure':args.pop(0)
        if args != ['--help']:
            configuration_session(materials=action=='materials' or bool(args and args[0]=='workload-plan'))
        from arch_gpt.configuration_cli import main as configure
        configure.main(args=(['materials']+args if action=='materials' else args),
                       prog_name='climax' if action=='materials' else 'climax configure --advanced')
        return 0
    if action=='repair':
        from setup import repair_main
        return repair_main(args)
    if action=='recover':
        from setup import recover_main
        return recover_main(args)
    if action=='uninstall':
        from setup import retention_main
        return retention_main(args)
    if action=='reinstall':
        from setup import reinstall_main
        return reinstall_main(args)
    if action=='reactivate':
        from setup import reactivation_main
        return reactivation_main(args)
    if action=='status' and (Path('/etc/climax')/'setup-status.json').exists():
        from setup import main as setup_main
        return setup_main(['status',*args])
    if action=='update' and not any(word.split('=',1)[0] in ['--package','--activation-request'] for word in args):
        from setup import update_main
        return update_main(args)
    if action=='update':
        # Root installer orchestrates the same single activation transaction.
        # Direct control-only release changes cannot publish root projections.
        os.execv(sys.executable,[sys.executable,'-I','-B',str(PACKAGE/'install.py'),'switch-release',*args])
    if action=='continuity':
        from setup import continuity_main
        return continuity_main(args)
    if action=='install':
        os.execv(sys.executable,[sys.executable,'-I','-B',str(PACKAGE/'install.py'),*args])
    if action in ['status','recovery']:
        from release_compatibility import need
        maps={'status':{'':'activation-status'},
              'recovery':{'status':'activation-status','resume-activation':'resume-activation','abort-activation':'abort-activation',
                          'recover-upgrade':'recover-upgrade','recover-cutover':'recover-cutover'}}
        verb='' if action=='status' else (args.pop(0) if args else '')
        if verb not in maps[action]:
            raise SystemExit('Choose a recovery action. Use climax recovery --help.')
        reserved={'--root','--hostname','--manifest-sha','--package'}
        need(not any(word.split('=',1)[0] in reserved for word in args),'installation_binding_override')
        locator,record,release,manifest=installed()
        python=release/manifest['runtime_python']['path']
        command=[str(python),'-I','-B',str(release/'host.py'),maps[action][verb],
                 '--root',locator['layout']['host_root'],'--hostname',locator['hostname'],
                 '--manifest-sha',record['release'],*args]
        os.execv(str(python),command)
    raise SystemExit('Unknown CLImax command. Use climax --help.')


if __name__ == '__main__':
    try:
        raise SystemExit(main())
    except (ValueError, OSError, KeyError, TypeError) as error:
        # Never turn a failed observation into a successful readiness report.
        if sys.argv[1:] not in (['status'], ['status', '--json']):
            raise
        if isinstance(error, FileNotFoundError):
            message = 'An installation file is missing. For a first installation, use the verified CLImax installer.'
        elif isinstance(error, PermissionError):
            message = 'This account cannot read installation status. Check the installed operator and permissions.'
        else:
            message = 'CLImax could not verify the installation records.'
        raise SystemExit(message + ' Check progress with sudo climax setup status.') from None
