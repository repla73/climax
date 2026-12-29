"""Declared Linux target production process/package composition. No service activation.

The launcher owns process lifetime and bootstrap transport, never T0/T1/T2 or
receipt truth. Native writers exclusively own their existing durable domains.
"""
import argparse
import ctypes
import errno
from contextlib import contextmanager, ExitStack, nullcontext
import fcntl
import hashlib
import json
import os
from pathlib import Path
import re
import runpy
import types
import selectors
import shutil
import signal
import socket
import stat
import struct
import subprocess
import sys
import time



def _pin_package_imports():
    """Keep this entrypoint's siblings available through lazy operation scopes.

    -I still excludes cwd, PYTHONPATH and user site packages. Only this executing
    file's directory is admitted; a requested target release never selects code.
    Mixing sibling modules from another release in one interpreter fails closed.
    """
    package=Path(__file__).absolute().parent
    for sibling in package.glob('*.py'):
        if sibling.stem not in sys.modules:continue
        origin=getattr(sys.modules[sibling.stem],'__file__',None)
        if not isinstance(origin,str) or Path(origin).absolute()!=sibling:
            raise ValueError('package_module_conflict')
    location=str(package)
    sys.path[:]=[location,*[item for item in sys.path if item!=location]]
    return package


_PACKAGE=_pin_package_imports()

MAX_FRAME = 1048576
PI_LAUNCHER_MODE = 'production'
# The registry is fixed to this executing package, including under isolated runpy.
PLATFORM = types.SimpleNamespace(**runpy.run_path(str(Path(__file__).absolute().with_name('platform_contract.py'))))

def require(ok, error):
    if not ok:
        raise ValueError(error)

def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(',', ':'), ensure_ascii=False, allow_nan=False).encode()

def sha(path):
    with path.open('rb') as stream:
        return hashlib.file_digest(stream, 'sha256').hexdigest()

def host(expected):
    require(socket.gethostname() == expected, 'wrong_host')
    PLATFORM.require_host()
    require(os.getuid() == os.geteuid() != 0, 'nonprivileged_only')

def path_check(path, directory=False):
    require(path.is_absolute() and path.resolve() == path, 'unsafe_path')
    require(all(not x.is_symlink() for x in [path, *path.parents]), 'symlink_path')
    st = path.lstat()
    require(st.st_uid == os.geteuid() and stat.S_IMODE(st.st_mode) & 0o077 == 0, 'private_owner_required')
    require(stat.S_ISDIR(st.st_mode) if directory else stat.S_ISREG(st.st_mode) and st.st_nlink == 1, 'unsafe_file')

def load(path):
    path_check(path)
    require(path.stat().st_size <= (16*MAX_FRAME if path.name == 'manifest.json' else MAX_FRAME), 'configuration_limit')
    raw = path.read_bytes()
    value = json.loads(raw)
    require(canonical(value) == raw, 'canonical_configuration_required')
    return value

def write_new(path, value):
    with path.open('xb') as f:
        os.chmod(path, 0o600)
        f.write(canonical(value)); f.flush(); os.fsync(f.fileno())
    fd=os.open(path.parent,os.O_RDONLY|os.O_DIRECTORY)
    try: os.fsync(fd)
    finally: os.close(fd)

def peer(pid):
    fields = Path(f'/proc/{pid}/stat').read_text().rsplit(')', 1)[1].split()
    st = Path(f'/proc/{pid}').stat()
    return dict(pid=pid, uid=st.st_uid, gid=st.st_gid, start_ticks=int(fields[19]))

def alive(p):
    try:
        return peer(p['pid']) == p
    except (OSError, ValueError):
        return False

def frame_write(pipe, value):
    raw = canonical(value); require(0 < len(raw) <= MAX_FRAME, 'frame_limit')
    pending = memoryview(struct.pack('!I', len(raw)) + raw)
    while pending:
        written = pipe.write(pending)
        require(type(written) is int and 0 < written <= len(pending), 'frame_write_incomplete')
        pending = pending[written:]
    pipe.flush()


def inspection_frame_write(pipe,value,*,deadline,cancelled=None):
    """Bound writes by the original inspection deadline; progress never renews it."""
    raw=canonical(value);require(0<len(raw)<=MAX_FRAME,'frame_limit')
    pending=memoryview(struct.pack('!I',len(raw))+raw)
    fd=pipe.fileno();blocking=os.get_blocking(fd);os.set_blocking(fd,False)
    try:
        with selectors.DefaultSelector() as selected:
            selected.register(fd,selectors.EVENT_WRITE)
            while pending:
                require(cancelled is None or not cancelled(),'startup_cancelled')
                remaining=deadline-time.monotonic();require(remaining>0,'startup_timeout')
                if not selected.select(min(1,remaining)):continue
                try:count=os.write(fd,pending[:65536])
                except BlockingIOError:continue
                require(type(count) is int and 0<count<=len(pending),'frame_write_incomplete')
                pending=pending[count:]
            require(cancelled is None or not cancelled(),'startup_cancelled')
            require(time.monotonic()<deadline,'startup_timeout')
    finally:
        failed=sys.exc_info()[0] is not None
        try:os.set_blocking(fd,blocking)
        except OSError:
            if not failed:raise


def frame_read(pipe, seconds=60):
    pending = bytearray(); end = time.monotonic() + seconds; wanted = 4
    with selectors.DefaultSelector() as select:
        select.register(pipe, selectors.EVENT_READ)
        while len(pending) < wanted:
            require(select.select(max(0, end-time.monotonic())), 'startup_timeout')
            data = os.read(pipe.fileno(), wanted-len(pending)); require(data, 'startup_eof'); pending.extend(data)
            if len(pending) == 4 and wanted == 4:
                wanted = 4 + struct.unpack('!I', pending)[0]; require(4 < wanted <= MAX_FRAME+4, 'frame_limit')
    return json.loads(pending[4:])

def initial_ready_frame_read(pipe,policy,*,cancelled=None,deadline=None):
    """Explicit initial-ready budget: absolute deadline and prompt stop checks.

    Short polls avoid OS selector overflow and observe the existing launcher
    stop flag; neither byte arrivals nor empty polls renew the approved budget.
    """
    seconds=validate_initial_ready_observation(policy)['wait_ms']/1000
    pending=bytearray();end=time.monotonic()+seconds;wanted=4
    if deadline is not None:end=min(end,deadline)
    def remaining():
        require(cancelled is None or not cancelled(),'startup_cancelled')
        left=end-time.monotonic();require(left>0,'startup_timeout');return left
    with selectors.DefaultSelector() as select:
        select.register(pipe,selectors.EVENT_READ)
        while len(pending)<wanted:
            events=select.select(min(1,remaining()))
            remaining()
            if not events:continue
            data=os.read(pipe.fileno(),wanted-len(pending));require(data,'startup_eof');pending.extend(data)
            if len(pending)==4 and wanted==4:
                wanted=4+struct.unpack('!I',pending)[0];require(4<wanted<=MAX_FRAME+4,'frame_limit')
    value=json.loads(pending[4:]);remaining();return value


def validate_initial_ready_observation(value):
    """Declared initial native readiness wait, not health or protocol validity."""
    require(isinstance(value,dict) and set(value)=={'schema','wait_ms'}
        and value['schema']=='climax.startup-observation/1'
        and type(value['wait_ms']) is int and 0<value['wait_ms']<=2**53-1,
        'startup_observation_policy')
    return value


def host_run_arguments(release,manifest,root,hostname,sha,unit_raw=None):
    """Fixed argv; optional policy only from caller-authenticated exact unit bytes.

    Callers still own root custody, manifested-template equality and loaded-unit
    identity. This parser never authenticates arbitrary unit text by itself.
    """
    argv=[str(release/manifest['runtime_python']['path']),'-I','-B',str(release/'host.py'),'run',
        '--root',str(root),'--hostname',hostname,'--manifest-sha',sha]
    if unit_raw is None:return argv
    require(type(unit_raw) is bytes,'host_custody_unit')
    lines=unit_raw.decode('ascii').splitlines()
    commands=[line for line in lines if line.startswith('ExecStart=')]
    require(len(commands)==1,'host_custody_unit')
    command=commands[0]
    wrapper=re.fullmatch(r'ExecStart=/usr/bin/setpriv --reuid=([1-9][0-9]*) --regid=([1-9][0-9]*) --init-groups (.+)',command)
    if wrapper:command='ExecStart='+wrapper[3]
    base='ExecStart='+' '.join(argv)
    if command==base:return argv
    prefix=base+' --initial-ready-wait-ms '
    require(command.startswith(prefix),'host_custody_unit')
    amount=command[len(prefix):]
    require(re.fullmatch('[1-9][0-9]*',amount) and len(amount)<=16,'host_custody_unit')
    value=validate_initial_ready_observation({'schema':'climax.startup-observation/1','wait_ms':int(amount)})
    return argv+['--initial-ready-wait-ms',str(value['wait_ms'])]


def code_custody(path, shared=False):
    require(path.anchor == '/' and '..' not in path.parts, 'package_custody')
    owner = os.geteuid()
    for parent in (*reversed(path.parents), path):
        m = parent.lstat()
        require(not stat.S_ISLNK(m.st_mode), 'package_custody')
        require(m.st_uid == 0 if shared else m.st_uid in (0, owner), 'package_owner')
        sticky_tmp = not shared and m.st_uid == 0 and stat.S_ISDIR(m.st_mode) and m.st_mode & stat.S_ISVTX
        require(m.st_mode & 0o022 == 0 or sticky_tmp, 'package_writable_ancestor')


def _read_code_file(path, limit, shared):
    """Hold bounded code metadata and recheck the descriptor and public name."""
    code_custody(path, shared)
    fd = os.open(path, os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW | os.O_NONBLOCK)
    try:
        before = os.fstat(fd)
        require(stat.S_ISREG(before.st_mode) and before.st_nlink == 1 and before.st_size <= limit,
                'package_file_identity')
        raw = os.pread(fd, before.st_size + 1, 0)
        require(len(raw) == before.st_size and _management_stamp(before) == _management_stamp(os.fstat(fd))
                == _management_stamp(path.lstat()), 'package_file_identity')
        code_custody(path, shared)
        return raw, before
    finally:
        os.close(fd)


def compatibility_metadata(package):
    """Read one immutable, manifested policy from a verified release directory.

    This is code metadata, not a private owner record. Callers still perform
    their existing full release/target/admission checks before selecting it.
    """
    package=Path(package);expected=package.name
    require(re.fullmatch('[0-9a-f]{64}',expected),'manifest_identity')
    manifest_path=package/'manifest.json';manifest_raw, manifest_meta = _read_code_file(manifest_path, 16 * MAX_FRAME, False)
    require(hashlib.sha256(manifest_raw).hexdigest()==expected,'manifest_identity')
    manifest=json.loads(manifest_raw);require(canonical(manifest)==manifest_raw,'canonical_configuration_required')
    layout=manifest.get('code_layout');require(layout in [None,'root-owned-readable/1'],'code_layout')
    shared=layout=='root-owned-readable/1';mode=0o444 if shared else 0o400
    code_custody(manifest_path,shared)
    rows=[row for row in manifest['files'] if row['path']=='compatibility.json']
    require(len(rows)==1,'package_file_identity');row=rows[0]
    raw, meta = _read_code_file(package/'compatibility.json', MAX_FRAME, shared)
    require(stat.S_IMODE(meta.st_mode)==row['mode']==mode and len(raw)==row['bytes']
        and hashlib.sha256(raw).hexdigest()==row['sha256'],'package_file_identity')
    value=json.loads(raw);require(canonical(value)==raw,'canonical_configuration_required')
    current, current_meta = _read_code_file(manifest_path, 16 * MAX_FRAME, shared)
    require(current==manifest_raw and (current_meta.st_dev,current_meta.st_ino)==(manifest_meta.st_dev,manifest_meta.st_ino),'manifest_identity')
    return value


def verified_release_files(package, expected, *, purpose='production', qualification=None, _code_scope=None, maintenance=False):
    return _verified_release_files(package,expected,purpose=purpose,qualification=qualification,retained=False,_code_scope=_code_scope,maintenance=maintenance)


def verified_retained_files(package, expected, *, _code_scope=None):
    """Exact immutable history code/provenance; never executable admission."""
    return _verified_release_files(package,expected,purpose='production',qualification=None,retained=True,_code_scope=_code_scope)


def _verified_release_files(package, expected, *, purpose, qualification, retained, _code_scope=None, maintenance=False):
    manifest=package/'manifest.json'
    if _code_scope is None:
        raw, _ = _read_code_file(manifest, 16 * MAX_FRAME, False)
        require(hashlib.sha256(raw).hexdigest() == expected, 'manifest_identity')
        m=json.loads(raw);require(canonical(m)==raw,'canonical_configuration_required')
    else:
        code_custody(manifest)
        # Only an invocation-local installed_code_scope, supplied internally by
        # the checked catalogue. Its complete content/inventory proof is fresh;
        # selected/retained semantic admission below is deliberately NOT cached.
        from release_closure import _InstalledCodeScope
        require(type(_code_scope) is _InstalledCodeScope,'installed_code_changed')
        m=_code_scope.check(package,expected)
        require(m.get('code_layout')=='root-owned-readable/1','system_code_layout_required')
    predecessor=maintenance and PLATFORM.predecessor_registry(m)
    if predecessor:
        require(os.getuid()==os.geteuid()==0 and not retained,'privileged_install_required')
        PLATFORM.require_predecessor(package,m,expected,purpose=purpose,qualification=qualification)
    elif retained:PLATFORM.require_retained_manifest(m,expected)
    else:PLATFORM.require_runtime_manifest(m, expected, purpose=purpose, **({'qualification':qualification} if qualification is not None else {}))
    if 'target_build' in m and not predecessor:
        if retained:PLATFORM.require_retained_provenance(package,m)
        else:PLATFORM.require_target_provenance(package,m)
    layout=m.get('code_layout');require(layout in [None,'root-owned-readable/1'],'code_layout')
    shared=layout=='root-owned-readable/1';code_custody(manifest,shared)
    modes=[0o444,0o555] if shared else [0o400,0o500]
    if not retained and 'runtime_host_contract' not in m:
        for dependency in m['host_dependencies']:
            require(sha(Path(dependency['path']))==dependency['sha256'],'host_dependency_changed')
    if _code_scope is None:
        from release_closure import file_digest, relative_path, verify_inventory
        inventory = {}
        for row in m['files']:
            relative = relative_path(row['path'])
            require(relative != 'manifest.json' and relative not in inventory, 'duplicate_file')
            inventory[relative] = row
            file = package / relative
            code_custody(file, shared)
            st = file.lstat()
            require(stat.S_ISREG(st.st_mode) and st.st_nlink == 1 and st.st_size == row['bytes']
                    and row['mode'] in modes and stat.S_IMODE(st.st_mode) == row['mode']
                    and file_digest(file, st.st_size) == row['sha256']
                    and _management_stamp(st) == _management_stamp(file.lstat()), 'package_file_identity')
        verify_inventory(package, inventory.keys())
    else:
        # installed_code_scope already proved exact file bytes, modes, sizes,
        # regular/single-link inventory and stronger root-owned path custody.
        inventory={row['path']:row for row in m['files']}
    runtime=m.get('runtime_python')
    if runtime is not None:
        require(isinstance(runtime,dict) and set(runtime)=={'path','sha256'} and runtime['path'] in inventory,'runtime_python')
        require(inventory[runtime['path']]['sha256']==runtime['sha256'],'runtime_python')
    if not retained and 'runtime_host_contract' in m:
        # The same fixed sibling binding remains valid for later lazy guards.
        _pin_package_imports()
        import runtime_host
        runtime_host.verify_contract(package,m,predecessor=predecessor)
    if _code_scope is not None:_code_scope.check(package,expected)
    return m


def verified(package, expected, *, purpose='production', qualification=None):
    m=verified_release_files(package,expected,purpose=purpose,qualification=qualification);runtime=m.get('runtime_python')
    if runtime is not None:
        require(Path(sys.executable).resolve()==package/runtime['path']
            and sha(Path(sys.executable).resolve())==runtime['sha256'],'python_interpreter_changed')
    else:
        python_pin=next(d for d in m['host_dependencies'] if d['path']=='/usr/bin/python3.12')
        require(sha(Path(sys.executable).resolve())==python_pin['sha256'],'python_interpreter_changed')
    return m


def installed_qualification(root,record=None):
    if record is None:record=load(root/'installation.json')
    expected=record.get('qualification_sha256')
    if expected is None:return None
    require(isinstance(expected,str) and re.fullmatch('[0-9a-f]{64}',expected),'qualification_digest')
    activation=load(root/'lifecycle/activation.json')
    require(sha(root/'lifecycle/activation.json')==record['activation_digest']
            and activation['current']==record['release'],'activation_binding')
    envelope=activation['qualification']
    require(envelope['sha256']==expected and hashlib.sha256(canonical(envelope['record'])).hexdigest()==expected,
            'qualification_changed')
    return envelope['record']


def release_store(root,record=None):
    if record is None:record=load(root/'installation.json')
    path=Path(record.get('release_store',str(root/'releases')))
    require(path.is_absolute() and path.resolve()==path and not any(p.is_symlink() for p in [path,*path.parents]),'release_store_locator')
    return path


def release_path(root,identity,record=None):
    require(isinstance(identity,str) and re.fullmatch('[0-9a-f]{64}',identity),'manifest_digest')
    return release_store(root,record)/identity


def activation_api():
    return types.SimpleNamespace(**runpy.run_path(str(Path(__file__).with_name('activation.py')),init_globals={'h':types.SimpleNamespace(**globals())}))

def upgrade_api():
    return types.SimpleNamespace(**runpy.run_path(str(Path(__file__).with_name('upgrade.py')), init_globals={'h':types.SimpleNamespace(**globals())}))

HOST_CUSTODY = 'climax.host-custody/1'
HOST_CUSTODY_ENV = 'CLIMAX_HOST_CUSTODY_FD'
_LAUNCHER_CUSTODY = {}

class LauncherCustody:
    """Live invocation custody; close-only, never an independently unlockable token."""
    def __init__(self,root, *, existing=False, borrowed_fd=None):
        self.root=Path(root);self.file=None;self.parents=[];self.contracts={}
        for path in [self.root,self.root/'run']:
            path_check(path,True);self.parents.append((path,_management_stamp(path.lstat())[:5]))
        path=self.root/'run/launcher.lock'
        if existing or borrowed_fd is not None:path_check(path)
        if borrowed_fd is not None:
            require(type(borrowed_fd) is int and borrowed_fd>=3,'host_custody_descriptor')
            fd=os.dup(borrowed_fd)
        else:fd=os.open(path,os.O_RDWR|os.O_NOFOLLOW|os.O_CLOEXEC|os.O_NONBLOCK|(0 if existing else os.O_CREAT),0o600)
        try:
            # Legacy Pi's fixed 3/4 pipe remap must not overwrite custody.
            high=fcntl.fcntl(fd,fcntl.F_DUPFD_CLOEXEC,64)
        finally:os.close(fd)
        self.file=os.fdopen(high,'rb' if borrowed_fd is not None else 'a+b')
        try:
            self.identity=_management_stamp(os.fstat(high))
            self.check();fcntl.flock(high,fcntl.LOCK_EX|fcntl.LOCK_NB);self.check()
        except BaseException:
            try:self.close()
            except (OSError,ValueError) as cleanup:
                _report_socket_cleanup(startup_failure(cleanup,'host','launcher-custody','shutdown'))
            raise
    def check(self):
        require(self.file is not None and not self.file.closed,'host_custody_closed')
        for path,original in self.parents:
            path_check(path,True);require(_management_stamp(path.lstat())[:5]==original,'host_custody_changed')
        path=self.root/'run/launcher.lock';path_check(path)
        held=os.fstat(self.file.fileno());named=path.lstat()
        require(stat.S_IMODE(held.st_mode)==0o600 and held.st_size==0
            and _management_stamp(held)==_management_stamp(named)==self.identity,'host_custody_changed')
    def fileno(self):self.check();return self.file.fileno()
    @property
    def closed(self):return self.file is None or self.file.closed
    def close(self):
        # No explicit flock unlock: inherited owners share this description.
        try:
            if self.file is not None:self.file.close()
        except (OSError,ValueError) as error:
            error.climax_diagnostic=startup_failure(error,'host','launcher-custody','shutdown').climax_diagnostic
            raise

@contextmanager
def launcher_lease(root, *, existing=False, borrowed_fd=None):
    root=Path(root);key=(root,__import__('threading').get_ident())
    try:
        if key in _LAUNCHER_CUSTODY:raise BlockingIOError(errno.EWOULDBLOCK,'host_custody_busy')
        lease=LauncherCustody(root,existing=existing,borrowed_fd=borrowed_fd)
    except Exception as error:
        # Keep callers' original exception type and never publish its message.
        error.climax_diagnostic=startup_failure(error,'host','launcher-custody','startup').climax_diagnostic
        raise
    _LAUNCHER_CUSTODY[key]=lease
    primary=None
    try:yield lease
    except BaseException as error:
        primary=error
        raise
    finally:
        _LAUNCHER_CUSTODY.pop(key,None)
        try:lease.close()
        except (OSError,ValueError) as cleanup:
            cleanup.climax_diagnostic=startup_failure(cleanup,'host','launcher-custody','shutdown').climax_diagnostic
            if primary is None:raise
            _report_socket_cleanup(cleanup)

def _held_launcher(root):
    lease=_LAUNCHER_CUSTODY.get((Path(root),__import__('threading').get_ident()))
    require(lease is not None,'host_custody_required');lease.check();return lease

@contextmanager
def writer_lease(root):
    """A nested native admin borrows only this thread's existing live context."""
    key=(Path(root),__import__('threading').get_ident())
    if key in _LAUNCHER_CUSTODY:
        lease=_held_launcher(root);yield lease;lease.check()
    else:
        with launcher_lease(root) as lease:yield lease

def writer_process(root,argv,**options):
    lease=_held_launcher(root);fd=lease.fileno()
    env=dict(options.pop('env',{'PATH':'/usr/bin:/bin','LANG':'C.UTF-8'}))
    require(HOST_CUSTODY_ENV not in env,'host_custody_descriptor')
    env[HOST_CUSTODY_ENV]=str(fd)
    descriptors=tuple(options.pop('pass_fds',()))
    require(fd not in descriptors,'host_custody_descriptor')
    child=subprocess.Popen(argv,env=env,pass_fds=(*descriptors,fd),**options)
    # The child owns the inherited description already, even if this check fails.
    # Callers still own/reap the returned process; no post-Popen exception gap.
    return child


def custody_contract(root,target=None):
    """Qualify immutable writer metadata, never execute a writer as a probe."""
    record=load(root/'installation.json');active=None
    if record.get('schema')=='climax.installation/3' and (root/'lifecycle/activation.json').exists():
        # A lifecycle resume can be between pointer and floor publication. This
        # shape is only a routing precondition, never native admission; the
        # caller still holds launcher custody and acquires exclusive lifecycle.
        active=load(root/'lifecycle/activation.json')
    if not (isinstance(active,dict) and isinstance(active.get('deployment'),dict)):return False
    release=Path(target) if target is not None else release_path(root,record['release'],record)
    # Root/current callers already qualify this release. Pin its manifested
    # executable bytes here as well, so this narrow boundary is safe by itself.
    lease=_held_launcher(root);cached=lease.contracts.get(release)
    if cached is not None:
        pins,result=cached
        for path,stamp in pins:
            code_custody(path,True);require(_management_stamp(path.lstat())==stamp,'package_file_identity')
        return result
    code_custody(release,True);manifest=release/'manifest.json';code_custody(manifest,True)
    manifest_meta=manifest.lstat()
    require(stat.S_ISREG(manifest_meta.st_mode) and manifest_meta.st_nlink==1 and manifest_meta.st_size<=16*MAX_FRAME,'manifest_identity')
    pins=[(manifest,_management_stamp(manifest_meta))]
    raw=manifest.read_bytes();value=json.loads(raw)
    require(canonical(value)==raw and hashlib.sha256(raw).hexdigest()==release.name,'manifest_identity')
    if value.get('code_layout')!='root-owned-readable/1':return False
    for role in ['broker','supervisor']:
        name='bin/climax-'+role+'-service';rows=[row for row in value['files'] if row['path']==name]
        require(len(rows)==1,'package_file_identity');row=rows[0];binary=release/name
        code_custody(binary,True);before=_management_stamp(binary.lstat())
        require(stat.S_ISREG(before[4]) and before[5]==1 and stat.S_IMODE(before[4])==row['mode']==0o555 and before[6]==row['bytes']
            and sha(binary)==row['sha256'],'package_file_identity')
        result=subprocess.run([str(binary),'--host-custody-capabilities'],stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,timeout=10,env={'PATH':'/usr/bin:/bin','LANG':'C.UTF-8'})
        require(_management_stamp(binary.lstat())==before,'package_file_identity')
        pins.append((binary,before))
        if result.returncode!=0:
            lease.contracts[release]=(pins,False);return False  # retained old image: strict legacy route
        expected=canonical(dict(schema=HOST_CUSTODY,domain=role))
        require(result.stdout==struct.pack('!I',len(expected))+expected,'host_custody_contract')
    require(manifest.read_bytes()==raw,'manifest_identity');lease.contracts[release]=(pins,True);return True


_FIXED_OWNER_UNITS=('climax-host.service','climax-authority.service','climax-connections.service')
_TREE_FIELDS=['LoadState','ActiveState','SubState','MainPID','ControlPID','FragmentPath','DropInPaths',
    'NeedDaemonReload','ExecStart','User','Group','Type','Restart','KillMode','ControlGroup','InvocationID','Delegate','DelegateControllers','DelegateSubgroup']
# systemd's structured Exec* printer emits no line for an empty command array,
# even with --all (v255). This exact unloaded-service tuple is the sole optional
# representation; missing properties never imply an absent or stopped owner.
_ABSENT_UNIT_PROPERTIES=dict(Type='',Restart='no',MainPID='0',ControlPID='0',ControlGroup='',
    Delegate='no',DelegateControllers='',DelegateSubgroup='',User='',Group='',KillMode='control-group',LoadState='not-found',
    ActiveState='inactive',SubState='dead',FragmentPath='',DropInPaths='',NeedDaemonReload='no',InvocationID='')

def _unit_tree_state(name):
    require(name in _FIXED_OWNER_UNITS,'host_custody_unit')
    result=subprocess.run(['/usr/bin/systemctl','show',name,'--all','--property='+','.join(_TREE_FIELDS)],
        stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,text=True,timeout=10,
        env={'PATH':'/usr/bin:/bin','LANG':'C','LC_ALL':'C'})
    require(result.returncode in [0,1] and len(result.stdout)<=16384,'host_custody_unit')
    value={}
    for line in result.stdout.splitlines():
        key,separator,body=line.partition('=');require(separator and key not in value,'host_custody_unit');value[key]=body
    if value==_ABSENT_UNIT_PROPERTIES:value['ExecStart']=''
    require(set(value)==set(_TREE_FIELDS),'host_custody_unit');return value

def _root_task_delegation(value):
    return (value.get('Delegate')=='yes' and value.get('User')==value.get('Group')=='0'
        and value.get('DelegateControllers')=='pids' and value.get('DelegateSubgroup')=='manager')


def _workload_task_group(path,device,*,retire=False):
    """Validate live budgets, or inert owned partial creation states.

    No join descriptor is returned until initialization finishes. Empty partial
    leaves may be drained with their parent; arbitrary or populated invalid
    leaves, writable custody and nested subtrees are never accepted.
    """
    try:
        require(path.name=='manager' or re.fullmatch(r'climax-workload-[1-9][0-9]*',path.name) is not None,
            'host_custody_group')
        require(not path.is_symlink(),'host_custody_group');meta=path.lstat()
        require(stat.S_ISDIR(meta.st_mode) and meta.st_dev==device and meta.st_uid==0
            and not meta.st_mode&0o022,'host_custody_group')
        for name in ('cgroup.type','pids.max','cgroup.procs','cgroup.events'):
            info=(path/name).lstat()
            require(stat.S_ISREG(info.st_mode) and info.st_dev==device and info.st_uid==0
                and not info.st_mode&0o022,'host_custody_group')
        kind=(path/'cgroup.type').read_text();limit=(path/'pids.max').read_text().strip()
        with os.scandir(path) as children:
            require(not any(child.is_dir(follow_symlinks=False) or child.is_symlink() for child in children),
                'host_custody_group')
        require(kind in ('domain\n','domain invalid\n'),'host_custody_group')
        finite=(limit.isascii() and limit.isdecimal() and 1<=int(limit)<=4096 and str(int(limit))==limit)
        ready=kind=='domain\n' and finite and stat.S_IMODE(meta.st_mode)==0o700
        if path.name=='manager':require(kind=='domain\n' and limit=='max','host_custody_group')
        elif not ready:
            require(limit=='max' or finite,'host_custody_group')
            require(not _group_member_text(path).strip()
                and 'populated 0' in (path/'cgroup.events').read_text().splitlines(),'host_custody_group')
        after=path.lstat();require((meta.st_dev,meta.st_ino)==(after.st_dev,after.st_ino),'host_custody_group_changed')
        if retire and path.name!='manager' and not _group_member_text(path).strip() and 'populated 0' in (path/'cgroup.events').read_text().splitlines():
            # This may race a last join: kernel rmdir refuses a populated leaf.
            # Removal during initialization makes its held join descriptor fail
            # before execution, and the parent kill still excludes all owners.
            try:path.rmdir()
            except OSError as error:
                if error.errno not in (errno.EBUSY,errno.ENOTEMPTY):raise
    except FileNotFoundError:
        # Only disappearance is benign: cgroups cannot be removed while they
        # contain tasks or children. A replaced or inaccessible name is unsafe.
        require(not path.exists() and not path.is_symlink(),'host_custody_group_changed')


def _group_member_text(path):
    control=path/'cgroup.procs';meta=control.lstat()
    require(stat.S_ISREG(meta.st_mode) and meta.st_uid==0 and not meta.st_mode&0o022,'host_custody_group')
    with control.open() as stream:raw=stream.read(65537)
    require(len(raw)<=65536,'host_custody_group');return raw


def _group_members(group):
    """All UIDs and nested groups, with bounded root-only, nondelegated custody."""
    require(re.fullmatch(r'/[A-Za-z0-9_.:/@\x2d]+',group) and '..' not in Path(group).parts,'host_custody_group')
    root=Path('/sys/fs/cgroup')/group.lstrip('/');require(root.resolve()==root,'host_custody_group')
    members=set();identities={};pending=[root];entries=0
    def retired(path):
        return (path!=root and re.fullmatch(r'climax-workload-[1-9][0-9]*',path.name)
            and not path.exists() and not path.is_symlink())
    while pending:
        path=pending.pop()
        try:
            require(len(identities)<1024 and not path.is_symlink(),'host_custody_group')
            meta=path.lstat();require(stat.S_ISDIR(meta.st_mode) and meta.st_uid==0 and not meta.st_mode&0o022,'host_custody_group')
            identities[path]=(meta.st_dev,meta.st_ino)
            raw=_group_member_text(path)
            pids=raw.split();require(all(pid.isdecimal() and 0<int(pid)<2**31 for pid in pids),'host_custody_group')
            members.update(map(int,pids));require(len(members)<=4096,'host_custody_group')
            with os.scandir(path) as children:
                for child in children:
                    entries+=1;require(entries<=131072 and not child.is_symlink(),'host_custody_group')
                    if child.is_dir(follow_symlinks=False):
                        pending.append(path/child.name)
                        require(len(pending)+len(identities)<=1024,'host_custody_group')
        except FileNotFoundError:
            require(retired(path),'host_custody_group_changed');identities.pop(path,None)
    require(bool(identities),'host_custody_group')
    removed=[]
    for path,identity in identities.items():
        try:st=path.lstat()
        except FileNotFoundError:
            require(retired(path),'host_custody_group_changed');removed.append(path);continue
        require((st.st_dev,st.st_ino)==identity,'host_custody_group_changed')
    for path in removed:identities.pop(path)
    return identities,members


def _fixed_unit_group(name):
    require(name in _FIXED_OWNER_UNITS,'host_custody_unit')
    return '/system.slice/'+name


@contextmanager
def _unit_group(name):
    """Hold the fixed cgroup independently of systemd's transient unit fields."""
    group=_fixed_unit_group(name)
    path=Path('/sys/fs/cgroup')/group.lstrip('/')
    require(path.resolve()==path,'host_custody_group')
    try:
        fd=os.open(path,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW|os.O_CLOEXEC)
    except FileNotFoundError:
        yield None
        return
    try:
        meta=os.fstat(fd)
        require(meta.st_uid==0 and not meta.st_mode&0o022,'host_custody_group')
        # The cgroup superblock and root ownership rule out a regular directory.
        mount=Path('/sys/fs/cgroup/cgroup.controllers').stat()
        require(mount.st_dev==meta.st_dev and mount.st_uid==0,'host_custody_group')
        with os.scandir(path) as entries:
            # Only root-owned pids delegation with exact manager/workload
            # shapes is admitted by this fixed recursive kill boundary.
            count=0
            for entry in entries:
                require(not entry.is_symlink(),'host_custody_group')
                if entry.is_dir(follow_symlinks=False):
                    require(os.getxattr(fd,'user.delegate')==b'1','host_custody_group')
                    _workload_task_group(path/entry.name,meta.st_dev,retire=True)
                    if (path/entry.name).exists():
                        count+=1;require(count<=1024,'host_custody_group')
        def control(file,flags):
            child=os.open(file,flags|os.O_CLOEXEC|os.O_NOFOLLOW,dir_fd=fd)
            info=os.fstat(child)
            if not (stat.S_ISREG(info.st_mode) and info.st_uid==0 and info.st_dev==meta.st_dev
                    and not info.st_mode&0o022):
                os.close(child);raise ValueError('host_custody_group')
            return child
        def populated():
            try:
                named=path.lstat()
            except FileNotFoundError:
                # The kernel only removes an empty cgroup (and no descendants).
                return False
            require((named.st_dev,named.st_ino)==(meta.st_dev,meta.st_ino),'host_custody_group_changed')
            try:
                with os.fdopen(control('cgroup.events',os.O_RDONLY),'r') as stream:
                    fields=stream.read(1024).splitlines()
            except OSError as error:
                if error.errno in (errno.ENOENT,errno.ENODEV) and not path.exists():return False
                raise
            values=[row for row in fields if row.startswith('populated ')]
            require(values in (['populated 0'],['populated 1']),'host_custody_group')
            return values==['populated 1']
        def terminate():
            if not populated():return
            with os.fdopen(control('cgroup.kill',os.O_WRONLY),'wb',buffering=0) as stream:
                require(stream.write(b'1')==1,'host_custody_group')
        yield populated,terminate
    finally:os.close(fd)


def require_host_launcher_group(before):
    name='climax-host.service'
    group=_fixed_unit_group(name)
    require(before['MainPID'].isdecimal() and before['ControlGroup']==group,'host_custody_group')
    expected='0::'+group+('/manager' if _root_task_delegation(before) else '')
    require(expected in (Path('/proc')/before['MainPID']/'cgroup').read_text().splitlines(),'host_custody_group')


def drain_workload_unit(stop):
    """Stop the fixed root-custodied unit and prove its recursive population is zero."""
    name='climax-host.service'
    before=_unit_tree_state(name)
    require(before['LoadState']=='loaded' and before['FragmentPath']=='/etc/systemd/system/'+name
        and before['DropInPaths']==''
        and (before['Delegate']=='no' or _root_task_delegation(before)) and before['KillMode']=='control-group' and before['Restart']=='no'
        and before['ControlGroup'] in ('',_fixed_unit_group(name)),'host_custody_unit')
    with _unit_group(name) as group:
        require(_unit_tree_state(name)==before,'host_custody_unit_changed')
        if before['MainPID']!='0':
            require(group is not None,'host_custody_group')
            require_host_launcher_group(before)
        if group is not None and group[0]():
            require(before['NeedDaemonReload']=='no','host_custody_unit_changed')
            group[1]()
        stop()
        if group is not None:require(not group[0](),'host_custody_descendants')
    require_workload_drained()


def require_workload_drained():
    name='climax-host.service'
    _stopped_unit(name,allow_reload=True)
    with _unit_group(name) as group:
        if group is not None:require(not group[0](),'host_custody_descendants')
    _stopped_unit(name,allow_reload=True)


def _stopped_unit(name, *, allow_reload=False):
    before=_unit_tree_state(name);path=Path('/etc/systemd/system')/name
    require(before['MainPID']==before['ControlPID']=='0','host_custody_owner_live')
    if before['LoadState']=='not-found':
        require(before['ActiveState']=='inactive' and before['SubState']=='dead'
            and all(before[key]=='' for key in ['FragmentPath','DropInPaths','ExecStart','User','Group','ControlGroup','InvocationID'])
            and not path.exists() and not path.is_symlink(),'host_custody_unit')
    else:
        require(before['LoadState']=='loaded' and (before['ActiveState'],before['SubState']) in [('inactive','dead'),('failed','failed')]
            and before['FragmentPath']==str(path) and before['DropInPaths']==''
            and (allow_reload or before['NeedDaemonReload']=='no')
            and (before['Delegate']=='no' or name=='climax-host.service' and _root_task_delegation(before)),'host_custody_unit')
        code_custody(path,True)
        if before['ControlGroup']:
            group=Path('/sys/fs/cgroup')/before['ControlGroup'].lstrip('/')
            # systemd may already have removed a fully stopped group.
            if group.exists():require(not _group_members(before['ControlGroup'])[1],'host_custody_descendants')
    require(_unit_tree_state(name)==before,'host_custody_unit_changed')


def require_stopped_owners(root,target=None,*,error="activation_owner_live"):
    """Modern stopped-cohort migration only; legacy remains explicitly strict.

    Callers retain the launcher lock and acquire exclusive activation admission
    immediately after this precheck, then repeat it under that admission. Old
    admitted native owners block that lock; delayed old images fail new selection.
    """
    record=load(root/'installation.json')
    if record.get('schema')!='climax.installation/3':
        require(not installation_processes(root),error);return
    _held_launcher(root)
    if custody_contract(root,target):
        for name in _FIXED_OWNER_UNITS:_stopped_unit(name)
    else:require(not installation_processes(root),error)


def verified_host_unit_arguments(release,manifest,root,hostname,release_sha,unit_raw,uid,gid):
    """Bind the exact previous unit to its manifested service template."""
    argv=host_run_arguments(release,manifest,root,hostname,release_sha,unit_raw)
    initial_ready_arguments=(' --initial-ready-wait-ms '+argv[-1]) if argv[-2]=='--initial-ready-wait-ms' else ''
    template_name='services/climax-host-initial-ready.service.in' if initial_ready_arguments else 'services/climax-host.service.in'
    template=release/template_name;code_custody(template,True)
    rows=[row for row in manifest['files'] if row['path']==template_name]
    require(len(rows)==1,'host_custody_unit');template_raw=template.read_bytes()
    require(len(template_raw)==rows[0]['bytes'] and hashlib.sha256(template_raw).hexdigest()==rows[0]['sha256'],'host_custody_unit')
    expected=template_raw.decode('ascii')
    values=dict(HOST_UID=str(uid),NATIVE_GID=str(gid),PYTHON=argv[0],RELEASE=str(release),HOST_ROOT=str(root),HOSTNAME=hostname,RELEASE_SHA=release_sha,INITIAL_READY_ARGUMENTS=initial_ready_arguments)
    for key,value in values.items():expected=expected.replace('@'+key+'@',value)
    require('@' not in expected and unit_raw in [expected.encode(),expected.replace('[Unit]\n','[Unit]\nRequires=climax-material-verified.service\nAfter=climax-material-verified.service\n',1).encode()],'host_custody_unit')
    return argv


def service_type(unit):
    # Retained units predate main-process notification. Match the actual
    # authenticated fragment, never a choice made by the running service.
    return 'notify' if b'Type=notify' in unit.splitlines() else 'simple'


def notify_ready(*, initial_wait_ms=None):
    address = (os.environ.pop('NOTIFY_SOCKET', None) if initial_wait_ms is None
               else os.environ.get('NOTIFY_SOCKET'))
    if address is None:
        return
    message = (b'READY=1' if initial_wait_ms is None else
               f'EXTEND_TIMEOUT_USEC={180000000 + initial_wait_ms * 1000}'.encode('ascii'))
    require(address.startswith(('/', '@')) and len(address)>1, 'service_failed')
    with socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM) as channel:
        channel.settimeout(1)
        require(channel.sendto(message, '\0'+address[1:] if address.startswith('@') else address)==len(message),
                'service_failed')


def loaded_host_pid(before,argv,unit_raw,uid,gid,*,allow_stopping=False,startup_rendezvous=False):
    """Match the manager's single loaded command and the committed privilege drop."""
    delegated=_root_task_delegation(before)
    service_argv=argv
    if delegated:
        wrapper=Path('/usr/bin/setpriv')
        code_custody(wrapper,True)
        service_argv=[str(wrapper),'--reuid='+str(uid),'--regid='+str(gid),'--init-groups',*argv]
    command=' '.join(service_argv)
    require(unit_raw.splitlines().count(('ExecStart='+command).encode('ascii'))==1,'host_custody_unit')
    state=(before['ActiveState'],before['SubState'])
    # The main notify process reconciles its own tree before it can send
    # READY=1. This proves custody only. External maintenance still requires
    # a running unit and cannot infer readiness from an activating launcher.
    starting=(startup_rendezvous and state==('activating','start')
        and before['MainPID']==str(os.getpid()) and service_type(unit_raw)=='notify')
    require(state==('active','running') or starting or allow_stopping and state in
        [('deactivating','stop-sigterm'),('deactivating','stop-sigkill')],'host_custody_unit')
    require(before['LoadState']=='loaded' and before['ControlPID']=='0'
        and before['FragmentPath']=='/etc/systemd/system/climax-host.service' and before['DropInPaths']==''
        and before['NeedDaemonReload']=='no' and before['User']==('0' if delegated else str(uid))
        and before['Group']==('0' if delegated else str(gid)) and before['Type']==service_type(unit_raw)
        and before['Restart']=='no' and before['KillMode']=='control-group'
        and (before['Delegate']=='no' or delegated) and re.fullmatch('[0-9a-f]{32}',before['InvocationID'])
        and before['ControlGroup']==_fixed_unit_group('climax-host.service'),'host_custody_unit')
    prefix='{ path='+service_argv[0]+' ; argv[]='+command+' ; ignore_errors=no ; '
    require(before['ExecStart'].startswith(prefix) and re.fullmatch(
        r'start_time=\[[^\]\n]*\] ; stop_time=\[[^\]\n]*\] ; pid=[0-9]+ ; code=[A-Za-z0-9()_-]+ ; status=[0-9]+/[A-Za-z0-9_+-]+ \}',
        before['ExecStart'][len(prefix):]),'host_custody_unit')
    pid=before['MainPID']
    require(pid.isdecimal() and 0<int(pid)<2**31,'host_custody_unit')
    return int(pid)


def managed_host_tree(root,record,*,startup_rendezvous=False):
    """No caller-provided allowed PID list: only this exact fixed-unit launcher."""
    _held_launcher(root);name='climax-host.service';before=_unit_tree_state(name)
    if before['MainPID']=='0':
        _stopped_unit(name)
        def check():_held_launcher(root);_stopped_unit(name)
        return check
    release=release_path(root,record['release'],record);manifest=json.loads((release/'manifest.json').read_bytes())
    require(before['FragmentPath']=='/etc/systemd/system/climax-host.service','host_custody_unit')
    unit=Path(before['FragmentPath']);code_custody(unit,True);unit_stamp=_management_stamp(unit.lstat());unit_raw=unit.read_bytes()
    argv=verified_host_unit_arguments(release,manifest,root,record['hostname'],record['release'],unit_raw,os.geteuid(),os.getegid())
    require(loaded_host_pid(before,argv,unit_raw,os.geteuid(),os.getegid(),allow_stopping=True,
        startup_rendezvous=startup_rendezvous)==os.getpid(),'host_custody_unit')
    identity=peer(os.getpid());groups,members=_group_members(before['ControlGroup'])
    require(members=={os.getpid()},'host_custody_descendants')
    def check():
        _held_launcher(root);code_custody(unit,True)
        require(_management_stamp(unit.lstat())==unit_stamp and unit.read_bytes()==unit_raw and _unit_tree_state(name)==before
            and peer(os.getpid())==identity,'host_custody_unit_changed')
        current,pids=_group_members(before['ControlGroup'])
        require(current==groups and pids=={os.getpid()},'host_custody_descendants')
    check();return check


def managed_authority_tree(pid):
    before=_unit_tree_state('climax-authority.service')
    require(before['MainPID']==str(pid) and before['ControlPID']=='0' and before['Delegate']=='no'
        and re.fullmatch('[0-9a-f]{32}',before['InvocationID']),'host_custody_unit')
    groups,members=_group_members(before['ControlGroup'])
    require(members=={pid},'host_custody_descendants')
    def check():
        require(_unit_tree_state('climax-authority.service')==before,'host_custody_unit_changed')
        current,pids=_group_members(before['ControlGroup'])
        require(current==groups and pids=={pid},'host_custody_descendants')
    check();return check

def _process_credentials(entry):
    """Kernel credential fields survive nondumpable /proc directory ownership."""
    observed={}
    for line in (entry/'status').read_text().splitlines():
        key,separator,rest=line.partition(':')
        if key in ['Uid','Gid']:
            require(separator and key not in observed,'process_identity_unavailable')
            values=rest.split()
            require(len(values)==4 and all(value.isdecimal() and 0<=int(value)<2**32 for value in values),
                    'process_identity_unavailable')
            observed[key]=tuple(map(int,values))
    require(set(observed)=={'Uid','Gid'},'process_identity_unavailable')
    return observed['Uid'],observed['Gid']


def installation_processes(root):
    # Legacy launchers publish cohort.json only after readiness. Their children
    # can outlive a killed launcher before that publication, without a store
    # lease yet. Include the bounded Python fd-remapping bootstrap before exec.
    prefix = os.fsencode(str(release_store(root)) + '/')
    found = set()
    for entry in Path('/proc').iterdir():
        if not entry.name.isdecimal() or int(entry.name) == os.getpid(): continue
        try:
            uids,_=_process_credentials(entry)
            if uids[1] != os.geteuid(): continue
            # A nondumpable same-UID service may have root-owned /proc metadata;
            # classify its real kernel effective UID before release matching.
            # All reviewed production children/bootstrap use absolute release
            # arguments and do not alter argv. This remains readable for same-
            # owner nondumpable services whose exe link is permission-protected.
            owned = any(arg.startswith(prefix) for arg in (entry/'cmdline').read_bytes().split(b'\0'))
            try:
                owned = owned or os.fsencode(os.readlink(entry/'exe')).startswith(prefix)
            except PermissionError:
                pass  # Command arguments above were inspected successfully.
            if owned: found.add(int(entry.name))
        except (FileNotFoundError, ProcessLookupError):
            continue
        # Inability to inspect a same-owner live process fails closed.
    return found


_AUTHORITY_UNIT = Path('/etc/systemd/system/climax-authority.service')
_MANAGEMENT_LISTENER_POLL_SECONDS = 1.0


def _management_stamp(meta):
    return (meta.st_dev,meta.st_ino,meta.st_uid,meta.st_gid,meta.st_mode,
            meta.st_nlink,meta.st_size,meta.st_mtime_ns,meta.st_ctime_ns)


def _management_root_file(path,mode,limit):
    """Hold one fixed root-published artifact; no arbitrary root command."""
    code_custody(path,shared=True)
    fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK|os.O_CLOEXEC)
    try:
        meta=os.fstat(fd)
        require(stat.S_ISREG(meta.st_mode) and meta.st_uid==meta.st_gid==0
            and meta.st_nlink==1 and stat.S_IMODE(meta.st_mode)==mode
            and 0<meta.st_size<=limit,'management_authority_custody')
        raw=os.pread(fd,meta.st_size+1,0)
        require(len(raw)==meta.st_size and _management_stamp(path.lstat())==_management_stamp(meta),
                'management_authority_changed')
        return fd,_management_stamp(meta),raw
    except BaseException:
        os.close(fd);raise


def _management_argv(raw,template,release,root,authority,uid,gid):
    """Match the exact packaged template, retaining root-reviewed provider options."""
    text=raw.decode('ascii');lines=[line for line in text.splitlines() if line.startswith('ExecStart=')]
    require(len(lines)==1,'management_authority_unit')
    argv=lines[0][len('ExecStart='):].split(' ')
    require(all(re.fullmatch(r'[A-Za-z0-9_./:-]+',word) for word in argv),'management_authority_unit')
    parent=Path(authority['root']).parent;endpoint=parent/'operator.sock'
    require(argv[:4]==[str(release/'bin/climax-authority'),'serve',authority['root'],str(endpoint)],
            'management_authority_argv')
    rest=argv[4:];position=next((n for n,word in enumerate(rest) if word.startswith('--')),len(rest))
    positional=rest[:position];options=rest[position:]
    require(len(positional) in [1,4] and positional[-1].isdecimal(),'management_authority_argv')
    if len(positional)==4:
        require(Path(positional[0]).is_absolute() and positional[1].isdecimal()
            and 0<int(positional[1])<2**32 and int(positional[1])!=uid,'management_authority_argv')
    require(len(options)%2==0,'management_authority_argv')
    names=options[::2];values=dict(zip(names,options[1::2]))
    ordered=['--data','--host-config','--tailscale-config','--application-listeners','--activation']
    require(names==[name for name in ordered if name in values] and len(names)==len(values)
        and values.get('--host-config')==str(parent/'host-channel.json')
        and values.get('--activation')==str(root/'lifecycle/activation.json')
        and values.get('--data',str(Path(authority['root'])/'data'))==authority['data'],
        'management_authority_argv')
    bindings={'RELEASE':str(release),'OPERATOR_UID':str(uid),'NATIVE_GID':str(gid),
        'AUTHORITY_ROOT':authority['root'],'OPERATOR_SOCKET':str(endpoint),
        'PRIMARY_APPLICATION':(' '+' '.join(positional[:3]) if len(positional)==4 else ''),
        'CLOCK_UNCERTAINTY':positional[-1],'AUTHORITY_OPTIONALS':' '+' '.join(options)}
    expected=template.decode('ascii')
    for key,value in bindings.items():expected=expected.replace('@'+key+'@',value)
    require('@' not in expected and text in [expected,expected.replace('[Unit]\n',
        '[Unit]\nRequires=climax-material-verified.service\nAfter=climax-material-verified.service\n',1)],
        'management_authority_unit')
    return argv,endpoint


def _management_loaded(argv,uid,gid,unit):
    """Authenticate only the fixed authority unit through the root service manager."""
    fields=['LoadState','ActiveState','SubState','MainPID','ControlPID','FragmentPath',
            'DropInPaths','NeedDaemonReload','ExecStart','User','Group','Type','Restart','KillMode']
    with _management_step('authority_unit_query'):
        result=subprocess.run(['/usr/bin/systemctl','show','climax-authority.service','--property='+','.join(fields)],
            stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,text=True,timeout=10,
            env={'PATH':'/usr/bin:/bin','LANG':'C','LC_ALL':'C'})
    require(result.returncode==0 and len(result.stdout)<=16384,'management_authority_unit')
    observed={}
    for line in result.stdout.splitlines():
        key,separator,value=line.partition('=')
        require(separator and key not in observed,'management_authority_unit');observed[key]=value
    require(set(observed)==set(fields) and all(observed[key]==value for key,value in
        dict(LoadState='loaded',ActiveState='active',SubState='running',ControlPID='0',
            FragmentPath=str(_AUTHORITY_UNIT),DropInPaths='',NeedDaemonReload='no',
            User=str(uid),Group=str(gid),Type=service_type(unit),Restart='no',KillMode='control-group').items()),
        'management_authority_unit')
    prefix='{ path='+argv[0]+' ; argv[]='+' '.join(argv)+' ; ignore_errors=no ; '
    command=observed['ExecStart']
    require(command.startswith(prefix) and re.fullmatch(
        r'start_time=\[[^\]\n]*\] ; stop_time=\[[^\]\n]*\] ; pid=[0-9]+ ; code=[A-Za-z0-9()_-]+ ; status=[0-9]+/[A-Za-z0-9_+-]+ \}',
        command[len(prefix):]),'management_authority_argv')
    require(observed['MainPID'].isdecimal() and 0<int(observed['MainPID'])<2**31,'management_authority_peer')
    return int(observed['MainPID'])


def _management_peer(pid,uid,gid):
    # Linux can make proc metadata root-owned after PR_SET_DUMPABLE(0). The
    # credential fields, start ticks, pidfd and authenticated socket peer still
    # identify the intended ordinary-UID server without reading its exe link.
    value=peer(pid);uids,gids=_process_credentials(Path('/proc')/str(pid))
    require(uids==(uid,)*4 and gids==(gid,)*4,'management_authority_peer')
    return dict(value,uid=uid,gid=gid)


def _management_socket_peer(endpoint, *, connect_pending=None):
    # Proofs send no request and never retain an idle authority transport slot.
    # Only startup may wait for Linux AF_UNIX accept-queue backpressure, and
    # only EAGAIN from this exact pre-request connect (not other I/O/checks).
    while True:
        connection=socket.socket(socket.AF_UNIX,socket.SOCK_STREAM)
        pending=False
        try:
            connection.settimeout(10)
            try:
                with _management_step('authority_peer_connect'):
                    connection.connect(str(endpoint))
            except BlockingIOError as error:
                if connect_pending is None or error.errno!=errno.EAGAIN:raise
                pending=True
            if not pending:
                return struct.unpack('3i',connection.getsockopt(socket.SOL_SOCKET,socket.SO_PEERCRED,12))
        finally:connection.close()
        connect_pending()


def _management_socket_meta(meta,uid,gid):
    require(not stat.S_ISLNK(meta.st_mode) and stat.S_ISSOCK(meta.st_mode)
        and meta.st_uid==uid and meta.st_gid==gid and stat.S_IMODE(meta.st_mode)==0o600,
        'management_authority_socket')


def _management_wait_connect(endpoint,socket_identity,pidfd,check,cancelled):
    """One cancellable slice, retaining every startup process/input/socket pin."""
    def unchanged():
        require(not cancelled(),'management_authority_cancelled')
        check()
        try:meta=endpoint.lstat()
        except FileNotFoundError:require(False,'management_authority_socket')
        require(_management_stamp(meta)==socket_identity,'management_authority_socket')
    unchanged()
    with selectors.DefaultSelector() as poll:
        poll.register(pidfd,selectors.EVENT_READ)
        require(not poll.select(0),'management_authority_peer')
        exited=poll.select(_MANAGEMENT_LISTENER_POLL_SECONDS)
        require(not cancelled(),'management_authority_cancelled')
        require(not exited,'management_authority_peer')
    unchanged()


def _management_wait_for_socket(endpoint,pidfd,check,cancelled,peer_identity):
    """Wait in cancellable slices for this pinned startup unit's listener."""
    pid,uid,gid=peer_identity;socket_identity=None
    with selectors.DefaultSelector() as poll:
        poll.register(pidfd,selectors.EVENT_READ)
        while True:
            require(not cancelled(),'management_authority_cancelled')
            check()
            try:
                meta=endpoint.lstat()
            except FileNotFoundError:
                # Once published, this exact socket may not disappear or be
                # replaced while the pinned process finishes initial listen.
                require(socket_identity is None,'management_authority_socket')
            else:
                _management_socket_meta(meta,uid,gid)
                if socket_identity is None:socket_identity=_management_stamp(meta)
                require(_management_stamp(meta)==socket_identity,'management_authority_socket')
                try:
                    _management_check_socket(endpoint,socket_identity,pid,uid,gid,
                        connect_pending=lambda:_management_wait_connect(endpoint,socket_identity,pidfd,check,cancelled))
                except ConnectionRefusedError:
                    # OwnedSocket publishes before listen. Only this initial
                    # refusal may wait; successful peer proof ends rendezvous.
                    # Other connect errors and every identity failure propagate.
                    check()
                    try:current=endpoint.lstat()
                    except FileNotFoundError:require(False,'management_authority_socket')
                    require(_management_stamp(current)==socket_identity,'management_authority_socket')
                else:return meta
            require(not poll.select(0),'management_authority_peer')
            exited=poll.select(_MANAGEMENT_LISTENER_POLL_SECONDS)
            require(not cancelled(),'management_authority_cancelled')
            require(not exited,'management_authority_peer')


def _management_acquire_socket(endpoint,pidfd,check,peer_identity,*,startup_rendezvous=False,cancelled=None):
    if not startup_rendezvous:
        return endpoint.lstat()
    require(callable(cancelled),'management_authority_cancellation_required')
    return _management_wait_for_socket(endpoint,pidfd,check,cancelled,peer_identity)


def _management_check_socket(endpoint,socket_identity,pid,uid,gid,*,connect_pending=None):
    try:
        peer_identity=_management_socket_peer(endpoint,connect_pending=connect_pending)
        meta=endpoint.lstat()
    except FileNotFoundError:
        require(False,'management_authority_socket')
    require(peer_identity==(pid,uid,gid)
        and _management_stamp(meta)==socket_identity,'management_authority_socket')


@contextmanager
def management_authority(root, *, startup_rendezvous=False, cancelled=None):
    """Prove one selected, root-managed authority, without admitting another owner.

    The yielded check pins only that role and can be called while a separately
    owned native administration child is active. Entry and normal exit also
    reject every other release process. No caller supplies ignored process IDs.
    """
    root=Path(root);uid=os.geteuid();gid=os.getegid()
    require(os.getuid()==uid!=0,'management_authority_identity')
    require(type(startup_rendezvous) is bool
        and (not startup_rendezvous or callable(cancelled)),'management_authority_startup')
    api=activation_api();record=load(root/'installation.json')
    active=api.selection(root) if record.get('schema')=='climax.installation/3' else None
    if not (isinstance(active,dict) and active.get('mode')=='active'
            and active.get('domains',{}).get('authority',{}).get('owner') is not None
            and isinstance(active.get('deployment'),dict)
            and 'climax-authority.service' in active['deployment'].get('units',[])):
        def strict():
            require(not installation_processes(root) and not installation_processes(root),
                    'unreconciled_installation_process')
        strict();yield strict;strict();return
    opened=[]
    try:
        with ExitStack() as leases:
            with _management_step('lifecycle_lease_enter'):
                locked=leases.enter_context(api.read_lease(root))
            require(load(root/'installation.json')==record and api.selection(root)==active,
                    'management_authority_binding')
            require(record.get('schema')=='climax.installation/3' and isinstance(active,dict)
                and active.get('mode')=='active' and active.get('root')==str(root)
                and active.get('current')==record['release']
                and record['activation_digest']==api.sha(active) and record['activation_epoch']==active['epoch']
                and active.get('release_store')==record['release_store']
                and active.get('deployment',{}).get('stage') in ['management','execution']
                and 'climax-authority.service' in active['deployment']['units'], 'management_authority_binding')
            transaction=active['transaction_id']
            require(isinstance(transaction,str) and re.fullmatch('[A-Za-z0-9_-]{1,96}',transaction),
                    'management_authority_binding')
            receipt_path=root/'lifecycle/transactions'/(transaction+'.json');receipt=load(receipt_path)
            request=api.validate_request(receipt['request']);authority=request['authority']
            require(receipt['result']['activation_digest']==record['activation_digest']
                and request['transaction_id']==transaction and request['current']==record['release']
                and request['mode']=='active' and request['candidate']==active['candidate']
                and request['fallback']==active['fallback'] and isinstance(authority,dict)
                and active.get('domains',{}).get('authority',{}).get('owner') is not None,
                'management_authority_binding')
            release=release_path(root,record['release'],record)
            manifest=verified_release_files(release,record['release'],purpose=record.get('purpose','production'),
                qualification=installed_qualification(root,record))
            require(manifest.get('code_layout')=='root-owned-readable/1','management_authority_custody')
            rows={row['path']:row for row in manifest['files']};pins=[]
            def pin(path,mode,limit):
                fd,original,raw=_management_root_file(path,mode,limit);opened.append(fd)
                pins.append((path,fd,original,raw));return raw
            unit=pin(_AUTHORITY_UNIT,0o644,16384)
            measured={}
            for name in ['bin/climax-authority','services/climax-authority.service.in']:
                row=rows[name];raw=pin(release/name,row['mode'],row['bytes'])
                require(hashlib.sha256(raw).hexdigest()==row['sha256'],'management_authority_custody')
                measured[name]=raw
            argv,endpoint=_management_argv(unit,measured['services/climax-authority.service.in'],release,root,authority,uid,gid)
            parents=[]
            for path in {Path(authority['root']),Path(authority['data']),endpoint.parent}:
                path_check(path,True);parents.append((path,_management_stamp(path.lstat())[:5]))
            pid=_management_loaded(argv,uid,gid,unit);identity=_management_peer(pid,uid,gid)
            require(identity['uid']==uid and identity['gid']==gid,'management_authority_peer')
            pidfd=os.pidfd_open(pid,0);opened.append(pidfd)
            def check_process_and_inputs():
                if startup_rendezvous:require(not cancelled(),'management_authority_cancelled')
                locked()
                require(load(root/'installation.json')==record and api.selection(root)==active
                    and load(receipt_path)==receipt,'management_authority_binding')
                require(_management_peer(pid,uid,gid)==identity and _management_loaded(argv,uid,gid,unit)==pid,
                        'management_authority_peer')
                with selectors.DefaultSelector() as poll:
                    poll.register(pidfd,selectors.EVENT_READ)
                    require(not poll.select(0),'management_authority_peer')
                require((Path('/proc')/str(pid)/'cmdline').read_bytes()==b'\0'.join(os.fsencode(word) for word in argv)+b'\0',
                        'management_authority_argv')
                # A nondumpable service may deny same-UID
                # /proc/PID/exe. The root manager's exact loaded executable and
                # argv, fixed unit, pinned manifested image and socket peer are
                # the image/role proof; do not silently weaken an exe failure.
                for path,original in parents:
                    path_check(path,True);require(_management_stamp(path.lstat())[:5]==original,'management_authority_changed')
                for path,fd,original,raw in pins:
                    code_custody(path,shared=True)
                    require(_management_stamp(path.lstat())==_management_stamp(os.fstat(fd))==original
                        and os.pread(fd,len(raw)+1,0)==raw,'management_authority_changed')
            meta=_management_acquire_socket(endpoint,pidfd,check_process_and_inputs,(pid,uid,gid),
                startup_rendezvous=startup_rendezvous,cancelled=cancelled)
            _management_socket_meta(meta,uid,gid)
            socket_identity=_management_stamp(meta)
            def check():
                check_process_and_inputs()
                _management_check_socket(endpoint,socket_identity,pid,uid,gid,
                    connect_pending=(lambda:_management_wait_connect(endpoint,socket_identity,pidfd,
                        check_process_and_inputs,cancelled)) if startup_rendezvous else None)
            check()
            modern=(Path(root),__import__('threading').get_ident()) in _LAUNCHER_CUSTODY and custody_contract(root)
            tree=managed_host_tree(root,record,startup_rendezvous=startup_rendezvous) if modern else None
            authority_tree=managed_authority_tree(pid) if modern else None
            def alone():
                check()
                if tree is not None:tree();authority_tree()
                else:require(installation_processes(root)<= {pid},'unreconciled_installation_process')
                check()
            def managed_check():
                check()
                if authority_tree is not None:authority_tree()
            alone();yield managed_check;alone()
    finally:
        for fd in reversed(opened):os.close(fd)


# Private Linux adapter for crates/ipc/src/owned_socket.rs. These receipts
# attest bounded socket custody only, never process identity or execution grants.
_SOCKET_NAMES = ('b.sock','s.sock','p.sock','operator.sock','update.sock')
_SOCKET_SCHEMA = 'climax.owned-socket/1'
_SOCKET_RECORD_LIMIT = 4096


def _socket_stamp(meta):
    return (meta.st_dev,meta.st_ino,meta.st_uid,meta.st_gid,meta.st_mode,
            meta.st_nlink,meta.st_size,meta.st_mtime_ns,meta.st_ctime_ns)


def _socket_id(meta):
    return dict(dev=str(meta.st_dev),ino=str(meta.st_ino),
                mtime=meta.st_mtime_ns//10**9,mtime_nsec=meta.st_mtime_ns%10**9)


def _socket_parent_metadata(path):
    uid=os.geteuid()
    require(os.getuid()==uid!=0,'nonprivileged_only')
    meta=path.lstat()
    require(path.is_absolute() and str(path)==os.path.realpath(path)
        and stat.S_ISDIR(meta.st_mode) and meta.st_uid==uid
        and meta.st_mode&0o077==0,'unsafe_socket_parent')
    for ancestor in path.parents:
        observed=ancestor.lstat()
        require(stat.S_ISDIR(observed.st_mode) and observed.st_uid in (0,uid)
            and observed.st_mode&0o022==0,'unsafe_socket_ancestor')
    return meta


class _SocketParent:
    def __init__(self,path):
        self.path=path;meta=_socket_parent_metadata(path)
        self.identity=(meta.st_dev,meta.st_ino)
        self.fd=os.open(path,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW|os.O_CLOEXEC)
        try:self.check()
        except BaseException:self.close();raise

    def check(self):
        current=_socket_parent_metadata(self.path);held=os.fstat(self.fd)
        require((current.st_dev,current.st_ino)==self.identity==(held.st_dev,held.st_ino),
                'socket_parent_replaced')

    @contextmanager
    def lease(self):
        try:fcntl.flock(self.fd,fcntl.LOCK_EX|fcntl.LOCK_NB)
        except BlockingIOError:raise ValueError('socket_lifecycle_busy') from None
        try:self.check();yield
        finally:fcntl.flock(self.fd,fcntl.LOCK_UN)

    def at(self,name):return f'/proc/self/fd/{self.fd}/{name}'
    def sync(self):os.fsync(self.fd)
    def remove(self,name):
        self.check();os.unlink(name,dir_fd=self.fd);self.sync()
    def publish(self,source,target):
        self.check()
        # Linux renameat2(RENAME_NOREPLACE), never a check-then-rename fallback.
        libc=ctypes.CDLL(None,use_errno=True)
        rename=getattr(libc,'renameat2',None)
        require(rename is not None,'socket_noreplace_unavailable')
        rename.argtypes=[ctypes.c_int,ctypes.c_char_p,ctypes.c_int,ctypes.c_char_p,ctypes.c_uint]
        rename.restype=ctypes.c_int
        if rename(self.fd,os.fsencode(source),self.fd,os.fsencode(target),1)!=0:
            error=ctypes.get_errno();raise OSError(error,os.strerror(error))
    def gid(self):
        meta=os.fstat(self.fd)
        return meta.st_gid if meta.st_mode&stat.S_ISGID else os.getegid()
    def close(self):
        if self.fd is not None:os.close(self.fd);self.fd=None


class _SocketPin:
    def __init__(self,fd):self.fd=fd;self.meta=os.fstat(fd)
    @classmethod
    def open(cls,parent,name):
        try:fd=os.open(name,os.O_PATH|os.O_NOFOLLOW|os.O_CLOEXEC,dir_fd=parent.fd)
        except FileNotFoundError:return None
        return cls(fd)
    def check(self,parent,name):
        parent.check()
        require(_socket_stamp(self.meta)==_socket_stamp(os.fstat(self.fd))
            ==_socket_stamp(os.stat(name,dir_fd=parent.fd,follow_symlinks=False)),
            'socket_object_replaced')
    def renamed(self,parent,name):
        # rename changes ctime. Keep the original O_PATH pin and compare every
        # other field before accepting that change; no inode-reuse window.
        current=os.fstat(self.fd)
        require(_socket_stamp(self.meta)[:-1]==_socket_stamp(current)[:-1],
                'socket_object_replaced')
        self.meta=current;self.check(parent,name)
    def read(self):
        fd=os.open(f'/proc/self/fd/{self.fd}',os.O_RDONLY|os.O_CLOEXEC)
        try:
            raw=b''
            while len(raw)<=_SOCKET_RECORD_LIMIT:
                chunk=os.read(fd,_SOCKET_RECORD_LIMIT+1-len(raw))
                if not chunk:break
                raw+=chunk
            require(len(raw)<=_SOCKET_RECORD_LIMIT,'unsafe_socket_receipt')
            return raw
        finally:os.close(fd)
    def close(self):
        if self.fd is not None:os.close(self.fd);self.fd=None


def _socket_metadata(meta,gid):
    require(stat.S_ISSOCK(meta.st_mode) and meta.st_uid==os.geteuid()
        and meta.st_gid==gid and stat.S_IMODE(meta.st_mode)==0o600 and meta.st_nlink==1,'unsafe_socket')


def _socket_receipt_metadata(meta,gid):
    require(stat.S_ISREG(meta.st_mode) and meta.st_uid==os.geteuid()
        and meta.st_gid==gid and stat.S_IMODE(meta.st_mode)==0o600 and meta.st_nlink==1
        and 0<meta.st_size<=_SOCKET_RECORD_LIMIT,'unsafe_socket_receipt')


def _socket_receipt(raw,path,parent,gid):
    try:value=json.loads(raw)
    except (ValueError,UnicodeError,RecursionError):raise ValueError('unsafe_socket_receipt') from None
    require(type(value) is dict and set(value)=={'schema','endpoint','parent','uid','gid','mode','socket','staged'},
            'unsafe_socket_receipt')
    require(value['schema']==_SOCKET_SCHEMA and value['endpoint']==str(path)
        and value['parent']==[str(n) for n in parent.identity]
        and all(type(value[k]) is int for k in ('uid','gid','mode'))
        and value['uid']==os.geteuid() and value['gid']==gid and value['mode']==0o600
        and type(value['staged']) is str and re.fullmatch(r'\.climax-socket-[0-9a-f]{32}',value['staged']),
        'unsafe_socket_receipt')
    identity=value['socket']
    require(type(identity) is dict and set(identity)=={'dev','ino','mtime','mtime_nsec'},'unsafe_socket_receipt')
    for key in ('dev','ino'):
        text=identity[key]
        require(type(text) is str and re.fullmatch(r'0|[1-9][0-9]{0,19}',text)
            and int(text)<2**64,'unsafe_socket_receipt')
    for key in ('mtime','mtime_nsec'):
        require(type(identity[key]) is int and -(2**53-1)<=identity[key]<=2**53-1,'unsafe_socket_receipt')
    require(canonical(value)==raw,'unsafe_socket_receipt')
    return value


def _socket_refused(parent,name):
    probe=socket.socket(socket.AF_UNIX,socket.SOCK_STREAM|socket.SOCK_NONBLOCK|socket.SOCK_CLOEXEC)
    try:
        try:probe.connect(parent.at(name))
        except OSError as error:
            if error.errno==errno.ECONNREFUSED:return
        raise ValueError('live_or_unproved_socket')
    finally:probe.close()


def _socket_reconcile(parent,path,guard=lambda:None,legacy=None):
    """Caller holds a short parent lease; inspect just one fixed receipt/name."""
    name=path.name
    require(name in _SOCKET_NAMES and path.parent==parent.path and parent.path.name=='run','socket_name')
    receipt_name=f'.{name}.climax-owned';pins=[]
    def pin(name):
        result=_SocketPin.open(parent,name)
        if result is not None:pins.append(result)
        return result
    try:
        public=pin(name);receipt=pin(receipt_name)
        if receipt is None:
            if public is None:return
            # Compatibility is confined to the exact prior cohort inode. The
            # protected directory and full metadata remain pinned throughout.
            require(legacy is not None,'unowned_socket')
            _socket_metadata(public.meta,parent.gid())
            require([public.meta.st_dev,public.meta.st_ino]==legacy,'socket_replaced')
            guard();_socket_refused(parent,name);public.check(parent,name)
            require(pin(receipt_name) is None,'socket_custody_conflict')
            parent.remove(name);return
        _socket_receipt_metadata(receipt.meta,parent.gid())
        value=_socket_receipt(receipt.read(),path,parent,parent.gid())
        receipt.check(parent,receipt_name)
        staged=pin(value['staged'])
        require(public is None or staged is None,'socket_custody_conflict')
        candidate=public if public is not None else staged
        candidate_name=name if public is not None else value['staged']
        if candidate is not None:
            _socket_metadata(candidate.meta,parent.gid())
            require(_socket_id(candidate.meta)==value['socket'],'unowned_socket')
            guard();_socket_refused(parent,candidate_name)
            candidate.check(parent,candidate_name);receipt.check(parent,receipt_name)
            parent.remove(candidate_name)
        guard();receipt.check(parent,receipt_name);parent.remove(receipt_name)
    finally:
        for held in pins:held.close()


class _OwnedSocket:
    """Host-only custody adapter. Python creates only the fixed update socket."""
    def __init__(self,path,boundary=lambda _:None):
        require(path.name=='update.sock' and path.parent.name=='run' and path.is_absolute()
            and len(os.fsencode(path))<108,'invalid_socket')
        self.parent=None;self.listener=None;self.socket=None;self.receipt=None;self.closed=False
        self.name=path.name;self.receipt_name=f'.{self.name}.climax-owned'
        try:
            self.parent=_SocketParent(path.parent);self.gid=self.parent.gid()
            staged='.climax-socket-'+os.urandom(16).hex();temporary='.climax-receipt-'+os.urandom(16).hex()
            location=staged;receipt_location=temporary
            with self.parent.lease():
                _socket_reconcile(self.parent,path)
                try:
                    self.listener=socket.socket(socket.AF_UNIX,socket.SOCK_STREAM|socket.SOCK_NONBLOCK|socket.SOCK_CLOEXEC)
                    self.listener.bind(self.parent.at(staged))
                    self.socket=_SocketPin.open(self.parent,staged)
                    require(self.socket is not None,'socket_missing')
                    os.chmod(f'/proc/self/fd/{self.socket.fd}',0o600)
                    self.socket.meta=os.fstat(self.socket.fd);self.socket.check(self.parent,staged)
                    _socket_metadata(self.socket.meta,self.gid)
                    self.parent.sync();boundary('Bound')
                    value=dict(schema=_SOCKET_SCHEMA,endpoint=str(path),parent=[str(n) for n in self.parent.identity],
                        uid=os.geteuid(),gid=self.gid,mode=0o600,socket=_socket_id(self.socket.meta),staged=staged)
                    raw=canonical(value)
                    fd=os.open(temporary,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW|os.O_CLOEXEC,0o600,dir_fd=self.parent.fd)
                    try:
                        pending=memoryview(raw)
                        while pending:
                            count=os.write(fd,pending);require(count>0,'socket_receipt_write');pending=pending[count:]
                        os.fsync(fd)
                        # Pin while the creating descriptor is still held, so a
                        # replacement temporary can never become our receipt.
                        self.receipt=_SocketPin.open(self.parent,temporary)
                        require(self.receipt is not None,'socket_receipt_missing')
                        require(_socket_stamp(self.receipt.meta)==_socket_stamp(os.fstat(fd)),
                                'socket_object_replaced')
                        _socket_receipt_metadata(self.receipt.meta,self.gid)
                    finally:os.close(fd)
                    boundary('ReceiptWritten')
                    self.receipt.check(self.parent,temporary)
                    self.parent.publish(temporary,self.receipt_name);receipt_location=self.receipt_name
                    self.receipt.renamed(self.parent,receipt_location);boundary('ReceiptPublished')
                    self.parent.sync();boundary('ReceiptDurable')
                    self.socket.check(self.parent,staged)
                    self.parent.publish(staged,self.name);location=self.name
                    self.socket.renamed(self.parent,location);boundary('Published')
                    self.parent.sync();boundary('SocketDurable')
                    self.listener.listen(4);boundary('Listening');self.check()
                except BaseException:
                    # Stop serving before any cleanup. Only held, unchanged
                    # identities can be removed; unknown temporary names remain.
                    if self.listener is not None:self.listener.close()
                    try:
                        if self.socket is not None:
                            self.socket.check(self.parent,location);self.parent.remove(location)
                            if self.receipt is not None and receipt_location==self.receipt_name:
                                self.receipt.check(self.parent,receipt_location);self.parent.remove(receipt_location)
                    except (OSError,ValueError) as cleanup:_report_socket_cleanup(cleanup)
                    raise
        except BaseException:
            try:self._release()
            except (OSError,ValueError) as cleanup:_report_socket_cleanup(cleanup)
            raise

    def check(self):
        require(not self.closed,'socket_closed')
        _socket_metadata(os.fstat(self.socket.fd),self.gid)
        self.socket.check(self.parent,self.name);self.receipt.check(self.parent,self.receipt_name)

    def _release(self):
        if self.listener is not None:self.listener.close()
        for held in (self.socket,self.receipt,self.parent):
            if held is not None:held.close()
        self.closed=True

    def close(self):
        if self.closed:return
        self.listener.close()
        try:
            with self.parent.lease():
                self.check();self.parent.remove(self.name)
                self.receipt.check(self.parent,self.receipt_name);self.parent.remove(self.receipt_name)
        finally:self._release()


def _publish_cohort(path,value,boundary=lambda _:None):
    """Atomically publish the unchanged cohort record, never a partial public file.

    Unpublished random remnants have no ownership authority and are not swept.
    Existing public records are never replaced, repaired, or adopted here.
    """
    require(path.name=='cohort.json' and path.parent.name=='run','cohort_path')
    raw=canonical(value);require(0<len(raw)<=MAX_FRAME,'configuration_limit')
    parent=_SocketParent(path.parent);fd=None;held=None
    try:
        with parent.lease():
            temporary='.climax-cohort-'+os.urandom(16).hex()
            fd=os.open(temporary,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW|os.O_CLOEXEC,
                       0o600,dir_fd=parent.fd)
            boundary('Created')
            pending=memoryview(raw)
            while pending:
                count=os.write(fd,pending);require(count>0,'cohort_write_incomplete');pending=pending[count:]
            # Keep the creating descriptor until publication is durable. The
            # O_PATH pin must name that same complete, private, single-link file.
            held=_SocketPin.open(parent,temporary)
            require(held is not None and _socket_stamp(held.meta)==_socket_stamp(os.fstat(fd)),
                    'socket_object_replaced')
            meta=held.meta
            require(stat.S_ISREG(meta.st_mode) and meta.st_uid==os.geteuid() and meta.st_gid==parent.gid()
                and stat.S_IMODE(meta.st_mode)==0o600 and meta.st_nlink==1 and meta.st_size==len(raw),
                'unsafe_file')
            boundary('Written');held.check(parent,temporary)
            os.fsync(fd);boundary('FileDurable');held.check(parent,temporary)
            parent.publish(temporary,'cohort.json');held.renamed(parent,'cohort.json')
            boundary('Published');parent.sync();boundary('DirectoryDurable')
            held.check(parent,'cohort.json')
    finally:
        if held is not None:held.close()
        if fd is not None:os.close(fd)
        parent.close()


def _reconcile_sockets(root,check,legacy_rows=(),legacy_peers=()):
    check();cohort_file=root/'run/cohort.json';old=None
    if cohort_file.exists():
        old=load(cohort_file)
        require(not any(alive(p) for p in old['peers']),'prior_cohort_alive')
    rows=old['sockets'] if old is not None else legacy_rows
    peers=old['peers'] if old is not None else legacy_peers
    legacy={}
    for row in rows:
        require(row['name'] in _SOCKET_NAMES and row['name'] not in legacy,'socket_name')
        require(type(row['inode']) is list and len(row['inode'])==2
            and all(type(n) is int and 0<=n<2**64 for n in row['inode']),'socket_replaced')
        legacy[row['name']]=row['inode']
    def guard():
        check();require(not any(alive(p) for p in peers),'prior_cohort_alive')
    parent=_SocketParent(root/'run')
    try:
        with parent.lease():
            for name in _SOCKET_NAMES:
                guard();_socket_reconcile(parent,root/'run'/name,guard,legacy.get(name))
            # lstat-style checks include dangling symlinks; no scans or adoption.
            for name in _SOCKET_NAMES:
                held=_SocketPin.open(parent,name)
                if held is not None:held.close();raise ValueError('unreconciled_socket')
            guard()
    finally:parent.close()
    if old is not None:
        require(load(cohort_file)==old,'cohort_changed');cohort_file.unlink()
    check()


def reconcile(root):
    # Strict all-owner-offline callers retain the original rejection boundary.
    def check():
        require_stopped_owners(root,error='unreconciled_installation_process')
    _reconcile_sockets(root,check)


def reconcile_managed(root):
    """Reconcile host sockets only beside the exact selected live authority."""
    with management_authority(root) as check:
        _reconcile_sockets(root,check)


_MANAGEMENT_STEPS=frozenset({'authority_entry','host_socket_reconcile','authority_exit',
    'authority_peer_connect','lifecycle_lease_enter','authority_unit_query'})


@contextmanager
def _management_step(step):
    # Private attribution only: preserve exception type and errno for existing
    # refusal/retry handlers. Only the startup reconciliation owner publishes it.
    try:yield
    except OSError as error:
        if not hasattr(error,'_climax_management_step'):error._climax_management_step=step
        raise


def _reconcile_managed_startup(root,cancelled):
    """Startup-only rendezvous before reconciling the host socket cohort."""
    try:
        with _management_step('authority_exit'), ExitStack() as authority:
            with _management_step('authority_entry'):
                check=authority.enter_context(management_authority(
                    root,startup_rendezvous=True,cancelled=cancelled))
            with _management_step('host_socket_reconcile'):
                # A forced package stop can interrupt the native owners' online
                # inspection scratch. Reuse its original lease-bound cleanup
                # before opening another owner; the selected Authority and
                # launcher custody exclude another execution cohort here.
                upgrade_api().retire_stopped_online_inspection(root,
                    {'activation_digest':load(root/'installation.json')['activation_digest']},check)
                _reconcile_sockets(root,check)
    except OSError as error:
        diagnostic=cohort_diagnostic(error)
        diagnostic['management_step']=error._climax_management_step
        error.climax_diagnostic=validate_cohort_diagnostic(diagnostic)
        raise

def export_unit(root, hostname, manifest_sha, record=None):
    release = release_path(root,manifest_sha,record)
    if record is None: record=load(root/'installation.json')
    manifest = verified_release_files(release,manifest_sha,purpose=record.get('purpose','production'),qualification=installed_qualification(root,record))
    python = str(release/manifest["runtime_python"]["path"]) if manifest.get("runtime_python") else "/usr/bin/python3.12"
    require(re.fullmatch(r'/[a-zA-Z0-9_./-]+', python), "unit_path")
    require(re.fullmatch(r'/[a-zA-Z0-9_./-]+', str(root)) and re.fullmatch(r'[a-zA-Z0-9_.-]+', hostname), 'unit_path')
    unit = ('[Unit]\nDescription=CLImax local host composition\nAfter=default.target\n\n[Service]\nType=simple\n'
            f'ExecStart={python} -I {release}/host.py run --root {root} --hostname {hostname} --manifest-sha {manifest_sha}\n'
            'Restart=on-failure\nRestartSec=3\nKillMode=control-group\nTimeoutStopSec=15\nUMask=0077\nNoNewPrivileges=yes\n\n[Install]\nWantedBy=default.target\n')
    path=root/'systemd/climax-host.service'; temp=path.with_suffix('.pending')
    if temp.exists():
        path_check(temp); require(unit.encode().startswith(temp.read_bytes()), 'unit_pending_conflict'); temp.unlink()
    with temp.open('xb') as f:
        os.chmod(temp,0o600); f.write(unit.encode()); f.flush(); os.fsync(f.fileno())
    os.replace(temp,path); upgrade_api().sync(path.parent)

def install(args):
    package = args.package; m = verified(package, args.manifest_sha)
    root = args.root; require(not root.exists() and not root.is_symlink(), 'install_root_exists')
    require(root.parent.resolve() == root.parent and all(not p.is_symlink() for p in root.parents), 'unsafe_install_parent')
    root.mkdir(mode=0o700)
    for name in ['releases', 'config', 'state', 'run', 'workspace', 'systemd']:
        (root/name).mkdir(mode=0o700)
    release = root/'releases'/args.manifest_sha
    shutil.copytree(package, release)
    verified_release_files(release, args.manifest_sha)
    upgrade_api().policy(release)
    export_unit(root, args.hostname, args.manifest_sha, upgrade_api().initial(args.hostname, args.manifest_sha))
    write_new(root/'installation.json', upgrade_api().initial(args.hostname, args.manifest_sha))
    return dict(installed=True, activated=False, files=len(m['files']))

def native_read_configuration(root, name='native-read.json'):
    require(name in ['native-read.json', 'native-execution.json'], 'native_endpoint_config')
    path = root/'config'/name
    if not path.exists() and not path.is_symlink(): return None
    config = load(path)
    require(isinstance(config, dict) and set(config) in ({'socket','peer_uid','gid'}, {'socket','peer_uids','gid'}), 'native_read_config')
    peers = config.get('peer_uids', [config.get('peer_uid')])
    require(isinstance(peers,list) and 1 <= len(peers) <= 32 and len(set(peers)) == len(peers)
            and all(type(uid) is int and 0 < uid <= 4294967295 and uid != os.geteuid() for uid in peers), 'native_read_peer')
    require(type(config['gid']) is int and 0 <= config['gid'] <= 4294967295 and os.geteuid() > 0 and os.getuid() == os.geteuid(), 'native_read_group')
    require(isinstance(config['socket'], str), 'native_read_socket')
    socket_path = Path(config['socket']); parent = socket_path.parent
    require(socket_path.is_absolute() and len(os.fsencode(socket_path)) < 108 and parent.resolve() == parent, 'native_read_socket')
    m = parent.lstat()
    require(stat.S_ISDIR(m.st_mode) and not parent.is_symlink() and m.st_uid == os.geteuid() and m.st_gid == config['gid'] and stat.S_IMODE(m.st_mode) & 0o777 == 0o750, 'native_read_parent')
    for ancestor in parent.parents:
        m = ancestor.lstat()
        require(stat.S_ISDIR(m.st_mode) and not ancestor.is_symlink() and m.st_uid in [0,os.geteuid()] and m.st_mode & 0o022 == 0, 'native_read_ancestor')
    return config

def operator_execution_configuration(root):
    """Fixed private Local operator endpoint; no selectable peer or socket root."""
    path=root/'config/operator-execution.json'
    if not path.exists() and not path.is_symlink(): return None
    path_check(root,True);path_check(root/'run',True)
    config=load(path)
    require(isinstance(config,dict) and (
        set(config)=={'schema','socket','uid'} and config['schema']=='climax.operator-execution-endpoint/1'
        or set(config)=={'schema','socket','uid','submit_enabled'}
        and config['schema']=='climax.operator-execution-endpoint/2'
        and type(config['submit_enabled']) is bool), 'operator_execution_config')
    require(type(config['uid']) is int and config['uid']==os.getuid()==os.geteuid()!=0,
            'operator_execution_uid')
    require(config['socket']==str(root/'run/operator.sock') and len(os.fsencode(config['socket']))<108,
            'operator_execution_socket')
    return config



def administrative_configuration(root):
    """Explicit private selector only; this is not a grant or a root policy."""
    path = root/'config/administrative.json'
    if not path.exists() and not path.is_symlink(): return None
    config = load(path)
    require(isinstance(config, dict) and set(config) == {'schema', 'policy_sha256'}
            and config['schema'] == 'climax.administrative-selection/1', 'administrative_config')
    digest = config['policy_sha256']
    require(isinstance(digest, str) and len(digest) == 64
            and all(c in '0123456789abcdef' for c in digest), 'administrative_policy_digest')
    return config

SAFE_UPDATE_SCHEMA = 'climax.safe-update/1'
SAFE_UPDATE_CONTROL = 'climax.safe-update-control/1'
SAFE_UPDATE_REPLY = 'climax.safe-update-reply/1'
SAFE_UPDATE_TIMEOUT = 10.0
READINESS_REQUEST = 'climax.host-readiness-request/1'
READINESS_REPLY = 'climax.host-readiness/1'
READINESS_OBSERVATION = 'climax.host-readiness-observation/1'
READINESS_MAX_AGE = 5.0


def continuity_observation(value):
    require(isinstance(value,dict) and set(value)=={'version','fence_revision','target','owner'}
        and ((value['version'] is None and value['fence_revision'] is None) or
             type(value['version']) is int and value['version'] in [1,2,3]
             and type(value['fence_revision']) is int and 0<=value['fence_revision']<2**64),'continuity_observation')
    require(isinstance(value['target'],dict) and set(value['target'])=={'host_ref','host_generation','broker_ref','broker_generation'}
        and isinstance(value['owner'],dict) and set(value['owner'])=={'broker_ref','broker_generation','store_uuid','store_generation'},'continuity_observation')
    require(all(isinstance(v,str) and re.fullmatch('[A-Za-z0-9_-]{1,160}',v) for row in [value['target'],value['owner']] for v in row.values())
        and all(value['target'][k]==value['owner'][k] for k in ['broker_ref','broker_generation']),'continuity_observation')
    return value



def update_frame(buffer):
    if len(buffer) < 4:return None
    size=struct.unpack('!I',buffer[:4])[0]
    require(0<size<=4096,'update_frame_bounds')
    if len(buffer)<size+4:return None
    raw=bytes(buffer[4:size+4]);del buffer[:size+4]
    value=json.loads(raw);require(canonical(value)==raw,'update_frame_canonical')
    return value


def update_bytes(value):
    raw=canonical(value);require(0<len(raw)<=4096,'update_frame_bounds')
    return struct.pack('!I',len(raw))+raw


class _HostInvalidation:
    """Linux hints only; exact custody remains authoritative on every sweep.

    Watch the fixed binding/socket names and their ancestors. In particular,
    readiness publication and unrelated run-directory writes must not wake us.
    Overflow, watch loss, malformed events and setup failure all fall back to
    the same absolute full-check deadline; none grants admission.
    """
    MASK=0x2|0x4|0x8|0x40|0x80|0x100|0x200|0x400|0x800|0x2000
    LOST=0x2000|0x4000|0x8000
    def __init__(self,root):
        self.fd=None;self.names={}
        targets=[root/'installation.json',root/'state/bootstrap.json',root/'run/launcher.lock',root/'run/cohort.json']
        targets += [root/'run'/name for name in _SOCKET_NAMES]
        targets += [root/'run'/('.'+name+'.climax-owned') for name in _SOCKET_NAMES]
        directories={}
        for target in targets:
            for child in [target,*target.parents]:
                if child==child.parent:break
                directories.setdefault(child.parent,set()).add(os.fsencode(child.name))
        try:
            libc=ctypes.CDLL(None,use_errno=True)
            init=libc.inotify_init1;init.argtypes=[ctypes.c_int];init.restype=ctypes.c_int
            add=libc.inotify_add_watch;add.argtypes=[ctypes.c_int,ctypes.c_char_p,ctypes.c_uint32];add.restype=ctypes.c_int
            self.fd=init(os.O_NONBLOCK|os.O_CLOEXEC)
            if self.fd<0:self.fd=None;raise OSError(ctypes.get_errno(),'inotify_init1')
            for directory,names in directories.items():
                wd=add(self.fd,os.fsencode(directory),self.MASK|0x01000000|0x02000000)  # ONLYDIR, DONT_FOLLOW
                if wd<0:raise OSError(ctypes.get_errno(),'inotify_add_watch')
                self.names.setdefault(wd,set()).update(names)
        except (AttributeError,OSError):self.close()

    def drain(self):
        if self.fd is None:return True
        try:
            data=os.read(self.fd,65536)
            if not data:self.close();return True
            changed=False;offset=0
            while offset<len(data):
                if len(data)-offset<16:raise ValueError('inotify_event')
                wd,mask,_,size=struct.unpack_from('iIII',data,offset);offset+=16
                if size>len(data)-offset:raise ValueError('inotify_event')
                name=data[offset:offset+size].split(b'\0',1)[0];offset+=size
                if mask&self.LOST:self.close();return True
                if wd not in self.names:raise ValueError('inotify_watch')
                if not name or name in self.names[wd]:changed=True
            return changed
        except BlockingIOError:return False
        except (OSError,ValueError):self.close();return True

    def close(self):
        if self.fd is not None:os.close(self.fd);self.fd=None


class HostEvents:
    """Maintained readiness set; one absolute <=5s full-custody sweep.

    Descriptor readiness and signals only invalidate observations. Identity
    checks, pipe correlation, safe-stop proofs and fresh admission still belong
    to their original owners. No always-writable or already-dead registration
    survives a completed turn.
    """
    SWEEP_SECONDS=5.
    def __init__(self,root,pins):
        self.selector=selectors.DefaultSelector();self.watcher=None;self.pidfds=set()
        self.signal_read=None;self.signal_write=None;self.previous_wakeup=None;self.previous_child=None
        self.next_sweep=time.monotonic()+self.SWEEP_SECONDS
        try:
            self.signal_read,self.signal_write=os.pipe2(os.O_NONBLOCK|os.O_CLOEXEC)
            self.previous_child=signal.signal(signal.SIGCHLD,lambda *_:None)
            self.previous_wakeup=signal.set_wakeup_fd(self.signal_write,warn_on_full_buffer=False)
            self.selector.register(self.signal_read,selectors.EVENT_READ,'signal')
            self.watcher=_HostInvalidation(root)
            if self.watcher.fd is not None:self.selector.register(self.watcher.fd,selectors.EVENT_READ,'files')
            for pin in pins:
                fd=None
                try:
                    if not alive(pin):continue
                    fd=os.pidfd_open(pin['pid'],0)
                    if not alive(pin):os.close(fd);continue
                    self.selector.register(fd,selectors.EVENT_READ,'death');self.pidfds.add(fd)
                except (AttributeError,OSError):
                    if fd is not None:os.close(fd)
                    # SIGCHLD covers our children; the full sweep covers every
                    # pinned non-child even on a kernel without pidfd support.
        except BaseException:self.close();raise

    def sweep_due(self):return time.monotonic()>=self.next_sweep

    def swept(self):
        now=time.monotonic()
        if now>=self.next_sweep:
            self.next_sweep+=(int((now-self.next_sweep)/self.SWEEP_SECONDS)+1)*self.SWEEP_SECONDS

    def sync(self,control):
        desired={}
        if control is not None:
            if control.endpoint_current and control.client is None:
                desired[control.listener.fileno()]=(selectors.EVENT_READ,control.listener)
            if control.client is not None:
                mask=selectors.EVENT_READ|(selectors.EVENT_WRITE if control.output else 0)
                desired[control.client.fileno()]=(mask,control.client)
            for owner in control.owners.values():
                if owner.failed:continue
                if not owner.closed:desired[owner.child.stdout.fileno()]=(selectors.EVENT_READ,owner.child.stdout)
                if owner.output:desired[owner.child.stdin.fileno()]=(selectors.EVENT_WRITE,owner.child.stdin)
        for fd,key in list(self.selector.get_map().items()):
            if key.data=='io' and fd not in desired:self.selector.unregister(fd)
        for fd,(mask,stream) in desired.items():
            key=self.selector.get_map().get(fd)
            if key is None:self.selector.register(stream,mask,'io')
            elif key.fileobj is not stream:
                self.selector.unregister(fd);self.selector.register(stream,mask,'io')
            elif key.events!=mask:self.selector.modify(stream,mask,'io')

    def wait(self,*deadlines):
        deadline=min([self.next_sweep,*[d for d in deadlines if d is not None]])
        while True:
            ready=self.selector.select(max(0.,deadline-time.monotonic()))
            changed=False;wake=False
            for key,_ in ready:
                if key.data=='signal':
                    try:os.read(self.signal_read,4096)
                    except BlockingIOError:pass
                    wake=True
                elif key.data=='files':
                    changed=self.watcher.drain() or changed
                    if self.watcher.fd is None:self.selector.unregister(key.fd)
                elif key.data=='death':
                    self.selector.unregister(key.fd);self.pidfds.remove(key.fd);os.close(key.fd);wake=True
                else:wake=True
            if wake or changed or not ready or time.monotonic()>=deadline:return changed
            # Unrelated watched-directory activity is not a scheduling event.
            # Keep the original absolute deadline, including during a flood.

    def close(self):
        if self.previous_wakeup is not None:signal.set_wakeup_fd(self.previous_wakeup);self.previous_wakeup=None
        if self.previous_child is not None:signal.signal(signal.SIGCHLD,self.previous_child);self.previous_child=None
        self.selector.close()
        if self.watcher is not None:self.watcher.close()
        for fd in self.pidfds:os.close(fd)
        self.pidfds.clear()
        for name in ['signal_read','signal_write']:
            fd=getattr(self,name)
            if fd is not None:os.close(fd);setattr(self,name,None)

    def __enter__(self):return self
    def __exit__(self,*_):self.close()


def _owned_child_exit(child):
    """Observe a managed child without releasing its process-group identity."""
    # An earlier Popen observation may already have cached the result. Reuse it
    # for status only; group signaling still refuses a reaped identity.
    if child.returncode is not None:return child.returncode
    while True:
        try:
            status=os.waitid(os.P_PID,child.pid,os.WEXITED|os.WNOHANG|os.WNOWAIT)
            break
        except InterruptedError:continue
    if status is None or status.si_pid==0:return None
    require(status.si_pid==child.pid,'managed_child_status')
    if status.si_code==os.CLD_EXITED:return status.si_status
    if status.si_code in [os.CLD_KILLED,os.CLD_DUMPED]:return -status.si_status
    raise ValueError('managed_child_status')


def _wait_owned_child(child,seconds):
    """Wait up to the existing observation window without reaping the child."""
    deadline=time.monotonic()+seconds
    while True:
        status=_owned_child_exit(child)
        if status is not None:return status
        remaining=deadline-time.monotonic()
        if remaining<=0:return None
        time.sleep(min(.01,remaining))


def _signal_owned_group(child,sig):
    """Signal only while the direct child still pins its original PGID."""
    require(child.returncode is None,'managed_child_already_reaped')
    try:os.killpg(child.pid,sig)
    except ProcessLookupError:return False
    return True


def _cleanup_owned_child(child,*,acknowledged_exit=False):
    """Stop one managed session, signal its group before reaping its leader."""
    if child.stdin and not child.stdin.closed:
        try:child.stdin.close()
        except (OSError,ValueError):pass
    if acknowledged_exit:
        # The native safe-stop receipt owns residual-process proof. This branch
        # deliberately sends no numeric group signal, then reaps the known exit.
        status=child.wait()
        require(status==0,'managed_child_status')
    else:
        status=_wait_owned_child(child,5)
        if status is None:
            _signal_owned_group(child,signal.SIGTERM)
            status=_wait_owned_child(child,3)
            if status is None:
                _signal_owned_group(child,signal.SIGKILL)
                status=_wait_owned_child(child,3)
                if status is None:raise subprocess.TimeoutExpired(child.args,3)
        # A dead broker must not leave its ingress child in the service group.
        _signal_owned_group(child,signal.SIGTERM)
        reaped_status=child.wait()
        require(reaped_status==status,'managed_child_status')
    if child.stdout and not child.stdout.closed:child.stdout.close()
    return status


def _cleanup_owned_children(children,update):
    """Attempt every child; propagate the first cleanup failure afterward."""
    first=None
    for child in reversed(children):
        try:
            if update is not None and any(owner.child is child and owner.stop_acknowledged
                                          and _owned_child_exit(child)==0 for owner in update.owners.values()):
                _cleanup_owned_child(child,acknowledged_exit=True)
            else:_cleanup_owned_child(child)
        except BaseException as error:
            if first is None:first=error
            else:_report_socket_cleanup(error)
    if first is not None:raise first


def _serve_host(root,record,children,pins,update,readiness,stopped,child_diagnostics=None):
    """Run the original owner protocols on readiness and authoritative deadlines."""
    def binding_current():
        require(load(root/'installation.json') == record and sha(root/'state/bootstrap.json') == record['bootstrap_sha256'], 'runtime_binding_changed')
    def cohort_current():
        for child in children:
            status=_owned_child_exit(child)
            if status is None or update is not None and update.expected_exit(child):continue
            role,error_file=(child_diagnostics or {}).get(child,('owner',None))
            native_code=None
            if error_file is not None:
                try:
                    size=os.fstat(error_file.fileno()).st_size
                    native_code=stderr_code(os.pread(error_file.fileno(),4096,max(0,size-4096)))
                except (OSError,ValueError):pass
            # Capture the bounded, allowlisted reason before teardown reaps
            # children. Never publish arbitrary child stderr or private paths.
            raise startup_failure(ValueError('cohort_failed'),role,'online','exit',
                child_exit=status,native_code=native_code,label='cohort_failed')
        require(all(alive(p) or update is not None and any(o.peer==p and update.expected_exit(o.child) for o in update.owners.values()) for p in pins),'cohort_failed')
    def admit_update():
        binding_current();cohort_current();update.check_endpoint()
    if update is not None:update.admit=admit_update
    with HostEvents(root,pins) as events:
        invalidated=True
        while not stopped():
            if invalidated or events.sweep_due():binding_current();events.swept()
            cohort_current()
            if update is not None:update.poll()
            if readiness is not None:readiness.poll()
            cohort_current()
            events.sync(update)
            invalidated=events.wait(update.next_deadline() if update is not None else None,
                                    readiness.next_deadline() if readiness is not None else None)


class UpdateOwner:
    """One existing child pipe; no cancellation, signal, restart or store access."""
    def __init__(self,domain,child):
        self.domain=domain;self.child=child;self.peer=peer(child.pid)
        self.input=bytearray();self.output=bytearray();self.pending=[]
        self.fenced=False;self.quiescent=False;self.stop_acknowledged=False
        self.closed=False;self.failed=False
        os.set_blocking(child.stdin.fileno(),False);os.set_blocking(child.stdout.fileno(),False)

    def command(self,action,token):
        if action=='stop' and self.stop_acknowledged:return
        if (action,token) in self.pending:return
        require(not self.failed and not self.closed and _owned_child_exit(self.child) is None,'update_owner_unavailable')
        require(len(self.pending)<4 and len(self.output)<4096,'update_owner_bounds')
        self.pending.append((action,token))
        if action=='readiness':
            require(self.domain=='broker','readiness_owner')
            value=dict(schema=READINESS_REQUEST,token=token)
        else:value=dict(schema=SAFE_UPDATE_CONTROL,action=action,token=token)
        self.output.extend(update_bytes(value))

    def poll(self):
        replies=[]
        if self.failed:return replies
        try:
            if self.output:
                try:
                    n=os.write(self.child.stdin.fileno(),self.output)
                    require(n>0,'update_pipe_write');del self.output[:n]
                except BlockingIOError:pass
            if not self.closed:
                try:
                    chunk=os.read(self.child.stdout.fileno(),8192)
                    if not chunk:self.closed=True
                    self.input.extend(chunk);require(len(self.input)<=8192,'update_owner_bounds')
                except BlockingIOError:pass
            while True:
                reply=update_frame(self.input)
                if reply is None:break
                if isinstance(reply,dict) and reply.get('schema')==READINESS_REPLY:
                    require(self.domain=='broker' and set(reply)-{'continuity'}=={'schema','token','control_revision','policy_digest',
                        'release_sha256','activation_digest','policy_ready','reason'},'readiness_reply')
                    require(self.pending and ('readiness',reply['token'])==self.pending[0],'readiness_correlation')
                    require(type(reply['policy_ready']) is bool
                        and (reply['control_revision'] is None or type(reply['control_revision']) is int and 0<=reply['control_revision']<2**64)
                        and (reply['policy_digest'] is None or isinstance(reply['policy_digest'],str) and re.fullmatch('[0-9a-f]{64}',reply['policy_digest']))
                        and (reply['reason'] is None or isinstance(reply['reason'],str) and re.fullmatch('[a-z_]{1,80}',reply['reason']))
                        and (not reply['policy_ready'] or reply['control_revision'] is not None and reply['policy_digest'] is not None and reply['reason'] is None),
                        'readiness_reply')
                    if 'continuity' in reply:continuity_observation(reply['continuity'])
                    self.pending.pop(0);replies.append(reply);continue
                require(isinstance(reply,dict) and set(reply)=={'schema','domain','action','token','status','fenced','quiescent'}
                    and reply['schema']==SAFE_UPDATE_REPLY and reply['domain']==self.domain
                    and type(reply['fenced']) is bool and type(reply['quiescent']) is bool,'update_owner_reply')
                require(self.pending and (reply['action'],reply['token'])==self.pending[0],'update_owner_correlation')
                self.pending.pop(0)
                require(reply['status'] in ['fenced','released','busy','conflict','stopping','unavailable'],'update_owner_status')
                self.fenced=reply['fenced'];self.quiescent=reply['quiescent']
                if reply['action']=='stop' and reply['status']=='stopping':
                    require(self.fenced and self.quiescent,'update_owner_stop_proof')
                    self.stop_acknowledged=True
                replies.append(reply)
            if self.input and (self.closed or not self.pending):self.failed=True
        except (ValueError,KeyError,TypeError,OSError):self.failed=True
        return replies

    def row(self):
        return dict(domain=self.domain,peer=self.peer,fenced=self.fenced,quiescent=self.quiescent,
                    stop_acknowledged=self.stop_acknowledged,exited=_owned_child_exit(self.child)==0)


class SafeUpdateControl:
    """Bounded, transient cooperation in the existing host service.

    The root installer authenticates this launcher and journals its stop intent.
    Before stop, lost controllers release their exact fences. Once stop is sent,
    no failure path thaws, signals or restarts either owner. The launcher keeps
    its original lease until root observes both safe exits and stops the unit.
    """
    def __init__(self,root,record,broker,supervisor):
        self.admit=lambda:None;self.endpoint_current=True
        self.path=root/'run/update.sock'
        self.custody=_OwnedSocket(self.path);self.listener=self.custody.listener
        try:
            self.inode=self.custody.socket.meta
            self.launcher=peer(os.getpid());self.record=record
            self.owners={o.domain:o for o in [UpdateOwner('broker',broker),UpdateOwner('supervisor',supervisor)]}
            self.phase='idle';self.token=None;self.committed=False;self.release_status='released'
            self.client=None;self.input=bytearray();self.output=bytearray();self.request=None
            self.deadline=0.;self.client_deadline=0.
            self.readiness=None
        except BaseException:
            try:self.custody.close()
            except (OSError,ValueError) as cleanup:
                _report_socket_cleanup(cleanup)
            raise

    def metadata(self):
        return dict(schema=SAFE_UPDATE_SCHEMA,launcher=self.launcher,
                    owners=[dict(domain=o.domain,peer=o.peer) for o in self.owners.values()])

    def status(self):
        if self.phase=='idle':return 'released'
        if self.phase=='fenced':return 'fenced'
        if self.phase=='stopped':return 'stopped'
        if self.phase.startswith('stopping'):return 'stopping'
        return 'unavailable'

    def respond(self,status):
        if self.request is None:return
        reply=dict(self.request,status=status,launcher=self.launcher,
                   peers=[o.row() for o in self.owners.values()])
        require(not self.output,'update_client_pipeline')
        self.output.extend(update_bytes(reply));self.request=None

    def command(self,domain,action):
        try:self.owners[domain].command(action,self.token)
        except (ValueError,OSError):
            self.phase='failed';self.respond('unavailable')

    def release(self,status='released'):
        if self.committed:return
        self.phase='releasing';self.release_status=status;self.deadline=time.monotonic()+SAFE_UPDATE_TIMEOUT
        for domain in self.owners:self.command(domain,'release')

    def disconnect(self):
        if self.client is not None:self.client.close()
        self.client=None;self.input.clear();self.output.clear();self.request=None
        if self.token is not None and not self.committed and self.phase!='releasing':self.release()

    def receive(self,q):
        require(isinstance(q,dict) and set(q)=={'schema','action','token','release_sha256','activation_digest'}
            and q['schema']==SAFE_UPDATE_SCHEMA and q['action'] in ['fence','release','stop','status']
            and isinstance(q['token'],str) and re.fullmatch('[0-9a-f]{64}',q['token'])
            and q['release_sha256']==self.record['release']
            and q['activation_digest']==self.record['activation_digest'],'update_request')
        require(self.request is None and not self.output,'update_client_pipeline')
        # Event/deadline scheduling is never admission evidence.
        self.admit()
        self.request=q;self.client_deadline=time.monotonic()+30.
        if self.token is not None and self.token!=q['token']:self.respond('conflict');return
        action=q['action']
        if action=='status':self.respond(self.status());return
        if action=='release':
            if self.committed:self.respond('conflict')
            elif self.token is None:self.respond('released')
            else:self.release()
        elif action=='fence':
            if self.phase=='idle':
                self.token=q['token'];self.phase='fencing_broker';self.deadline=time.monotonic()+SAFE_UPDATE_TIMEOUT
                self.command('broker','fence')
            else:self.respond(self.status())
        elif action=='stop':
            if self.phase=='fenced':
                # Irreversible even if the first pipe write or acknowledgement
                # fails: a peer may already have exited safely.
                self.committed=True;self.phase='stopping_supervisor';self.deadline=time.monotonic()+SAFE_UPDATE_TIMEOUT
                self.command('supervisor','stop')
            elif self.phase.startswith('stopping'):
                self.deadline=time.monotonic()+SAFE_UPDATE_TIMEOUT
                self.command(self.phase.removeprefix('stopping_'),'stop')
                self.respond(self.status())
            else:self.respond('stopped' if self.phase=='stopped' else 'conflict')

    def owner_reply(self,domain,reply):
        if reply['schema']==READINESS_REPLY:
            if self.readiness is not None:self.readiness.receive(reply)
            return
        if reply['token']!=self.token:return
        action=reply['action'];status=reply['status']
        if action=='fence' and self.phase=='fencing_'+domain:
            if status=='fenced' and reply['fenced'] and reply['quiescent']:
                if domain=='broker':
                    self.phase='fencing_supervisor';self.deadline=time.monotonic()+SAFE_UPDATE_TIMEOUT
                    self.command('supervisor','fence')
                else:self.phase='fenced';self.respond('fenced')
            else:self.release('busy' if status=='busy' else 'unavailable')
        elif action=='stop' and self.phase=='stopping_'+domain and status!='stopping':
            # A matching retry may complete a failed checkpoint later. Never
            # release either owner or mistake this response for a safe exit.
            self.respond('unavailable')

    def advance(self):
        if self.phase=='releasing':
            if all(not o.pending and not o.fenced and not o.failed and not o.closed for o in self.owners.values()):
                self.phase='idle';self.respond(self.release_status);self.token=None
        if self.phase.startswith('stopping'):
            domain=self.phase.removeprefix('stopping_');owner=self.owners[domain]
            child_exit=_owned_child_exit(owner.child)
            if not owner.failed and owner.stop_acknowledged and child_exit==0:
                if domain=='supervisor':
                    self.phase='stopping_broker';self.deadline=time.monotonic()+SAFE_UPDATE_TIMEOUT
                    self.command('broker','stop')
                else:self.phase='stopped';self.respond('stopped')
            elif owner.failed or (child_exit is not None and owner.closed):
                self.phase='failed';self.respond('unavailable')
        if self.phase not in ['idle','fenced','stopped'] and self.deadline and time.monotonic()>=self.deadline:
            self.deadline=0.  # Consume once; an expired timer must not spin.
            if self.phase.startswith('fencing'):self.release('unavailable')
            else:self.respond('unavailable')

    def next_deadline(self):
        deadlines=[]
        if self.client is not None:deadlines.append(self.client_deadline)
        if self.phase not in ['idle','fenced','stopped'] and self.deadline:deadlines.append(self.deadline)
        return min(deadlines,default=None)

    def check_endpoint(self):
        self.endpoint_current=False
        self.custody.check()
        self.endpoint_current=True

    def poll(self):
        # Update-channel errors stay local. They never escape into run_locked's
        # ordinary process cleanup, which may cancel work on an explicit stop.
        try:
            # Reconcile inherited pipes even when the root-facing socket was
            # replaced or removed. Losing that endpoint cannot strand a late
            # precommit fence or undo a committed safe stop.
            for domain,owner in self.owners.items():
                for reply in owner.poll():self.owner_reply(domain,reply)
            self.advance()
            self.check_endpoint()
            if self.client is None:
                try:
                    client,_=self.listener.accept();client.setblocking(False)
                    _,uid,_=struct.unpack('3i',client.getsockopt(socket.SOL_SOCKET,socket.SO_PEERCRED,12))
                    if uid!=0:client.close()
                    else:self.client=client;self.client_deadline=time.monotonic()+30.
                except BlockingIOError:pass
            if self.client is not None:
                try:
                    chunk=self.client.recv(8192)
                    if not chunk:self.disconnect();return
                    self.input.extend(chunk);require(len(self.input)<=8192,'update_client_bounds')
                    q=update_frame(self.input)
                    if q is not None:
                        self.check_endpoint();self.receive(q);require(not self.input,'update_client_pipeline')
                except BlockingIOError:pass
                if self.output:
                    try:
                        self.check_endpoint()
                        n=self.client.send(self.output);require(n>0,'update_client_write');del self.output[:n]
                    except BlockingIOError:pass
                if time.monotonic()>=self.client_deadline:self.disconnect()
        except (ValueError,KeyError,TypeError,OSError):self.disconnect()

    def expected_exit(self,child):
        return self.committed and any(o.child is child for o in self.owners.values())

    def close(self):
        try:self.disconnect()
        finally:self.custody.close()


def _report_socket_cleanup(error):
    # A secondary failure must not hide a precise original startup diagnostic.
    try:print('CLImax cleanup unavailable: '+canonical(cohort_diagnostic(error)).decode(),file=sys.stderr)
    except (OSError,ValueError):pass


class _ReadinessFiles:
    """Reserved, nondurable observation entries under live launcher custody."""
    def __init__(self,root):
        self.root=Path(root);self.parent=self.root/'run';self.lease=_held_launcher(root)
        self.identity=(os.getpid(),os.getuid(),os.geteuid());self.fd=None
        self.fd=os.open(self.parent,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW|os.O_CLOEXEC)
        self.parent_stamp=_management_stamp(os.fstat(self.fd))[:5]
        try:self.check()
        except BaseException:os.close(self.fd);self.fd=None;raise
    def check(self):
        require(self.fd is not None and self.identity==(os.getpid(),os.getuid(),os.geteuid()),'readiness_custody')
        self.lease.check();path_check(self.parent,True)
        require(_management_stamp(os.fstat(self.fd))[:5]==_management_stamp(self.parent.lstat())[:5]==self.parent_stamp,'readiness_custody')
    def same(self,name,fd,stamp):
        self.check()
        require(_management_stamp(os.fstat(fd))==_management_stamp(os.stat(name,dir_fd=self.fd,follow_symlinks=False))==stamp,
                'readiness_replaced')
    def open(self,name):
        self.check()
        fd=os.open(name,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK|os.O_CLOEXEC,dir_fd=self.fd)
        try:
            st=os.fstat(fd);stamp=_management_stamp(st)
            require(stat.S_ISREG(st.st_mode) and st.st_nlink==1 and st.st_uid==os.geteuid()
                and st.st_gid==os.getegid() and stat.S_IMODE(st.st_mode)==0o600
                and 0<=st.st_size<=MAX_FRAME,'readiness_custody')
            raw=os.pread(fd,st.st_size+1,0);require(len(raw)==st.st_size,'readiness_changed')
            self.same(name,fd,stamp);return fd,stamp,raw
        except BaseException:os.close(fd);raise
    def retire_old(self,name):
        try:fd,stamp,raw=self.open(name)
        except FileNotFoundError:return
        try:
            try:old=json.loads(raw)
            except (ValueError,UnicodeError):old=None
            if isinstance(old,dict) and old.get('schema')==READINESS_OBSERVATION:
                owner=old.get('launcher')
                if (isinstance(owner,dict) and set(owner)=={'pid','uid','gid','start_ticks'}
                        and all(type(v) is int and v>=0 for v in owner.values()) and owner['pid']>0):
                    require(not alive(owner),'prior_readiness_alive')
            self.same(name,fd,stamp);os.unlink(name,dir_fd=self.fd)
        finally:os.close(fd)
    def close(self):
        if self.fd is not None:os.close(self.fd);self.fd=None


class HostReadiness:
    """Expiring observation of the real broker/authority exchange, never a grant.

    A stale ABI or policy makes this observation false without cancelling work.
    The root reader independently checks the live launcher and current native
    control revision. It must never use this file as execution authorization.
    """
    def __init__(self,root,record,control,cohort):
        self.path=root/'run/readiness.json';self.pending_path=root/'run/.readiness.json.pending'
        self.record=record;self.control=control;self.cohort=cohort;self.launcher=peer(os.getpid())
        self.reply=None;self.received=0.;self.requested=0.;self.token=None;self.written=None;self.inode=None;self.written_token=None
        self.next_poll=0.
        self.files=_ReadinessFiles(root);self.published=None
        try:
            for path in [self.path,self.pending_path]:self.files.retire_old(path.name)
            # Old positive evidence is never adopted, including after torn writes.
            self._publish(dict(schema=READINESS_OBSERVATION,release_sha256=record['release'],
                activation_digest=record['activation_digest'],launcher=self.launcher,
                control_revision=None,policy_digest=None,execution_ready=False,
                reason='policy_observation_stale',observed_at_ms=int(time.time()*1000)))
        except BaseException:
            if self.published is not None:os.close(self.published[0]);self.published=None
            self.files.close();raise
        control.readiness=self

    def receive(self,reply):
        require(reply['token']==self.token and reply['release_sha256']==self.record['release']
            and reply['activation_digest']==self.record['activation_digest'],'readiness_binding')
        self.reply=reply;self.received=time.monotonic();self.token=None

    def _cohort_current(self):
        if not all(alive(p) for p in self.cohort['peers']):return False
        for row in self.cohort['sockets']:
            st=(self.path.parent/row['name']).lstat()
            if not (stat.S_ISSOCK(st.st_mode) and st.st_uid==os.geteuid()
                    and [st.st_dev,st.st_ino]==row['inode']):return False
        return True

    def _publish(self,value):
        self.files.check()
        if self.published is not None:self.files.same(self.path.name,*self.published)
        if value==self.written:return
        raw=canonical(value);require(0<len(raw)<=MAX_FRAME,'configuration_limit')
        fd=os.open(self.pending_path.name,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW|os.O_CLOEXEC,
                   0o600,dir_fd=self.files.fd)
        stamp=None;renamed=False
        try:
            offset=0
            while offset<len(raw):
                count=os.write(fd,raw[offset:]);require(count>0,'readiness_write');offset+=count
            st=os.fstat(fd);stamp=_management_stamp(st)
            require(stat.S_ISREG(st.st_mode) and st.st_nlink==1 and st.st_uid==os.geteuid()
                and st.st_gid==os.getegid() and stat.S_IMODE(st.st_mode)==0o600
                and st.st_size==len(raw),'readiness_custody')
            self.files.same(self.pending_path.name,fd,stamp)
            if self.published is not None:self.files.same(self.path.name,*self.published)
            else:
                try:os.stat(self.path.name,dir_fd=self.files.fd,follow_symlinks=False)
                except FileNotFoundError:pass
                else:raise ValueError('readiness_replaced')
            os.replace(self.pending_path.name,self.path.name,src_dir_fd=self.files.fd,dst_dir_fd=self.files.fd)
            renamed=True
            # Rename updates ctime; capture only after checking the held identity.
            final=os.fstat(fd)
            require(_management_stamp(final)[:7]==stamp[:7],'readiness_changed')
            stamp=_management_stamp(final);self.files.same(self.path.name,fd,stamp)
            if self.published is not None:os.close(self.published[0])
            self.published=(fd,stamp);fd=None
            self.inode=stamp[:2];self.written=value
        finally:
            if fd is not None:
                if not renamed and stamp is not None:
                    try:self.files.same(self.pending_path.name,fd,stamp);os.unlink(self.pending_path.name,dir_fd=self.files.fd)
                    except (ValueError,OSError):pass
                os.close(fd)

    def next_deadline(self):
        expiry=self.received+READINESS_MAX_AGE
        return min(self.next_poll,expiry) if self.reply is not None and time.monotonic()<expiry else self.next_poll

    def poll(self):
        try:
            now=time.monotonic();owner=self.control.owners['broker']
            if now>=self.next_poll:self.next_poll=now+1.
            available=self.control.phase=='idle' and all(not o.failed and not o.closed and not o.fenced
                and _owned_child_exit(o.child) is None for o in self.control.owners.values()) and self._cohort_current()
            if available and self.token is None and not owner.pending and now-self.requested>=1.:
                self.token=os.urandom(32).hex();self.requested=now;owner.command('readiness',self.token)
            fresh=self.reply is not None and now-self.received<READINESS_MAX_AGE
            ready=available and fresh and self.reply['policy_ready']
            reason=None if ready else ('cohort_unavailable' if not available else
                'policy_observation_stale' if not fresh else self.reply['reason'] or 'native_readiness_unavailable')
            # Refresh the on-disk age only when a real new reply was received,
            # or readiness becomes false. Rewriting stale evidence cannot renew it.
            observed_token=self.reply['token'] if fresh else None
            stamp=int(time.time()*1000) if not ready or self.written is None or self.written_token!=observed_token else self.written['observed_at_ms']
            value=dict(schema=READINESS_OBSERVATION,release_sha256=self.record['release'],
                activation_digest=self.record['activation_digest'],launcher=self.launcher,
                control_revision=self.reply['control_revision'] if fresh else None,
                policy_digest=self.reply['policy_digest'] if fresh else None,
                execution_ready=bool(ready),reason=reason,observed_at_ms=stamp)
            if fresh and 'continuity' in self.reply:value['continuity']=continuity_observation(self.reply['continuity'])
            # Avoid rewriting unchanged unavailable observations.
            if self.written is not None and self.written_token==observed_token and all(value[k]==self.written.get(k) for k in value if k!='observed_at_ms'):
                value['observed_at_ms']=self.written['observed_at_ms']
            self._publish(value);self.written_token=observed_token
        except (ValueError,KeyError,TypeError,OSError):
            # No readiness/pipe failure is a signal to kill already-running work.
            # Existing positive evidence expires and the root checks the launcher.
            return

    def close(self):
        if self.published is not None:
            fd,stamp=self.published
            try:self.files.same(self.path.name,fd,stamp);os.unlink(self.path.name,dir_fd=self.files.fd)
            except (OSError,ValueError):pass
            finally:os.close(fd);self.published=None
        self.files.close()


@contextmanager
def _startup_cancellation():
    """Turn real service-stop signals into cancellation of startup waiting."""
    requested=False
    def stopping(*_):
        nonlocal requested
        requested=True
    previous={}

    def restore():
        failure=None
        for sig,handler in previous.items():
            try:signal.signal(sig,handler)
            except BaseException as error:
                if failure is None:failure=error
        if failure is not None:raise failure

    try:
        for sig in (signal.SIGTERM,signal.SIGINT):
            previous[sig]=signal.signal(sig,stopping)
        yield lambda: requested
    except BaseException:
        # Do not replace a startup failure with cancellation or restoration
        # trouble while the caller is already unwinding its leases.
        try:restore()
        except BaseException:pass
        raise
    else:
        restore()
        # A signal can land after the last rendezvous check but before these
        # handlers are restored. Consume that tail signal before startup moves on.
        require(not requested,'management_authority_cancelled')


def run(args, initialize):
    with launcher_lease(args.root) as lease:
        return run_locked(args, initialize, lease)

def inspect_at_startup(api, root, release, enrollment, initial_ready):
    """Inspect owners under the explicit startup observation policy when selected."""
    with ExitStack() as stack:
        options = {}
        if initial_ready is not None:
            cancelled = stack.enter_context(_startup_cancellation())
            if 'NOTIFY_SOCKET' in os.environ:
                # The verified reader and its unchanged checks can each
                # consume an entire frame window before any owner launches.
                # Extend only the service-manager observer. Every frame
                # retains its own absolute deadline and cancellation check.
                wait_ms = validate_initial_ready_observation(initial_ready)['wait_ms']
                previous = time.monotonic()
                notify_ready(initial_wait_ms=wait_ms)
                def check(stop=cancelled):
                    nonlocal previous
                    if stop():
                        return True
                    now = time.monotonic()
                    if now - previous >= 60:
                        notify_ready(initial_wait_ms=wait_ms)
                        previous = now
                    return False
                cancelled = check
            options = dict(initial_ready_observation=initial_ready, cancelled=cancelled)
        with api.inspect_owners(root, release, enrollment, **options) as (reports, unchanged):
            require(all(r['outcome'] == 'compatible' for r in reports.values()), 'reader_inspection_failed')
            unchanged()


def startup_inspection_observation(record,initial_ready):
    if initial_ready is None and record['schema']=='climax.installation/3':
        return {'schema':'climax.startup-observation/1','wait_ms':60000}
    return initial_ready


def run_locked(args, initialize, lease):
    with ExitStack() as owner_scratch_lifetime, ExitStack() as admission:
        return _run_locked_admitted(args,initialize,lease,admission,owner_scratch_lifetime)


def _run_locked_admitted(args, initialize, lease, admission, owner_scratch_lifetime):
    initial_ready_wait=getattr(args,'initial_ready_wait_ms',None)
    initial_ready=(validate_initial_ready_observation({'schema':'climax.startup-observation/1',
        'wait_ms':initial_ready_wait}) if initial_ready_wait is not None else None)
    root = args.root
    record = load(root/'installation.json'); require(record['hostname'] == args.hostname and record['release'] == args.manifest_sha, 'installation_binding')
    release = release_path(root,args.manifest_sha); verified(release, args.manifest_sha,purpose=record.get('purpose','production'),qualification=installed_qualification(root,record))
    enrollment_path = root/'config/enrollment.json'; outer = load(enrollment_path)
    native = outer.get('schema') in upgrade_api().NATIVE
    require(not native or not initialize, 'native_already_initialized')
    api = upgrade_api(); e = api.effective_enrollment(outer)
    writer_fields=api.writer_fields(root,record)
    api.launch_binding(root, record, e, release, initialize)
    # Reject old selected owners before any native writer/process startup. This
    # guards this supported launcher, not arbitrary direct store-owner execution.
    admission_fd=None
    if initialize:
        api.reader_capabilities(release)
    else:
        # /3 inspections use the recoverable lease even when the old caller
        # omitted a policy. Its legacy per-frame 60-second bound is preserved.
        observation=startup_inspection_observation(record,initial_ready)
        inspect_at_startup(api, root, release, e, observation)
    if record['schema']=='climax.installation/3':
        # Inspection released its lease; fail closed if another inspector or
        # descendant acquired it before native writer admission.
        admission_fd=admission.enter_context(api.startup_inspection_admission(root))
    managed=record['schema']=='climax.installation/3' and 'deployment' in activation_api().selection(root)
    if managed:
        with command_diagnostics('host','management-reconcile') as diagnostic:
            diagnostic.phase='startup'
            with _startup_cancellation() as cancelled:
                _reconcile_managed_startup(root,cancelled)
    else:reconcile(root)
    cohort_file = root/'run/cohort.json'
    require((root/'state/bootstrap.json').exists() != initialize, 'bootstrap_mode')
    if initialize: require(e['admissions'] is False, 'initialization_admission_disabled_required')
    clients = load(root/'config/clients.json')
    require(isinstance(clients, list) and len(clients) <= 16, 'client_limit')
    children = []; errors = []; pins = []; sockets = []; update = None; readiness = None
    stop = False
    def stopping(*_):
        nonlocal stop
        stop = True
    previous = {sig: signal.signal(sig, stopping) for sig in [signal.SIGTERM, signal.SIGINT]}
    # This dedicated service owns and joins every direct child. Do not inherit
    # SIG_IGN/SA_NOCLDWAIT, which would discard waitable status and release PGIDs.
    previous_child = signal.signal(signal.SIGCHLD,signal.SIG_DFL)
    startup_errors={}
    runtime_diagnostics={}
    online_scratch=None
    def spawn(role, argv, **kw):
        if admission_fd is not None:
            kw['pass_fds']=tuple(kw.get('pass_fds',()))+(admission_fd,)
        env={'PATH':'/usr/bin:/bin','LANG':'C.UTF-8'}
        if online_scratch is not None:
            online_scratch.check()
            kw['pass_fds']=tuple(kw.get('pass_fds',()))+(online_scratch.lease_fd,)
            env['TMPDIR']=str(online_scratch.path)
        error = (root/'run'/f'child-{len(children)}.stderr').open('w+b'); os.chmod(error.name, 0o600); errors.append(error)
        try:
            child = writer_process(root,argv, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=error,
                                     env=env, start_new_session=True, **kw)
        except OSError as failure:raise startup_failure(failure,role,'online','spawn') from failure
        children.append(child);startup_errors[child]=error;runtime_diagnostics[child]=(role,error)
        if online_scratch is not None:online_scratch.track(child)
        return child
    def exchange(child,role,value):
        if not initialize and native and initial_ready is not None:
            # Keep the admitted per-owner readiness window at each rendezvous.
            # This message does not signal ready or renew the caller's wait.
            notify_ready(initial_wait_ms=initial_ready['wait_ms'])
        return startup_exchange(child,role,value,startup_errors[child],initial_ready_observation=initial_ready,cancelled=lambda:stop)
    try:
        if not native:
            pi_root = release/'pi'
            env = dict(HOME=str(pi_root/'home'), PI_OFFLINE='1', PI_PACKAGE_DIR=str(pi_root/'node_modules/@earendil-works/pi-coding-agent'), PI_CODING_AGENT_DIR=str(pi_root/'home/disabled'), CLIMAX_PI_LAUNCHER_MODE=PI_LAUNCHER_MODE)
            error = (root/'run/pi.stderr').open('wb'); os.chmod(error.name, 0o600); errors.append(error)
            pi = subprocess.Popen([str(pi_root/'deny'), str(pi_root/'node'), str(pi_root), '--openssl-config='+str(pi_root/'empty-openssl.cnf'), '--permission', '--allow-fs-read='+str(pi_root), '--max-old-space-size=128', str(pi_root/'worker.mjs'), '--production-pi', str(pi_root)], cwd=pi_root, env=env, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=error, start_new_session=True)
            children.append(pi)
            end = time.monotonic()+5; pi_pid = None; expected = (pi_root/'node').stat()
            while time.monotonic() < end and pi_pid is None:
                require(_owned_child_exit(pi) is None, 'pi_start_failed')
                for pid in Path(f'/proc/{pi.pid}/task/{pi.pid}/children').read_text().split():
                    try:
                        actual = Path(f'/proc/{pid}/exe').stat()
                        if (actual.st_dev,actual.st_ino)==(expected.st_dev,expected.st_ino): pi_pid=int(pid)
                    except OSError:
                        pass
                if pi_pid is None: time.sleep(.01)
            require(pi_pid is not None, 'pi_peer_missing')
            supervisor = spawn('supervisor',[str(release/'bin/climax-supervisor-service')])
            # fd remapping occurs only in this bounded child, never the parent shell.
            bootstrap = "import os,sys,fcntl,socket; assert socket.gethostname()==sys.argv[1]; a=int(sys.argv[2]); b=int(sys.argv[3]); r=fcntl.fcntl(a,fcntl.F_DUPFD_CLOEXEC,64); w=fcntl.fcntl(b,fcntl.F_DUPFD_CLOEXEC,64); os.dup2(r,3); os.dup2(w,4); os.set_inheritable(3,True); os.set_inheritable(4,True); [os.close(f) for f in {a,b,r,w}-{3,4}]; os.execv(sys.argv[4],[sys.argv[4]])"
            broker = spawn('broker',[sys.executable,'-I','-c',bootstrap,args.hostname,str(pi.stdout.fileno()),str(pi.stdin.fileno()),str(release/'bin/climax-broker-service')], pass_fds=(pi.stdout.fileno(),pi.stdin.fileno()))
            pi.stdout.close(); pi.stdin.close()
            ctx = dict(schema='climax.supervisor-context/1', writer=e['components']['supervisor'], peer=e['components']['broker'], identity=e['identity'], root=e['workspace'], run_as=e['identity']['run_as']['ref'], profile_digest=e['identity']['profile']['policy_digest'])
            if e.get('schema') == 'climax.host-enrollment/2':
                ctx['policy_enrollment']=str(enrollment_path)
                ctx['policy_digest']=hashlib.sha256(canonical(e)).hexdigest()
            if e['execution_store'] is not None: ctx['execution_store']=e['execution_store']
            sr = exchange(supervisor,'supervisor',dict(hostname=args.hostname,context=ctx,peer=peer(broker.pid),socket=str(root/'run/s.sock'),state=str(root/'state'),initialize=initialize,**writer_fields))
            br = exchange(broker,'broker',dict(enrollment=str(enrollment_path),state=str(root/'state'),socket=str(root/'run/b.sock'),supervisor_socket=str(root/'run/s.sock'),supervisor_peer=peer(supervisor.pid),clients=clients,initialize=initialize,
                pi=dict(worker=e['components']['pi'],peer=peer(pi_pid),floor=None,read_fd=3,write_fd=4,fault=None),
                ingress=dict(node=str(release/'bin/node'),node_sha256=sha(release/'bin/node'),script=str(release/'application/ingress.mjs'),script_sha256=sha(release/'application/ingress.mjs')),**writer_fields))
            require(sr['ready'] is True and br['ready'] is True, 'cohort_unready')
            pins = [peer(c.pid) for c in children]+[peer(pi_pid),peer(br['ingress_pid'])]
        else:
            if record['schema']=='climax.installation/3':
                online_scratch=owner_scratch_lifetime.enter_context(api.online_owner_scratch(root))
            online=load(root/'config/native.json')
            supervisor=spawn('supervisor',[str(release/'bin/climax-supervisor-service'),'--online'])
            broker=spawn('broker',[str(release/'bin/climax-broker-service'),'--online'])
            broker_config=dict(enrollment=str(enrollment_path),state=str(root/'state'),socket=str(root/'run/b.sock'),
                supervisor_socket=str(root/'run/s.sock'),supervisor_peer=peer(supervisor.pid),clients=[c['peer'] for c in clients],
                policy_socket=str(root/'run/p.sock'),online=online,**writer_fields)
            direct_read=native_read_configuration(root)
            if direct_read is not None: broker_config['direct_read']=direct_read
            direct_execution=native_read_configuration(root, 'native-execution.json')
            if direct_execution is not None: broker_config['direct_execution']=direct_execution
            operator_execution=operator_execution_configuration(root)
            if operator_execution is not None: broker_config['operator_execution']=operator_execution
            administrative=administrative_configuration(root)
            if administrative is not None: broker_config['administrative']=administrative
            br=exchange(broker,'broker',broker_config)
            sr=exchange(supervisor,'supervisor',dict(hostname=args.hostname,context=api.context(e,enrollment_path),peer=peer(broker.pid),
                socket=str(root/'run/s.sock'),state=str(root/'state'),initialize=False,
                policy_socket=str(root/'run/p.sock'),clock_uncertainty_ms=online['clock_uncertainty_ms'],**writer_fields))
            require(sr['ready'] is True and br['ready'] is True,'cohort_unready')
            pins=[peer(c.pid) for c in children]
        # Native writers have acknowledged readiness; subsequent status
        # inspections may proceed under their ordinary snapshot checks.
        if admission_fd is not None:fcntl.flock(admission_fd,fcntl.LOCK_UN)
        admission.close()
        socket_names=(['s.sock','b.sock','p.sock'] if native else ['s.sock','b.sock'])
        if native and operator_execution is not None: socket_names.append('operator.sock')
        for name in socket_names:
            st=(root/'run'/name).lstat(); sockets.append(dict(name=name,inode=[st.st_dev,st.st_ino]))
        metadata=dict(peers=pins,sockets=sockets)
        if native and br.get('safe_update')==SAFE_UPDATE_CONTROL and sr.get('safe_update')==SAFE_UPDATE_CONTROL:
            update=SafeUpdateControl(root,record,broker,supervisor)
            st=update.path.lstat();sockets.append(dict(name='update.sock',inode=[st.st_dev,st.st_ino]))
            metadata['safe_update']=update.metadata()
        _publish_cohort(cohort_file,metadata)
        if native and update is not None:readiness=HostReadiness(root,record,update,metadata)
        if initialize:
            write_new(root/'state/bootstrap.json',api.envelope(canonical(api.enrollment_binding(e))))
            record['bootstrap_sha256'] = sha(root/'state/bootstrap.json')
            api.replace(root/'installation.json',record)
        print(json.dumps(dict(ready=True,initialized=initialize,broker=br['identity'],supervisor=sr['writer'],runtime=record,pids=[p['pid'] for p in pins])),flush=True)
        if not initialize:
            # The native owners acknowledged their protocols and the
            # protected cohort is published. Policy readiness remains an
            # independent, expiring observation.
            if native and readiness is not None and not stop:
                notify_ready()
            _serve_host(root,record,children,pins,update,readiness,lambda:stop,runtime_diagnostics)
    finally:
        primary=sys.exc_info()[1]
        try:
            teardown=None
            if readiness is not None:
                try:readiness.close()
                except BaseException as error:teardown=error
            if update is not None:
                try:update.close()
                except BaseException as error:
                    if teardown is None:teardown=error
                    else:_report_socket_cleanup(error)
            # Always attempt both native owners, even after a readiness cleanup
            # error. A surviving owner retains its online scratch lease.
            try:_cleanup_owned_children(children,update)
            except BaseException as error:
                if teardown is None:teardown=error
                else:_report_socket_cleanup(error)
            if teardown is not None:raise teardown
            if managed:
                with command_diagnostics('host','management-reconcile') as diagnostic:
                    diagnostic.phase='shutdown'
                    with management_authority(root) as check:_reconcile_sockets(root,check,sockets,pins)
            else:
                def check():
                    require(not installation_processes(root) and not installation_processes(root),
                            'unreconciled_installation_process')
                _reconcile_sockets(root,check,sockets,pins)
            for error in errors: error.close()
            signal.signal(signal.SIGCHLD,previous_child)
            for sig,handler in previous.items(): signal.signal(sig,handler)
            lease.close()
        except BaseException as cleanup:
            if primary is None:raise
            _report_socket_cleanup(cleanup)
        finally:
            pending=primary or sys.exc_info()[1];resource_error=None
            for resource in [*errors,lease]:
                try:
                    if not resource.closed:resource.close()
                except (OSError,ValueError) as error:
                    _report_socket_cleanup(error);resource_error=resource_error or error
            for sig,handler in previous.items():
                try:signal.signal(sig,handler)
                except (OSError,ValueError) as error:
                    _report_socket_cleanup(error);resource_error=resource_error or error
            try:signal.signal(signal.SIGCHLD,previous_child)
            except (OSError,ValueError) as error:
                _report_socket_cleanup(error);resource_error=resource_error or error
            if pending is None and resource_error is not None:raise resource_error
    return dict(stopped=True,stores_preserved=True)


def update_policy(args):
    root=args.root;path_check(root,True)
    candidate_path=args.candidate
    require(candidate_path is not None and candidate_path.is_absolute() and candidate_path.parent==root/'config'
            and candidate_path != root/'config/enrollment.json','policy_candidate_path')
    path_check(candidate_path)
    with candidate_path.open('rb') as staged: os.fsync(staged.fileno())
    upgrade_api().sync(candidate_path.parent)
    with launcher_lease(root):
        reconcile(root)
        record=load(root/'installation.json')
        require(record['hostname']==args.hostname and record['release']==args.manifest_sha,'installation_binding')
        release=release_path(root,args.manifest_sha);verified(release,args.manifest_sha,purpose=record.get('purpose','production'),qualification=installed_qualification(root,record))
        enrollment_path=root/'config/enrollment.json'
        current=load(enrollment_path);candidate=load(candidate_path)
        require(current.get('schema') in ['climax.host-enrollment/1','climax.host-enrollment/2']
                and candidate.get('schema')=='climax.host-enrollment/2','unsupported_enrollment')
        current_digest=hashlib.sha256(canonical(current)).hexdigest()
        current_epoch=(current['identity']['policy_epoch'] if current['schema']=='climax.host-enrollment/1'
                       else current['external_identity']['policy_epoch'])
        require(args.expected_policy_digest==current_digest,'stale_policy')
        require(args.expected_policy_epoch is not None and str(current_epoch)==str(args.expected_policy_epoch),'stale_policy')
        broker=release/'bin/climax-broker-service'
        try:
            child=writer_process(root,[str(broker),'--select-policy'],stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.PIPE,
                                   env={'PATH':'/usr/bin:/bin','LANG':'C.UTF-8'})
        except OSError as error:raise startup_failure(error,'broker','select-policy','spawn') from error
        with child_diagnostics(child,'broker','select-policy') as phase:
            try:
                frame_write(child.stdin,dict(enrollment=str(enrollment_path),candidate=str(candidate_path),state=str(root/'state'),
                    image=sha(broker),compatibility=upgrade_api().policy(release)))
                phase.value='read';prepared=frame_read(child.stdout)
                candidate_digest=hashlib.sha256(canonical(candidate)).hexdigest()
                require(prepared.get('prepared') is True and prepared.get('digest')==candidate_digest
                        and prepared.get('epoch')==candidate['external_identity']['policy_epoch'],'policy_selection_mismatch')
                # Broker history+floor are already committed. Publication is one fsync+rename
                # of the complete host policy; no reader is live while the launcher lease is held.
                upgrade_api().replace(enrollment_path,candidate)
                phase.value='send';frame_write(child.stdin,dict(adopted_digest=candidate_digest))
                phase.value='read';selected=frame_read(child.stdout)
                require(selected.get('selected') is True and selected.get('digest')==candidate_digest,'policy_adoption_mismatch')
            finally:
                if not sys.exc_info()[0]:phase.value='exit'
                finish_child(child,20)
        require(load(enrollment_path)==candidate,'policy_adoption_mismatch')
        return dict(updated=True,policy_epoch=candidate['external_identity']['policy_epoch'],
                    policy_digest=hashlib.sha256(canonical(candidate)).hexdigest(),floor=selected['floor'])


def uninstall(args):
    root=args.root;path_check(root,True);record=load(root/'installation.json')
    require(record['release']==args.manifest_sha and record['hostname']==args.hostname,'installation_binding')
    with (root/'run/launcher.lock').open('a+b') as lock:
        fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
        require(not (root/'run/cohort.json').exists(),'cohort_reconciliation_required')
        # Initialized or partially initialized state retains its exact recovery code.
        require(not any((root/'state').iterdir()) and not (root/'workspace/receipts').exists(),
                'initialized_recovery_dependency')
        # Roll back an uninitialized staging only; retirement is a separate boundary.
        release=release_path(root,args.manifest_sha);verified(release,args.manifest_sha,purpose=record.get('purpose','production'),qualification=installed_qualification(root,record))
        shutil.rmtree(release);(root/'systemd/climax-host.service').unlink()
    return dict(code_removed=True,state_removed=False,configuration_removed=False)

# These are fixed public rejection labels, never arbitrary exception text.
COHORT_ERROR_CODES=frozenset({
    'package_custody','package_owner','package_writable_ancestor','package_module_conflict','manifest_identity',
    'package_file_identity','package_inventory','python_interpreter_changed',
    'private_owner_required','unsafe_path','symlink_path','unsafe_file','runtime_dependency_custody',
    'canonical_configuration_required','activation_stale_binding','activation_stale_epoch',
    'activation_owner_live','activation_runtime_host','activation_artifact_changed',
    'activation_input_changed','activation_no_domains','activation_absent_domain',
    'activation_qualification_identity','initialization_source','initialization_enrollment',
    'initialization_existing_or_partial_domain','initialization_owner_image',
    'initialization_existing_journal','initialization_parent_changed','startup_eof','startup_timeout',
    'validation_failed','os_error','import_error','subprocess_failed','child_timeout','child_error_unavailable',
    'unsafe_socket_parent','unsafe_socket_ancestor','socket_parent_replaced','socket_lifecycle_busy',
    'socket_object_replaced','unsafe_socket','unsafe_socket_receipt','live_or_unproved_socket',
    'unowned_socket','socket_custody_conflict','socket_noreplace_unavailable','socket_receipt_missing',
    'socket_missing','socket_closed','socket_receipt_write','socket_replaced','socket_name','cohort_changed',
    'management_authority_cancelled','cohort_failed','runtime_binding_changed',
    'inspection_scratch_pending','inspection_scratch_custody','inspection_scratch_changed','inspection_lease_busy','inspection_policy_required',
    'inspection_scratch_child','inspection_child_running','inspection_scratch_unknown',
    'cohort_path','cohort_write_incomplete',
    # Fixed root-updater guards only. Dynamic reason suffixes/paths remain private.
    'startup_observation_policy','retention_approval_changed','retention_selection_changed',
    'cohort_configuration_changed','cohort_incomplete','cohort_projection_changed','cohort_creation_denied',
    'managed_file_changed','installer_owner_changed','installer_directory_custody',
    'installer_root_directory_custody','installer_file_custody','installer_file_changed',
    'cohort_stop_changed','cohort_stop_launcher_changed','cohort_host_unit_changed',
    'cohort_host_exec_changed','cohort_host_image_changed','cohort_host_peer_changed',
    'cohort_safe_update_unavailable','cohort_update_socket_changed','cohort_safe_update_timeout',
    'cohort_safe_update_eof','cohort_safe_update_frame','cohort_safe_update_reply',
    'cohort_native_busy','cohort_stop_outcome_unknown','cohort_configuration_consumer_rejected',
    'cohort_policy_consumer_rejected','cohort_owner_live_or_unknown','cohort_unowned_unit',
    'cohort_runtime_projection_changed'})
STORAGE_DIAGNOSTIC_CODES=frozenset({
    'storage_allocation_profile_unsupported','installer_checkpoint_reader_required',
    'capacity_step','capacity_original_required','capacity_plan_changed','capacity_not_admitted',
    'capacity_reserve_missing','capacity_reserve_changed','capacity_file_custody','capacity_directory_custody',
    'capacity_inode_reserve_missing','capacity_inode_reserve_changed','capacity_released',
    'capacity_rearm_unproven','capacity_rearm_recovery_required','capacity_rearm_incomplete',
    'capacity_replenishment_failed','capacity_bytes_unavailable',
    'capacity_inodes_unavailable','capacity_filesystem_changed','capacity_allocation_failed',
    'capacity_allocation_unsupported','storage_recovery_required','storage_revision_changed',
    'storage_selector_changed','storage_custody_error','storage_format','storage_corrupt',
    'storage_full','storage_io_error','storage_sqlite_error'})
COHORT_ERROR_CODES=COHORT_ERROR_CODES|STORAGE_DIAGNOSTIC_CODES|frozenset({
    'predecessor_idle_fence_required','lifecycle_approval_changed',
    'cohort_publication_prefix','cohort_activation_checkpoint','cohort_checkpoint_nested',
    'original_change_identity','original_change_required','original_change_approval_changed',
    'original_change_transaction_changed','original_change_completion_changed',
    'original_change_reader_incompatible','original_change_native_incompatible',
    'original_change_funding_changed','original_change_guard_required',
    'original_change_artifact_required','original_change_reader_changed',
    'original_change_configuration_changed','original_change_native_changed',
    'original_change_carrier_not_held','original_change_carrier_dependency',
    'original_change_carrier_fence_custody'})
COHORT_ERROR_TYPES=frozenset({'StorageError','ValueError','KeyError','TypeError','OSError','BlockingIOError','PermissionError',
    'FileNotFoundError','ModuleNotFoundError','ImportError','CalledProcessError','TimeoutExpired','Error'})
# Report only fixed public package names, never arbitrary import text or paths.
COHORT_IMPORT_MODULES=frozenset({'host','upgrade','activation','native_setup','release_compatibility',
    'release_closure','runtime_contract','install','collection','facade','platform_contract','elf_contract',
    'runtime_host','setup','setup_questions','material_volume','local_cli','guided_connections',
    'operator_service','provider_enrollment','guided_access'})


def cohort_diagnostic(error,*,root_controller=False):
    if root_controller:
        import install
        value=cohort_diagnostic(error)
        detail=install.installation_diagnostic(error)
        if 'code' in detail:value['code']=detail.pop('code')
        value['installation']=detail
        return value
    # The producer must already have loaded its typed exception. Formatting an
    # unrelated import/package failure must not acquire another dependency.
    storage_type=getattr(sys.modules.get('installer_storage'),'StorageError',None)
    if isinstance(storage_type,type) and isinstance(error,storage_type) and type(error.code) is str and error.code in STORAGE_DIAGNOSTIC_CODES:
        return {'exception':'StorageError','code':error.code}
    saved=getattr(error,'climax_diagnostic',None)
    if saved is not None:
        try:return validate_cohort_diagnostic(saved,root_controller=True)
        except (ValueError,KeyError,TypeError):pass
    kind=type(error).__name__;kind=kind if kind in COHORT_ERROR_TYPES else 'Error'
    code='child_error_unavailable'
    if isinstance(error,ValueError):code=str(error) if str(error) in COHORT_ERROR_CODES|STARTUP_CODES else 'validation_failed'
    elif isinstance(error,OSError):code='os_error'
    elif isinstance(error,ImportError):code='import_error'
    elif isinstance(error,subprocess.TimeoutExpired):code='child_timeout'
    elif isinstance(error,subprocess.SubprocessError):code='subprocess_failed'
    value={'exception':kind,'code':code}
    if isinstance(error,OSError) and type(error.errno) is int and 0<error.errno<4096:value['errno']=error.errno
    if isinstance(error,ModuleNotFoundError) and isinstance(error.name,str) and error.name in COHORT_IMPORT_MODULES:
        value['missing_module']=error.name
    return value


def validate_cohort_diagnostic(value,*,root_controller=False):
    # Additive in-process controller evidence is never accepted from a native
    # child or a cohort handoff. Their default closed envelope stays unchanged.
    fields={'exception','code','errno','context','readiness','missing_module','management_step'}
    if root_controller:fields|={'service_start','recovery','installation'}
    require(isinstance(value,dict) and {'exception','code'}<=set(value)<=fields,'cohort_frame')
    codes=COHORT_ERROR_CODES|STARTUP_CODES
    if root_controller:
        import install
        codes=codes|install.INSTALLATION_ERROR_CODES
    require(isinstance(value['exception'],str) and isinstance(value['code'],str)
        and value['exception'] in COHORT_ERROR_TYPES and value['code'] in codes,'cohort_frame')
    if 'installation' in value:
        detail=value['installation']
        require(type(detail) is dict and set(detail)=={'stage','frames'}
            and type(detail['stage']) is str and detail['stage'] in install.INSTALLATION_STAGES
            and type(detail['frames']) is list and len(detail['frames'])<=6,'cohort_frame')
        for frame in detail['frames']:
            require(type(frame) is dict and set(frame)=={'module','line'}
                and type(frame['module']) is str and frame['module'] in install.INSTALLATION_MODULES
                and type(frame['line']) is int and 0<frame['line']<1000000,'cohort_frame')
    if 'errno' in value:require(value['code']=='os_error' and type(value['errno']) is int and 0<value['errno']<4096,'cohort_frame')
    if 'management_step' in value:
        require(value['code']=='os_error' and isinstance(value['management_step'],str)
            and value['management_step'] in _MANAGEMENT_STEPS,'cohort_frame')
    if 'missing_module' in value:
        require(value['code']=='import_error' and value['exception']=='ModuleNotFoundError'
            and isinstance(value['missing_module'],str) and value['missing_module'] in COHORT_IMPORT_MODULES,'cohort_frame')
    if 'context' in value:validate_startup_context(value['context'])
    if 'readiness' in value:require(value['readiness'] in READINESS_REASONS,'cohort_frame')
    if 'service_start' in value:
        observed=value['service_start']
        required={'unit','stage','elapsed_ms','stage_elapsed_ms'}
        require(isinstance(observed,dict) and required<=set(observed),'cohort_frame')
        require(observed['unit'] in ('climax-authority.service','climax-host.service','climax-connections.service')
            and observed['stage'] in ('enable','start','readiness_observer','readiness'),'cohort_frame')
        if observed['stage']!='enable':required|={'budget_ms','budget_elapsed_ms'}
        if 'budget_scope' in observed:
            require(observed['budget_scope'] in ('caller_observation','legacy_start_and_observation')
                and observed['stage'] in ('readiness_observer','readiness'),'cohort_frame')
            require(observed['budget_scope']!='legacy_start_and_observation'
                or observed['stage']=='readiness_observer' and observed.get('budget_ms')==30000,'cohort_frame')
            required.add('budget_scope')
        if 'observation' in observed:
            require(observed.get('budget_scope') in ('caller_observation','legacy_start_and_observation') and observed['observation']=='pending'
                and value['code']=='startup_timeout','cohort_frame')
            required.add('observation')
        require(set(observed)==required,'cohort_frame')
        for key in required-{'unit','stage','budget_scope','observation'}:
            require(type(observed[key]) is int and 0<=observed[key]<=2**53-1,'cohort_frame')
        require(observed['stage_elapsed_ms']<=observed['elapsed_ms'],'cohort_frame')
        if 'budget_ms' in observed:
            require((observed.get('budget_scope')=='caller_observation' or observed['budget_ms']==30000)
                and observed['budget_elapsed_ms']<=observed['elapsed_ms'],'cohort_frame')
        require(observed['stage']!='readiness' or observed.get('budget_scope')=='caller_observation','cohort_frame')
        require(observed['stage']!='readiness_observer' or observed['unit']=='climax-host.service','cohort_frame')
    if 'recovery' in value:
        recovery=value['recovery']
        require(isinstance(recovery,dict) and set(recovery)=={'operation','publication','original_operation_required'}
            and recovery['operation'] in ('code_update','configuration','reactivate')
            and recovery['publication']=='committed' and recovery['original_operation_required'] is True,'cohort_frame')
    return value


# Public diagnostics are closed vocabulary. Private stderr is drained into a
# bounded transient tail and is never copied into a receipt or public message.
READINESS_REASONS=frozenset({'observed','not_execution_ready','cohort_unavailable','policy_observation_stale',
    'native_readiness_unavailable','policy_not_selected','policy_not_acknowledged','policy_unavailable','policy_acknowledgement_pending','quarantined',
    'runtime_unavailable','runtime_host_refresh_required','fenced','unavailable'})
COMPLETION_CODES=frozenset({'capacity_physical_allocation','capacity_ledger_allocation',
    'capacity_protected_bytes_unavailable','capacity_protected_inodes_unavailable',
    'capacity_filesystem_uuid_unavailable','capacity_filesystem_uuid_length',
    'capacity_database_headroom','capacity_database_bound','capacity_database_checkpoint_required',
    'capacity_checkpoint_pool_required','capacity_original_profile_changed','capacity_native_floor_changed',
    'capacity_owner_limit','capacity_root_qualification_required',
    'completion_storage_space_required','completion_storage_quota_required','completion_storage_filesystem_unsupported'})
COMPLETION_OS_ERRORS={'No space left on device (os error 28)':'completion_storage_space_required',
    'Disk quota exceeded (os error 122)':'completion_storage_quota_required',
    'Operation not supported (os error 95)':'completion_storage_filesystem_unsupported'}
STARTUP_CODES=COMPLETION_CODES|frozenset({'protocol','runtime_contract','runtime_binding','initialization_admission_required',
    'genesis_already_complete','genesis_binding','genesis_bounds','genesis_busy',
    'genesis_changed','genesis_conflict','genesis_context','genesis_custody',
    'genesis_digest','genesis_domain','genesis_existing_floor','genesis_floor_changed',
    'genesis_floor_missing','genesis_format','genesis_hex','genesis_identity_changed',
    'genesis_incomplete','genesis_inode_changed','genesis_intent_changed','genesis_io_inconclusive',
    'genesis_journal','genesis_lock','genesis_lock_changed','genesis_missing_database',
    'genesis_owner_image','genesis_parent_changed','genesis_path','genesis_path_collision',
    'genesis_resource_exhausted','genesis_transaction','genesis_unexpected_history','genesis_unknown_database',
    'genesis_unknown_file','genesis_unowned_floor','genesis_unowned_state',
    'initialization_activation_changed','initialization_already_admitted','initialization_completion_required',
    'initialization_lock','initialization_not_genesis','initialization_owner_proof',
    'initialization_recovery_required','initialization_selection_changed','initialization_supervisor_result',
    'activation_required','activation_custody','activation_changed','activation_limit','activation_manifest',
    'activation_code_layout','activation_code_custody','activation_artifact','activation_floor',
    'activation_selection','activation_release_store','activation_purpose','activation_pair',
    'activation_closure','activation_capability','activation_capabilities','activation_domains',
    'activation_owner','activation_image','activation_running_image','activation_qualification',
    'initialization_source','initialization_enrollment_changed','initialization_parent_changed',
    'initialization_existing_or_partial_domain','initialization_journal','initialization_owner_exit',
    'initialization_advanced_history','initialization_bootstrap_conflict','initialization_completion_changed',
    'host_custody_descriptor','host_custody_changed','host_custody_busy','host_custody_lock','host_custody_root',
    'host_custody_required','host_custody_closed','host_custody_contract','host_custody_unit','host_custody_group',
    'host_custody_group_changed','host_custody_unit_changed','host_custody_owner_live','host_custody_descendants',
    'native_context_required','native_pi_not_selected','unsupported_profile','unqualified_policy',
    'unsupported_enrollment','workload_enrollment','workload_protected_roots','workload_context',
    'workload_roots','workload_control_root','workload_path_owner','stale_workspace','binding_mismatch','unsafe_configuration',
    'unsafe_root','private_owner_required','unsafe_path','symlink_path','unsafe_file','schema_invalid',
    'unsupported_version','bounds_exceeded','already_initialized','stale_policy','authentication',
    'native_server_name_migration_required','native_owner_rejected','native_admin_snapshot_encoding',
    'native_cutover_incomplete','native_configuration_changed','native_configuration_unacknowledged','native_refresh_unavailable',
    'capacity_commit_uncertain','capacity_prepare_uncertain','staged_writer_changed',
    'owner_incompatible_reader','owner_inconclusive','owner_corrupt','management_authority_custody',
    'management_authority_changed','management_authority_unit','management_authority_argv','management_authority_peer',
    'management_authority_identity','management_authority_binding','management_authority_socket','process_identity_unavailable',
    'native_setup_not_ready','native_authority_unavailable','native_execution_binding','native_enrollment',
    'bootstrap_release','maximum_profile_invalid','bootstrap_outcome_unknown','bootstrap_native_failed',
    'bootstrap_input_or_custody','configuration_unavailable','connection_unavailable','outcome_unknown',
    'revision_conflict','request_failed','invalid_response','installed_native_profile_required',
    'store_not_quiescent_or_floor_behind','owner_inspection','owner_inspection_unavailable',
    'inspection_snapshot_changed','inspection_timeout','snapshot_inconclusive','snapshot_resource_exhausted',
    'activation_authority_snapshot','activation_authority_inspection',
    'cohort_timeout','cohort_nested_transaction',
    'installed_code_changed','installed_code_scope_closed','installed_code_scope_identity_changed',
    'runtime_verification_closed','runtime_verification_identity_changed',
    'reader_capabilities','reader_inspection_failed','incompatible_reader',
    'unreconciled_installation_process','prior_cohort_alive','unreconciled_socket','cohort_unready',
    'startup_eof','startup_timeout','startup_cancelled','frame_limit','frame_write_incomplete','runtime_capture_handoff',
    'child_failed','child_timeout','child_response_invalid','child_output_limit','native_child_failed',
    'service_failed','setup_management_not_ready','setup_execution_not_ready',
    'policy_server_stopped','policy_server_panicked','policy_server_stop_timeout'})
STARTUP_ROLES=frozenset({'broker','supervisor','authority','owner','host','runtime-capture','systemd','configuration'})
STARTUP_ACTIONS=frozenset({'owner-step','reader-capabilities','inspect-store','inspect-store-online','inspect-authority',
    'initialize-native','initialize-online','native-admin','select-policy','online','runtime-capture',
    'migrate-store',
    'activation-status','activate','activate-cohort','validate-cohort-policy','check-tailscale-verifiers',
    'authority-query','validate-slot','bootstrap','materials','authorize','access-menu',
    'stop','reset-failed','disable','daemon-reload','enable','start','readiness','launcher-custody','management-reconcile',
    'completion-inspection','completion-checkpoint','execution-replacement','s0-history'})
STARTUP_PHASES=frozenset({'spawn','send','read','check','exit','response','operation','startup','shutdown'})


def validate_startup_context(value):
    require(isinstance(value,dict) and {'role','action','phase','child_exit'}<=set(value)
        <={'role','action','phase','child_exit','owner_exit','timeout_seconds','native_code'},'startup_diagnostic')
    require(value['role'] in STARTUP_ROLES and value['action'] in STARTUP_ACTIONS
        and value['phase'] in STARTUP_PHASES,'startup_diagnostic')
    for key in ['child_exit','owner_exit']:
        if key in value:require(value[key] is None or type(value[key]) is int and -255<=value[key]<=255,'startup_diagnostic')
    if 'timeout_seconds' in value:require(type(value['timeout_seconds']) in [int,float]
        and 0<value['timeout_seconds']<=180,'startup_diagnostic')
    if 'native_code' in value:require(value['native_code'] in STARTUP_CODES|COHORT_ERROR_CODES,'startup_diagnostic')
    return value


class StartupFailure(ValueError):
    def __init__(self,diagnostic,label='native_child_failed'):
        self.climax_diagnostic=validate_cohort_diagnostic(diagnostic,root_controller=True)
        # label is an internal callsite, never a subprocess argument or response.
        super().__init__(label+': '+canonical(self.climax_diagnostic).decode())


def startup_failure(error,role,action,phase,*,child_exit=None,timeout_seconds=None,native_code=None,label='native_child_failed'):
    diagnostic=cohort_diagnostic(error)
    context=dict(role=role,action=action,phase=phase,child_exit=child_exit)
    if timeout_seconds is not None:context['timeout_seconds']=timeout_seconds
    if native_code is not None:context['native_code']=native_code
    validate_startup_context(context)
    if 'context' not in diagnostic:diagnostic={**diagnostic,'context':context}
    return StartupFailure(diagnostic,label)


def stderr_code(raw):
    # Exact finite labels only, including Rust main's Debug rendering. Never
    # infer a code from a traceback substring, JSON body or arbitrary word.
    if len(raw)>4096:return None
    prefix=b'climax workload launcher refused: '
    if raw.startswith(prefix):
        # This helper may report C-locale allocator errors. Classify one exact
        # complete line only; no suffix, traceback or caller text is public.
        if raw.count(b'\n')!=1 or not raw.endswith(b'\n'):return None
        try:label=raw[len(prefix):-1].decode('ascii')
        except UnicodeError:return None
        return COMPLETION_OS_ERRORS.get(label) or (label if label in COMPLETION_CODES else None)
    lines=raw.decode('ascii','replace').strip().splitlines()
    if not lines:return None
    text=lines[-1]
    for prefix in ['Error: ','ValueError: ','CLImax setup paused: ','Climax setup paused: ',
                   'climax supervisor unavailable: ','climax broker unavailable: ']:
        if text.startswith(prefix):text=text[len(prefix):];break
    if len(text)>=2 and text[0]==text[-1]=='"':
        try:text=json.loads(text)
        except (ValueError,TypeError):return None
    return text if isinstance(text,str) and text in STARTUP_CODES|COHORT_ERROR_CODES else None


@contextmanager
def command_diagnostics(role,action):
    observed=types.SimpleNamespace(phase='spawn',child_exit=None)
    try:yield observed
    except Exception as error:
        code=error.returncode if isinstance(error,subprocess.CalledProcessError) else observed.child_exit
        phase='exit' if isinstance(error,subprocess.CalledProcessError) else observed.phase
        timeout=error.timeout if isinstance(error,subprocess.TimeoutExpired) and type(error.timeout) in [int,float] and 0<error.timeout<=180 else None
        raise startup_failure(error,role,action,phase,child_exit=code,timeout_seconds=timeout) from error


@contextmanager
def child_diagnostics(child,role,action,*,attribute=True,cleanup_owner=False):
    """Observe one existing fixed native child; this helper never launches it."""
    import threading
    tail=bytearray();overflowed=False;phase=types.SimpleNamespace(value='send');stream=child.stderr
    def drain():
        nonlocal overflowed
        if stream is None:return
        try:
            while True:
                block=stream.read(4096)
                if not block:return
                tail.extend(block)
                if len(tail)>4096:
                    overflowed=True
                    del tail[:-4096]
        except (OSError,ValueError):pass
    try:
        reader=threading.Thread(target=drain,daemon=True);reader.start()
    except Exception as error:
        # Context entry has not yielded: the caller's body/finally cannot yet
        # own cleanup. Reap the already-created child before reporting failure.
        if not cleanup_owner:finish_child(child)
        if stream is not None:
            try:stream.close()
            except (OSError,ValueError):pass
        raise startup_failure(error,role,action,'spawn',child_exit=child.poll()) from error
    def diagnose(error):
        reader.join(timeout=1)
        code=None if overflowed else stderr_code(bytes(tail))
        timeout=error.timeout if isinstance(error,subprocess.TimeoutExpired) and type(error.timeout) in [int,float] and 0<error.timeout<=180 else None
        return startup_failure(error,role,action,phase.value,child_exit=child.poll(),native_code=code,timeout_seconds=timeout)
    phase.diagnose=diagnose
    try:
        yield phase
    except Exception as error:
        # Multi-owner inspection attributes each operation at its own callsite.
        # Its shared unwind must not relabel a broker failure as supervisor.
        if attribute:raise diagnose(error) from error
        raise
    finally:
        reader.join(timeout=1)
        if stream is not None and not reader.is_alive():
            failed=sys.exc_info()[0] is not None
            try:stream.close()
            except (OSError,ValueError) as error:
                if not failed and attribute:raise diagnose(error) from error



def startup_exchange(child,role,value,error_file,*,initial_ready_observation=None,cancelled=None):
    """Initial Broker/Supervisor exchange only; generic frame defaults unchanged."""
    if initial_ready_observation is not None:validate_initial_ready_observation(initial_ready_observation)
    phase='send'
    try:
        if initial_ready_observation is not None:require(cancelled is None or not cancelled(),'startup_cancelled')
        frame_write(child.stdin,value);phase='read'
        return (frame_read(child.stdout) if initial_ready_observation is None
            else initial_ready_frame_read(child.stdout,initial_ready_observation,cancelled=cancelled))
    except Exception as error:
        # A failed read normally follows an exited child. Observe without reaping;
        # the launcher's finally block still owns this child's process group.
        child_exit=None
        try:child_exit=_wait_owned_child(child,1)
        except OSError:
            # This observation only enriches the original frame diagnostic.
            # Cleanup retains strict waitid/PGID ownership checks and will fail
            # closed if the direct child can no longer be observed.
            pass
        native_code=None
        try:
            size=os.fstat(error_file.fileno()).st_size
            native_code=stderr_code(os.pread(error_file.fileno(),4096,max(0,size-4096)))
        except (OSError,ValueError):pass
        raise startup_failure(error,role,'online',phase,child_exit=child_exit,native_code=native_code) from error


def finish_child(child,seconds=10):
    """Require orderly success; preserve the first failure while reaping."""
    failed=sys.exc_info()[0] is not None;errors=[]
    try:
        if child.stdin and not child.stdin.closed:child.stdin.close()
    except Exception as error:errors.append(error)
    try:
        code=child.wait(timeout=seconds)
        if code!=0:errors.append(ValueError('child_failed'))
    except subprocess.TimeoutExpired as error:
        errors.append(error)
        try:child.kill()
        except Exception as cleanup:errors.append(cleanup)
        try:child.wait(timeout=5)
        except Exception as cleanup:errors.append(cleanup)
    except Exception as error:errors.append(error)
    try:
        if child.stdout and not child.stdout.closed:child.stdout.close()
    except Exception as error:errors.append(error)
    if not failed and errors:raise errors[0]


class CohortChannel:
    """Single inherited root peer; frames select only a prebound phase."""
    def __init__(self,fd):
        require(type(fd) is int and fd>=3,'cohort_descriptor')
        self.socket=socket.socket(fileno=fd)
        require(self.socket.family==socket.AF_UNIX and self.socket.type==socket.SOCK_STREAM,'cohort_socket')
        pid,uid,gid=struct.unpack('3i',self.socket.getsockopt(socket.SOL_SOCKET,socket.SO_PEERCRED,12))
        require(uid==0 and pid==os.getppid(),'cohort_root_peer')
        self.parent_pid=pid
        self.socket.settimeout(60)
        self.pipe=self.socket.makefile('rwb',buffering=0)
        initial=frame_read(self.pipe)
        require(set(initial)=={'schema','request'} and initial['schema']=='climax.cohort-handoff/1','cohort_initial')
        self.request=initial['request'];self.sha256=self.request['cohort']['sha256'];self.cancelled=None

    def exchange(self,phase,intent):
        require(phase in ['publish','verify'],'cohort_phase')
        self._exchange(phase,hashlib.sha256(canonical(intent['activation'])).hexdigest())

    def _exchange(self,phase,activation_digest):
        value=dict(schema='climax.cohort-handoff/1',phase=phase,transaction_id=self.request['transaction_id'],
                   cohort_sha256=self.sha256,activation_digest=activation_digest)
        if self.cancelled is None:
            frame_write(self.pipe,value);answer=frame_read(self.pipe)
        else:
            deadline=time.monotonic()+60
            inspection_frame_write(self.pipe,value,deadline=deadline,cancelled=self.cancelled)
            answer=initial_ready_frame_read(self.pipe,{'schema':'climax.startup-observation/1','wait_ms':60000},cancelled=self.cancelled,deadline=deadline)
        require(answer==dict(value,acknowledged=True),'cohort_acknowledgment')

    def completed(self,result):self._exchange('verify',result['activation_digest'])

    def finish(self,result):
        require(self.cancelled is None or not self.cancelled(),'startup_cancelled')
        frame_write(self.pipe,dict(schema='climax.cohort-handoff/1',phase='complete',result=result))

    def failed(self,stage,error):
        require(stage in ['package','transition'],'cohort_phase')
        diagnostic=cohort_diagnostic(error)
        # A previously selected /6 coordinator has a closed error vocabulary.
        # Scratch custody failures mean the snapshot is inconclusive; keep the
        # legacy envelope valid without claiming that inspection succeeded.
        newer={'inspection_child_running','inspection_lease_busy','inspection_policy_required',
               'inspection_scratch_changed','inspection_scratch_child','inspection_scratch_custody',
               'inspection_scratch_pending','inspection_scratch_unknown'}
        if diagnostic['code'] in newer:diagnostic['code']='snapshot_inconclusive'
        if diagnostic.get('context',{}).get('native_code') in newer:
            diagnostic['context']={**diagnostic['context'],'native_code':'snapshot_inconclusive'}
        frame_write(self.pipe,dict(schema='climax.cohort-handoff/1',phase='failed',
            transaction_id=self.request['transaction_id'],cohort_sha256=self.sha256,
            stage=stage,error=diagnostic))

    def close(self):self.pipe.close();self.socket.close()




@contextmanager
def inspection_cancellation(expected_parent=None):
    requested=False;previous={};parent=os.getppid()
    require(parent>1 and (expected_parent is None or parent==expected_parent),'startup_cancelled')
    parent_fd=os.pidfd_open(parent,0)
    def stopping(*_):
        nonlocal requested
        requested=True
    def cancelled():
        import select
        return requested or os.getppid()!=parent or bool(select.select([parent_fd],[],[],0)[0])
    try:
        for sig in (signal.SIGINT,signal.SIGTERM):previous[sig]=signal.signal(sig,stopping)
        require(not cancelled(),'startup_cancelled')
        yield cancelled
    finally:
        for sig,old in previous.items():signal.signal(sig,old)
        os.close(parent_fd)


def activation_inspection_context(cancelled):
    # This fixed native inspection bound is independent of the root updater's
    # publisher/status budgets and does not change any saved update-plan bytes.
    wait_ms=420000
    return dict(policy={'schema':'climax.startup-observation/1','wait_ms':wait_ms},
                deadline=None,cancelled=cancelled)


def main():
    parser=argparse.ArgumentParser()
    parser.add_argument('action',choices=['inspect','inspection-recovery-plan','inspection-recovery-apply','activation-status','activate-cohort','admin-policy-cohort','admin-disabled-install-cohort','activate','resume-activation','abort-activation','install','initialize','run','uninstall','upgrade','recover-upgrade','update-policy','prepare-native','migrate-native-server-name','migrate-native-idle-protocol','cutover-native','recover-cutover','discard-cutover','initialize-native'])
    parser.add_argument('--hostname',required=True);parser.add_argument('--root',required=True,type=Path)
    parser.add_argument('--manifest-sha',required=True);parser.add_argument('--package',type=Path)
    parser.add_argument('--expected-binding')
    parser.add_argument('--expected-cutover')
    parser.add_argument('--recovery-manifest-sha')
    parser.add_argument('--candidate',type=Path)
    parser.add_argument('--activation-request',type=Path)
    parser.add_argument('--cohort-fd',type=int)
    parser.add_argument('--writer-lease-fd',type=int)
    parser.add_argument('--migration-intent',type=Path)
    parser.add_argument('--expected-policy-epoch',type=int)
    parser.add_argument('--expected-policy-digest')
    parser.add_argument('--native-configuration',type=Path)
    parser.add_argument('--initial-ready-wait-ms',type=int)
    parser.add_argument('--inspection-name')
    parser.add_argument('--inspection-plan',type=Path)
    parser.add_argument('--inspection-approval')
    parser.add_argument('--inspection-selected-sha')
    parser.add_argument('--inspection-activation-sha')
    parser.add_argument('--inspection-qualification',type=Path)
    parser.add_argument('--inspection-qualification-sha')
    args=parser.parse_args()
    require(args.migration_intent is None or args.action=='activate-cohort','migration_cohort_required')
    if args.initial_ready_wait_ms is not None:
        require(args.action=='run','startup_observation_policy')
        validate_initial_ready_observation({'schema':'climax.startup-observation/1','wait_ms':args.initial_ready_wait_ms})
    host(args.hostname);os.umask(0o077)
    require(re.fullmatch('[0-9a-f]{64}',args.manifest_sha),'manifest_digest')
    if args.action!='activate-cohort':
        require((args.action in ['admin-policy-cohort','admin-disabled-install-cohort'])==(args.writer_lease_fd is not None),'admin_writer_unexpected')
    if args.action in ['inspection-recovery-plan','inspection-recovery-apply']:
        lifecycle=activation_api()
        with lifecycle.read_lease(args.root) as check:
            record=load(args.root/'installation.json')
            require(record.get('hostname')==args.hostname and record.get('release')==args.inspection_selected_sha
                    and record.get('activation_digest')==args.inspection_activation_sha,'activation_binding')
            selected=lifecycle.selection(args.root)
            require(selected is not None and selected.get('current')==record['release']
                    and hashlib.sha256(canonical(selected)).hexdigest()==record['activation_digest'],'activation_binding')
            package=Path(__file__).resolve().parent
            require(package==release_store(args.root,record)/args.manifest_sha,'release_store_locator')
            if record['release']==args.manifest_sha:
                require(args.inspection_qualification is None and args.inspection_qualification_sha is None,'qualification_changed')
                qualification=installed_qualification(args.root,record)
                qualification_sha=record.get('qualification_sha256')
            else:
                require(record.get('purpose')=='qualification' and args.inspection_qualification is not None
                        and isinstance(args.inspection_qualification_sha,str)
                        and re.fullmatch('[0-9a-f]{64}',args.inspection_qualification_sha),'qualification_changed')
                path_check(args.inspection_qualification)
                qualification=load(args.inspection_qualification)
                require(hashlib.sha256(canonical(qualification)).hexdigest()==args.inspection_qualification_sha,
                        'qualification_changed')
                qualification_sha=args.inspection_qualification_sha
            verified(package,args.manifest_sha,purpose=record.get('purpose','production'),qualification=qualification)
            binding=dict(candidate=args.manifest_sha,selected=record['release'],activation=record['activation_digest'],
                         qualification=qualification_sha,hostname=args.hostname)
            check()
            if args.action=='inspection-recovery-plan':
                require(args.inspection_name is not None and args.inspection_plan is None and args.inspection_approval is None,'inspection_recovery_plan')
                result=upgrade_api().inspection_recovery_plan(args.root,args.inspection_name,binding)
                output={'plan':result,'approval_token':upgrade_api().digest(canonical(result))}
            else:
                require(args.inspection_name is None and args.inspection_plan is not None and args.inspection_approval is not None,'inspection_recovery_plan')
                output=upgrade_api().inspection_recovery_apply(args.root,load(args.inspection_plan),args.inspection_approval,binding)
            check()
            require(load(args.root/'installation.json')==record and lifecycle.selection(args.root)==selected,'activation_changed')
            print(json.dumps(output),flush=True)
        return
    require(args.inspection_name is None and args.inspection_plan is None and args.inspection_approval is None
            and args.inspection_selected_sha is None and args.inspection_activation_sha is None
            and args.inspection_qualification is None and args.inspection_qualification_sha is None,'inspection_recovery_plan')
    if args.action == 'inspect':
        print(json.dumps(upgrade_api().inspect(args)), flush=True); return
    if args.action in ['activate-cohort','admin-policy-cohort','admin-disabled-install-cohort']:
        channel=CohortChannel(args.cohort_fd);stage='package'
        try:
            scoped=args.action=='activate-cohort'
            if scoped:
                require(('administrative' in channel.request['cohort'])==(args.writer_lease_fd is not None),
                        'admin_writer_unexpected')
            with (inspection_cancellation(channel.parent_pid) if scoped else nullcontext(None)) as cancelled:
                verified(Path(__file__).resolve().parent,args.manifest_sha,purpose=channel.request.get('purpose','production'),qualification=channel.request.get('qualification',{}).get('record'))
                if scoped:
                    args.inspection_context=activation_inspection_context(cancelled)
                    channel.cancelled=cancelled
                stage='transition'
                api=activation_api()
                transition=(api.admin_disabled_install_transition if args.action=='admin-disabled-install-cohort'
                    else api.admin_policy_transition if args.action=='admin-policy-cohort' else api.transition)
                result=transition(args,request=channel.request,cohort=channel)
                channel.finish(result)
        except Exception as error:
            try:channel.failed(stage,error)
            except (OSError,ValueError):pass
            raise
        finally:channel.close()
        return
    require(args.cohort_fd is None,'cohort_descriptor_unexpected')
    if args.action=='activation-status':
        with inspection_cancellation() as cancelled:
            verified(Path(__file__).resolve().parent,args.manifest_sha,purpose=load(args.root/'installation.json').get('purpose','production'),qualification=installed_qualification(args.root))
            args.inspection_context=activation_inspection_context(cancelled)
            result=activation_api().status(args)
            require(not cancelled(),'startup_cancelled')
            print(json.dumps(result),flush=True);return
    if args.action in ['activate','resume-activation','abort-activation']:
        require(args.activation_request is not None,'activation_request_required')
        scoped=args.action!='abort-activation'
        with (inspection_cancellation() if scoped else nullcontext(None)) as cancelled:
            verified(Path(__file__).resolve().parent,args.manifest_sha,purpose=load(args.root/'installation.json').get('purpose','production'),qualification=installed_qualification(args.root))
            if scoped:args.inspection_context=activation_inspection_context(cancelled)
            api=activation_api();result=api.abort(args) if args.action=='abort-activation' else api.transition(args)
            require(cancelled is None or not cancelled(),'startup_cancelled')
            print(json.dumps(result),flush=True);return
    if args.action in ['prepare-native','migrate-native-server-name','migrate-native-idle-protocol']:
        require(args.native_configuration is not None, 'native_configuration_required')
        import importlib.util
        spec=importlib.util.spec_from_file_location('climax_native_setup',Path(__file__).with_name('native_setup.py'))
        module=importlib.util.module_from_spec(spec);spec.loader.exec_module(module)
        try:
            context=sys.modules[__name__] if __name__ in sys.modules else types.SimpleNamespace(**globals())
            operation = {'prepare-native': module.prepare, 'migrate-native-server-name': module.migrate_server_name,
                         'migrate-native-idle-protocol': module.migrate_idle_protocol}[args.action]
            result=operation(context,args)
        except ValueError as error:
            code=str(error)
            if re.fullmatch('[a-z_]{1,64}',code):print('Native preparation rejected: '+code,file=sys.stderr)
            raise
        print(json.dumps(result),flush=True);return
    if args.action in ['upgrade','recover-upgrade']:
        require(load(args.root/'installation.json').get('schema')!='climax.installation/3','stopped_cohort_switch_required')
        require(args.expected_binding is not None and re.fullmatch('[0-9a-f]{64}',args.expected_binding),'expected_binding_required')
        verified(Path(__file__).resolve().parent,args.manifest_sha,purpose=load(args.root/'installation.json').get('purpose','production'),qualification=installed_qualification(args.root))
        result=upgrade_api().transition(args)
        print(json.dumps(result),flush=True); return
    if args.action=='discard-cutover':
        print(json.dumps(upgrade_api().discard_native_stage(args)),flush=True);return
    if args.action=='initialize-native' and load(args.root/'installation.json').get('schema')=='climax.installation/3':
        verified(Path(__file__).resolve().parent,args.manifest_sha,purpose=load(args.root/'installation.json').get('purpose','production'),qualification=installed_qualification(args.root))
        print(json.dumps(activation_api().initialize_native(args)),flush=True);return
    if args.action in ['cutover-native','recover-cutover','initialize-native']:
        if args.package is not None:
            require(args.action=='recover-cutover' and isinstance(args.expected_cutover,str) and re.fullmatch('[0-9a-f]{64}',args.expected_cutover), 'recovery_package_arguments')
            verified(Path(__file__).resolve().parent,args.recovery_manifest_sha,purpose=load(args.root/'installation.json').get('purpose','production'),qualification=installed_qualification(args.root))
        raw=sys.stdin.buffer.read(1025);require(len(raw)<=1024,'recovery_input_limit')
        secret=json.loads(raw);require(set(secret)=={'host_recovery'} and re.fullmatch('[0-9a-f]{64}',secret['host_recovery']),'recovery_input')
        api=upgrade_api()
        result=(api.initialize_native if args.action=='initialize-native' else api.native_transition)(args,secret['host_recovery'])
        print(json.dumps(result),flush=True);return
    if args.action=='update-policy':
        require(args.expected_policy_epoch is not None and args.expected_policy_epoch>=0,'expected_policy_epoch_required')
        require(args.expected_policy_digest is not None and re.fullmatch('[0-9a-f]{64}',args.expected_policy_digest),'expected_policy_digest_required')
        result=update_policy(args);print(json.dumps(result),flush=True);return
    result=install(args) if args.action=='install' else uninstall(args) if args.action=='uninstall' else run(args,args.action=='initialize')
    print(json.dumps(result),flush=True)

if __name__=='__main__':
    try: main()
    except Exception as error:
        print('CLImax composition unavailable: '+canonical(cohort_diagnostic(error)).decode(),file=sys.stderr)
        sys.exit(1)
