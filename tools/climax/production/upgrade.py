"""Offline compatible-runtime transitions; native stores remain their sole owners.

Loaded by host.py with its verified package primitives as `h`. No service manager,
SQL, authority issuance, or operation API is used here.
"""
from contextlib import contextmanager, ExitStack
import hashlib
import fcntl
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys

FRESH_NATIVE = ('climax.packaged-native-host/1', 'climax.packaged-native-host/2')
NATIVE = ('climax.packaged-host-config/1', *FRESH_NATIVE)
CONTRACT = 'climax.production-owner/1'
FIELDS = {'schema','hostname','release','revision','durable_release','durable_contract','bootstrap_sha256','previous'}
ROLES = {'broker':'bin/climax-broker-service','supervisor':'bin/climax-supervisor-service','pi':'pi/worker.mjs'}


def digest(raw):
    return hashlib.sha256(raw).hexdigest()


def sync(directory):
    fd = os.open(directory, os.O_RDONLY | os.O_DIRECTORY)
    try: os.fsync(fd)
    finally: os.close(fd)


def replace(path, value, precondition=None):
    # A leftover, fully written successor is recoverable; foreign bytes are not.
    raw = h.canonical(value)
    temp = path.with_name(path.name + '.pending')
    if temp.exists():
        h.path_check(temp)
        prior=temp.read_bytes(); h.require(raw.startswith(prior), 'pending_file_conflict')
        if prior != raw:
            temp.unlink(); h.write_new(temp,value)
    else:
        h.write_new(temp, value)
    # A complete leftover may have survived process loss before its original
    # fsync. Flush it again before making the directory entry authoritative.
    with temp.open('rb') as file: os.fsync(file.fileno())
    if precondition is not None:
        try:
            precondition()
        except Exception:
            temp.unlink()
            sync(path.parent)
            raise
    os.replace(temp, path)
    sync(path.parent)


def semantic_api():
    # This helper ships inside the already verified package, never a search-path
    # plugin. Retained historical manifests are data and may still be /1.
    return h.types.SimpleNamespace(**h.runpy.run_path(str(Path(__file__).with_name('release_compatibility.py'))))


def policy(package):
    return semantic_api().validate_policy(h.compatibility_metadata(package))


def initial(hostname, release):
    return dict(schema='climax.installation/2', hostname=hostname, release=release, revision=0,
                durable_release=release, durable_contract=CONTRACT, bootstrap_sha256=None, previous=None)


def envelope(raw):
    genesis = json.loads(raw)
    h.require(set(genesis) in [{'identity','components','workspace'}, {'identity','components','workspace','workload'}] and h.canonical(genesis) == raw, 'bootstrap_genesis')
    return dict(schema='climax.bootstrap/2', genesis_hex=raw.hex())


def genesis(bootstrap):
    h.require(set(bootstrap) == {'schema','genesis_hex'} and bootstrap['schema'] == 'climax.bootstrap/2', 'bootstrap_envelope')
    raw = bytes.fromhex(bootstrap['genesis_hex'])
    h.require(envelope(raw) == bootstrap, 'bootstrap_genesis')
    return json.loads(raw)


def binding(record):
    h.require(record['schema'] in ['climax.installation/2','climax.installation/3'] and set(record) in [FIELDS | ({'activation_epoch','activation_digest','release_store'} if record['schema']=='climax.installation/3' else set()) | optional for optional in [set(),{'purpose'},{'qualification_sha256'},{'purpose','qualification_sha256'}]], 'installation_version')
    if 'qualification_sha256' in record:h.require(isinstance(record['qualification_sha256'],str) and re.fullmatch('[0-9a-f]{64}',record['qualification_sha256']),'qualification_changed')
    h.require(record.get('purpose','production') in ['production','qualification'],'installation_purpose')
    if record['schema']=='climax.installation/3':
        h.require(type(record['activation_epoch']) is int and record['activation_epoch']>0 and re.fullmatch('[0-9a-f]{64}',record['activation_digest']),'activation_binding')
    h.require(type(record['revision']) is int and 0 <= record['revision'] < 9007199254740991, 'runtime_revision')
    for field in ['release','durable_release']:
        h.require(isinstance(record[field], str) and re.fullmatch('[0-9a-f]{64}', record[field]), 'release_digest')
    for field in ['bootstrap_sha256','previous']:
        h.require(record[field] is None or (isinstance(record[field], str) and re.fullmatch('[0-9a-f]{64}', record[field])), 'binding_digest')
    h.require(record['durable_contract'] == CONTRACT, 'unsupported_durable_contract')


def enrollment_binding(e):
    binding = dict(identity=e['identity'], components=e['components'], workspace=e['workspace'])
    if e.get('schema') == 'climax.packaged-native-host/2': binding['workload'] = e['workload']
    return binding


def qualification_arguments(root,record):
    return {'qualification':h.installed_qualification(root,record)} if record.get('qualification_sha256') is not None else {}


def compatible(root, record, e, target, target_sha):
    h.require(record['hostname'] == e['hostname'] and e['workspace'] == str(root/'workspace'), 'enrollment_binding')
    h.verified_release_files(target, target_sha,purpose=record.get('purpose','production'),**qualification_arguments(root,record))
    rules = policy(target)
    h.require(rules['schema']!='climax.runtime-compatibility/3' or record['schema']=='climax.installation/3','clean_baseline_activation_required')
    if h.load(root/'config/enrollment.json').get('schema') in NATIVE:
        h.require(tuple(map(int,rules['version'].split('.'))) >= (0,3,0), 'native_downgrade_rejected')
    legacy = record['schema'] == 'climax.installation/1'
    if legacy:
        h.require(set(record) == {'schema','hostname','release'} and record['release'] in rules['legacy_releases'], 'unsupported_legacy_release')
        durable = record['release']
    else:
        binding(record)
        h.require(record['durable_contract'] in rules['reads'] and record['durable_contract'] == rules['writes'], 'incompatible_transition')
        durable = record['durable_release']
        if record['release'] != target_sha:
            prior = h.release_path(root,record['release'],record)
            h.verified_release_files(prior,record['release'],purpose=record.get('purpose','production'),**qualification_arguments(root,record))
            h.require(policy(prior)['writes'] == record['durable_contract'], 'incompatible_source')
    if record['schema']=='climax.installation/3':
        selected=h.activation_api().selection(root)
        h.require(selected is not None and selected['current']==record['release']
            and digest(h.canonical(selected))==record['activation_digest']
            and selected['epoch']==record['activation_epoch'],'activation_binding')
        # Original component bytes identify the stable native owners. Current
        # executable admission comes from the held selected manifest instead.
        # Never reopen a retired original package to reinterpret the owner.
        if record['bootstrap_sha256'] is not None:
            bootstrap=root/'state/bootstrap.json'
            h.require(h.sha(bootstrap)==record['bootstrap_sha256']
                and genesis(h.load(bootstrap))==enrollment_binding(e),'enrollment_changed')
        for role in ['broker','supervisor']:
            h.require(selected['domains'][role]['owner']==e['components'][role],'activation_owner_changed')
        return durable
    anchor = h.release_path(root,durable,record)
    h.verified_retained_files(anchor, durable)
    if (anchor/'compatibility.json').exists():
        h.require(policy(anchor)['durable_contract'] == CONTRACT, 'incompatible_anchor')
    else:
        h.require(durable in rules['legacy_releases'], 'unsupported_legacy_release')
    for role, name in ROLES.items():
        h.require(e['components'][role]['build_digest'] == h.sha(anchor/name), 'durable_component_binding')
    h.require(h.sha(target/ROLES['pi']) == e['components']['pi']['build_digest'], 'pi_upgrade_unsupported')
    return durable


def launch_binding(root, record, e, release, initialize):
    binding(record)
    if record['schema']=='climax.installation/3':
        value=h.activation_api().selection(root)
        h.require(value is not None and value['current']==record['release'] and digest(h.canonical(value))==record['activation_digest'] and value['epoch']==record['activation_epoch'],'activation_binding')
        h.require(not (root/'lifecycle/transition.json').exists(),'activation_resume_required')
    h.require(not (root/'state/upgrade.json').exists(), 'upgrade_recovery_required')
    h.require(not (root/'state/native-cutover.json').exists(), 'cutover_recovery_required')
    compatible(root, record, e, release, record['release'])
    if initialize:
        h.require(record == initial(record['hostname'], record['release']), 'initial_binding')
    else:
        bp = root/'state/bootstrap.json'
        h.require(h.sha(bp) == record['bootstrap_sha256'] and genesis(h.load(bp)) == enrollment_binding(e), 'enrollment_changed')


def context(e, enrollment=None):
    overlay = None
    if enrollment is not None:
        outer = h.load(enrollment)
        if outer.get('schema') == 'climax.packaged-host-config/1' and 'execution' in outer:
            h.require(e == effective_enrollment(outer), 'native_execution_binding')
            overlay = e['execution_store']
            e = historical_enrollment(outer)
            h.require(overlay is not None or e['execution_store'] is None, 'execution_store_removal')
    value = dict(schema='climax.supervisor-context/1', writer=e['components']['supervisor'], peer=e['components']['broker'], identity=e['identity'], root=e['workspace'], run_as=e['identity']['run_as']['ref'], profile_digest=e['identity']['profile']['policy_digest'])
    if e.get('schema') in FRESH_NATIVE: value['schema']='climax.supervisor-online-context/1'
    if e.get('schema') == 'climax.host-enrollment/2':
        h.require(enrollment is not None, 'external_policy_context')
        value['policy_enrollment'] = str(enrollment)
        value['policy_digest'] = digest(h.canonical(e))
    if e['execution_store'] is not None: value['execution_store'] = e['execution_store']
    if e.get('schema') == 'climax.packaged-native-host/2': value['workload'] = e['workload']
    if overlay is not None: value['execution_overlay'] = overlay
    return value


# Source-only lifecycle gate. These are compiled semantic capabilities, not a
# semver inference and not a production activation/fallback manifest. Old owner
# binaries reject these new flags before opening stores. No fallback to either
# legacy --verify-store mode is allowed, including for diagnostics.
REQUIRED_READERS = {
    'broker': {'broker.history/1', 'broker.policy-selection/1', 'broker.native-policy/1', 'broker.issued-cancel/1'},
    'supervisor': {'supervisor.physical-journal/1', 'supervisor.native-execution/2', 'supervisor.issued-cancel/1', 'supervisor.separated-workload/2', 'supervisor.material-identity/2'},
}


_INSPECTION_SCRATCH_PREFIX = '.climax-inspect-owned-'
_ACTIVATION_SCRATCH_PREFIX = '.climax-inspect-v2-'
_ONLINE_SCRATCH_PREFIX = '.climax-online-scratch-'
_INSPECTION_FILES = frozenset(
    base + suffix
    for base in ('broker.sqlite3', 'physical.sqlite3', 'coordinator.sqlite3')
    for suffix in ('', '-wal', '-shm', '-journal')
)


def _inspection_identity(st):
    return (st.st_dev, st.st_ino, st.st_uid, st.st_mode, st.st_nlink)


class _InspectionScratch:
    """One private child scratch parent; never adopt or sweep previous residue."""
    def __init__(self, root, *, requested_name=None, before_mkdir=None, online=False):
        self.parent = h._SocketParent(root/'run')
        self.fd = None
        self.children = []
        self.owner_records = {}
        self.online = online
        try:
            with self.parent.lease():
                self.parent.check()
                h.require(not any((name.startswith((_INSPECTION_SCRATCH_PREFIX,_ACTIVATION_SCRATCH_PREFIX)) or
                     ((name.startswith('.climax-inspection-reservation-') or name.startswith('.climax-inspection-intent-'))
                     and not name.startswith((_ONLINE_INTENT,_ONLINE_RESERVATION)))
                     and not name.endswith('.done'))
                    for name in os.listdir(self.parent.fd)), 'inspection_scratch_pending')
                self.name = requested_name or (_INSPECTION_SCRATCH_PREFIX + os.urandom(16).hex())
                h.require(any(re.fullmatch(re.escape(prefix)+r'[0-9a-f]{32}',self.name) is not None
                              for prefix in (_INSPECTION_SCRATCH_PREFIX,_ACTIVATION_SCRATCH_PREFIX,_ONLINE_SCRATCH_PREFIX)),
                          'inspection_scratch_custody')
                if before_mkdir is not None:before_mkdir(self.parent,self.name)
                os.mkdir(self.name, mode=0o700, dir_fd=self.parent.fd)
                os.fsync(self.parent.fd)
            self.fd = os.open(self.name, os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW|os.O_CLOEXEC,
                              dir_fd=self.parent.fd)
            st = os.fstat(self.fd)
            h.require(st.st_uid == os.geteuid() and h.stat.S_IMODE(st.st_mode) == 0o700,
                      'inspection_scratch_custody')
            self.identity = (st.st_dev, st.st_ino)
            self.path = root/'run'/self.name
            self.check()
        except BaseException:
            self.close()
            raise

    def check(self):
        self.parent.check()
        held = os.fstat(self.fd)
        named = os.stat(self.name, dir_fd=self.parent.fd, follow_symlinks=False)
        h.require(h.stat.S_ISDIR(named.st_mode) and named.st_uid == os.geteuid()
            and h.stat.S_IMODE(named.st_mode) == 0o700
            and (held.st_dev,held.st_ino) == self.identity == (named.st_dev,named.st_ino),
            'inspection_scratch_changed')

    def sync(self):
        self.check();os.fsync(self.fd)

    def track(self, child):
        h.require(type(child.pid) is int and child.pid > 0, 'inspection_scratch_child')
        self.children.append(child)
        if self.online:
            self.check();peer=h.peer(child.pid)
            h.require(child.poll() is None and peer['uid']==os.geteuid(), 'inspection_scratch_child')
            name='.owner-'+str(child.pid)
            raw=h.canonical(dict(schema='climax.online-scratch-owner/1',peer=peer,
                directory=list(self.identity),lease=list(self.lease_identity),uid=os.geteuid()))
            _publish_private_record(self,name,raw)
            self.owner_records[name]=raw

    def cleanup(self):
        self.check()
        h.require(all(child.poll() is not None for child in self.children), 'inspection_child_running')
        allowed = {child.pid for child in self.children}
        names = set(os.listdir(self.fd))
        markers={name for name in names if name.startswith('.owner-')}
        h.require(markers==set(self.owner_records) if self.online else not markers, 'inspection_scratch_unknown')
        for name in markers:
            fd=os.open(name,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK|os.O_CLOEXEC,dir_fd=self.fd)
            try:
                meta=os.fstat(fd);named=os.stat(name,dir_fd=self.fd,follow_symlinks=False);raw=self.owner_records[name]
                h.require(h.stat.S_ISREG(meta.st_mode) and meta.st_uid==os.geteuid() and meta.st_nlink==1
                    and h.stat.S_IMODE(meta.st_mode)==0o600 and (meta.st_dev,meta.st_ino)==(named.st_dev,named.st_ino)
                    and os.pread(fd,len(raw)+1,0)==raw,'inspection_scratch_custody')
            finally:os.close(fd)
        names-=markers
        def allowed_name(name):
            match=re.fullmatch(r'climax-inspect-([1-9][0-9]*)-(0|[1-9][0-9]*)',name)
            return match is not None and int(match[1]) in allowed and (self.online or match[2]=='0')
        h.require(all(allowed_name(name) for name in names), 'inspection_scratch_unknown')
        opened = []
        try:
            for name in sorted(names):
                meta = os.stat(name, dir_fd=self.fd, follow_symlinks=False)
                h.require(h.stat.S_ISDIR(meta.st_mode) and meta.st_uid == os.geteuid()
                    and h.stat.S_IMODE(meta.st_mode) == 0o700, 'inspection_scratch_custody')
                fd = os.open(name, os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW|os.O_CLOEXEC, dir_fd=self.fd)
                held = os.fstat(fd)
                files = {}
                opened.append((name,fd,(held.st_dev,held.st_ino),files))
                h.require((held.st_dev,held.st_ino)==(meta.st_dev,meta.st_ino), 'inspection_scratch_changed')
                entries = set(os.listdir(fd))
                h.require(entries <= _INSPECTION_FILES, 'inspection_scratch_unknown')
                for entry in entries:
                    f = os.stat(entry, dir_fd=fd, follow_symlinks=False)
                    h.require(h.stat.S_ISREG(f.st_mode) and f.st_uid == os.geteuid()
                        and f.st_nlink == 1 and h.stat.S_IMODE(f.st_mode)&0o077 == 0,
                        'inspection_scratch_custody')
                    files[entry] = _inspection_identity(f)
            self.check()
            for name,fd,identity,files in opened:
                for entry,expected in sorted(files.items()):
                    current=os.stat(entry,dir_fd=fd,follow_symlinks=False)
                    h.require(_inspection_identity(current)==expected,'inspection_scratch_changed')
                    os.unlink(entry,dir_fd=fd)
                os.fsync(fd)
                current=os.stat(name,dir_fd=self.fd,follow_symlinks=False)
                h.require((current.st_dev,current.st_ino)==identity,'inspection_scratch_changed')
                os.rmdir(name,dir_fd=self.fd)
            os.fsync(self.fd)
            for name in sorted(markers):
                fd=os.open(name,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK|os.O_CLOEXEC,dir_fd=self.fd)
                try:
                    meta=os.fstat(fd);named=os.stat(name,dir_fd=self.fd,follow_symlinks=False);raw=self.owner_records[name]
                    h.require((meta.st_dev,meta.st_ino)==(named.st_dev,named.st_ino) and meta.st_nlink==1
                        and os.pread(fd,len(raw)+1,0)==raw,'inspection_scratch_changed')
                    os.unlink(name,dir_fd=self.fd)
                finally:os.close(fd)
            os.fsync(self.fd)
            self.check()
            os.rmdir(self.name,dir_fd=self.parent.fd)
            os.fsync(self.parent.fd)
        finally:
            for _,fd,_,_ in opened: os.close(fd)

    def close(self):
        if self.fd is not None: os.close(self.fd); self.fd=None
        self.parent.close()


@contextmanager
def _startup_inspection_scratch(root):
    # Version /3 has a selected activation and recovery binding; older
    # installations retain their existing scratch contract.
    if h.load(root/'installation.json').get('schema')=='climax.installation/3':
        with _activation_inspection_scratch(root) as scratch:yield scratch
        return
    scratch = _InspectionScratch(root)
    try:
        yield scratch
    finally:
        failed = sys.exc_info()[0] is not None
        try:
            scratch.cleanup()
        except BaseException as error:
            if not failed: raise
            h._report_socket_cleanup(error)
        finally:
            scratch.close()



_ACTIVATION_LEASE = '.climax-inspection-lease'
_ACTIVATION_INTENT = '.climax-inspection-intent-'
_ACTIVATION_RESERVATION = '.climax-inspection-reservation-'
_ONLINE_LEASE = '.climax-online-lease'
# Older launchers recognize these prefixes and refuse unresolved owner residue.
_ONLINE_INTENT = '.climax-inspection-intent-online-'
_ONLINE_RESERVATION = '.climax-inspection-reservation-online-'
_ONLINE_RECOVERY = '.climax-online-recovery-'


@contextmanager
def startup_inspection_admission(root):
    """Fence startup from incomplete or concurrent versioned inspections.

    Keep the persistent lease until native writer admission; do not hold the
    namespace lock while the launcher creates its ordinary runtime sockets.
    """
    parent=h._SocketParent(root/'run');fd=None
    try:
        with parent.lease():
            try:fd=os.open(_ACTIVATION_LEASE,os.O_RDWR|os.O_NOFOLLOW|os.O_NONBLOCK|os.O_CLOEXEC,dir_fd=parent.fd)
            except FileNotFoundError:
                h.require(not any(name.startswith((_INSPECTION_SCRATCH_PREFIX,_ACTIVATION_SCRATCH_PREFIX,
                    _ACTIVATION_INTENT,_ACTIVATION_RESERVATION,'.climax-inspection-recovery-'))
                    and not name.startswith((_ONLINE_INTENT,_ONLINE_RESERVATION))
                    for name in os.listdir(parent.fd)),'inspection_scratch_pending')
                fd=os.open(_ACTIVATION_LEASE,os.O_RDWR|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW|os.O_CLOEXEC,0o600,dir_fd=parent.fd)
                os.fsync(fd);parent.sync()
            held=os.fstat(fd);named=os.stat(_ACTIVATION_LEASE,dir_fd=parent.fd,follow_symlinks=False)
            h.require(h.stat.S_ISREG(held.st_mode) and held.st_uid==os.geteuid() and held.st_nlink==1
                and h.stat.S_IMODE(held.st_mode)==0o600 and held.st_size==0
                and (held.st_dev,held.st_ino)==(named.st_dev,named.st_ino),'inspection_scratch_custody')
            # Legacy broker bootstrapping remaps pipes onto descriptors 3/4.
            # Keep the inherited admission fence outside that reserved range.
            high=fcntl.fcntl(fd,fcntl.F_DUPFD_CLOEXEC,64);os.close(fd);fd=high
            try:fcntl.flock(fd,fcntl.LOCK_EX|fcntl.LOCK_NB)
            except BlockingIOError:raise ValueError('inspection_lease_busy') from None
            h.require(not any((name.startswith((_INSPECTION_SCRATCH_PREFIX,_ACTIVATION_SCRATCH_PREFIX)) or
                name.startswith((_ACTIVATION_INTENT,_ACTIVATION_RESERVATION)) and not name.startswith((_ONLINE_INTENT,_ONLINE_RESERVATION))) and not name.endswith('.done')
                for name in os.listdir(parent.fd)),'inspection_scratch_pending')
            parent.check()
        yield fd
    finally:
        if fd is not None:os.close(fd)
        parent.close()


def _publish_private_record(parent,name,raw):
    """Publish a complete durable private record without replacing a name."""
    parent.check()
    fd=os.open('.',os.O_TMPFILE|os.O_RDWR|os.O_CLOEXEC,0o600,dir_fd=parent.fd)
    try:
        remaining=memoryview(raw)
        while remaining:
            count=os.write(fd,remaining);h.require(count>0,'inspection_scratch_custody');remaining=remaining[count:]
        os.fsync(fd);parent.check()
        h.require(os.pread(fd,len(raw)+1,0)==raw,'inspection_scratch_changed')
        os.link('/proc/self/fd/'+str(fd),name,dst_dir_fd=parent.fd,follow_symlinks=True)
        held=os.fstat(fd);named=os.stat(name,dir_fd=parent.fd,follow_symlinks=False)
        h.require((held.st_dev,held.st_ino)==(named.st_dev,named.st_ino),'inspection_scratch_changed')
        parent.sync()
    finally:os.close(fd)


class _ActivationInspectionScratch(_InspectionScratch):
    """One recoverably bound scratch, fenced by an inherited kernel lease.

    A prior incomplete intent is never adopted implicitly. Each inspecting
    native child inherits this same open description; recovery takes a separate
    nonblocking flock and refuses while any participating holder remains.
    """
    def __init__(self, root, *, online=False):
        self.online=online
        self.lease_name=_ONLINE_LEASE if online else _ACTIVATION_LEASE
        self.intent_prefix=_ONLINE_INTENT if online else _ACTIVATION_INTENT
        self.reservation_prefix=_ONLINE_RESERVATION if online else _ACTIVATION_RESERVATION
        self.scratch_prefix=_ONLINE_SCRATCH_PREFIX if online else _ACTIVATION_SCRATCH_PREFIX
        self.lease_parent=h._SocketParent(root/'run')
        self.lease_fd=None;self.intent_fd=None;self.reservation_fd=None;self.intent_name=None
        try:
            self.lease_parent.check()
            try:
                self.lease_fd=os.open(self.lease_name,os.O_RDWR|os.O_NOFOLLOW|os.O_NONBLOCK|os.O_CLOEXEC,dir_fd=self.lease_parent.fd)
            except FileNotFoundError:
                h.require(not any(n.startswith((_INSPECTION_SCRATCH_PREFIX,self.scratch_prefix,
                                                    self.intent_prefix,self.reservation_prefix,
                                                    (_ONLINE_RECOVERY if online else '.climax-inspection-recovery-')))
                                  and (online or not n.startswith((_ONLINE_INTENT,_ONLINE_RESERVATION)))
                                  for n in os.listdir(self.lease_parent.fd)),
                          'inspection_scratch_pending')
                self.lease_fd=os.open(self.lease_name,os.O_RDWR|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW|os.O_CLOEXEC,
                                      0o600,dir_fd=self.lease_parent.fd)
                os.fsync(self.lease_fd);self.lease_parent.sync()
            self.lease_identity=self._lease_check()
            try:fcntl.flock(self.lease_fd,fcntl.LOCK_EX|fcntl.LOCK_NB)
            except BlockingIOError:raise ValueError('inspection_lease_busy') from None
            self._lease_check()
            if online:
                h.require(not any((n.startswith(self.scratch_prefix) or n.startswith(self.intent_prefix) or n.startswith(self.reservation_prefix)) and not n.endswith('.done') for n in os.listdir(self.lease_parent.fd)), 'inspection_scratch_pending')
            # Re-establish barriers if a prior creator died after publishing
            # the lease name but before syncing its inode or directory.
            os.fsync(self.lease_fd);self.lease_parent.sync();self._lease_check()
            h.require(not any(n.startswith(self.reservation_prefix) and not n.endswith('.done')
                and (online or not n.startswith(_ONLINE_RESERVATION)) for n in os.listdir(self.lease_parent.fd)),
                      'inspection_scratch_pending')
            token=os.urandom(16).hex()
            intended=self.scratch_prefix+token
            self.reservation_name=self.reservation_prefix+token
            reservation=dict(schema='climax.inspection-scratch-reservation/1',name=intended,
                             lease=list(self.lease_identity),parent=list(self.lease_parent.identity),uid=os.geteuid())
            self.reservation_raw=h.canonical(reservation)
            def reserve(parent,name):
                h.require(name==intended,'inspection_scratch_changed')
                _publish_private_record(parent,self.reservation_name,self.reservation_raw)
                self.reservation_fd=os.open(self.reservation_name,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK|os.O_CLOEXEC,
                                            dir_fd=parent.fd)
                self._reservation_check()
            super().__init__(root,requested_name=intended,before_mkdir=reserve,online=online)
            self.intent_name=self.intent_prefix+token
            meta=dict(schema='climax.inspection-scratch-intent/1',name=self.name,
                      directory=list(self.identity),lease=list(self.lease_identity),uid=os.geteuid())
            self.intent_raw=h.canonical(meta)
            _publish_private_record(self.parent,self.intent_name,self.intent_raw)
            self.intent_fd=os.open(self.intent_name,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK|os.O_CLOEXEC,dir_fd=self.parent.fd)
            self._intent_check();self._reservation_check()
            os.unlink(self.reservation_name,dir_fd=self.lease_parent.fd);self.lease_parent.sync()
            os.close(self.reservation_fd);self.reservation_fd=None
            self._intent_check()
        except BaseException:
            self.close()
            raise

    def _lease_check(self):
        self.lease_parent.check()
        held=os.fstat(self.lease_fd)
        named=os.stat(self.lease_name,dir_fd=self.lease_parent.fd,follow_symlinks=False)
        h.require(h.stat.S_ISREG(held.st_mode) and held.st_uid==os.geteuid() and held.st_nlink==1
                  and h.stat.S_IMODE(held.st_mode)==0o600 and held.st_size==0
                  and (held.st_dev,held.st_ino)==(named.st_dev,named.st_ino),'inspection_scratch_custody')
        identity=(held.st_dev,held.st_ino)
        if hasattr(self,'lease_identity'):h.require(identity==self.lease_identity,'inspection_scratch_changed')
        return identity

    def _reservation_check(self):
        self._lease_check();self.lease_parent.check()
        held=os.fstat(self.reservation_fd)
        named=os.stat(self.reservation_name,dir_fd=self.lease_parent.fd,follow_symlinks=False)
        h.require(h.stat.S_ISREG(held.st_mode) and held.st_uid==os.geteuid() and held.st_nlink==1
                  and h.stat.S_IMODE(held.st_mode)==0o600
                  and (held.st_dev,held.st_ino)==(named.st_dev,named.st_ino)
                  and os.pread(self.reservation_fd,len(self.reservation_raw)+1,0)==self.reservation_raw,
                  'inspection_scratch_changed')

    def _intent_check(self):
        self._lease_check();self.parent.check()
        held=os.fstat(self.intent_fd)
        named=os.stat(self.intent_name,dir_fd=self.parent.fd,follow_symlinks=False)
        h.require(h.stat.S_ISREG(held.st_mode) and held.st_uid==os.geteuid() and held.st_nlink==1
                  and h.stat.S_IMODE(held.st_mode)==0o600
                  and (held.st_dev,held.st_ino)==(named.st_dev,named.st_ino)
                  and os.pread(self.intent_fd,len(self.intent_raw)+1,0)==self.intent_raw,
                  'inspection_scratch_changed')

    def cleanup(self):
        # Under the namespace lock, drop the inherited open description and
        # acquire a separate one. A spawned-but-untracked child keeps the old
        # lease busy; no scratch is removed until that holder is gone.
        with self.parent.lease():
            self._intent_check()
            original=self.lease_fd;self.lease_fd=None;os.close(original)
            self.lease_fd=os.open(self.lease_name,os.O_RDWR|os.O_NOFOLLOW|os.O_NONBLOCK|os.O_CLOEXEC,
                                  dir_fd=self.lease_parent.fd)
            self._lease_check()
            try:fcntl.flock(self.lease_fd,fcntl.LOCK_EX|fcntl.LOCK_NB)
            except BlockingIOError:raise ValueError('inspection_child_running') from None
            self._lease_check();self._intent_check()
            super().cleanup()
            self._intent_check()
            os.unlink(self.intent_name,dir_fd=self.parent.fd);self.parent.sync()

    def close(self):
        if getattr(self,'reservation_fd',None) is not None:os.close(self.reservation_fd);self.reservation_fd=None
        if getattr(self,'intent_fd',None) is not None:os.close(self.intent_fd);self.intent_fd=None
        if hasattr(self,'parent'):super().close()
        if getattr(self,'lease_fd',None) is not None:os.close(self.lease_fd);self.lease_fd=None
        if getattr(self,'lease_parent',None) is not None:self.lease_parent.close();self.lease_parent=None


@contextmanager
def _activation_inspection_scratch(root):
    scratch=_ActivationInspectionScratch(root)
    try:
        yield scratch
    finally:
        failed=sys.exc_info()[0] is not None
        try:scratch.cleanup()
        except BaseException as error:
            if not failed:raise
            h._report_socket_cleanup(error)
        finally:scratch.close()



@contextmanager
def online_owner_scratch(root):
    scratch=_ActivationInspectionScratch(root,online=True)
    try:
        yield scratch
    finally:
        failed=sys.exc_info()[0] is not None
        try:scratch.cleanup()
        except BaseException as error:
            if not failed:raise
            h._report_socket_cleanup(error)
        finally:scratch.close()


def _recovery_stamp(meta):
    return [meta.st_dev,meta.st_ino,meta.st_uid,meta.st_gid,meta.st_mode,meta.st_nlink,
            meta.st_size,meta.st_mtime_ns,meta.st_ctime_ns]


def _scratch_namespace(name):
    for prefix,lease,intent,reservation,journal in [
        (_ACTIVATION_SCRATCH_PREFIX,_ACTIVATION_LEASE,_ACTIVATION_INTENT,_ACTIVATION_RESERVATION,'.climax-inspection-recovery-'),
        (_ONLINE_SCRATCH_PREFIX,_ONLINE_LEASE,_ONLINE_INTENT,_ONLINE_RESERVATION,_ONLINE_RECOVERY)]:
        if isinstance(name,str) and re.fullmatch(re.escape(prefix)+r'[0-9a-f]{32}',name):
            return prefix,lease,intent,reservation,journal
    raise ValueError('inspection_scratch_custody')


@contextmanager
def _activation_recovery_guard(root, name, *, completed=False, stage=None):
    """Hold lease and namespace custody over one exact recovery identity."""
    prefix,lease_name,intent_prefix,reservation_prefix,_=_scratch_namespace(name)
    parent=h._SocketParent(root/'run');lease=None;primary=None;secondary=None;namespace=None
    suffix=name[len(prefix):]
    bound_name=intent_prefix+suffix;reservation_name=reservation_prefix+suffix
    def present(path):
        try:os.stat(path,dir_fd=parent.fd,follow_symlinks=False);return True
        except FileNotFoundError:return False
    def open_record(path):
        fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK|os.O_CLOEXEC,dir_fd=parent.fd)
        try:
            m=os.fstat(fd);named=os.stat(path,dir_fd=parent.fd,follow_symlinks=False)
            h.require(h.stat.S_ISREG(m.st_mode) and m.st_uid==os.geteuid() and m.st_nlink==1
                      and h.stat.S_IMODE(m.st_mode)==0o600 and 0<m.st_size<=4096
                      and (m.st_dev,m.st_ino)==(named.st_dev,named.st_ino),'inspection_scratch_custody')
            raw=os.pread(fd,m.st_size+1,0);value=json.loads(raw)
            h.require(raw==h.canonical(value),'inspection_scratch_custody')
            return fd,m,raw,value
        except BaseException:os.close(fd);raise
    def reservation_valid(value,lease_identity):
        h.require(set(value)=={'schema','name','lease','parent','uid'}
                  and value['schema']=='climax.inspection-scratch-reservation/1'
                  and value['name']==name and value['lease']==lease_identity
                  and value['parent']==list(parent.identity) and value['uid']==os.geteuid(),
                  'inspection_scratch_custody')
    try:
        lease=os.open(lease_name,os.O_RDWR|os.O_NOFOLLOW|os.O_NONBLOCK|os.O_CLOEXEC,dir_fd=parent.fd)
        a=os.fstat(lease);b=os.stat(lease_name,dir_fd=parent.fd,follow_symlinks=False)
        h.require(h.stat.S_ISREG(a.st_mode) and a.st_uid==os.geteuid() and a.st_nlink==1
                  and h.stat.S_IMODE(a.st_mode)==0o600 and a.st_size==0
                  and (a.st_dev,a.st_ino)==(b.st_dev,b.st_ino),'inspection_scratch_custody')
        try:fcntl.flock(lease,fcntl.LOCK_EX|fcntl.LOCK_NB)
        except BlockingIOError:raise ValueError('inspection_lease_busy') from None
        namespace_candidate=parent.lease();namespace_candidate.__enter__();namespace=namespace_candidate
        parent.check();a2=os.fstat(lease);b2=os.stat(lease_name,dir_fd=parent.fd,follow_symlinks=False)
        h.require((a.st_dev,a.st_ino)==(a2.st_dev,a2.st_ino)==(b2.st_dev,b2.st_ino),'inspection_scratch_changed')
        lease_identity=[a.st_dev,a.st_ino]
        if completed:
            h.require(stage in ('bound','reserved'),'inspection_recovery_plan')
        else:
            stage='bound' if present(bound_name) else 'reserved'
        marker=(bound_name if stage=='bound' else reservation_name)+('.done' if completed else '')
        primary,stamp,raw,record=open_record(marker)
        if stage=='bound':
            h.require(set(record)=={'schema','name','directory','lease','uid'}
                      and record['schema']=='climax.inspection-scratch-intent/1' and record['name']==name
                      and record['uid']==os.geteuid() and record['lease']==lease_identity
                      and isinstance(record['directory'],list) and len(record['directory'])==2
                      and all(type(x) is int and x>=0 for x in record['directory']),'inspection_scratch_custody')
            if present(reservation_name):
                secondary,secondary_stamp,secondary_raw,secondary_record=open_record(reservation_name)
                reservation_valid(secondary_record,lease_identity)
        else:
            reservation_valid(record,lease_identity)
            h.require(not present(bound_name),'inspection_scratch_changed')
            record=dict(record)
            if present(name):
                fd=os.open(name,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW|os.O_CLOEXEC,dir_fd=parent.fd)
                try:
                    d=os.fstat(fd);named=os.stat(name,dir_fd=parent.fd,follow_symlinks=False)
                    h.require(h.stat.S_ISDIR(d.st_mode) and d.st_uid==os.geteuid()
                              and h.stat.S_IMODE(d.st_mode)==0o700 and (d.st_dev,d.st_ino)==(named.st_dev,named.st_ino)
                              and not os.listdir(fd),'inspection_scratch_custody')
                    record['directory']=[d.st_dev,d.st_ino]
                finally:os.close(fd)
            else:record['directory']=None
        secondary_state={'present':secondary is not None}
        def check():
            parent.check();now=os.fstat(lease);nowname=os.stat(lease_name,dir_fd=parent.fd,follow_symlinks=False)
            held=os.fstat(primary);named=os.stat(marker,dir_fd=parent.fd,follow_symlinks=False)
            h.require((now.st_dev,now.st_ino)==(nowname.st_dev,nowname.st_ino)==(a.st_dev,a.st_ino)
                      and _recovery_stamp(held)==_recovery_stamp(named)==_recovery_stamp(stamp)
                      and os.pread(primary,len(raw)+1,0)==raw,'inspection_scratch_changed')
            if secondary_state['present']:
                held=os.fstat(secondary);named=os.stat(reservation_name,dir_fd=parent.fd,follow_symlinks=False)
                h.require(_recovery_stamp(held)==_recovery_stamp(named)==_recovery_stamp(secondary_stamp)
                          and os.pread(secondary,len(secondary_raw)+1,0)==secondary_raw,'inspection_scratch_changed')
            elif stage=='bound':
                h.require(not present(reservation_name),'inspection_scratch_changed')
            if stage=='reserved':h.require(not present(bound_name),'inspection_scratch_changed')
        def retire_reservation():
            if secondary_state['present']:
                check();os.unlink(reservation_name,dir_fd=parent.fd);parent.sync()
                secondary_state['present']=False;check()
        check();yield parent,marker,record,raw,check,stage,(digest(secondary_raw) if secondary is not None else None),retire_reservation
    finally:
        if secondary is not None:os.close(secondary)
        if primary is not None:os.close(primary)
        if namespace is not None:namespace.__exit__(*sys.exc_info())
        if lease is not None:os.close(lease)
        parent.close()


def _recovery_inventory(parent,name,record):
    """Read-only, descriptor-relative allowlist; unknown entries fail closed."""
    directory=os.open(name,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW|os.O_CLOEXEC,dir_fd=parent.fd)
    try:
        meta=os.fstat(directory);named=os.stat(name,dir_fd=parent.fd,follow_symlinks=False)
        h.require(h.stat.S_ISDIR(meta.st_mode) and meta.st_uid==os.geteuid()
                  and h.stat.S_IMODE(meta.st_mode)==0o700
                  and [meta.st_dev,meta.st_ino]==record['directory']==[named.st_dev,named.st_ino],
                  'inspection_scratch_changed')
        result=[];entries=sorted(os.listdir(directory));owners=set()
        if name.startswith(_ONLINE_SCRATCH_PREFIX):
            for marker in [x for x in entries if x.startswith('.owner-')]:
                match=re.fullmatch(r'\.owner-([1-9][0-9]*)',marker);h.require(match is not None,'inspection_scratch_unknown')
                fd=os.open(marker,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK|os.O_CLOEXEC,dir_fd=directory)
                try:
                    meta=os.fstat(fd);named=os.stat(marker,dir_fd=directory,follow_symlinks=False)
                    h.require(h.stat.S_ISREG(meta.st_mode) and meta.st_uid==os.geteuid() and meta.st_nlink==1
                        and h.stat.S_IMODE(meta.st_mode)==0o600 and 0<meta.st_size<=4096
                        and (meta.st_dev,meta.st_ino)==(named.st_dev,named.st_ino),'inspection_scratch_custody')
                    raw=os.pread(fd,meta.st_size+1,0);value=json.loads(raw);peer=value.get('peer')
                    h.require(raw==h.canonical(value) and set(value)=={'schema','peer','directory','lease','uid'}
                        and value['schema']=='climax.online-scratch-owner/1' and value['directory']==record['directory']
                        and value['lease']==record['lease'] and value['uid']==os.geteuid()
                        and isinstance(peer,dict) and set(peer)=={'pid','uid','gid','start_ticks'}
                        and peer['pid']==int(match[1]) and peer['uid']==os.geteuid()
                        and all(type(peer[k]) is int and peer[k]>=0 for k in peer),'inspection_scratch_custody')
                    # A released lease is not alone proof that the original
                    # owner stopped: reject a matching live process and treat
                    # inaccessible or unclassifiable process evidence as unknown.
                    try:current=h.peer(peer['pid'])
                    except (FileNotFoundError,ProcessLookupError):current=None
                    except (OSError,ValueError):raise ValueError('inspection_child_running') from None
                    h.require(current is None or current.get('pid')!=peer['pid'] or current.get('start_ticks')!=peer['start_ticks'],'inspection_child_running')
                    owners.add(peer['pid']);result.append(dict(name=marker,stamp=_recovery_stamp(meta),files=None,sha256=digest(raw)))
                finally:os.close(fd)
        for child_name in entries:
            if child_name.startswith('.owner-') and name.startswith(_ONLINE_SCRATCH_PREFIX):continue
            suffix=r'(0|[1-9][0-9]*)' if name.startswith(_ONLINE_SCRATCH_PREFIX) else r'0'
            match=re.fullmatch(r'climax-inspect-([1-9][0-9]*)-'+suffix,child_name)
            h.require(match is not None and (not name.startswith(_ONLINE_SCRATCH_PREFIX) or int(match[1]) in owners),'inspection_scratch_unknown')
            child=os.open(child_name,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW|os.O_CLOEXEC,dir_fd=directory)
            try:
                c=os.fstat(child);cn=os.stat(child_name,dir_fd=directory,follow_symlinks=False)
                h.require(h.stat.S_ISDIR(c.st_mode) and c.st_uid==os.geteuid() and h.stat.S_IMODE(c.st_mode)==0o700
                          and (c.st_dev,c.st_ino)==(cn.st_dev,cn.st_ino),'inspection_scratch_custody')
                files=[]
                for filename in sorted(os.listdir(child)):
                    h.require(filename in _INSPECTION_FILES,'inspection_scratch_unknown')
                    f=os.stat(filename,dir_fd=child,follow_symlinks=False)
                    h.require(h.stat.S_ISREG(f.st_mode) and f.st_uid==os.geteuid() and f.st_nlink==1
                              and h.stat.S_IMODE(f.st_mode)&0o077==0,'inspection_scratch_custody')
                    files.append(dict(name=filename,stamp=_recovery_stamp(f)))
                result.append(dict(name=child_name,stamp=_recovery_stamp(c),files=files))
            finally:os.close(child)
        return result
    finally:os.close(directory)


def inspection_recovery_plan(root,name,binding):
    """Describe the one retained owned scratch without deleting anything."""
    with _activation_recovery_guard(root,name) as (parent,intent,record,raw,check,stage,reservation,retire_reservation):
        try:os.stat(name,dir_fd=parent.fd,follow_symlinks=False)
        except FileNotFoundError:entries=None
        else:entries=_recovery_inventory(parent,name,record)
        check()
        return dict(schema='climax.inspection-recovery-plan/1',name=name,root=str(root),binding=binding,
                    stage=stage,reservation_sha256=reservation,intent_sha256=digest(raw),
                    directory=record['directory'],lease=record['lease'],entries=entries)


def inspection_recovery_apply(root,plan,approval,binding):
    """Resume only a durably recorded, explicitly approved cleanup plan."""
    h.require(isinstance(plan,dict) and set(plan)=={'schema','name','root','binding','stage','reservation_sha256','intent_sha256','directory','lease','entries'}
              and plan['schema']=='climax.inspection-recovery-plan/1' and plan['root']==str(root)
              and plan['binding']==binding and approval==digest(h.canonical(plan)),'inspection_recovery_plan')
    name=plan['name']
    prefix,lease_name,intent_prefix,reservation_prefix,journal_prefix=_scratch_namespace(name)
    suffix=name[len(prefix):]
    journal_name=journal_prefix+suffix
    journal_raw=h.canonical(dict(schema='climax.inspection-recovery-intent/1',plan=plan,approval=approval))
    h.require(plan['stage'] in ('bound','reserved'),'inspection_recovery_plan')
    done_name=(intent_prefix if plan['stage']=='bound' else reservation_prefix)+suffix+'.done'
    parent=h._SocketParent(root/'run')
    try:
        try:os.stat(done_name,dir_fd=parent.fd,follow_symlinks=False);done=True
        except FileNotFoundError:done=False
    finally:parent.close()
    with _activation_recovery_guard(root,name,completed=done,stage=plan['stage']) as (parent,intent,record,raw,check,stage,reservation,retire_reservation):
        h.require(stage==plan['stage'] and digest(raw)==plan['intent_sha256'] and record['lease']==plan['lease']
                  and (record['directory']==plan['directory'] or stage=='reserved' and record['directory'] is None)
                  and (reservation==plan['reservation_sha256'] or reservation is None and plan['reservation_sha256'] is not None),
                  'inspection_scratch_changed')
        try:
            journal=os.open(journal_name,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK|os.O_CLOEXEC,dir_fd=parent.fd)
        except FileNotFoundError:
            h.require(not done and record['directory']==plan['directory']
                      and reservation==plan['reservation_sha256'],'inspection_recovery_plan')
            try:os.stat(name,dir_fd=parent.fd,follow_symlinks=False)
            except FileNotFoundError:current=None
            else:current=_recovery_inventory(parent,name,record)
            h.require(current==plan['entries'],'inspection_scratch_changed')
            # The unnamed inode is inaccessible to other callers until its
            # complete bytes have been fsynced and linked without replacement.
            fd=os.open('.',os.O_TMPFILE|os.O_RDWR|os.O_CLOEXEC,0o600,dir_fd=parent.fd)
            try:
                remaining=memoryview(journal_raw)
                while remaining:
                    count=os.write(fd,remaining);h.require(count>0,'inspection_recovery_plan');remaining=remaining[count:]
                os.fsync(fd);parent.check()
                h.require(os.pread(fd,len(journal_raw)+1,0)==journal_raw,'inspection_recovery_plan')
                os.link('/proc/self/fd/'+str(fd),journal_name,dst_dir_fd=parent.fd,follow_symlinks=True)
                named=os.stat(journal_name,dir_fd=parent.fd,follow_symlinks=False);held=os.fstat(fd)
                h.require((named.st_dev,named.st_ino)==(held.st_dev,held.st_ino),'inspection_recovery_plan')
                parent.sync()
            finally:os.close(fd)
            journal=os.open(journal_name,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK|os.O_CLOEXEC,dir_fd=parent.fd)
        try:
            j=os.fstat(journal);jn=os.stat(journal_name,dir_fd=parent.fd,follow_symlinks=False)
            h.require(h.stat.S_ISREG(j.st_mode) and j.st_uid==os.geteuid() and j.st_nlink==1
                      and h.stat.S_IMODE(j.st_mode)==0o600 and (j.st_dev,j.st_ino)==(jn.st_dev,jn.st_ino)
                      and os.pread(journal,len(journal_raw)+1,0)==journal_raw,'inspection_recovery_plan')
            def journal_check():
                parent.check()
                held=os.fstat(journal);named=os.stat(journal_name,dir_fd=parent.fd,follow_symlinks=False)
                h.require(_recovery_stamp(held)==_recovery_stamp(named)==_recovery_stamp(j)
                          and os.pread(journal,len(journal_raw)+1,0)==journal_raw,'inspection_recovery_plan')
            # A prior crash may have left fully written but unbarriered bytes.
            journal_check();os.fsync(journal);parent.sync()
            if done:
                try:os.stat(name,dir_fd=parent.fd,follow_symlinks=False)
                except FileNotFoundError:pass
                else:raise ValueError('inspection_scratch_changed')
                check();journal_check();parent.sync()
                return dict(schema='climax.inspection-recovery-result/1',plan_sha256=approval,completed=True)
            try:os.stat(name,dir_fd=parent.fd,follow_symlinks=False)
            except FileNotFoundError:current=None
            else:current=_recovery_inventory(parent,name,record)
            original={x['name']:x for x in (plan['entries'] or [])}
            h.require(len(original)==len(plan['entries'] or []),'inspection_recovery_plan')
            if current is not None:
                for row in current:
                    before=original.get(row['name'])
                    h.require(before is not None and row['stamp'][:6]==before['stamp'][:6],'inspection_scratch_changed')
                    if row['files'] is None:
                        h.require(before['files'] is None and row['stamp']==before['stamp'] and row['sha256']==before['sha256'], 'inspection_scratch_changed')
                    else:
                        h.require(before['files'] is not None,'inspection_scratch_changed')
                        files={f['name']:f['stamp'] for f in before['files']}
                        h.require(len(files)==len(before['files']) and all(f['name'] in files and f['stamp']==files[f['name']]
                                  for f in row['files']),'inspection_scratch_changed')
                check()
                directory=os.open(name,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW|os.O_CLOEXEC,dir_fd=parent.fd)
                try:
                    opened=os.fstat(directory);named=os.stat(name,dir_fd=parent.fd,follow_symlinks=False)
                    h.require([opened.st_dev,opened.st_ino]==record['directory']==[named.st_dev,named.st_ino],
                              'inspection_scratch_changed')
                    for row in [r for r in current if r['files'] is not None]:
                        child=os.open(row['name'],os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW|os.O_CLOEXEC,dir_fd=directory)
                        try:
                            h.require(_recovery_stamp(os.fstat(child))[:6]==row['stamp'][:6],'inspection_scratch_changed')
                            for item in row['files']:
                                now=os.stat(item['name'],dir_fd=child,follow_symlinks=False)
                                h.require(_recovery_stamp(now)==item['stamp'],'inspection_scratch_changed')
                                check();journal_check()
                                os.unlink(item['name'],dir_fd=child)
                            os.fsync(child)
                        finally:os.close(child)
                        named=os.stat(row['name'],dir_fd=directory,follow_symlinks=False)
                        h.require(_recovery_stamp(named)[:6]==row['stamp'][:6],'inspection_scratch_changed')
                        check();journal_check();os.rmdir(row['name'],dir_fd=directory)
                    os.fsync(directory);check()
                    for row in [r for r in current if r['files'] is None]:
                        fd=os.open(row['name'],os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK|os.O_CLOEXEC,dir_fd=directory)
                        try:
                            meta=os.fstat(fd);named=os.stat(row['name'],dir_fd=directory,follow_symlinks=False)
                            h.require(_recovery_stamp(meta)==_recovery_stamp(named)==row['stamp']
                                and digest(os.pread(fd,meta.st_size+1,0))==row['sha256'],'inspection_scratch_changed')
                            check();journal_check();os.unlink(row['name'],dir_fd=directory)
                        finally:os.close(fd)
                    os.fsync(directory);check()
                    named=os.stat(name,dir_fd=parent.fd,follow_symlinks=False)
                    h.require([named.st_dev,named.st_ino]==record['directory'],'inspection_scratch_changed')
                    journal_check();os.rmdir(name,dir_fd=parent.fd);parent.sync()
                finally:os.close(directory)
            check();journal_check();retire_reservation();journal_check();parent.publish(intent,intent+'.done');parent.sync()
            return dict(schema='climax.inspection-recovery-result/1',plan_sha256=approval,completed=True)
        finally:os.close(journal)


def retire_stopped_online_inspection(root, binding, stopped):
    """Retire only the interrupted online inspector owned by this stopped cohort."""
    stopped()
    parent=h._SocketParent(root/'run')
    try:
        prefixes=(_ONLINE_SCRATCH_PREFIX,_ONLINE_INTENT,_ONLINE_RESERVATION)
        names=set()
        for name in os.listdir(parent.fd):
            for prefix in prefixes:
                if name.startswith(prefix) and not name.endswith('.done'):
                    token=name[len(prefix):]
                    h.require(re.fullmatch('[0-9a-f]{32}',token),'inspection_scratch_unknown')
                    names.add(token)
        parent.check()
    finally:parent.close()
    # An online owner holds the single lease and can leave only one pending
    # scratch. Never authorize sweeping arbitrary directories in the run tree.
    h.require(len(names)<=1,'inspection_scratch_unknown')
    for token in names:
        stopped()
        name=_ONLINE_SCRATCH_PREFIX+token
        journal=root/'run'/(_ONLINE_RECOVERY+token)
        try:saved=h.load(journal)
        except FileNotFoundError:
            plan=inspection_recovery_plan(root,name,binding)
            approval=digest(h.canonical(plan))
        else:
            h.require(set(saved)=={'schema','plan','approval'}
                and saved['schema']=='climax.inspection-recovery-intent/1'
                and saved['plan'].get('name')==name,'inspection_recovery_plan')
            plan=saved['plan'];approval=saved['approval']
        stopped()
        inspection_recovery_apply(root,plan,approval,binding)
    stopped()


def _inspection_checkpoint(cancelled, deadline):
    h.require(cancelled is None or not cancelled(), 'startup_cancelled')
    h.require(deadline is None or h.time.monotonic()<deadline, 'startup_timeout')


def _finish_inspection_child(child, cancelled, *, abort_on_failure=False):
    # Scoped cleanup polls the flag even during an orderly exit wait; repeated
    # signals never asynchronously interrupt registration or reaping.
    if not abort_on_failure and cancelled is None:
        return h.finish_child(child)
    failed=sys.exc_info()[0] is not None;errors=[]
    try:
        if child.stdin and not child.stdin.closed:child.stdin.close()
    except Exception as error:errors.append(error)
    end=h.time.monotonic()+10
    try:
        while child.poll() is None:
            if (abort_on_failure and failed) or (cancelled is not None and cancelled()):
                child.kill();break
            remaining=end-h.time.monotonic()
            if remaining<=0:
                errors.append(subprocess.TimeoutExpired(child.args,10));child.kill();break
            try:child.wait(timeout=min(.2,remaining))
            except subprocess.TimeoutExpired:pass
        code=child.wait(timeout=5)
        stopped=cancelled is not None and cancelled()
        if not failed and stopped:errors.append(ValueError('startup_cancelled'))
        elif code!=0 and not failed:errors.append(ValueError('child_failed'))
    except Exception as error:errors.append(error)
    try:
        if child.stdout and not child.stdout.closed:child.stdout.close()
    except Exception as error:errors.append(error)
    if not failed and cancelled is not None and cancelled():errors.append(ValueError('startup_cancelled'))
    if not failed and errors:raise errors[0]


def _capability_exit(child, cancelled, deadline=None):
    if cancelled is None and deadline is None:
        return child.wait(timeout=10)
    end = h.time.monotonic()+10
    if deadline is not None: end = min(end, deadline)
    while True:
        h.require(cancelled is None or not cancelled(), 'startup_cancelled')
        remaining = end-h.time.monotonic()
        if remaining <= 0:
            if deadline is not None and h.time.monotonic()>=deadline:raise ValueError('startup_timeout')
            raise subprocess.TimeoutExpired(child.args,10)
        try:
            result=child.wait(timeout=min(0.2,remaining))
            h.require(cancelled is None or not cancelled(), 'startup_cancelled')
            return result
        except subprocess.TimeoutExpired:
            continue


def reader_capabilities(target, *, initial_ready_observation=None, cancelled=None, deadline=None, inspection_scratch=None):
    if initial_ready_observation is not None:
        h.validate_initial_ready_observation(initial_ready_observation)
        h.require(cancelled is None or not cancelled(), 'startup_cancelled')
    else:
        h.require(cancelled is None, 'startup_observation_policy')
    reports = {}
    rules = policy(target)
    formats = {'broker':'climax.broker-store/1','supervisor':'climax.production-physical-receipts/1'}
    if rules['schema'] in ['climax.runtime-compatibility/2','climax.runtime-compatibility/3']:
        formats = {role:rules['domains'][role]['store_format'] for role in formats}
    # Validate every query before starting any child.
    arguments = {role:semantic_api().capability_arguments(role, formats[role]) for role in formats}
    h.require(formats['supervisor']=='climax.production-physical-receipts/1','reader_capabilities')
    for role in ['broker', 'supervisor']:
        _inspection_checkpoint(cancelled,deadline)
        try:
            child = subprocess.Popen([str(target/ROLES[role]), *arguments[role]],
                stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                env={'PATH':'/usr/bin:/bin','LANG':'C.UTF-8'},
                **({'pass_fds':(inspection_scratch.lease_fd,)} if inspection_scratch is not None else {}))
        except OSError as error:
            raise h.startup_failure(error,role,'reader-capabilities','spawn') from error
        try:
            if inspection_scratch is not None:inspection_scratch.track(child)
            _inspection_checkpoint(cancelled,deadline)
            with h.child_diagnostics(child,role,'reader-capabilities',cleanup_owner=True) as phase:
                phase.value='read'
                report = _inspection_frame_read(child.stdout, initial_ready_observation, cancelled, deadline)
                h.require(set(report) == {'schema','domain','store_format','reads','writes','recovery'}
                    and report['schema'] == 'climax.reader-capabilities/1' and report['domain'] == role,
                    'reader_capabilities')
                h.require(isinstance(report['reads'], list) and isinstance(report['writes'], list)
                    and all(isinstance(c, str) for c in report['reads']+report['writes']), 'reader_capabilities')
                h.require(report['store_format'] == formats[role] and isinstance(report['recovery'], list)
                    and all(isinstance(c,str) for c in report['recovery']), 'reader_capabilities')
                reads, writes = set(report['reads']), set(report['writes'])
                expected = (set(rules['domains'][role]['writes'])
                    if rules['schema'] in ['climax.runtime-compatibility/2','climax.runtime-compatibility/3']
                    else REQUIRED_READERS[role])
                h.require(REQUIRED_READERS[role] <= reads and writes <= reads
                    and writes == expected, 'incompatible_reader')
                phase.value='exit'
                h.require((_capability_exit(child, cancelled) if deadline is None else _capability_exit(child, cancelled, deadline)) == 0, 'reader_capabilities')
                if rules['schema'] in ['climax.runtime-compatibility/2','climax.runtime-compatibility/3']:
                    semantic_api().require_native_capabilities(rules, role, report)
                reports[role] = report
        finally:
            _finish_inspection_child(child, cancelled, **({'abort_on_failure':True} if deadline is not None else {}))
    return reports

def _inspection_frame_write(pipe,value,deadline=None,cancelled=None):
    if deadline is None and cancelled is None:return h.frame_write(pipe,value)
    if deadline is None:deadline=h.time.monotonic()+60
    return h.inspection_frame_write(pipe,value,deadline=deadline,cancelled=cancelled)


def _inspection_frame_read(pipe, observation, cancelled, deadline=None):
    if observation is None:
        h.require(deadline is None, 'startup_observation_policy')
        return h.frame_read(pipe)
    return (h.initial_ready_frame_read(pipe, observation, cancelled=cancelled) if deadline is None else
            h.initial_ready_frame_read(pipe, observation, cancelled=cancelled, deadline=deadline))


@contextmanager
def inspect_owners(root, target, e, *, initial_ready_observation=None, cancelled=None, deadline=None, inspection_scratch=None, migration=None):
    if initial_ready_observation is not None:
        h.validate_initial_ready_observation(initial_ready_observation)
    else:
        h.require(cancelled is None and deadline is None and inspection_scratch is None, 'startup_observation_policy')
    # The caller verifies the full immutable release inventory before reaching
    # this point. Capability discovery itself never accepts config/store paths.
    capabilities = (reader_capabilities(target, initial_ready_observation=initial_ready_observation,
                                        cancelled=cancelled, **({'deadline':deadline} if deadline is not None else {}),
                                        **({'inspection_scratch':inspection_scratch} if inspection_scratch is not None else {}))
        if initial_ready_observation is not None else reader_capabilities(target))
    children = []; phases=[]
    with ExitStack() as diagnostics:
        h.require(cancelled is None or not cancelled(), 'startup_cancelled')
        scratch = (inspection_scratch if inspection_scratch is not None else
                   diagnostics.enter_context(_startup_inspection_scratch(root))
                   if initial_ready_observation is not None else None)
        try:
            reports = {}
            for role in ['broker','supervisor']:
                _inspection_checkpoint(cancelled,deadline)
                binary = target/ROLES[role]
                config = dict(state=str(root/'state'), image=h.sha(binary), compatibility=policy(target))
                if role == 'broker': config['enrollment'] = str(root/'config/enrollment.json')
                else: config['context'] = context(e, root/'config/enrollment.json')
                online = role == 'supervisor' and h.load(root/'config/enrollment.json').get('schema') in NATIVE
                try:
                    env = {'PATH':'/usr/bin:/bin','LANG':'C.UTF-8'}
                    if scratch is not None: env['TMPDIR'] = str(scratch.path)
                    _inspection_checkpoint(cancelled,deadline)
                    action='--inspect-store-online' if online else '--inspect-store'
                    fds=(scratch.lease_fd,) if inspection_scratch is not None or isinstance(scratch,_ActivationInspectionScratch) else ()
                    if role=='broker' and migration is not None:
                        config=migration.inspection(root,root/'config/enrollment.json',policy(target))
                        handoff=migration.handoff();env.update(handoff['env']);fds+=handoff['fds']
                        action='--inspect-migration-selected'
                    child = subprocess.Popen([str(binary),action],
                        stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=env,
                        **({'pass_fds':fds} if fds else {}))
                except OSError as error:
                    raise h.startup_failure(error,role,'inspect-store-online' if online else 'inspect-store','spawn') from error
                children.append(child)
                _inspection_checkpoint(cancelled,deadline)
                if scratch is not None: scratch.track(child)
                phase=diagnostics.enter_context(h.child_diagnostics(child,role,'inspect-store-online' if online else 'inspect-store',attribute=False,cleanup_owner=True));phases.append(phase)
                try:
                    _inspection_frame_write(child.stdin, config, deadline, cancelled)
                    phase.value='read'
                    report = _inspection_frame_read(child.stdout, initial_ready_observation, cancelled, deadline)
                    h.require(isinstance(report, dict) and report.get('schema') == 'climax.store-inspection/1'
                        and report.get('outcome') in ['compatible','incompatible_reader','inconclusive','corrupt'], 'owner_inspection')
                    if report['outcome'] == 'compatible':
                        h.require(report.get('domain') == role and report.get('owner') == e['components'][role], 'owner_inspection')
                        if role == 'broker':
                            actual_format = report.get('floor',{}).get('format','climax.broker-store/1')
                            h.require(actual_format == capabilities[role]['store_format'], 'incompatible_reader')
                        h.require(isinstance(report.get('required_capabilities'), list)
                            and set(report['required_capabilities']) <= set(capabilities[role]['reads']), 'incompatible_reader')
                    reports[role] = report
                except Exception as error:raise phase.diagnose(error) from error
            def unchanged():
                if migration is not None:migration.check()
                for role, child, phase in zip(['broker','supervisor'], children, phases):
                    try:
                        phase.value='check'
                        h.require(reports[role]['outcome'] == 'compatible' and child.poll() is None, 'owner_inspection_unavailable')
                        _inspection_frame_write(child.stdin, {'action':'check'}, deadline, cancelled)
                        h.require(_inspection_frame_read(child.stdout, initial_ready_observation, cancelled, deadline) == {'unchanged':True}, 'inspection_snapshot_changed')
                    except Exception as error:raise phase.diagnose(error) from error
            yield reports, unchanged
        finally:
            cleanup=None
            for index in reversed(range(len(children))):
                child=children[index];phase=phases[index] if index<len(phases) else None
                if phase is not None and not __import__('sys').exc_info()[0]:phase.value='exit'
                try:_finish_inspection_child(child, cancelled, **({'abort_on_failure':True} if deadline is not None else {}))
                except Exception as error:cleanup=cleanup or (phase.diagnose(error) if phase is not None else error)
            if cleanup is not None:raise cleanup

@contextmanager
def owners(root, target, e):
    # Existing terminal-only upgrade remains terminal-only. Read-only inspection
    # does not authorize recovery-only handoff, activation or new effect dispatch.
    with inspect_owners(root, target, e) as (reports, unchanged):
        proofs = {}
        for role, report in reports.items():
            h.require(report['outcome'] == 'compatible', 'owner_' + report['outcome'])
            proof = report['proof']
            h.require(set(proof) == ({'floor','quiescent','operations','claims','pi_floor'} if role == 'broker' else {'floor','quiescent','attempts'}), 'owner_proof')
            h.require(proof['quiescent'] is True and proof['floor'] == h.load(root/f'state/{role}-floor.json'), 'store_not_quiescent_or_floor_behind')
            if role == 'broker':
                if e.get('schema') in FRESH_NATIVE:
                    h.require(proof['pi_floor'] is None and not (root/'state/pi-floor.json').exists()
                        and not (root/'state/pi-projection.jsonl').exists(),'unexpected_pi_owner')
                else: h.require(proof['pi_floor'] == h.load(root/'state/pi-floor.json'), 'pi_floor_behind')
            proofs[role] = proof
        unchanged()
        yield proofs, unchanged


def inspect(args):
    # No launcher writer lease, reconcile, staging, checkpoint or floor save.
    root = args.root; h.path_check(root, True)
    record = h.load(root/'installation.json')
    h.require(record['hostname'] == args.hostname and record['release'] == args.manifest_sha, 'installation_binding')
    target = h.release_path(root,args.manifest_sha)
    h.verified(target, args.manifest_sha)
    e = effective_enrollment(h.load(root/'config/enrollment.json'))
    with inspect_owners(root, target, e) as (reports, unchanged):
        if all(r['outcome'] == 'compatible' for r in reports.values()): unchanged()
        return dict(inspected=True, mutated=False, domains=reports)


SNAPSHOT_PATHS=('config/enrollment.json','state/broker-floor.json','state/supervisor-floor.json',
                'state/pi-floor.json','state/pi-projection.jsonl')


def snapshots(root):
    return {name:h.sha(root/name) if (root/name).exists() else None for name in SNAPSHOT_PATHS}


def stage(root, package, target_sha):
    h.verified_release_files(package, target_sha)
    dest = root/'releases'/target_sha
    if dest.exists(): h.verified_release_files(dest, target_sha); return dest
    temp = root/'releases'/('.stage-'+target_sha)
    if temp.exists():
        # Never referenced by a binding: disposable copies only, no user state.
        h.path_check(temp, True)
        shutil.rmtree(temp)
    shutil.copytree(package, temp)
    h.verified_release_files(temp, target_sha)
    # Flush every copied asset before publishing the retained recovery package.
    for path in temp.rglob('*'):
        if path.is_file():
            with path.open('rb') as f: os.fsync(f.fileno())
    for directory in sorted([temp, *[x for x in temp.rglob('*') if x.is_dir()]], key=lambda x:len(x.parts), reverse=True): sync(directory)
    os.rename(temp, dest); sync(dest.parent)
    return dest


def proposed(root, old, wrapped, target_sha, durable):
    h.require(old['schema']!='climax.installation/3','use_activation_transition')
    revision = 1 if old['schema'] == 'climax.installation/1' else old['revision'] + 1
    value = dict(schema='climax.installation/2', hostname=old['hostname'], release=target_sha, revision=revision,
                 durable_release=durable, durable_contract=CONTRACT, bootstrap_sha256=digest(h.canonical(wrapped)), previous=digest(h.canonical(old)))
    binding(value)
    return value


def archive(root, intent):
    folder = root/'state/runtime-history'
    if not folder.exists(): folder.mkdir(mode=0o700); sync(folder.parent)
    h.path_check(folder, True)
    path = folder/(digest(h.canonical(intent['new']))+'.json')
    if path.exists(): h.require(h.load(path) == intent, 'history_conflict')
    else: replace(path, intent)


def transition(args, checkpoint=lambda _: None):
    root = args.root; h.path_check(root, True)
    # Validate existing artifact parents before staging or exporting through them.
    for name in ['releases','systemd']: h.path_check(root/name, True)
    with h.launcher_lease(root):
        h.reconcile(root)
        path = root/'state/upgrade.json'
        active = h.load(root/'installation.json')
        h.require(active['hostname'] == args.hostname, 'wrong_host')
        e = effective_enrollment(h.load(root/'config/enrollment.json'))
        recovering = args.action == 'recover-upgrade'
        if recovering:
            intent = h.load(path)
            h.require(set(intent) == {'schema','old','new','bootstrap','snapshot','proofs'} and intent['schema'] == 'climax.runtime-transition/1', 'transition_record')
            old = intent['old']
            h.require(active in [old, intent['new']], 'transition_binding_conflict')
            h.require(args.manifest_sha == intent['new']['release'], 'transition_target')
            target = h.release_path(root,args.manifest_sha)
        else:
            h.require(not path.exists(), 'upgrade_recovery_required')
            old = active
            h.require(old['release'] != args.manifest_sha, 'already_selected')
            h.require(digest(h.canonical(old)) == args.expected_binding, 'stale_binding')
            target = stage(root, args.package, args.manifest_sha)
        h.require(digest(h.canonical(old)) == args.expected_binding, 'stale_binding')
        durable = compatible(root, old, e, target, args.manifest_sha)
        bp = root/'state/bootstrap.json'; raw = bp.read_bytes(); current_bootstrap = h.load(bp)
        if recovering:
            wrapped = intent['bootstrap']
            h.require(genesis(wrapped) == enrollment_binding(e), 'enrollment_changed')
            h.require(current_bootstrap in [genesis(wrapped), wrapped], 'bootstrap_conflict')
            if old['schema'] == 'climax.installation/2':
                h.require(digest(h.canonical(wrapped)) == old['bootstrap_sha256'], 'bootstrap_conflict')
        elif old['schema'] == 'climax.installation/1':
            h.require(current_bootstrap == enrollment_binding(e), 'enrollment_changed')
            wrapped = envelope(raw)
        else:
            h.require(h.sha(bp) == old['bootstrap_sha256'] and genesis(current_bootstrap) == enrollment_binding(e), 'enrollment_changed')
            wrapped = current_bootstrap
        new = proposed(root, old, wrapped, args.manifest_sha, durable)
        if recovering:
            h.require(new == intent['new'] and snapshots(root) == intent['snapshot'], 'transition_input_changed')
        with owners(root, target, e) as (proofs, live):
            if recovering:
                h.require(proofs == intent['proofs'], 'transition_owner_changed')
            else:
                intent = dict(schema='climax.runtime-transition/1',old=old,new=new,bootstrap=wrapped,snapshot=snapshots(root),proofs=proofs)
                replace(path, intent)
            checkpoint('intent')
            live(); h.require(snapshots(root) == intent['snapshot'], 'transition_input_changed')
            # Legacy v1 bootstrap fence only; it does not fence direct trusted-owner
            # execution of archived verifier binaries. Historical bytes survive
            # exactly inside the envelope; native history/floors are untouched.
            if current_bootstrap != wrapped: replace(bp, wrapped)
            checkpoint('fenced')
            archive(root, intent)
            h.require(compatible(root,old,e,target,args.manifest_sha) == durable, 'release_changed')
            live(); h.require(snapshots(root) == intent['snapshot'], 'transition_input_changed')
            replace(root/'installation.json', new)
            checkpoint('committed')
            h.export_unit(root, args.hostname, args.manifest_sha)
            live(); h.require(snapshots(root) == intent['snapshot'], 'transition_input_changed')
            path.unlink(); sync(path.parent)
        return dict(upgraded=True, activated=False, release=args.manifest_sha, binding_sha256=digest(h.canonical(new)), revision=new['revision'], durable_release=durable, floors_preserved=True)

# Versioned admission fence only. Original enrollment/policy bytes and physical
# dimensions survive exactly; this wrapper is never a grant or a store identity.
def native_envelope(raw):
    old = json.loads(raw)
    h.require(h.canonical(old) == raw, 'historical_enrollment_bytes')
    if old.get('schema') in FRESH_NATIVE: return old
    h.require(old.get('schema') in ['climax.host-enrollment/1','climax.host-enrollment/2'], 'historical_enrollment_bytes')
    return dict(schema='climax.packaged-host-config/1', historical_enrollment_hex=raw.hex(),
                **{k:old[k] for k in ['hostname','identity','components','workspace']})


def historical_enrollment(value):
    if value.get('schema') != 'climax.packaged-host-config/1': return value
    fields = {'schema','historical_enrollment_hex','hostname','identity','components','workspace'}
    h.require(set(value) in [fields, fields | {'execution'}], 'native_envelope')
    if 'execution' in value:
        execution = value['execution']
        h.require(isinstance(execution, dict) and set(execution) == {'executables','execution_store'}, 'native_execution')
        h.require(isinstance(execution['executables'], list) and len(execution['executables']) <= 32
                  and (execution['execution_store'] is None or isinstance(execution['execution_store'], dict)), 'native_execution')
    raw = bytes.fromhex(value['historical_enrollment_hex'])
    h.require(native_envelope(raw) == {k:value[k] for k in fields}, 'native_envelope_binding')
    return json.loads(raw)


def effective_enrollment(value):
    original = historical_enrollment(value)
    if value.get('schema') == 'climax.packaged-host-config/1' and 'execution' in value:
        return {**original, **value['execution']}
    return original


def writer_fields(root,record):
    return {'activation':str(root/'lifecycle/activation.json')} if record['schema']=='climax.installation/3' else {}


@contextmanager
def native_admin(root, release, first=False):
    with h.writer_lease(root):
        with _native_admin(root,release,first) as result:yield result


def administrative_admin_config(root, first):
    """Explicit selected adjunct for maximum changes, never initial bootstrap."""
    if first:
        return {}
    selection = h.administrative_configuration(root)
    return {} if selection is None else {'administrative': selection}


@contextmanager
def _native_admin(root, release, first=False):
    binary=release/ROLES['broker'];action='initialize-native' if first else 'native-admin'
    try:
        child=h.writer_process(root,[str(binary),'--'+action],stdin=subprocess.PIPE,stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,env={'PATH':'/usr/bin:/bin','LANG':'C.UTF-8'})
    except OSError as error:
        raise h.startup_failure(error,'broker',action,'spawn') from error
    with h.child_diagnostics(child,'broker',action) as phase:
        try:
            h.frame_write(child.stdin,dict(enrollment=str(root/'config/enrollment.json'),state=str(root/'state'),image=h.sha(binary),compatibility=policy(release),**administrative_admin_config(root,first),**writer_fields(root,h.load(root/'installation.json'))))
            phase.value='read';snapshot=native_snapshot(h.frame_read(child.stdout))
            def call(value):
                phase.value='send';h.frame_write(child.stdin,value)
                phase.value='read';answer=h.frame_read(child.stdout)
                code=answer.get('error')
                if code is not None:raise ValueError(code if isinstance(code,str) and code in h.STARTUP_CODES else 'native_owner_rejected')
                h.require(isinstance(answer.get('result'),dict),'native_owner_rejected')
                return native_snapshot(answer['result'])
            yield snapshot,call
        finally:
            if not __import__('sys').exc_info()[0]:phase.value='exit'
            h.finish_child(child)


def native_snapshot(snapshot):
    """Decode the complete bounded administrator read envelope, not a grant.

    Native management requests and shared M01 framing/parsing remain unchanged.
    Historical packages returning the original small policy object still work.
    """
    policy = snapshot.get('native_policy')
    if isinstance(policy, dict) and policy.get('schema') == 'climax.native-admin-policy/1':
        h.require(set(policy) == {'schema', 'json_chunks'}, 'native_admin_snapshot_encoding')
        chunks = policy['json_chunks']
        h.require(isinstance(chunks, list) and 1 <= len(chunks) <= 25
                  and all(isinstance(c, str) and 0 < len(c.encode()) <= 16*1024 for c in chunks),
                  'native_admin_snapshot_encoding')
        raw = ''.join(chunks).encode()
        h.require(len(raw) <= 384*1024, 'native_admin_snapshot_encoding')
        decoded = json.loads(raw)
        h.require(isinstance(decoded, dict) and decoded.get('schema') in
                  ['climax.host-policy/1', 'climax.host-policy/2']
                  and h.canonical(decoded) == raw, 'native_admin_snapshot_encoding')
        snapshot = {**snapshot, 'native_policy': decoded}
    return snapshot


def native_transition(args, recovery, checkpoint=lambda _: None):
    root=args.root;h.path_check(root,True)
    with h.launcher_lease(root),h.management_authority(root):
        h.reconcile_managed(root)
        record=h.load(root/'installation.json')
        h.require(record['hostname']==args.hostname and record['release']==args.manifest_sha,'installation_binding')
        release=h.release_path(root,args.manifest_sha);h.verified_release_files(release,args.manifest_sha,purpose=record.get('purpose','production'),**qualification_arguments(root,record))
        h.require(tuple(map(int,policy(release)['version'].split('.'))) >= (0,3,0),'native_runtime_required')
        path=root/'state/native-cutover.json';enrollment_path=root/'config/enrollment.json'
        recovering=args.action=='recover-cutover'
        if recovering:
            intent=h.load(path)
            h.require(set(intent)=={'schema','installation','candidate','candidate_sha256','enrollment_hex','physical_snapshot','broker_floor'} and intent['schema']=='climax.native-cutover/1','native_intent')
            h.require(intent['installation']==record,'runtime_binding_changed')
            # A qualified compatible package may repair the original owner's
            # pending transition. It does not rewrite the committed intent or
            # select a different installation; normal upgrade follows recovery.
            if getattr(args, 'package', None) is not None:
                h.require(h.sha(path)==args.expected_cutover, 'stale_cutover')
                recovery_sha=args.recovery_manifest_sha
                h.require(isinstance(recovery_sha,str) and re.fullmatch('[0-9a-f]{64}',recovery_sha), 'recovery_manifest')
                e=effective_enrollment(h.load(enrollment_path))
                compatible(root,record,e,args.package,recovery_sha)
                release=stage(root,args.package,recovery_sha)
            candidate=Path(intent['candidate'])
            original=bytes.fromhex(intent['enrollment_hex'])
        else:
            h.require(not path.exists(),'cutover_recovery_required')
            candidate=args.candidate
            h.require(candidate is not None and candidate.parent==root/'config' and candidate.name not in ['enrollment.json','native.json'],'native_candidate_path')
            h.path_check(candidate)
            original=enrollment_path.read_bytes()
            h.require(digest(original)==args.expected_policy_digest,'stale_policy')
            native_envelope(original)
        h.require(candidate.parent==root/'config','native_candidate_path')
        c=h.load(candidate)
        h.require(set(c)=={'schema','profiles','trust','links','online'} and c['schema']=='climax.native-cutover-input/1','native_candidate')
        physical=['state/supervisor-floor.json','state/pi-floor.json','state/pi-projection.jsonl','state/bootstrap.json']
        if not recovering:
            e=effective_enrollment(h.load(enrollment_path))
            # Original writers prove quiescence under their real leases before
            # any staged native relationship can affect ordinary admission.
            with owners(root,release,e): pass
            with native_admin(root,release) as (s,call):
                p=s['native_policy']
                h.require(s['fence_complete'] and (p is None or (e.get('schema') in FRESH_NATIVE and p['quarantine'] and p['trust'] is None and p['selected'] is None)),'native_selection_required')
                call(dict(action='preview',candidate=c,recovery=recovery))
            intent=dict(schema='climax.native-cutover/1',installation=record,candidate=str(candidate),candidate_sha256=h.sha(candidate),
                        enrollment_hex=original.hex(),broker_floor=s['floor'],physical_snapshot={p:h.sha(root/p) if (root/p).exists() else None for p in physical})
            replace(path,intent)
        h.require(h.sha(candidate)==intent['candidate_sha256'],'native_candidate_changed')
        h.require({p:h.sha(root/p) if (root/p).exists() else None for p in physical}==intent['physical_snapshot'],'physical_history_changed')
        checkpoint('staged')
        wrapped=native_envelope(original)
        # Reacquire the original writer before fencing. A direct old writer may
        # have advanced since staging; never select over an unproved successor.
        with native_admin(root,release) as (s,call):
            current=enrollment_path.read_bytes()
            h.require(current in [original,h.canonical(wrapped)],'enrollment_changed')
            p=s['native_policy']
            initial_native=json.loads(original)['schema'] in FRESH_NATIVE
            if p is None or (current==original and (not initial_native or p['trust'] is None)):
                h.require(s['floor']==intent['broker_floor'] and s['fence_complete'],'staged_writer_changed')
            h.require({p:h.sha(root/p) if (root/p).exists() else None for p in physical}==intent['physical_snapshot'],'physical_history_changed')
            if current==original: replace(enrollment_path,wrapped)
            # The original broker lease spans fencing, selection and activation.
            # Old decoders reject the wrapper before opening original SQLite.
            checkpoint('fenced')
            if s['native_policy'] is None:
                s=call(dict(action='bootstrap',revision=s['revision'],profiles=c['profiles'],recovery=recovery))
            h.require(s['native_policy']['maximum']==c['profiles'],'native_profiles_changed')
            def change(kind,value):
                nonlocal s
                p=s['native_policy'];s=call(dict(action='change',revision=s['revision'],expected_policy=p['revision'],admin_generation=p['admin']['generation'],kind=kind,value=value))
            if s['native_policy']['trust'] is None: change('trust',c['trust'])
            h.require(s['native_policy']['trust']==c['trust'],'native_trust_changed')
            s=call(dict(action='refresh',online=c['online']))
            for link in c['links']:
                if link not in s['legacy_links']: change('legacy_link',link)
            h.require(s['legacy_links']==c['links'],'native_links_changed')
            checkpoint('selected')
            # Configuration selects only transport/material adapters. The broker
            # native policy and its protected floor remain the admission owner.
            config=root/'config/native.json'
            if config.exists(): h.require(h.load(config)==c['online'],'native_configuration_changed')
            else: h.write_new(config,c['online'])
            if s['native_policy']['quarantine']: change('quarantine',False)
            checkpoint('activated')
            h.require({p:h.sha(root/p) if (root/p).exists() else None for p in physical}==intent['physical_snapshot'],'physical_history_changed')
            h.require(h.load(enrollment_path)==wrapped,'enrollment_changed')
        # Runtime history retains exact input identity, never a recovery secret.
        folder=root/'state/runtime-history';folder.mkdir(mode=0o700,exist_ok=True);h.path_check(folder,True)
        history=folder/('native-'+digest(h.canonical(intent))+'.json')
        if history.exists(): h.require(h.load(history)==intent,'history_conflict')
        else: h.write_new(history,intent)
        path.unlink();sync(path.parent)
        return dict(selected=True,activated=False,model='online',model2='unavailable',historical_enrollment_sha256=digest(original),
                    broker_floor=s['floor'],physical_preserved=True)


def discard_native_stage(args):
    root=args.root
    with h.launcher_lease(root):
        h.reconcile(root)
        intent=h.load(root/'state/native-cutover.json');record=h.load(root/'installation.json')
        h.require(intent['installation']==record,'runtime_binding_changed')
        original=bytes.fromhex(intent['enrollment_hex'])
        h.require((root/'config/enrollment.json').read_bytes()==original,'forward_recovery_required')
        release=h.release_path(root,args.manifest_sha);h.verified_release_files(release,args.manifest_sha,purpose=record.get('purpose','production'),**qualification_arguments(root,record))
        with native_admin(root,release) as (state,call):
            p=state['native_policy']
            h.require(p is None or (json.loads(original).get('schema') in FRESH_NATIVE and p['quarantine'] and p['trust'] is None and p['selected'] is None),'forward_recovery_required')
            (root/'state/native-cutover.json').unlink();sync(root/'state')
        return dict(discarded=True,old_authority_unchanged=True)


def initialize_native(args, recovery):
    root=args.root
    if h.load(root/'installation.json').get('schema')=='climax.installation/3':
        return h.activation_api().initialize_native(args)
    with h.launcher_lease(root):
        h.reconcile(root)
        record=h.load(root/'installation.json')
        h.require(record==initial(args.hostname,args.manifest_sha),'initial_binding')
        release=h.release_path(root,args.manifest_sha);h.verified_release_files(release,args.manifest_sha,purpose=record.get('purpose','production'),**qualification_arguments(root,record))
        e=h.load(root/'config/enrollment.json')
        h.require(e.get('schema') in FRESH_NATIVE,'native_context_required')
        compatible(root,record,e,release,args.manifest_sha)
        h.require(not list((root/'state').iterdir()) and not (root/'workspace/receipts').exists(),'already_initialized')
        h.require(args.candidate is not None and args.candidate.parent==root/'config','native_candidate_path')
        candidate=h.load(args.candidate)
        h.require(set(candidate)=={'schema','profiles','trust','links','online'} and candidate['schema']=='climax.native-cutover-input/1' and candidate['links']==[],'native_candidate')
        with native_admin(root,release,True) as (state,call):
            state=call(dict(action='bootstrap',revision=state['revision'],profiles=candidate['profiles'],recovery=recovery))
            h.require(state['native_policy']['quarantine'] and state['native_policy']['trust'] is None,'native_initialization')
            binary=release/ROLES['supervisor']
            try:
                child=h.writer_process(root,[str(binary),'--initialize-online'],stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.PIPE,env={'PATH':'/usr/bin:/bin','LANG':'C.UTF-8'})
            except OSError as error:
                raise h.startup_failure(error,'supervisor','initialize-online','spawn') from error
            with h.child_diagnostics(child,'supervisor','initialize-online') as phase:
                try:
                    h.frame_write(child.stdin,dict(context=context(e),state=str(root/'state'),image=h.sha(binary),compatibility=policy(release),**writer_fields(root,h.load(root/'installation.json'))))
                    phase.value='read';result=h.frame_read(child.stdout)
                    h.require(result.get('initialized') is True and result['writer']==e['components']['supervisor'],'native_initialization')
                    h.write_new(root/'state/bootstrap.json',envelope(h.canonical(enrollment_binding(e))))
                    record['bootstrap_sha256']=h.sha(root/'state/bootstrap.json')
                    replace(root/'installation.json',record)
                finally:
                    if not __import__('sys').exc_info()[0]:phase.value='exit'
                    h.finish_child(child)
        return dict(initialized=True,admissions=False,model='online',model2='unavailable')
