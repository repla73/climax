"""Installer-owned ext4/fs-verity resource, embedded in the installer journal.

The caller owns the installer lease, approval, native drain, nonroot material
producer and service/unit publication. This module has fixed paths and typed
kernel operations, no command dispatcher, standalone journal or native grants.
Nothing here formats an existing/ambiguous filesystem or grows a retained one.
"""
from __future__ import annotations

from contextlib import contextmanager
import copy
import ctypes
import errno
import fcntl
import os
from pathlib import Path
import re
import stat
import struct
import subprocess
import uuid


MIB = 1024 * 1024
DEFAULT_CAPACITY = 256 * MIB
MIN_CAPACITY = 128 * MIB
MAX_CAPACITY = 16 * 1024 * MIB
CATALOG_LIMIT = 64 * MIB  # verity/store.py: total generation, not per file
HOST_RESERVE = 64 * MIB
IMAGE = '/var/lib/climax/material-volume.ext4'
MOUNT = '/var/lib/climax/materials'
STORE = MOUNT + '/store'
CONTROL = '/var/lib/climax/authority-owner/material-control'
CHECKPOINT = '/var/lib/climax/authority-owner/materials.json'
SCHEMA = 'climax.material-volume/1'
MOUNT_OPTIONS = 'loop,ro,noload,nosuid,nodev,noatime'
_PATHS = dict(image=IMAGE, mountpoint=MOUNT, store=STORE, control=CONTROL,
              checkpoint=CHECKPOINT)
_PHASES = {'planned', 'image', 'allocated', 'formatted', 'attached', 'mounted',
           'writable', 'sealed', 'retained'}
_PENDING = {None, 'create', 'allocate', 'format', 'attach', 'mount', 'custody',
            'seal', 'maintenance', 'retain', 'reactivate'}


class VolumeError(ValueError):
    """A failed precondition; preserve all resources for exact recovery."""


def _need(condition, reason):
    if not condition:
        raise VolumeError('material_volume_' + reason)


def _integer(value, minimum, maximum):
    return type(value) is int and minimum <= value <= maximum


def directories():
    """Create with existing install.resource_directory before provisioning.

    The existing root-owned /var/lib/climax and private authority parent must
    already be installed. Store.initialize creates CONTROL itself, later.
    """
    return [(MOUNT, 0, 0, 0o700)]


def plan(capacity_bytes=DEFAULT_CAPACITY, *, control_uid, control_gid):
    _need(_integer(capacity_bytes, MIN_CAPACITY, MAX_CAPACITY)
          and capacity_bytes % MIB == 0, 'capacity_128mib_to_16gib_mib_aligned')
    _need(_integer(control_uid, 1, 2**32 - 2)
          and _integer(control_gid, 1, 2**32 - 2), 'nonroot_control_identity')
    return dict(schema=SCHEMA, **_PATHS, filesystem_uuid=uuid.uuid4().hex,
                capacity_bytes=capacity_bytes, control_uid=control_uid,
                control_gid=control_gid, catalog_limit_bytes=CATALOG_LIMIT,
                host_reserve_bytes=HOST_RESERVE, phase='planned', pending=None,
                image_identity=None, mountpoint_identity=None, observation=None)


_FIELDS = frozenset(plan(control_uid=1, control_gid=1))


def _record(state):
    _need(isinstance(state, dict) and isinstance(state.get('material_volume'), dict),
          'journal_resource_required')
    r = state['material_volume']
    _need(set(r) == _FIELDS and r['schema'] == SCHEMA, 'record_schema')
    _need(all(r[k] == v for k, v in _PATHS.items()), 'fixed_paths')
    _need(_integer(r['capacity_bytes'], MIN_CAPACITY, MAX_CAPACITY)
          and r['capacity_bytes'] % MIB == 0, 'capacity')
    _need(_integer(r['control_uid'], 1, 2**32 - 2)
          and _integer(r['control_gid'], 1, 2**32 - 2), 'control_identity')
    _need(r['catalog_limit_bytes'] == CATALOG_LIMIT and r['host_reserve_bytes'] == HOST_RESERVE,
          'budget_changed')
    _need(isinstance(r['filesystem_uuid'], str)
          and re.fullmatch('[0-9a-f]{32}', r['filesystem_uuid']) is not None
          and uuid.UUID(hex=r['filesystem_uuid']).version == 4, 'uuid')
    _need(r['phase'] in _PHASES and r['pending'] in _PENDING, 'phase')
    for name in ('image_identity', 'mountpoint_identity'):
        value = r[name]
        _need(value is None or (isinstance(value, dict) and set(value) == {'device', 'inode'}
              and _integer(value['device'], 0, 2**64 - 1)
              and _integer(value['inode'], 1, 2**64 - 1)), 'record_identity')
    _need(r['phase'] == 'planned' or (r['image_identity'] is not None
          and r['mountpoint_identity'] is not None), 'missing_identity')
    if r['observation'] is not None:
        v = r['observation']
        _need(isinstance(v, dict) and set(v) == {'boot_id', 'loop', 'device', 'mount_id', 'mount_root_inode'}
              and isinstance(v['boot_id'], str) and re.fullmatch('[0-9a-f-]{36}', v['boot_id'])
              and isinstance(v['loop'], str) and re.fullmatch('/dev/loop[0-9]+', v['loop'])
              and v['device'] == '7:' + v['loop'][9:]
              and _integer(v['mount_id'], 1, 2**64 - 1) and v['mount_root_inode'] == 2,
              'observation_schema')
    return r


def _save(r, checkpoint, **changes):
    _need(callable(checkpoint), 'durable_checkpoint_required')
    r.update(changes)
    checkpoint()  # Must save the entire installer state, including r, or raise.


def _guard(quiescent):
    _need(callable(quiescent), 'stopped_lifecycle_guard_required')
    quiescent()  # Existing lifecycle checks active work/leases, never cancels it.


def _step(r, checkpoint, system, quiescent, action, phase, effect):
    _need(r['pending'] in (None, action), 'pending_conflict')
    _guard(quiescent)
    if r['pending'] is None:
        _save(r, checkpoint, pending=action)
    effect()
    _guard(quiescent)
    _save(r, checkpoint, phase=phase, pending=None)


def provision(state, checkpoint, system=None, *, quiescent):
    """Reach RW preparation once; repeated setup NEVER reopens sealed content.

    An interrupted format is inspected and checked read-only, never repeated.
    A syscall interrupted before any observable mkfs result intentionally needs
    operator diagnosis. Its absence is not permission to format again.
    """
    r = _record(state)
    system = system or LinuxSystem()
    if r['phase'] == 'sealed' and r['pending'] is None:
        return verify(state, system)
    _need(r['phase'] != 'retained' and r['pending'] not in ('seal', 'maintenance', 'retain'),
          'explicit_recovery_action_required')
    _guard(quiescent)
    if r['mountpoint_identity'] is None:
        identity = system.unmounted_directory(r)
        _save(r, checkpoint, mountpoint_identity=identity)
    if r['phase'] == 'planned':
        system.check_budget(r)
        def create():
            def remember(identity):
                _save(r, checkpoint, image_identity=identity)
            system.create_image(r, remember)
        _step(r, checkpoint, system, quiescent, 'create', 'image', create)
    if r['phase'] == 'image':
        _step(r, checkpoint, system, quiescent, 'allocate', 'allocated',
              lambda: system.allocate(r))
    if r['phase'] == 'allocated':
        _need(r['pending'] in (None, 'format'), 'pending_conflict')
        _guard(quiescent)
        if r['pending'] is None:
            # The final zero/absence/budget check is before durable mkfs intent.
            system.pre_format(r)
            _save(r, checkpoint, pending='format')
            system.format(r)
        # On recovery this is the ONLY branch: no second mkfs invocation.
        system.check_formatted(r)
        _guard(quiescent)
        _save(r, checkpoint, phase='formatted', pending=None)
    if r['phase'] == 'formatted':
        _step(r, checkpoint, system, quiescent, 'attach', 'attached',
              lambda: system.attach(r, readonly=False))
    if r['phase'] == 'attached':
        _step(r, checkpoint, system, quiescent, 'mount', 'mounted',
              lambda: system.mount(r, readonly=False))
    if r['phase'] in ('mounted', 'writable'):
        # The journal already records authorized writable preparation. Explicit
        # setup resume can reconstruct a lost reboot association under the same
        # stopped guard; the automatic boot gate never calls this method.
        system.resume_preparation_mount(r)
    if r['phase'] == 'mounted':
        _step(r, checkpoint, system, quiescent, 'custody', 'writable',
              lambda: system.set_content_owner(r))
    _need(r['phase'] == 'writable' and r['pending'] is None, 'not_writable')
    _guard(quiescent)
    observed = system.observe(r, readonly=False)
    _save(r, checkpoint, observation=observed)
    return _receipt(r, observed, False)


def seal(state, checkpoint, system=None, *, quiescent):
    """Call only after all material producers have exited and descriptors closed."""
    r = _record(state)
    system = system or LinuxSystem()
    _need(r['phase'] in ('writable', 'sealed') and r['pending'] in (None, 'seal'), 'seal_phase')
    if r['phase'] == 'sealed' and r['pending'] is None:
        return verify(state, system)
    _step(r, checkpoint, system, quiescent, 'seal', 'sealed', lambda: system.seal(r))
    observed = system.observe(r, readonly=True)
    _save(r, checkpoint, observation=observed)
    return _receipt(r, observed, True)


def acquire_writable(state, checkpoint, system=None, *, quiescent):
    """Explicit stopped material maintenance, never part of a code update."""
    r = _record(state)
    system = system or LinuxSystem()
    if r['phase'] == 'writable' and r['pending'] is None:
        # Resume after completion was durable but the outer controller had not
        # recorded its return. This branch can never reopen a sealed resource.
        _guard(quiescent)
        observed = system.observe(r, readonly=False)
        _save(r, checkpoint, observation=observed)
        return _receipt(r, observed, False)
    _need(r['phase'] == 'sealed' and r['pending'] in (None, 'maintenance'), 'maintenance_phase')
    _step(r, checkpoint, system, quiescent, 'maintenance', 'writable',
          lambda: system.acquire_writable(r))
    observed = system.observe(r, readonly=False)
    _save(r, checkpoint, observation=observed)
    return _receipt(r, observed, False)


def verify(state, system=None, *, readonly=True):
    """Read only. Bound UUID, kernel mount/identity/RO checks precede admission."""
    _need(type(readonly) is bool, 'readonly_argument')
    r = _record(state)
    _need(r['pending'] is None and r['phase'] == ('sealed' if readonly else 'writable'),
          'incomplete_resource')
    system = system or LinuxSystem()
    observed = system.observe(r, readonly=readonly)
    previous = r['observation']
    if previous is not None and previous['boot_id'] == observed['boot_id']:
        _need(previous == observed, 'mount_replaced_in_same_boot')
    return _receipt(r, observed, readonly)


def restore_enrollment_mount(state, checkpoint, boot_id, system=None, *, quiescent, readonly=True):
    """Restore a paused setup without changing the volume's recorded mode."""
    r = _record(state)
    previous = r['observation']
    _need(type(readonly) is bool, 'readonly_argument')
    _need(r['phase'] == ('sealed' if readonly else 'writable') and r['pending'] is None and previous is not None,
          'boot_requires_sealed_resource' if readonly else 'not_writable')
    _need(str(uuid.UUID(boot_id)) == boot_id, 'boot_id')
    system = system or LinuxSystem()
    if previous['boot_id'] == boot_id:
        return verify(state, system, readonly=readonly)
    _guard(quiescent)
    if readonly:
        system.restore_readonly(r, quiescent)
    else:
        system.resume_preparation_mount(r)
    observed = system.observe(r, readonly=readonly)
    _need(observed['boot_id'] == boot_id, 'boot_id')
    _guard(quiescent)
    _save(r, checkpoint, observation=observed)
    return _receipt(r, observed, readonly)


def verify_boot_source(state, system=None):
    """Fixed mount-unit preflight. Does not attach, mount, adopt or rewrite state."""
    r = _record(state)
    _need(r['phase'] == 'sealed' and r['pending'] is None, 'boot_requires_sealed_resource')
    system = system or LinuxSystem()
    system.boot_source(r)
    return dict(verified=True, **_PATHS, image_identity=copy.deepcopy(r['image_identity']),
                filesystem_uuid=r['filesystem_uuid'], mount_options=MOUNT_OPTIONS)


def retain(state, checkpoint, system=None, *, quiescent):
    """Uninstall-retain: ordinary exact unmount/detach, never unlink or force."""
    r = _record(state)
    system = system or LinuxSystem()
    _need(r['phase'] in ('writable', 'sealed', 'retained')
          and r['pending'] in (None, 'retain'), 'retain_phase')
    if r['phase'] != 'retained':
        _step(r, checkpoint, system, quiescent, 'retain', 'retained',
              lambda: system.retain(r))
    system.verify_retained(r)
    return dict(retained=True, unmounted=True, detached=True, **_PATHS,
                image_identity=copy.deepcopy(r['image_identity']),
                filesystem_uuid=r['filesystem_uuid'], capacity_bytes=r['capacity_bytes'])


def reactivate(state, checkpoint, system=None, *, quiescent):
    """Restore the exact retained image read-only; never initialize or repair it.

    The installer has already verified its completed recovery-only native fence.
    An uncertain attach/mount is reconciled by image inode, UUID and real kernel
    association. The old mount observation is replaced only by this explicit,
    stopped and journaled operation, including a same-boot remount.
    """
    r = _record(state)
    system = system or LinuxSystem()
    _need(r['phase'] in ('retained', 'sealed') and r['pending'] in (None, 'reactivate'),
          'reactivation_phase')
    _guard(quiescent)
    if r['phase'] == 'sealed' and r['pending'] is None:
        return verify(state, system)
    if r['pending'] is None:
        system.verify_retained(r)
        _save(r, checkpoint, pending='reactivate')
    system.restore_readonly(r, quiescent)
    _guard(quiescent)
    observed = system.observe(r, readonly=True)
    # Observation and sealed completion are one checkpoint. A lost completion
    # cannot turn the old pre-retention mount ID into an admission requirement.
    _save(r, checkpoint, phase='sealed', pending=None, observation=observed)
    return _receipt(r, observed, True)


def retained_source(state, system=None):
    """Read-only reactivation review of exact custody and clean filesystem."""
    r = _record(state)
    _need(r['phase'] == 'retained' and r['pending'] is None, 'reactivation_phase')
    system = system or LinuxSystem()
    system.verify_retained(r)
    system.boot_source(r)
    return {name: copy.deepcopy(r[name]) for name in (
        'schema', 'image', 'image_identity', 'filesystem_uuid', 'capacity_bytes',
        'mountpoint', 'mountpoint_identity', 'store', 'control', 'checkpoint',
        'control_uid', 'control_gid')}


def _receipt(r, observation, readonly):
    return dict(schema='climax.material-volume-receipt/1', **_PATHS,
                image_identity=copy.deepcopy(r['image_identity']),
                filesystem_uuid=r['filesystem_uuid'], capacity_bytes=r['capacity_bytes'],
                control_uid=r['control_uid'], control_gid=r['control_gid'],
                readonly=readonly, observation=copy.deepcopy(observation))


def _identity(info):
    return dict(device=info.st_dev, inode=info.st_ino)


def _mount_rows(raw):
    """Strict relevant mountinfo parser; no caller-selected source or target."""
    def unescape(value):
        return re.sub(r'\\([0-7]{3})', lambda m: chr(int(m[1], 8)), value)
    result = []
    for line in raw.splitlines():
        fields = line.split()
        _need('-' in fields and len(fields) >= 10, 'mountinfo')
        split = fields.index('-')
        _need(split >= 6 and len(fields) == split + 4, 'mountinfo')
        _need(fields[0].isdigit() and re.fullmatch(r'[0-9]+:[0-9]+', fields[2]), 'mountinfo')
        result.append(dict(mount_id=int(fields[0]), device=fields[2], root=unescape(fields[3]),
                           target=unescape(fields[4]), options=set(fields[5].split(',')),
                           filesystem=fields[split+1], source=unescape(fields[split+2]),
                           super_options=set(fields[split+3].split(','))))
    return result


def _superblock(raw, r, *, clean=False):
    _need(len(raw) == 1024, 'superblock_truncated')
    u16 = lambda p: struct.unpack_from('<H', raw, p)[0]
    u32 = lambda p: struct.unpack_from('<I', raw, p)[0]
    blocks = u32(4) | (u32(0x150) << 32 if u32(0x60) & 0x80 else 0)
    _need(u16(0x38) == 0xef53 and u32(0x18) == 2 and u32(0x1c) == 2
          and blocks * 4096 == r['capacity_bytes'], 'ext4_geometry')
    _need(raw[0x68:0x78].hex() == r['filesystem_uuid'], 'filesystem_uuid')
    _need(u32(0x5c) & 4 and u32(0x60) & 0x40 and u32(0x64) & 0x8000
          and not u32(0x60) & 8, 'ext4_verity_internal_journal')
    if clean:
        _need(u16(0x3a) == 1 and not u32(0x60) & 4 and u32(0xe8) == 0,
              'unclean_filesystem_requires_review')


# linux/loop.h, stable 64-bit UAPI on the supported x86-64 and aarch64 targets.
_LOOP_INFO = struct.Struct('=QQQQQIIII64s64s32sQQ')
_LOOP_CONFIGURE = 0x4c0a
_LOOP_GET_STATUS64 = 0x4c05
_LOOP_CLR_FD = 0x4c01
_LOOP_CTL_GET_FREE = 0x4c82
_FS_IOC_GETFSUUID = 0x80111500
_EXT4_IOC_GETFSUUID = 0x8008662c
_IDENTITY_MARKER = '.climax-filesystem-identity'
_IDENTITY_PREFIX = b'climax.material-filesystem/1\n'
_IDENTITY_SIZE = len(_IDENTITY_PREFIX) + 33
_MS_RDONLY, _MS_NOSUID, _MS_NODEV, _MS_REMOUNT, _MS_NOATIME = 1, 2, 4, 32, 1024
_SAFE_FLAGS = _MS_NOSUID | _MS_NODEV | _MS_NOATIME


def _kernel_uuid(fd):
    """Probe full UUID getters on the held inode, without kernel version pins."""
    for code, raw in ((_FS_IOC_GETFSUUID, bytearray(17)),
                      (_EXT4_IOC_GETFSUUID, bytearray(struct.pack('=II', 16, 0) + bytes(16)))):
        try:
            fcntl.ioctl(fd, code, raw, True)
        except OSError as error:
            if error.errno not in (errno.ENOTTY, errno.EOPNOTSUPP):
                raise
            continue
        if code == _FS_IOC_GETFSUUID:
            _need(len(raw) == 17 and raw[0] == 16, 'mounted_uuid_length')
            return raw[1:].hex()
        # ext4's request encodes its 8-byte header, not the 24-byte allocation.
        _need(len(raw) == 24 and struct.unpack_from('=II', raw) == (16, 0), 'mounted_uuid_header')
        return raw[8:].hex()
    return None


def _mount_id(fd):
    raw = Path(f'/proc/self/fdinfo/{fd}').read_text()
    _need(len(raw) <= 4096 and all(not line.lstrip().startswith('mnt_id') or line.startswith('mnt_id:')
                                 for line in raw.splitlines()), 'held_mount_id')
    ids = [line[7:].strip(' \t') for line in raw.splitlines() if line.startswith('mnt_id:')]
    _need(len(ids) == 1 and re.fullmatch('[1-9][0-9]{0,19}', ids[0]) is not None
          and int(ids[0]) <= 2**64 - 1, 'held_mount_id')
    return int(ids[0])


def require_initial_mount_namespace():
    """The same existing namespace boundary for preflight and root effects."""
    _need(os.stat('/proc/self/ns/mnt').st_ino == os.stat('/proc/1/ns/mnt').st_ino,
          'initial_mount_namespace_required')


def kernel_prerequisites():
    """Probe required existing Linux mechanisms without persistent effects.

    No uname threshold: the UUID fallback uses the same openat2 and proc FD
    identity required by native admission. These probes run before accounts,
    directories or an image are created. Filesystem creation/verity/sealing
    still receive their real checks within the reviewed apply operation.
    """
    libc = ctypes.CDLL(None, use_errno=True)
    libc.syscall.restype = ctypes.c_long
    flags = os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC
    how = struct.pack('=QQQ', flags, 0, 0x02 | 0x04)
    fd = libc.syscall(437, -100, ctypes.c_char_p(b'/'), ctypes.c_char_p(how), len(how))
    if fd < 0:
        raise VolumeError('material_volume_openat2_required: safe no-symlink descriptor lookup unavailable'
                          + ' (errno ' + str(ctypes.get_errno()) + ')')
    try:
        _mount_id(fd)
        boot = Path('/proc/sys/kernel/random/boot_id').read_text().strip()
        _need(str(uuid.UUID(boot)) == boot, 'boot_id')
    finally:
        os.close(fd)
    try:
        pidfd = os.pidfd_open(os.getpid(), 0)
    except OSError as error:
        raise VolumeError('material_volume_pidfd_required: native process tracking unavailable'
                          + ' (errno ' + str(error.errno) + ')') from error
    os.close(pidfd)
    # UINT_MAX cannot be an open descriptor. This checks the required CLOEXEC
    # form without closing or changing any live descriptor in the installer.
    if libc.syscall(436, ctypes.c_uint(2**32-1), ctypes.c_uint(2**32-1), ctypes.c_uint(4)) != 0:
        raise VolumeError('material_volume_close_range_required: native descriptor isolation unavailable'
                          + ' (errno ' + str(ctypes.get_errno()) + ')')
    return dict(openat2=True, proc_mount_identity=True, pidfd=True, close_range_cloexec=True,
                uuid='held_fd_getter_or_fixed_root_attestation')


def _marker_identity(info):
    return (info.st_dev, info.st_ino, info.st_mode, info.st_uid, info.st_gid,
            info.st_nlink, info.st_size, info.st_mtime_ns, info.st_ctime_ns)


def _read_identity_marker(root, expected, *, sync=False):
    """Read only the root-attested marker through this still-held mount root."""
    root_info = os.fstat(root)
    mount = _mount_id(root)
    pin = os.open(_IDENTITY_MARKER, os.O_PATH | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=root)
    try:
        before = os.fstat(pin)
        _need(stat.S_ISREG(before.st_mode) and before.st_uid == before.st_gid == 0
              and stat.S_IMODE(before.st_mode) == 0o444 and before.st_nlink == 1
              and before.st_size == _IDENTITY_SIZE and before.st_dev == root_info.st_dev
              and _mount_id(pin) == mount, 'identity_marker_custody')
        # Reopen only an already verified regular inode; never open a hostile
        # named device/FIFO for reading before checking its type.
        held = os.open(f'/proc/self/fd/{pin}', os.O_RDONLY | os.O_CLOEXEC | os.O_NONBLOCK)
        try:
            _need(_marker_identity(os.fstat(held)) == _marker_identity(before)
                  and _mount_id(held) == mount, 'identity_marker_changed')
            raw = bytearray()
            while len(raw) <= _IDENTITY_SIZE:
                part = os.read(held, _IDENTITY_SIZE + 1 - len(raw))
                if not part:
                    break
                raw.extend(part)
            _need(raw == _IDENTITY_PREFIX + expected.encode('ascii') + b'\n', 'identity_marker_bytes')
            named = os.stat(_IDENTITY_MARKER, dir_fd=root, follow_symlinks=False)
            _need(_marker_identity(os.fstat(held)) == _marker_identity(before)
                  == _marker_identity(os.fstat(pin)) == _marker_identity(named)
                  and _mount_id(root) == _mount_id(held) == mount, 'identity_marker_changed')
            if sync:
                os.fsync(held)
        finally:
            os.close(held)
    finally:
        os.close(pin)


@contextmanager
def filesystem_tool(name):
    """The same fixed, held OS-tool contract for planning and actual effects."""
    _need(name in ('mkfs.ext4', 'e2fsck'), 'filesystem_tool_path')
    from install import prerequisite_executable_fd
    with prerequisite_executable_fd(Path('/usr/sbin') / name) as (resolved, fd):
        # Root-owned merged /usr/sbin -> /usr/bin and mkfs.ext4 -> mke2fs
        # aliases are supported. Every alias/parent remains pinned and checked.
        _need(resolved.name in ('mkfs.ext4', 'mke2fs', 'e2fsck'), 'filesystem_tool_path')
        info = os.fstat(fd)
        _need(stat.S_ISREG(info.st_mode) and info.st_uid == 0 and info.st_nlink == 1
              and not info.st_mode & 0o6022 and info.st_mode & 0o111
              and os.pread(fd, 4, 0) == b'\x7fELF', 'filesystem_tool_custody')
        yield fd


class LinuxSystem:
    """Fixed Linux effects. Construction/inspection does not authorize mutation.

    Test injection replaces this typed adapter. There is no sysroot, block-device,
    path or argv override in the installed product interface.
    """

    def __init__(self):
        _need(os.getuid() == os.geteuid() == 0 and os.uname().sysname == 'Linux', 'root_linux_required')
        require_initial_mount_namespace()
        self.libc = ctypes.CDLL(None, use_errno=True)
        self.libc.mount.argtypes = [ctypes.c_char_p, ctypes.c_char_p, ctypes.c_char_p,
                                   ctypes.c_ulong, ctypes.c_void_p]
        self.libc.mount.restype = ctypes.c_int
        self.libc.umount2.argtypes = [ctypes.c_char_p, ctypes.c_int]
        self.libc.umount2.restype = ctypes.c_int
        self.libc.syncfs.argtypes = [ctypes.c_int]
        self.libc.syncfs.restype = ctypes.c_int
        self.libc.linkat.argtypes = [ctypes.c_int, ctypes.c_char_p, ctypes.c_int,
                                    ctypes.c_char_p, ctypes.c_int]
        self.libc.linkat.restype = ctypes.c_int

    @contextmanager
    def _parent(self):
        fd = os.open('/', os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
        try:
            for name in ('var', 'lib', 'climax'):
                new = os.open(name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC,
                              dir_fd=fd)
                os.close(fd)
                fd = new
                info = os.fstat(fd)
                _need(info.st_uid == 0 and not info.st_mode & 0o022, 'parent_custody')
            yield fd
        finally:
            os.close(fd)

    @contextmanager
    def _image(self, r, *, write=False, exact_size=True):
        _need(r['image_identity'] is not None, 'image_unrecorded')
        with self._parent() as parent:
            fd = os.open(Path(IMAGE).name, (os.O_RDWR if write else os.O_RDONLY)
                         | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK, dir_fd=parent)
            try:
                def check():
                    held = os.fstat(fd)
                    named = os.stat(Path(IMAGE).name, dir_fd=parent, follow_symlinks=False)
                    _need(_identity(held) == _identity(named) == r['image_identity']
                          and stat.S_ISREG(held.st_mode) and held.st_nlink == 1
                          and held.st_uid == held.st_gid == 0
                          and stat.S_IMODE(held.st_mode) == 0o600, 'image_identity')
                    _need(held.st_size == r['capacity_bytes'] if exact_size
                          else 0 <= held.st_size <= r['capacity_bytes'], 'image_size')
                check()
                yield fd
                check()
            finally:
                os.close(fd)

    def _mounts(self):
        rows = _mount_rows(Path('/proc/self/mountinfo').read_text())
        _need(not any(v['target'].startswith(MOUNT + '/') for v in rows), 'nested_mount')
        selected = [v for v in rows if v['target'] == MOUNT]
        _need(len(selected) <= 1, 'stacked_mount')
        return rows, selected[0] if selected else None

    def unmounted_directory(self, r):
        _need(self._mounts()[1] is None, 'mount_already_present')
        with self._parent() as parent:
            fd = os.open(Path(MOUNT).name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC,
                         dir_fd=parent)
            try:
                info = os.fstat(fd)
                _need(info.st_uid == info.st_gid == 0 and stat.S_IMODE(info.st_mode) == 0o700
                      and not os.listdir(fd), 'mountpoint_custody')
                identity = _identity(info)
                _need(r['mountpoint_identity'] in (None, identity), 'mountpoint_replaced')
                os.fsync(fd)
                os.fsync(parent)
                return identity
            finally:
                os.close(fd)

    @contextmanager
    def _content(self, r):
        with self._parent() as parent:
            fd = os.open(Path(MOUNT).name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC,
                         dir_fd=parent)
            try:
                yield fd
            finally:
                os.close(fd)

    def check_budget(self, r):
        # Full allocation, one maximal producer acquisition outside the image,
        # and 64 MiB free headroom. Verify each backing filesystem independently.
        with self._parent() as parent:
            host = os.fstatvfs(parent)
            owner = os.open('authority-owner', os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC,
                            dir_fd=parent)
            try:
                info = os.fstat(owner)
                _need(info.st_uid == r['control_uid'] and info.st_gid == r['control_gid']
                      and stat.S_IMODE(info.st_mode) == 0o700, 'control_parent_custody')
                external = os.fstatvfs(owner)
                same = os.fstat(parent).st_dev == info.st_dev
                _need(host.f_bavail * host.f_frsize >= r['capacity_bytes'] + HOST_RESERVE
                      + (CATALOG_LIMIT if same else 0), 'insufficient_image_space')
                _need(external.f_bavail * external.f_frsize >= CATALOG_LIMIT + HOST_RESERVE,
                      'insufficient_checkpoint_space')
            finally:
                os.close(owner)

    def create_image(self, r, remember):
        self.unmounted_directory(r)
        with self._parent() as parent:
            try:
                os.stat(Path(IMAGE).name, dir_fd=parent, follow_symlinks=False)
            except FileNotFoundError:
                # Anonymous creation closes the otherwise ambiguous namespace
                # creation -> journal-inode window. No named stranger is adopted.
                fd = os.open('.', os.O_TMPFILE | os.O_RDWR | os.O_CLOEXEC, 0o600, dir_fd=parent)
                try:
                    os.fchmod(fd, 0o600)
                    os.fsync(fd)
                    remember(_identity(os.fstat(fd)))
                    self._ok(self.libc.linkat(fd, b'', parent, os.fsencode(Path(IMAGE).name), 0x1000),
                             'publish_image')  # AT_EMPTY_PATH; fail if name exists.
                    os.fsync(fd)
                    os.fsync(parent)
                finally:
                    os.close(fd)
            else:
                with self._image(r, exact_size=False) as fd:
                    _need(os.fstat(fd).st_size == 0, 'unallocated_image_changed')
                    os.fsync(fd)
                os.fsync(parent)

    def _zeros(self, fd):
        offset = 0
        while offset < os.fstat(fd).st_size:
            block = os.pread(fd, min(MIB, os.fstat(fd).st_size - offset), offset)
            _need(block and not any(block), 'unformatted_bytes_changed')
            offset += len(block)

    def allocate(self, r):
        self.unmounted_directory(r)
        _need(not self._loops(r), 'unexpected_loop_before_format')
        with self._image(r, write=True, exact_size=False) as fd:
            self._zeros(fd)
            os.posix_fallocate(fd, 0, r['capacity_bytes'])
            os.fsync(fd)
        with self._parent() as parent:
            os.fsync(parent)

    def pre_format(self, r):
        self.unmounted_directory(r)
        _need(not self._loops(r), 'unexpected_loop_before_format')
        with self._image(r) as fd:
            self._zeros(fd)

    def _tool(self, name):
        return filesystem_tool(name)

    def format(self, r):
        self.pre_format(r)
        with self._image(r, write=True) as fd, self._tool('mkfs.ext4') as tool:
            argv = [f'/proc/self/fd/{tool}', '-q', '-F', '-t', 'ext4', '-b', '4096', '-m', '0', '-O', 'verity',
                    '-E', 'lazy_itable_init=0,lazy_journal_init=0,nodiscard',
                    '-U', str(uuid.UUID(hex=r['filesystem_uuid'])), f'/proc/self/fd/{fd}']
            result = subprocess.run(argv, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                                    stderr=subprocess.PIPE, pass_fds=(fd, tool), cwd='/',
                                    env={'PATH': '/usr/sbin:/usr/bin', 'LANG': 'C'}, timeout=300)
            _need(result.returncode == 0, 'format_incomplete_preserved')
            os.fsync(fd)

    def _filesystem(self, r, *, clean=False):
        with self._image(r) as fd:
            _superblock(os.pread(fd, 1024, 1024), r, clean=clean)

    def check_formatted(self, r):
        self.unmounted_directory(r)
        _need(not self._loops(r), 'unexpected_loop_during_format_recovery')
        self._filesystem(r, clean=True)
        with self._image(r) as fd, self._tool('e2fsck') as tool:
            result = subprocess.run([f'/proc/self/fd/{tool}', '-f', '-n', f'/proc/self/fd/{fd}'],
                                    stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                    pass_fds=(fd, tool), cwd='/',
                                    env={'PATH': '/usr/sbin:/usr/bin', 'LANG': 'C'}, timeout=300)
            _need(result.returncode == 0, 'format_recovery_ambiguous_preserved')
            os.fsync(fd)
        with self._parent() as parent:
            os.fsync(parent)

    @contextmanager
    def _loop_fd(self, number, *, write=False):
        _need(_integer(number, 0, 2**20 - 1), 'loop_number')
        path = '/dev/loop' + str(number)
        fd = os.open(path, (os.O_RDWR if write else os.O_RDONLY) | os.O_CLOEXEC | os.O_NOFOLLOW | os.O_NONBLOCK)
        try:
            info = os.fstat(fd)
            _need(stat.S_ISBLK(info.st_mode) and info.st_uid == 0
                  and os.major(info.st_rdev) == 7 and os.minor(info.st_rdev) == number, 'loop_device')
            yield fd
        finally:
            os.close(fd)

    def _loop_status(self, fd):
        raw = bytearray(_LOOP_INFO.size)
        try:
            fcntl.ioctl(fd, _LOOP_GET_STATUS64, raw, True)
        except OSError as exc:
            if exc.errno == errno.ENXIO:
                return None
            raise
        row = _LOOP_INFO.unpack(raw)
        return dict(device=row[0], inode=row[1], offset=row[3], size_limit=row[4],
                    number=row[5], encryption=row[6], key_size=row[7], flags=row[8])

    def _loops(self, r):
        matches = []
        for name in os.listdir('/sys/block'):
            if re.fullmatch(r'loop[0-9]+', name) is None:
                continue
            with self._loop_fd(int(name[4:])) as fd:
                row = self._loop_status(fd)
            if row is not None and r['image_identity'] == {k: row[k] for k in ('device', 'inode')}:
                _need(row['offset'] == row['size_limit'] == row['encryption'] == row['key_size'] == 0
                      and row['flags'] in (0, 1, 4, 5), 'loop_mapping_changed')
                matches.append(row)
        _need(len(matches) <= 1, 'duplicate_loop')
        return matches

    def _loop(self, r):
        rows = self._loops(r)
        _need(len(rows) == 1, 'owned_loop_required')
        return rows[0]

    def attach(self, r, *, readonly):
        # Initial format has already passed offline validation. During explicit
        # interrupted RW preparation, ext4 may replay its own journal on mount;
        # this never formats, repairs with fsck, or substitutes a filesystem.
        self._filesystem(r, clean=readonly)
        self.unmounted_directory(r)
        existing = self._loops(r)
        if existing:
            _need(readonly or not existing[0]['flags'] & 1, 'readonly_loop')
            return
        with self._image(r, write=not readonly) as image:
            control = os.open('/dev/loop-control', os.O_RDWR | os.O_CLOEXEC | os.O_NOFOLLOW)
            try:
                info = os.fstat(control)
                _need(stat.S_ISCHR(info.st_mode) and info.st_uid == 0
                      and (os.major(info.st_rdev), os.minor(info.st_rdev)) == (10, 237), 'loop_control')
                for _ in range(32):
                    number = fcntl.ioctl(control, _LOOP_CTL_GET_FREE)
                    with self._loop_fd(number, write=True) as fd:
                        loop = _LOOP_INFO.pack(0, 0, 0, 0, 0, 0, 0, 0, int(readonly), b'', b'', b'', 0, 0)
                        config = struct.pack('=II', image, 4096) + loop + bytes(64)
                        try:
                            fcntl.ioctl(fd, _LOOP_CONFIGURE, config)
                        except OSError as exc:
                            if exc.errno == errno.EBUSY:
                                continue
                            raise
                        break
                else:
                    raise VolumeError('material_volume_loop_allocation_busy')
            finally:
                os.close(control)
        self._loop(r)

    def mount(self, r, *, readonly):
        if not self._loops(r):
            # Loop numbers and attachments disappear across reboot. Only the
            # journal-bound filesystem is ever reattached; no mkfs occurs here.
            self.attach(r, readonly=readonly)
        loop = self._loop(r)
        if self._mounts()[1] is not None:
            self._observe(r, readonly=readonly, owner=False)
            return
        self.unmounted_directory(r)
        _need(readonly or not loop['flags'] & 1, 'readonly_loop')
        with self._loop_fd(loop['number']) as source, self._content(r) as target:
            _need(self._loop_status(source) == loop, 'loop_changed')
            options = b'noload' if readonly else b'errors=remount-ro'
            self._ok(self.libc.mount(os.fsencode(f'/proc/self/fd/{source}'),
                                    os.fsencode(f'/proc/self/fd/{target}'), b'ext4',
                                    _SAFE_FLAGS | int(readonly), options), 'mount')
        self._observe(r, readonly=readonly, owner=False)

    def _observe(self, r, *, readonly=None, owner=True):
        with self._image(r):
            pass
        self._filesystem(r)
        loop = self._loop(r)
        rows, selected = self._mounts()
        device = '7:' + str(loop['number'])
        _need(selected is not None and selected['root'] == '/' and selected['filesystem'] == 'ext4'
              and selected['device'] == device and sum(v['device'] == device for v in rows) == 1,
              'mount_identity')
        _need({'nosuid', 'nodev', 'noatime'} <= selected['options']
              and 'noexec' not in selected['options'], 'mount_options')
        with self._content(r) as fd:
            info = os.fstat(fd)
            _need((os.major(info.st_dev), os.minor(info.st_dev)) == (7, loop['number'])
                  and info.st_ino == 2 and _mount_id(fd) == selected['mount_id'], 'mounted_root_identity')
            if owner:
                _need(info.st_uid == r['control_uid'] and info.st_gid == r['control_gid']
                      and stat.S_IMODE(info.st_mode) == 0o700, 'content_custody')
            fsuuid = _kernel_uuid(fd)
            _need(fsuuid is None or fsuuid == r['filesystem_uuid'], 'mounted_uuid')
            # On older kernels the root adapter already proved the full UUID
            # through its exact backing inode/superblock and loop association.
            # Only fresh pre-custody root observations may lack the marker.
            # Ordinary store/native consumers never accept an expected value
            # as evidence and must read the root-attested marker on fallback.
            fresh = (not owner and readonly is False and r['phase'] in ('attached', 'mounted')
                     and r['pending'] in (None, 'mount', 'custody'))
            if not fresh:
                _read_identity_marker(fd, r['filesystem_uuid'])
            actual_readonly = bool(os.fstatvfs(fd).f_flag & os.ST_RDONLY)
            _need(actual_readonly == ('ro' in selected['options'])
                  and (readonly is None or actual_readonly == readonly), 'readonly')
            _need(_mount_id(fd) == selected['mount_id'], 'mounted_root_identity')
        boot = Path('/proc/sys/kernel/random/boot_id').read_text().strip()
        _need(str(uuid.UUID(boot)) == boot, 'boot_id')
        return dict(boot_id=boot, loop='/dev/loop' + str(loop['number']), device=device,
                    mount_id=selected['mount_id'], mount_root_inode=2)

    def observe(self, r, *, readonly):
        return self._observe(r, readonly=readonly)

    def resume_preparation_mount(self, r):
        if self._mounts()[1] is None:
            if not self._loops(r):
                self.attach(r, readonly=False)
            self.mount(r, readonly=False)
        self._observe(r, readonly=False, owner=r['phase'] == 'writable')

    def set_content_owner(self, r):
        _need(r['phase'] == 'mounted' and r['pending'] == 'custody', 'identity_marker_custody_intent')
        self._observe(r, readonly=False, owner=False)
        with self._content(r) as fd:
            info = os.fstat(fd)
            _need((info.st_uid, info.st_gid) in ((0, 0), (r['control_uid'], r['control_gid']))
                  and stat.S_IMODE(info.st_mode) in (0o755, 0o700), 'fresh_content_custody')
            self._publish_identity_marker(fd, r)
            os.fchown(fd, r['control_uid'], r['control_gid'])
            os.fchmod(fd, 0o700)
            os.fsync(fd)
        self._observe(r, readonly=False)

    def _publish_identity_marker(self, root, r):
        """Only the existing durable custody intent can create this marker.

        Anonymous, fully synced publication leaves the fixed final name absent
        or complete. Exact retries re-acknowledge both durability barriers.
        """
        _need(r['phase'] == 'mounted' and r['pending'] == 'custody', 'identity_marker_custody_intent')
        try:
            os.stat(_IDENTITY_MARKER, dir_fd=root, follow_symlinks=False)
        except FileNotFoundError:
            raw = _IDENTITY_PREFIX + r['filesystem_uuid'].encode('ascii') + b'\n'
            fd = os.open('.', os.O_TMPFILE | os.O_RDWR | os.O_CLOEXEC, 0o600, dir_fd=root)
            try:
                offset = 0
                while offset < len(raw):
                    count = os.write(fd, raw[offset:])
                    _need(count > 0, 'identity_marker_short_write')
                    offset += count
                os.fchown(fd, 0, 0)
                os.fchmod(fd, 0o444)
                os.fsync(fd)
                self._ok(self.libc.linkat(fd, b'', root, os.fsencode(_IDENTITY_MARKER), 0x1000),
                         'publish_identity_marker')
                os.fsync(fd)
                os.fsync(root)
            finally:
                os.close(fd)
        _read_identity_marker(root, r['filesystem_uuid'], sync=True)
        # In particular, a crash after link but before its directory fsync is
        # recovered without allocating, overwriting or adopting another inode.
        os.fsync(root)

    def _sync(self, r):
        with self._content(r) as fd:
            self._ok(self.libc.syncfs(fd), 'syncfs')
        with self._image(r) as fd:
            os.fsync(fd)

    def seal(self, r):
        if self._mounts()[1] is None:
            # Explicit recovery of a durable seal intent after reboot. Native
            # execution is still fenced; reconstruct only this owned preparation
            # mount, replay the ext4 journal, then sync and immediately seal it.
            self.resume_preparation_mount(r)
        self._observe(r)
        self._sync(r)
        with self._content(r) as fd:
            if not os.fstatvfs(fd).f_flag & os.ST_RDONLY:
                self._ok(self.libc.mount(None, os.fsencode(f'/proc/self/fd/{fd}'), None,
                                        _SAFE_FLAGS | _MS_REMOUNT | _MS_RDONLY, None), 'seal')
        self._observe(r, readonly=True)
        self._sync(r)
        self._filesystem(r, clean=True)

    def _unmount(self, r):
        selected = self._mounts()[1]
        if selected is not None:
            self._observe(r)
            self._sync(r)
            # Close our own content descriptors before ordinary unmount or they
            # would themselves make the filesystem busy. The fixed parent is
            # root-only writable and the caller holds the installer lease.
            with self._parent():
                self._ok(self.libc.umount2(os.fsencode(MOUNT), 0), 'unmount_busy_preserved')
        self.unmounted_directory(r)

    def _detach(self, r):
        self.unmounted_directory(r)
        rows = self._loops(r)
        if rows:
            row = rows[0]
            _need(not any(v['device'] == '7:' + str(row['number']) for v in self._mounts()[0]),
                  'loop_mounted_elsewhere')
            _need(not os.listdir('/sys/dev/block/7:' + str(row['number']) + '/holders'), 'loop_busy_preserved')
            with self._loop_fd(row['number'], write=True) as fd:
                _need(self._loop_status(fd) == row, 'loop_changed')
                fcntl.ioctl(fd, _LOOP_CLR_FD)
        _need(not self._loops(r), 'detach_deferred_preserved')

    def acquire_writable(self, r):
        selected = self._mounts()[1]
        if selected is not None:
            self._observe(r)
            # A completed RW syscall interrupted before the journal is valid
            # only under this explicit pending maintenance operation.
            with self._content(r) as fd:
                if not os.fstatvfs(fd).f_flag & os.ST_RDONLY:
                    return
            self._unmount(r)
        self._detach(r)
        self.attach(r, readonly=False)
        self.mount(r, readonly=False)
        self._observe(r, readonly=False)

    def retain(self, r):
        with self._image(r):
            pass
        self._unmount(r)
        self._detach(r)
        self.verify_retained(r)

    def verify_retained(self, r):
        self.unmounted_directory(r)
        _need(not self._loops(r), 'retained_volume_attached')
        # Retention is not admission or a health claim. Even an interrupted RW
        # filesystem is preserved without automatic repair or reformatting.
        self._filesystem(r)

    def boot_source(self, r):
        if self._mounts()[1] is not None:
            self._observe(r, readonly=True)
        else:
            self.unmounted_directory(r)
            # An exact already attached read-only loop is acceptable after a
            # repeated systemd preflight. A writable association is not.
            loops = self._loops(r)
            _need(not loops or loops[0]['flags'] & 1, 'boot_writable_loop')
            self._filesystem(r, clean=True)

    def restore_readonly(self, r, quiescent):
        self.boot_source(r)
        if self._mounts()[1] is None:
            _guard(quiescent)
            self.attach(r, readonly=True)
            _guard(quiescent)
            self.mount(r, readonly=True)
            _guard(quiescent)
        self._observe(r, readonly=True)

    @staticmethod
    def _ok(result, action):
        if result != 0:
            raise OSError(ctypes.get_errno(), 'material_volume_' + action)
