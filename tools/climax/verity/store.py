"""Linux execution-store v1 management. Never used in a runtime launch path.

The caller authorizes a portable generation manifest *before* prepare. Kernel
measurement is evidence, never the source of the expected digest. Control state
is separate from the read-only execution filesystem. Its exact head is an
external recovery floor; a copied control root or rewound head is rejected.
"""
import contextlib
import ctypes
import errno
import fcntl
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import re
import stat
import struct

LIMIT = 64 * 1024 * 1024
PARAMETERS = dict(version=1, algorithm='sha256', block_size=4096, salt_hex='')
LIBC = ctypes.CDLL(None, use_errno=True)
LIBC.syscall.restype = ctypes.c_long
NAME = re.compile(r'[a-z0-9][a-z0-9_-]{0,63}\Z')
HEX = re.compile(r'[0-9a-f]{64}\Z')
_oracle_path = Path(__file__).with_name('canonical.py')
_spec = importlib.util.spec_from_file_location('climax_verity_canonical', _oracle_path)
_oracle = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(_oracle)


def require(condition, reason):
    if not condition:
        raise ValueError(reason)


def canonical(value):
    return _oracle.canonical(value)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def commitment(value):
    return sha(canonical(value))


def name(value):
    require(isinstance(value, str) and NAME.fullmatch(value), 'hostile_name')
    return value


def keys(value, fields):
    require(isinstance(value, dict) and set(value) == set(fields), 'schema_invalid')


def expected_verity(data):
    """Independent FSVerity descriptor v1/SHA256/4K/empty-salt computation."""
    nodes = [hashlib.sha256(data[i:i+4096].ljust(4096, b'\0')).digest()
             for i in range(0, len(data), 4096)]
    while len(nodes) > 1:
        nodes = [hashlib.sha256(b''.join(nodes[i:i+128]).ljust(4096, b'\0')).digest()
                 for i in range(0, len(nodes), 128)]
    descriptor = struct.pack('<BBBBIQ64s32s144s', 1, 1, 12, 0, 0, len(data),
                             nodes[0] if nodes else bytes(32), bytes(32), bytes(144))
    return sha(descriptor)


def descriptor(data, role):
    require(role in ('executable', 'interpreter'), 'object_role')
    require(len(data) <= LIMIT, 'object_size')
    return dict(source_sha256=sha(data), source_size=len(data), role=role,
                verity=PARAMETERS, verity_digest=expected_verity(data))


def validate_manifest(m):
    keys(m, ('schema', 'store_id', 'generation_id', 'candidate_sha256', 'compatibility', 'objects'))
    require(m['schema'] == 'climax.execution-generation/1', 'generation_version')
    name(m['store_id']); name(m['generation_id']); name(m['compatibility'])
    require(HEX.fullmatch(m['candidate_sha256']), 'candidate_digest')
    require(isinstance(m['objects'], dict) and 1 <= len(m['objects']) <= 64, 'object_count')
    total = 0
    for key, d in m['objects'].items():
        name(key)
        keys(d, ('source_sha256', 'source_size', 'role', 'verity', 'verity_digest'))
        require(canonical(d['verity']) == canonical(PARAMETERS), 'verity_parameters')
        require(d['role'] in ('executable', 'interpreter'), 'object_role')
        require(type(d['source_size']) is int and 0 <= d['source_size'] <= LIMIT, 'object_size')
        require(HEX.fullmatch(d['source_sha256']) and HEX.fullmatch(d['verity_digest']), 'object_digest')
        total += d['source_size']
    require(total <= LIMIT, 'generation_size')


def open_beneath(parent, path, flags):
    # Linux openat2 UAPI: no symlinks/magic links, and no escape from dirfd.
    encoded = os.fsencode(path)
    require(b'\0' not in encoded, 'path_nul')
    how = struct.pack('QQQ', flags | os.O_CLOEXEC, 0, 0x02 | 0x04 | (0x08 | 0x01 if parent != -100 else 0))
    fd = LIBC.syscall(437, parent, ctypes.c_char_p(encoded), ctypes.c_char_p(how), len(how))
    if fd < 0:
        raise OSError(ctypes.get_errno(), 'openat2')
    return fd


def pin_directory(path):
    require(Path(path).is_absolute(), 'absolute_path_required')
    return open_beneath(-100, str(path), os.O_RDONLY | os.O_DIRECTORY)


def identity(fd):
    m = os.fstat(fd)
    return dict(device=m.st_dev, inode=m.st_ino, uid=m.st_uid, gid=m.st_gid, mode=stat.S_IMODE(m.st_mode))


def material_identity(fd, filesystem_uuid):
    """Durable ext4 identity; device numbers describe a mount, not its contents.

    Root installation admission separately proves the owned backing image and
    actual loop association. A matching UUID alone never authorizes adoption.
    Full device identities remain mandatory for in-process descriptor pins.
    """
    filesystem(fd, filesystem_uuid)
    current = identity(fd)
    return dict(filesystem_uuid=filesystem_uuid,
                **{key: current[key] for key in ('inode', 'uid', 'gid', 'mode')})


def matching_identity(fd, expected):
    return (material_identity(fd, expected['filesystem_uuid'])
            if 'filesystem_uuid' in expected else identity(fd)) == expected


def check_dir(fd, expected=None):
    m = os.fstat(fd)
    require(stat.S_ISDIR(m.st_mode) and m.st_uid == os.geteuid() and m.st_gid == os.getegid()
            and stat.S_IMODE(m.st_mode) == 0o700, 'directory_ownership')
    if expected is not None:
        require(matching_identity(fd, expected), 'directory_identity')


def read_regular(parent, path, mode=None):
    pin = open_beneath(parent, path, os.O_PATH | os.O_NOFOLLOW)
    try:
        m = os.fstat(pin)
        require(stat.S_ISREG(m.st_mode) and m.st_nlink == 1 and m.st_uid == os.geteuid()
                and m.st_gid == os.getegid() and m.st_size <= LIMIT, 'regular_identity')
        if mode is not None:
            require(stat.S_IMODE(m.st_mode) == mode, 'regular_mode')
        fd = os.open(f'/proc/self/fd/{pin}', os.O_RDONLY | os.O_CLOEXEC | os.O_NONBLOCK)
        if identity(fd) != identity(pin):
            os.close(fd)
            raise ValueError('pin_identity')
        return fd
    finally:
        os.close(pin)


def read_all(fd, limit=LIMIT):
    os.lseek(fd, 0, os.SEEK_SET)
    chunks = []
    count = 0
    while True:
        chunk = os.read(fd, min(65536, limit+1-count))
        if not chunk:
            return b''.join(chunks)
        count += len(chunk)
        require(count <= limit, 'read_bounds')
        chunks.append(chunk)


MATERIAL_MOUNT = '/var/lib/climax/materials'
IDENTITY_MARKER = '.climax-filesystem-identity'
IDENTITY_PREFIX = b'climax.material-filesystem/1\n'
IDENTITY_SIZE = len(IDENTITY_PREFIX) + 33
UUID_UNSUPPORTED = (errno.ENOTTY, errno.EOPNOTSUPP)


def filesystem_type(fd):
    buf = ctypes.create_string_buffer(256)
    if LIBC.fstatfs(fd, buf) != 0:
        raise OSError(ctypes.get_errno(), 'fstatfs')
    require(struct.unpack_from('q', buf)[0] == 0xef53, 'filesystem_profile')


def kernel_filesystem_uuid(fd):
    """Full UUID from the held inode. None means both fixed getters are absent.

    Generic Linux UAPI (6.9+) and ext4 UAPI (6.0+) are probed, never inferred
    from uname. Malformed success and permission/I/O errors are not fallback.
    """
    out = bytearray(17)
    try:
        fcntl.ioctl(fd, 0x80111500, out, True)  # struct fsuuid2
    except OSError as error:
        if error.errno not in UUID_UNSUPPORTED:
            raise
    else:
        require(len(out) == 17 and out[0] == 16, 'filesystem_uuid_length')
        return out[1:].hex()
    # The ioctl encodes the 8-byte header, not the 24-byte allocation. Older
    # ext4 leaves the initialized header unchanged; newer ext4 copies it back.
    out = bytearray(struct.pack('=II', 16, 0) + bytes(16))
    try:
        fcntl.ioctl(fd, 0x8008662c, out, True)
    except OSError as error:
        if error.errno not in UUID_UNSUPPORTED:
            raise
        return None
    require(len(out) == 24 and struct.unpack_from('=II', out) == (16, 0),
            'filesystem_uuid_header')
    return out[8:].hex()


def current_mount(fd):
    raw = Path(f'/proc/self/fdinfo/{fd}').read_text()
    require(len(raw) <= 4096, 'filesystem_mount_bounds')
    require(all(not line.lstrip().startswith('mnt_id') or line.startswith('mnt_id:')
                for line in raw.splitlines()), 'filesystem_mount_id')
    ids = [line[7:].strip(' \t') for line in raw.splitlines() if line.startswith('mnt_id:')]
    require(len(ids) == 1 and re.fullmatch('[1-9][0-9]{0,19}', ids[0]) is not None
            and int(ids[0]) <= 2**64 - 1,
            'filesystem_mount_id')
    boot = Path('/proc/sys/kernel/random/boot_id').read_text().removesuffix('\n')
    require(re.fullmatch('[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}', boot) is not None,
            'filesystem_boot_id')
    return os.fstat(fd).st_dev, ids[0], boot


def _marker_uuid(fd):
    """Root-attested full UUID, only for the fixed installer-owned mount.

    The installer checked the held image superblock, exact loop association
    and mounted root before creating this root-owned marker. This is not a
    kernel UUID result, a statfs fsid substitute, or a path-selected cache.
    """
    original = current_mount(fd)
    for parent in ('/', '/var', '/var/lib', '/var/lib/climax'):
        parent_fd = pin_directory(parent)
        try:
            info = os.fstat(parent_fd)
            require(info.st_uid == 0 and not info.st_mode & 0o022,
                    'filesystem_identity_parent')
        finally:
            os.close(parent_fd)
    root = pin_directory(MATERIAL_MOUNT)
    try:
        info = os.fstat(root)
        filesystem_type(root)
        require(info.st_ino == 2 and info.st_uid > 0 and info.st_gid > 0
                and stat.S_IMODE(info.st_mode) == 0o700 and current_mount(root) == original,
                'filesystem_identity_mount')
        # O_PATH pins before any read/device open. open_regular then reopens
        # this exact verified regular inode via its held proc FD.
        pin = open_beneath(root, IDENTITY_MARKER, os.O_PATH | os.O_NOFOLLOW)
        try:
            before = os.fstat(pin)
            require(stat.S_ISREG(before.st_mode) and before.st_uid == before.st_gid == 0
                    and stat.S_IMODE(before.st_mode) == 0o444 and before.st_nlink == 1
                    and before.st_size == IDENTITY_SIZE and current_mount(pin) == original,
                    'filesystem_identity_marker')
            held = os.open(f'/proc/self/fd/{pin}', os.O_RDONLY | os.O_CLOEXEC | os.O_NONBLOCK)
            try:
                require(os.fstat(held) == before and current_mount(held) == original,
                        'filesystem_identity_changed')
                raw = read_all(held, IDENTITY_SIZE)
                # atime may legitimately change on an arbitrary direct probe;
                # inode, content metadata and named identity must not change.
                fields = lambda value: (value.st_dev, value.st_ino, value.st_mode, value.st_uid,
                                        value.st_gid, value.st_nlink, value.st_size,
                                        value.st_mtime_ns, value.st_ctime_ns)
                named = os.stat(IDENTITY_MARKER, dir_fd=root, follow_symlinks=False)
                require(fields(os.fstat(held)) == fields(before) == fields(os.fstat(pin)) == fields(named)
                        and current_mount(fd) == current_mount(root) == current_mount(held) == original,
                        'filesystem_identity_changed')
                require(len(raw) == IDENTITY_SIZE and raw.startswith(IDENTITY_PREFIX)
                        and re.fullmatch(b'[0-9a-f]{32}\n', raw[len(IDENTITY_PREFIX):]) is not None,
                        'filesystem_identity_bytes')
                return raw[len(IDENTITY_PREFIX):-1].decode('ascii')
            finally:
                os.close(held)
        finally:
            os.close(pin)
    finally:
        os.close(root)


def filesystem_uuid(fd):
    filesystem_type(fd)
    value = kernel_filesystem_uuid(fd)
    return _marker_uuid(fd) if value is None else value


def filesystem(fd, uuid, readonly=None):
    require(filesystem_uuid(fd) == uuid, 'filesystem_uuid')
    if readonly is not None:
        require(bool(os.fstatvfs(fd).f_flag & os.ST_RDONLY) == readonly, 'filesystem_readonly')


def measure(fd):
    flags = bytearray(8)
    fcntl.ioctl(fd, 0x80086601, flags, True)
    require(struct.unpack('Q', flags)[0] & 0x100000, 'object_not_verity')
    out = bytearray(struct.pack('HH', 0, 64) + bytes(64))
    fcntl.ioctl(fd, 0xc0046686, out, True)
    require(struct.unpack_from('HH', out) == (1, 32), 'measured_algorithm_size')
    return out[4:36].hex()


def enable(fd):
    arg = struct.pack('IIIIQIIQ11Q', 1, 1, 4096, 0, 0, 0, 0, 0, *([0]*11))
    fcntl.ioctl(fd, 0x40806685, arg)


def write_new(parent, path, data, mode=0o600):
    fd = os.open(name(path), os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC,
                 mode, dir_fd=parent)
    try:
        with os.fdopen(os.dup(fd), 'wb') as stream:
            stream.write(data)
            stream.flush()
        os.fchmod(fd, mode)
        os.fsync(fd)
    finally:
        os.close(fd)


def rename_new(source_fd, source, target_fd, target):
    # No overwrite and no recovery-by-replacement of committed generations.
    if LIBC.renameat2(source_fd, os.fsencode(source), target_fd, os.fsencode(target), 1) != 0:
        raise OSError(ctypes.get_errno(), 'rename_noreplace')


def read_json(parent, path, mode=0o600):
    fd = read_regular(parent, path, mode)
    try:
        data = read_all(fd, 1024*1024)
        value = json.loads(data)
        require(canonical(value) == data, 'noncanonical_control')
        return value
    finally:
        os.close(fd)


class Store:
    """Explicit trusted management context with an externally retained head.

    Activated generations are conservatively retained forever by v1. This makes
    receipt/recovery references impossible to discharge by an arbitrary boolean.
    Retirement can collect only a never-activated, never-referenced generation.
    A future explicit retention-discharge protocol requires a new version.
    """
    def __init__(self, root, control, policy_sha256, head):
        self.root, self.control = Path(root), Path(control)
        self.rfd, self.cfd = pin_directory(root), pin_directory(control)
        self.closed = False
        try:
            check_dir(self.rfd); check_dir(self.cfd)
            self.policy = read_json(self.cfd, 'policy')
            fields=('schema','store_id','filesystem_profile','filesystem_uuid','root_identity','control_identity','lease_identity')
            if self.policy.get('schema') in ('climax.execution-store/2', 'climax.execution-store/3'):
                fields += ('object_mode',)
                require(self.policy['object_mode'] == 0o555, 'object_mode')
            keys(self.policy, fields)
            require(self.policy['schema'] in ('climax.execution-store/1','climax.execution-store/2','climax.execution-store/3') and self.policy['filesystem_profile']=='ext4-verity-v1','policy_version')
            root_fields = ('filesystem_uuid','inode','uid','gid','mode') if self.stable_identity else ('device','inode','uid','gid','mode')
            keys(self.policy['root_identity'], root_fields)
            if self.stable_identity:
                require(self.policy['root_identity']['filesystem_uuid'] == self.policy['filesystem_uuid'], 'root_filesystem_binding')
            for key in ('control_identity', 'lease_identity'):
                keys(self.policy[key], ('device','inode','uid','gid','mode'))
            name(self.policy['store_id'])
            require(commitment(self.policy) == policy_sha256, 'policy_authority')
            check_dir(self.rfd, self.policy['root_identity'])
            check_dir(self.cfd, self.policy['control_identity'])
            filesystem(self.rfd, self.policy['filesystem_uuid'])
            self.lease = read_regular(self.cfd, 'lease', 0o600)
            require(identity(self.lease) == self.policy['lease_identity'], 'lease_identity')
            self.head = head
            self.check_head()
        except BaseException:
            self.close()
            raise

    def close(self):
        if not self.closed:
            for attr in ('lease', 'rfd', 'cfd'):
                if hasattr(self, attr): os.close(getattr(self, attr))
            self.closed = True

    def __enter__(self): return self
    def __exit__(self, *_): self.close()

    @staticmethod
    def initialize(root, control, store_id, filesystem_uuid, separated=False, *, stable_identity=False):
        require(type(separated) is bool, 'separated_profile')
        require(type(stable_identity) is bool and (not stable_identity or separated), 'stable_material_profile')
        name(store_id)
        require(re.fullmatch('[0-9a-f]{32}', filesystem_uuid), 'uuid_format')
        # Parent paths are pinned with no symlink traversal before either mkdir.
        rf = pin_directory(Path(root).parent); cf = pin_directory(Path(control).parent)
        try:
            filesystem(rf, filesystem_uuid, False)
            os.mkdir(name(Path(root).name), 0o700, dir_fd=rf)
            os.mkdir(name(Path(control).name), 0o700, dir_fd=cf)
        finally:
            os.close(rf); os.close(cf)
        rfd, cfd = pin_directory(root), pin_directory(control)
        try:
            check_dir(rfd); check_dir(cfd)
            for entry in ('generations', 'staging', 'quarantine'):
                os.mkdir(entry, 0o700, dir_fd=rfd)
            write_new(cfd, 'lease', b'')
            lease = read_regular(cfd, 'lease', 0o600)
            try: li = identity(lease)
            finally: os.close(lease)
            policy = dict(schema='climax.execution-store/1', store_id=store_id,
                          filesystem_profile='ext4-verity-v1', filesystem_uuid=filesystem_uuid,
                          root_identity=material_identity(rfd, filesystem_uuid) if stable_identity else identity(rfd),
                          control_identity=identity(cfd), lease_identity=li)
            if separated:
                policy['schema'] = 'climax.execution-store/3' if stable_identity else 'climax.execution-store/2'
                policy['object_mode'] = 0o555
            write_new(cfd, 'policy', canonical(policy))
            state = dict(schema='climax.execution-store-state/1', sequence=0, previous_sha256=None,
                         policy_sha256=commitment(policy), active=None, generations={}, retained={})
            write_new(cfd, 'head', canonical(state))
            os.fsync(rfd); os.fsync(cfd)
            for parent in (Path(root).parent, Path(control).parent):
                fd = pin_directory(parent)
                try: os.fsync(fd)
                finally: os.close(fd)
            return dict(policy_sha256=commitment(policy), head=commitment(state))
        finally:
            os.close(rfd); os.close(cfd)

    @property
    def object_mode(self):
        return self.policy.get('object_mode', 0o500)

    @property
    def stable_identity(self):
        return self.policy['schema'] == 'climax.execution-store/3'

    def material_identity(self, fd):
        require(identity(fd)['device'] == identity(self.rfd)['device'], 'material_current_device')
        return material_identity(fd, self.policy['filesystem_uuid']) if self.stable_identity else identity(fd)

    def check_head(self):
        self.state = read_json(self.cfd, 'head')
        keys(self.state, ('schema','sequence','previous_sha256','policy_sha256','active','generations','retained'))
        require(self.state['schema']=='climax.execution-store-state/1' and type(self.state['sequence']) is int
                and self.state['sequence']>=0, 'state_version')
        require(isinstance(self.state['generations'],dict) and len(self.state['generations'])<=64
                and isinstance(self.state['retained'],dict), 'state_bounds')
        require(commitment(self.state) == self.head and self.state['policy_sha256'] == commitment(self.policy),
                'recovery_floor_mismatch')

    @contextlib.contextmanager
    def exclusive(self, writable=True):
        fcntl.flock(self.lease, fcntl.LOCK_EX | fcntl.LOCK_NB)
        try:
            check_dir(self.rfd, self.policy['root_identity'])
            check_dir(self.cfd, self.policy['control_identity'])
            lease = read_regular(self.cfd, 'lease', 0o600)
            try: require(identity(lease) == self.policy['lease_identity'], 'lease_replaced')
            finally: os.close(lease)
            for path, expected, held in ((self.root, self.policy['root_identity'], self.rfd),
                                         (self.control, self.policy['control_identity'], self.cfd)):
                current = pin_directory(path)
                try:
                    check_dir(current, expected)
                    require(identity(current) == identity(held), 'directory_pin_changed')
                finally: os.close(current)
            self.check_head()
            filesystem(self.rfd, self.policy['filesystem_uuid'], False if writable else None)
            yield
        finally:
            fcntl.flock(self.lease, fcntl.LOCK_UN)

    def advance(self, state, fault=lambda _: None):
        state = dict(state, sequence=self.state['sequence']+1, previous_sha256=self.head)
        raw = canonical(state)
        # Preserve an interrupted publication. No automatic overwrite/retry.
        write_new(self.cfd, 'pending', raw)
        os.fsync(self.cfd)
        fault('before_activation')
        os.replace('pending', 'head', src_dir_fd=self.cfd, dst_dir_fd=self.cfd)
        fault('after_activation')
        os.fsync(self.cfd)
        self.state, self.head = state, sha(raw)
        return self.head

    def prepare(self, manifest, expected_manifest_sha256, sources, fault=lambda _: None):
        validate_manifest(manifest)
        require(commitment(manifest) == expected_manifest_sha256, 'manifest_authority')
        require(manifest['store_id'] == self.policy['store_id'], 'store_binding')
        require(set(sources) == set(manifest['objects']), 'source_set')
        generation = name(manifest['generation_id'])
        with self.exclusive():
            require(generation not in self.state['generations'], 'generation_collision')
            require(len(self.state['generations'])<64, 'generation_count')
            staging = open_beneath(self.rfd, 'staging', os.O_RDONLY | os.O_DIRECTORY)
            published = open_beneath(self.rfd, 'generations', os.O_RDONLY | os.O_DIRECTORY)
            try:
                os.mkdir(generation, 0o700, dir_fd=staging)
                gfd = open_beneath(staging, generation, os.O_RDONLY | os.O_DIRECTORY)
                try:
                    for key, expected in manifest['objects'].items():
                        source = read_regular(-100, str(Path(sources[key]).absolute()))
                        try:
                            before = os.fstat(source)
                            require(stat.S_IMODE(before.st_mode) & 0o111 and not before.st_mode & 0o6000,
                                    'source_execution_mode')
                            data = read_all(source)
                            fault('source_read')
                            after = os.fstat(source)
                            require((before.st_size, before.st_mtime_ns, before.st_ctime_ns) ==
                                    (after.st_size, after.st_mtime_ns, after.st_ctime_ns), 'source_changed')
                            require(descriptor(data, expected['role']) == expected, 'source_authority')
                        finally: os.close(source)
                        write_new(gfd, key, data, 0o700)
                        fd = read_regular(gfd, key, 0o700)
                        try:
                            require(descriptor(read_all(fd), expected['role']) == expected, 'copied_source_mismatch')
                            fault('before_verity')
                            enable(fd)
                            fault('after_verity')
                            require(measure(fd) == expected['verity_digest'], 'verity_mismatch')
                            require(sha(read_all(fd)) == expected['source_sha256'], 'verified_read_mismatch')
                            os.fchmod(fd, self.object_mode)
                            os.fsync(fd)
                        finally: os.close(fd)
                    raw = canonical(manifest)
                    write_new(gfd, 'manifest', raw, 0o600)
                    marker = read_regular(gfd, 'manifest', 0o600)
                    try:
                        enable(marker)
                        require(measure(marker) == expected_verity(raw), 'marker_verity')
                        os.fchmod(marker, 0o400)
                        os.fsync(marker)
                    finally: os.close(marker)
                    fault('before_generation_fsync'); os.fsync(gfd); fault('after_generation_fsync')
                    observation = self.verify_generation(gfd, manifest)
                    fault('before_publication')
                    rename_new(staging, generation, published, generation)
                    fault('after_publication')
                    os.fsync(published); os.fsync(staging); os.fsync(self.rfd)
                    new = json.loads(canonical(self.state))
                    new['generations'][generation] = dict(manifest=manifest, physical=observation, retired=False)
                    return self.advance(new, fault)
                finally: os.close(gfd)
            finally:
                os.close(staging); os.close(published)

    def verify_generation(self, gfd, manifest):
        check_dir(gfd)
        require(set(os.listdir(gfd)) == set(manifest['objects']) | {'manifest'}, 'generation_membership')
        marker = read_regular(gfd, 'manifest', 0o400)
        try:
            raw = canonical(manifest)
            require(read_all(marker) == raw and measure(marker) == expected_verity(raw), 'manifest_binding')
            marker_id = self.material_identity(marker)
        finally: os.close(marker)
        objects = {}
        for key, d in manifest['objects'].items():
            fd = read_regular(gfd, key, self.object_mode)
            try:
                require(measure(fd) == d['verity_digest'] and descriptor(read_all(fd), d['role']) == d,
                        'object_verification')
                objects[key] = self.material_identity(fd)
            finally: os.close(fd)
        return dict(generation=self.material_identity(gfd), manifest=marker_id, objects=objects)

    def activate(self, generation, fault=lambda _: None):
        name(generation)
        with self.exclusive(writable=False):
            filesystem(self.rfd, self.policy['filesystem_uuid'], True)
            record = self.state['generations'][generation]
            require(not record['retired'], 'generation_retired')
            if self.state['active'] is not None:
                old = self.state['generations'][self.state['active']]['manifest']
                require(old['compatibility'] == record['manifest']['compatibility'], 'rollback_incompatible')
            gfd = open_beneath(self.rfd, 'generations/'+generation, os.O_RDONLY | os.O_DIRECTORY)
            try:
                require(self.verify_generation(gfd, record['manifest']) == record['physical'], 'physical_generation_mismatch')
            finally: os.close(gfd)
            new = json.loads(canonical(self.state))
            new['active'] = generation
            new['retained'].setdefault(generation, []).append('activation-'+str(self.state['sequence']+1))
            self.advance(new, fault)
            return self.authority()

    def authority(self):
        self.check_head()
        require(self.state['active'] is not None, 'no_active_generation')
        record = self.state['generations'][self.state['active']]
        return dict(schema='climax.execution-authority/2' if self.stable_identity else 'climax.execution-authority/1', root=str(self.root), control=str(self.control),
                    policy=self.policy, head_sha256=self.head, sequence=self.state['sequence'],
                    generation=record['manifest'], physical=record['physical'])

    def recover(self):
        """Report incomplete work; never promote a generation from disk discovery."""
        with self.exclusive(writable=False):
            result = dict(head=self.head, incomplete=[], committed=[])
            for area in ('staging', 'generations', 'quarantine'):
                fd = open_beneath(self.rfd, area, os.O_RDONLY | os.O_DIRECTORY)
                try:
                    check_dir(fd)
                    for entry in sorted(os.listdir(fd)):
                        name(entry)
                        if area != 'generations' or entry not in self.state['generations']:
                            result['incomplete'].append(area+'/'+entry)
                        elif self.state['generations'][entry]['retired']:
                            result['incomplete'].append('retirement/'+entry)
                        else:
                            gfd = open_beneath(fd, entry, os.O_RDONLY | os.O_DIRECTORY)
                            try:
                                r = self.state['generations'][entry]
                                require(self.verify_generation(gfd, r['manifest']) == r['physical'], 'recovery_generation_mismatch')
                                result['committed'].append(entry)
                            finally: os.close(gfd)
                finally: os.close(fd)
            parent = open_beneath(self.rfd, 'generations', os.O_RDONLY | os.O_DIRECTORY)
            try: published = set(os.listdir(parent))
            finally: os.close(parent)
            require(all(g in published or r['retired'] for g,r in self.state['generations'].items()), 'committed_generation_missing')
            if 'pending' in os.listdir(self.cfd): result['incomplete'].append('control/pending')
            return result

    def retain(self, generation, reference):
        """Register a trusted standby/recovery reference; v1 never discharges it."""
        name(generation); name(reference)
        with self.exclusive(writable=False):
            require(generation in self.state['generations'], 'unknown_generation')
            record = self.state['generations'][generation]
            require(not record['retired'], 'generation_retired')
            gfd = open_beneath(self.rfd, 'generations/'+generation, os.O_RDONLY | os.O_DIRECTORY)
            try:
                require(self.verify_generation(gfd, record['manifest']) == record['physical'], 'retention_identity')
            finally: os.close(gfd)
            references = self.state['retained'].get(generation, [])
            if reference not in references:
                require(len(references) < 64, 'retention_bounds')
                new = json.loads(canonical(self.state))
                new['retained'].setdefault(generation, []).append(reference)
                self.advance(new)
            return dict(disposition='KEEP', references=self.state['retained'][generation], head=self.head)

    def retire(self, generation):
        name(generation)
        with self.exclusive():
            require(generation in self.state['generations'], 'unknown_generation')
            if generation == self.state['active'] or self.state['retained'].get(generation):
                return dict(disposition='KEEP', references=self.state['retained'].get(generation, []), head=self.head)
            r = self.state['generations'][generation]
            if not r['retired']:
                gfd = open_beneath(self.rfd, 'generations/'+generation, os.O_RDONLY | os.O_DIRECTORY)
                try:
                    require(self.verify_generation(gfd, r['manifest']) == r['physical'], 'retirement_identity')
                finally: os.close(gfd)
                # Durable retirement precedes unlink; the generation ID remains reserved.
                new = json.loads(canonical(self.state)); new['generations'][generation]['retired'] = True
                self.advance(new)
            try:
                gfd = open_beneath(self.rfd, 'generations/'+generation, os.O_RDONLY | os.O_DIRECTORY)
            except FileNotFoundError:
                return dict(disposition='REMOVED', head=self.head)
            try:
                check_dir(gfd, r['physical']['generation'])
                names = set(os.listdir(gfd))
                require(names <= set(r['manifest']['objects']) | {'manifest'}, 'retirement_unexpected_member')
                for entry in sorted(names):
                    fd = read_regular(gfd, entry, 0o400 if entry == 'manifest' else self.object_mode)
                    try:
                        expected = r['physical']['manifest'] if entry == 'manifest' else r['physical']['objects'][entry]
                        require(self.material_identity(fd) == expected, 'retirement_race')
                        expected_digest = expected_verity(canonical(r['manifest'])) if entry == 'manifest' else r['manifest']['objects'][entry]['verity_digest']
                        require(measure(fd) == expected_digest, 'retirement_verity')
                        os.unlink(entry, dir_fd=gfd)
                    finally: os.close(fd)
                os.fsync(gfd)
            finally: os.close(gfd)
            parent = open_beneath(self.rfd, 'generations', os.O_RDONLY | os.O_DIRECTORY)
            try: os.rmdir(generation, dir_fd=parent); os.fsync(parent)
            finally: os.close(parent)
            return dict(disposition='REMOVED', head=self.head)


def binding(authority, object_id):
    g = authority['generation']; d = g['objects'][object_id]
    stable = authority['policy']['schema'] == 'climax.execution-store/3'
    require(authority['schema'] == ('climax.execution-authority/2' if stable else 'climax.execution-authority/1'), 'authority_version_pairing')
    return dict(schema='climax.execution-binding/2' if stable else 'climax.execution-binding/1', store_id=g['store_id'], generation_id=g['generation_id'],
                generation_sha256=commitment(g), candidate_sha256=g['candidate_sha256'],
                activation_sha256=authority['head_sha256'], object_id=object_id,
                policy_sha256=commitment(authority['policy']),filesystem_uuid=authority['policy']['filesystem_uuid'],
                physical_generation=authority['physical']['generation'],physical_object=authority['physical']['objects'][object_id], **d)


def material(authority, object_id, index=0):
    value = binding(authority, object_id)
    return dict(ref=f'{value["schema"]}/{index}', digest=commitment(value))
