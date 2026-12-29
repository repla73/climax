"""Installer-owned launch allowlist; desired configuration never grants OS identity.

The installed wrapper verifies the release closure before passing its digest.
This module pins all launch identities, paths and native/provider destinations
before the privileged manager changes any instance. It does not provision them.
"""
from __future__ import annotations

import json
import os
from pathlib import Path
import re
import stat

from arch_gpt.configuration import decode


class LaunchPolicyError(ValueError):
    pass


def _need(value):
    if not value:
        raise LaunchPolicyError('connection_launch_policy_denied')


def _object(value):
    _need(isinstance(value, dict))
    return value


def directory(path, owners):
    path = Path(path)
    _need(path.is_absolute() and path.resolve(strict=True) == path)
    # Root first: an untrusted ancestor must never be used to inspect a lower
    # path and then be replaced between custody verification and use.
    for item in reversed((path, *path.parents)):
        info = item.lstat()
        _need(stat.S_ISDIR(info.st_mode) and info.st_uid in owners and not info.st_mode & 0o022)
    return path


def protected_json(path, uid, gid, mode, ancestors):
    path = Path(path)
    _need(path.is_absolute() and path.name not in {'.', '..'})
    directory(path.parent, ancestors)
    # An owner-writable path can become a FIFO between checks and open.
    # Acquire without blocking, then admit only the pinned regular descriptor.
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK)
    try:
        info = os.fstat(fd)
        _need(stat.S_ISREG(info.st_mode) and info.st_uid == uid and (gid is None or info.st_gid == gid)
              and stat.S_IMODE(info.st_mode) == mode and info.st_nlink == 1 and info.st_size <= 262144)
        raw = os.read(fd, 262145); after = os.fstat(fd)
        fields=('st_dev','st_ino','st_uid','st_gid','st_mode','st_nlink','st_size','st_mtime_ns','st_ctime_ns')
        _need(len(raw)==info.st_size and all(getattr(info,key)==getattr(after,key) for key in fields))
        return decode(raw)
    finally:
        os.close(fd)


def _under(path, root, owners):
    path, root = Path(path), Path(root)
    _need(path.is_absolute() and path != root and path.is_relative_to(root))
    directory(root, owners)
    directory(path.parent, owners)
    if path.exists() or path.is_symlink():
        _need(path.resolve(strict=True) == path)
    return path


class LaunchPolicy:
    def __init__(self, path, root, release_sha256, *, deployment_guard=None):
        self.deployment_guard = deployment_guard
        self.pin = PinnedFile(path)
        self.value = decode(self.pin.raw)
        value = self.value
        _need(set(value) in (POLICY_FIELDS, POLICY_FIELDS | {'runtime_host'}))
        _need(value['schema'] == 'climax.connection-launch-policy/1'
              and isinstance(release_sha256, str) and re.fullmatch('[0-9a-f]{64}', release_sha256)
              and value['release_sha256'] == release_sha256 and value['runtime_root'] == str(root))
        directory(root, {0})
        if deployment_guard is not None:
            deployment_guard.check()
            verify_release_clients(value, root, deployment_guard.release, deployment_guard.manifest)
            _need(value.get('runtime_host') == deployment_guard.activation.get('runtime_host'))
        config = _object(value['configuration'])
        _need(set(config) == {'path','uid','gid'} and type(config['uid']) is int and config['uid'] > 0
              and type(config['gid']) is int and config['gid'] >= 0)
        _need(isinstance(value['instances'], dict))
        seen = [set(), set(), set()]
        for identity, row in value['instances'].items():
            row=_object(row)
            _need(isinstance(identity, str) and re.fullmatch('[A-Za-z0-9][A-Za-z0-9._-]{0,127}', identity))
            _need(set(row) == {'provider','uid','gid','groups','projection','native','brokers','credential_root',
                              'audit_root','listen','endpoint','native_roots','openai','client','local_api'})
            _object(row['native']);_object(row['brokers'])
            _need(set(row['native']) == {'socket','uid','gid','application','application_generation'})
            _need(type(row['uid']) is int and row['uid'] > 0 and row['uid'] != config['uid']
                  and type(row['gid']) is int and row['gid'] >= 0
                  and row['groups'] == [row['native']['gid']] and row['uid'] != row['native']['uid'])
            for used, key in zip(seen, (row['uid'], row['projection'], row['native']['application'])):
                _need(key not in used); used.add(key)
            directory(row['credential_root'], {0, row['uid']})
            directory(row['audit_root'], {0, row['uid']})
            directory(Path(row['projection']).parent, {0, row['uid']})
            self._native_roots(row)

    @staticmethod
    def _native_roots(row):
        roots = _object(row['native_roots']);_object(roots.get('brokers'));_object(row['brokers'])
        _need(set(roots) == {'authority','brokers'} and set(roots['brokers']) == set(row['brokers']))
        for endpoint, root in [(row['native'], roots['authority']), *(
                (peer, roots['brokers'][host]) for host, peer in row['brokers'].items())]:
            _object(endpoint)
            _need(str(Path(endpoint['socket']).parent) == root)
            directory(root, {0, endpoint['uid']})
            _need(Path(root).stat().st_uid == endpoint['uid'])

    def configuration(self, path):
        config = self.value['configuration']
        _need(str(path) == config['path'])
        return protected_json(path, config['uid'], config['gid'], 0o600, {0, config['uid']})

    def check(self):
        self.pin.check()
        if self.deployment_guard is not None:self.deployment_guard.check()

    def close(self):
        self.pin.close()

    def verify(self, identity, row):
        if hasattr(self, 'pin'):self.check()
        try:
            return self._verify(identity, row)
        except (KeyError,TypeError,AttributeError) as exc:
            raise LaunchPolicyError('connection_launch_policy_denied') from exc

    def verify_reconciliation(self, desired):
        """Validate a whole selection under one live observation boundary.

        This never admits a process action. verify/check remain full checks for
        actual transitions; a legacy guard safely retains its full checking.
        """
        if hasattr(self, 'pin'):
            self.pin.check()
            if self.deployment_guard is not None:
                continuity=getattr(self.deployment_guard,'reconciliation_continuity',None)
                (continuity or self.deployment_guard.check)()
        try:
            for identity,row in desired.items():self._verify(identity,row)
        except (KeyError,TypeError,AttributeError) as exc:
            raise LaunchPolicyError('connection_launch_policy_denied') from exc

    def _verify(self, identity, row):
        row=_object(row)
        admitted = self.value['instances'].get(identity)
        _need(admitted is not None)
        settings = _object(row['settings']); boundary = _object(settings['boundary']); native = _object(settings['native'])
        _object(settings.get('brokers'));_object(row.get('instance'))
        _need(row['peer_uid'] == admitted['uid'] and boundary['uid'] == admitted['uid']
              and row['transport'] == admitted['provider'] and row['configuration_ref'] == admitted['projection']
              and row['application'] == admitted['native']['application'])
        _need(all(native.get(key) == value for key, value in admitted['native'].items())
              and settings.get('brokers') == admitted['brokers'])
        _need(set(admitted['native']) == {'socket','uid','gid','application','application_generation'})
        _need(not {'tunnel_client','tunnel_client_sha256','client','client_sha256'} & set(boundary))
        provider = admitted['provider']; connection = _object(settings['connection'])
        if provider == 'openai_tunnel':
            _need(admitted['listen'] is None and admitted['endpoint'] is None and admitted['local_api'] is None
                  and settings['authentication']['carriers']['chatgpt'] == admitted['openai'])
        else:
            _need(provider in {'cloudflare_tunnel','tailscale'} and admitted['openai'] is None
                  and connection['provider'] == provider and connection['instance'] == identity
                  and connection['listen'] == admitted['listen'] and connection['endpoint'] == admitted['endpoint'])
            if provider == 'cloudflare_tunnel':
                _need(admitted['local_api'] is None)
            else:
                _need(admitted['client'] is None and settings['authentication']['local_api'] == admitted['local_api'])
        self._native_roots(admitted)
        _under(boundary['audit_path'], admitted['audit_root'], {0, admitted['uid']})
        refs = _object(row['instance']['secret_refs'])
        for operation, ref in refs.items():
            ref=_object(ref)
            _need(set(ref) == {'provider','instance','operation','path'} and ref['provider'] == provider
                  and ref['instance'] == identity and ref['operation'] == operation)
            _under(ref['path'], admitted['credential_root'], {0, admitted['uid']})
        return admitted


# These descriptors come only from the installed root collection. Desired JSON
# contains no deployment paths or hashes and cannot manufacture this custody.
POLICY_FD_ENV = 'CLIMAX_PROVIDER_POLICY_FD'
LEASE_FD_ENV = 'CLIMAX_PROVIDER_LEASE_FD'
INSTANCE_ENV = 'CLIMAX_PROVIDER_INSTANCE'
POLICY_PATH = Path('/etc/climax/connection-launch-policy.json')
POLICY_FIELDS = {'schema','release_sha256','runtime_root','configuration','instances'}
ASSETS = {'openai_tunnel': 'runtime/openai/tunnel-client-runtime',
          'cloudflare_tunnel': 'runtime/cloudflared'}
_STAT_FIELDS = ('st_dev','st_ino','st_uid','st_gid','st_mode','st_nlink','st_size','st_mtime_ns','st_ctime_ns')


class PinnedFile:
    """Read-only measured file plus its protected path, retained until close."""
    def __init__(self, path, *, owner=0, modes=(0o644,), maximum=262144, fd=None, retain_bytes=True):
        self.path = Path(path)
        self.parents = []
        self.fd = None
        self.maximum = maximum
        self.retain_bytes = retain_bytes
        self.owners = {0,owner}
        directory(self.path.parent, self.owners)
        try:
            for parent in reversed((self.path.parent, *self.path.parent.parents)):
                handle = os.open(parent, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
                self.parents.append((parent, handle, os.fstat(handle)))
            self.fd = os.dup(fd) if fd is not None else os.open(self.path,
                os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK)
            self.info = os.fstat(self.fd)
            _need(stat.S_ISREG(self.info.st_mode) and self.info.st_uid == owner
                  and stat.S_IMODE(self.info.st_mode) in modes and self.info.st_nlink == 1
                  and self.info.st_size <= maximum)
            self.measurement = self._read()
            self.raw = self.measurement if retain_bytes else None
            self.check()
        except BaseException:
            self.close()
            raise

    def _read(self):
        if self.retain_bytes:
            data = os.pread(self.fd, self.maximum + 1, 0)
            _need(len(data) == self.info.st_size)
            return data
        import hashlib
        digest=hashlib.sha256();offset=0
        while offset < self.info.st_size:
            data=os.pread(self.fd,min(1048576,self.info.st_size-offset),offset)
            _need(bool(data));digest.update(data);offset+=len(data)
        _need(not os.pread(self.fd,1,offset))
        return digest.hexdigest()

    def _check_custody(self, ancestors=None):
        _need(self.fd is not None)
        # Only one synchronous background pass shares named ancestor reads.
        # Every original held descriptor is still checked; no proof escapes or
        # survives an await, process transition or the second custody barrier.
        for path, handle, info in self.parents:
            actual = None if ancestors is None else ancestors.get(path)
            if actual is None:
                actual=path.lstat()
                if ancestors is not None:ancestors[path]=actual
            held = os.fstat(handle)
            _need(stat.S_ISDIR(actual.st_mode) and actual.st_uid in self.owners and not actual.st_mode & 0o022
                  and all(getattr(actual,key)==getattr(info,key)==getattr(held,key)
                          for key in _STAT_FIELDS[:5]))
        for info in (self.path.lstat(), os.fstat(self.fd)):
            _need(all(getattr(info,key) == getattr(self.info,key) for key in _STAT_FIELDS))

    def check(self):
        self._check_custody()
        _need(self._read() == self.measurement)
        self._check_custody()

    def close(self):
        if self.fd is not None:
            os.close(self.fd); self.fd = None
        for _, handle, _ in self.parents:
            os.close(handle)
        self.parents = []


def verify_release_clients(value, root, release, manifest):
    """The selected package inventory, never desired input, supplies code pins."""
    release = Path(release)
    rows = manifest.get('files')
    _need(isinstance(rows, list))
    files = {row['path']:row for row in rows}
    _need(len(files) == len(rows))
    product = 'climax' if 'product-version.json' in files else 'arch-gpt'
    _need(Path(root) == release / 'runtime/python/share' / product
          and value['runtime_root'] == str(root))
    for admitted in value['instances'].values():
        provider = admitted['provider']
        if provider == 'tailscale':
            _need(admitted['client'] is None)
        else:
            _need(provider in ASSETS)
            asset = files.get(ASSETS[provider])
            _need(asset is not None and type(asset['mode']) is int and asset['mode'] in {0o555,0o755}
                  and re.fullmatch('[0-9a-f]{64}',asset['sha256']) is not None)
            _need(admitted['client'] == {'path':str(release / ASSETS[provider]),'sha256':asset['sha256']})


def inherited_deployment_fds(source=None):
    """Descriptors are passed to every Climax-controlled surviving child."""
    source = os.environ if source is None else source
    result = []
    for key in (POLICY_FD_ENV, LEASE_FD_ENV):
        if key in source:
            raw = source[key]
            _need(isinstance(raw,str) and raw.isdecimal() and str(int(raw)) == raw and 3 <= int(raw) <= 1048576)
            fd = int(raw)
            _need(stat.S_ISREG(os.fstat(fd).st_mode))
            result.append(fd)
    _need(not result or len(result) == 2)
    return tuple(result)


def deployment_environment(source=None):
    source = os.environ if source is None else source
    inherited_deployment_fds(source)
    return {key:source[key] for key in (POLICY_FD_ENV,LEASE_FD_ENV,INSTANCE_ENV) if key in source}


def _runtime_api(release, manifest, pins):
    """Load only the fixed, manifested ABI validator bytes in a private namespace.

    The validator can probe a changed OS using the manifested closure module. Every module and the registry stay pinned with the deployment.
    """
    import builtins
    import hashlib
    from types import ModuleType
    names = ('release_compatibility', 'platform_contract', 'elf_contract', 'runtime_contract', 'release_closure', 'runtime_host')
    inventory = {row['path']: row for row in manifest['files']}
    sources = {}
    for name in [*(name + '.py' for name in names), 'linux-targets.json']:
        row = inventory.get(name)
        _need(isinstance(row, dict))
        held = PinnedFile(release / name, modes=(0o444, 0o644), maximum=1024*1024)
        pins.append(held)
        _need(hashlib.sha256(held.raw).hexdigest() == row['sha256'] and len(held.raw) == row['bytes'])
        sources[name] = held.raw
    modules = {name: ModuleType(name) for name in names}
    def fixed_import(name, globals=None, locals=None, fromlist=(), level=0):
        if level == 0 and name in modules:
            return modules[name]
        return builtins.__import__(name, globals, locals, fromlist, level)
    for name in names:
        module = modules[name]
        module.__file__ = str(release / (name + '.py'))
        module.__dict__['__builtins__'] = dict(vars(builtins), __import__=fixed_import)
        exec(compile(sources[name + '.py'], module.__file__, 'exec'), module.__dict__)
    _need(modules['platform_contract'].REGISTRY_RAW == sources['linux-targets.json'])
    for held in pins:
        held.check()
    return modules['runtime_host']


class ProviderDeployment:
    """A worker consumes only the root's measured current deployment projection.

    The collection holds the native shared activation guard. Its guardian and
    Climax-controlled children retain the inherited lease until their scopes end.
    The official OpenAI client owns the stdio child edge; that child also checks
    the fixed root projection and actual parent image on each request.
    """
    def __init__(self, root, settings, *, source=None, require_lease=True):
        import hashlib
        source = os.environ if source is None else source
        handles = inherited_deployment_fds(source)
        if require_lease:
            _need(len(handles) == 2)
        self.policy = self.manifest = self.locator = None
        self.lease_fd = None
        self.lease_stamp = self.lease_path = None
        self._observation_active=False
        self._observation_failed=False
        self._observation_identity=(os.getpid(),os.getuid(),os.geteuid())
        self.assets = []
        self.runtime_pins = []
        self.runtime_api = self.runtime_host = None
        try:
            policy_path = Path(os.readlink(f'/proc/self/fd/{handles[0]}')) if handles else POLICY_PATH
            _need(policy_path == POLICY_PATH)
            self.policy = PinnedFile(policy_path, fd=handles[0] if handles else None)
            value = decode(self.policy.raw)
            _need(set(value) in (POLICY_FIELDS, POLICY_FIELDS | {'runtime_host'})
                  and value['schema'] == 'climax.connection-launch-policy/1'
                  and value['runtime_root'] == str(root))
            release = Path(root).parents[3]
            self.manifest = PinnedFile(release / 'manifest.json', modes=(0o444,0o644), maximum=16*1024*1024)
            _need(hashlib.sha256(self.manifest.raw).hexdigest() == value['release_sha256'])
            manifest = json.loads(self.manifest.raw)
            self.release, self.release_manifest = release, manifest
            verify_release_clients(value,root,release,manifest)
            matches = [(name,row) for name,row in value['instances'].items()
                       if row['uid'] == os.getuid() and row['native']['application'] == settings['native']['application']]
            _need(len(matches) == 1)
            self.identity, self.row = matches[0]
            _need(source.get(INSTANCE_ENV,self.identity) == self.identity
                  and all(settings['native'].get(key) == item for key,item in self.row['native'].items())
                  and settings['boundary']['uid'] == self.row['uid']
                  and settings['brokers'] == self.row['brokers'])
            if self.row['provider'] == 'openai_tunnel':
                _need(settings['authentication']['carriers']['chatgpt'] == self.row['openai'])
            else:
                connection=settings['connection']
                _need(connection['instance'] == self.identity and connection['provider'] == self.row['provider']
                      and connection['endpoint'] == self.row['endpoint'] and connection['listen'] == self.row['listen'])
            _need(not {'tunnel_client','tunnel_client_sha256','client','client_sha256'} & set(settings['boundary']))
            self.locator = PinnedFile('/etc/climax/installation.json')
            locator = decode(self.locator.raw)
            _need(locator['schema'] == 'climax.installation-locator/1'
                  and locator['accounts']['host']['uid'] == settings['native']['uid']
                  and locator['layout']['launch_policy'] == str(POLICY_PATH))
            if handles:
                lease = os.fstat(handles[1])
                expected_lock = str(Path(locator['layout']['host_root']) / 'lifecycle/writer.lock')
                _need(stat.S_ISREG(lease.st_mode) and lease.st_uid == settings['native']['uid']
                      and stat.S_IMODE(lease.st_mode) == 0o600 and lease.st_nlink == 1 and lease.st_size == 0
                      and os.readlink(f'/proc/self/fd/{handles[1]}') == expected_lock)
                # The host-private lifecycle directory is deliberately inaccessible
                # after the backend UID drop. Retain the already inherited open
                # description; do not invent pathname access or a new lease.
                self.lease_fd=os.dup(handles[1]);self.lease_path=expected_lock
                self.lease_stamp=tuple(getattr(lease,key) for key in _STAT_FIELDS)
                self._check_lease()
            self.handles = handles
            self.client = self.row['client']
            if self.client is not None:
                held = PinnedFile(self.client['path'], modes=(0o555,0o755), maximum=512*1024*1024, retain_bytes=False)
                self.assets.append(held)
                _need(held.measurement == self.client['sha256'])
            if 'runtime_host_contract' in manifest:
                self.runtime_host = value.get('runtime_host')
                _need(isinstance(self.runtime_host, dict))
                selected = self.runtime_host.get('features')
                feature = {'openai_tunnel':'openai', 'cloudflare_tunnel':'cloudflare', 'tailscale':'tailscale'}[self.row['provider']]
                _need(isinstance(selected, list) and {'core', feature} <= set(selected))
                self.runtime_api = _runtime_api(release, manifest, self.runtime_pins)
            else:
                _need('runtime_host' not in value)
            self.admission_check()
            self._observation_active=True
        except BaseException:
            self.close()
            raise

    @property
    def client_fd(self):
        _need(self.client is not None)
        return self.assets[0].fd

    def check(self):
        _need(not self._observation_failed)
        self.policy.check(); self.manifest.check(); self.locator.check()
        for asset in [*self.assets, *self.runtime_pins]:
            asset.check()
        for fd in self.handles:
            _need(stat.S_ISREG(os.fstat(fd).st_mode))
        if self.lease_fd is not None:self._check_lease()

    def _check_lease(self):
        _need(self.lease_fd is not None)
        for fd in (self.lease_fd,self.handles[1] if hasattr(self,'handles') else self.lease_fd):
            info=os.fstat(fd)
            _need(tuple(getattr(info,key) for key in _STAT_FIELDS)==self.lease_stamp
                and os.readlink(f'/proc/self/fd/{fd}')==self.lease_path)

    def background_continuity(self):
        """Live-scope immutable custody, only for background reconciliation.

        Mutable policy/locator and inherited lease stay exact. Full check and
        admission_check retain byte verification at every actual request edge.
        """
        try:
            _need(self._observation_active and not self._observation_failed and
                  self._observation_identity==(os.getpid(),os.getuid(),os.geteuid()))
            if self.lease_fd is None:
                # Standalone compatibility has no managed immutable lease.
                self.check()
                return
            pins=[self.policy,self.locator,self.manifest,*self.assets,*self.runtime_pins]
            ancestors={}
            for pin in pins:pin._check_custody(ancestors)
            for pin in [self.policy,self.locator]:_need(pin._read()==pin.measurement)
            self._check_lease()
            for fd in self.handles:_need(stat.S_ISREG(os.fstat(fd).st_mode))
            ancestors={}
            for pin in pins:pin._check_custody(ancestors)
        except BaseException:
            self._observation_failed=True
            raise

    def admission_check(self):
        # External OS paths are dispatch-time evidence. Keeping a live provider
        # or serving its original owner's recovery never calls this method.
        self.check()
        if self.runtime_api is not None:
            self.runtime_api.validate(self.release, self.release_manifest, self.runtime_host,
                                      features=self.runtime_host['features'])
        self.check()

    def close(self):
        self._observation_active=False
        if self.lease_fd is not None:os.close(self.lease_fd);self.lease_fd=None
        for item in (self.policy,self.manifest,self.locator,*self.assets,*self.runtime_pins):
            if item is not None:item.close()
        self.assets = []
        self.runtime_pins = []
