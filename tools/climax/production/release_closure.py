"""Read-only offline current-package or actual candidate/fallback verification.

No network, service calls, store readers, grant issuance or fallback selection.
Admitted manifest digests and owner requirements are explicit inputs. A passing
check is a necessary preflight, not a substitute for activation/fault evidence.
"""
import argparse
from contextlib import contextmanager, ExitStack
import hashlib
import json
import os
from os import lstat
from pathlib import Path
import selectors
import stat
import struct
import subprocess
import time
import platform_contract

from release_compatibility import DIGEST, need, require_current, require_native_capabilities, require_pair, validate_policy, capability_arguments


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(',', ':'), ensure_ascii=False, allow_nan=False).encode()


def digest(raw):
    return hashlib.sha256(raw).hexdigest()


def file_digest(path, size=None):
    """Stream images and archives. Avoid a 256 KiB hash buffer for each tiny file."""
    with path.open('rb') as stream:
        if size is not None and size < 262144:
            return digest(stream.read(size + 1))
        return hashlib.file_digest(stream, 'sha256').hexdigest()


def relative_path(value):
    # Linux inventory names are POSIX paths. Reject non-canonical components
    # before constructing a Path, including leading, repeated or trailing '/'.
    need(isinstance(value, str) and '\x00' not in value
         and not {'', '.', '..'}.intersection(value.split('/')), 'package_path')
    return value


def regular(root, name, maximum=None, *, _ancestor_paths=None):
    path = root / relative_path(name)
    # Reuse only lexical names. A sibling may have changed any binding.
    parent = path.parent
    ancestors = _ancestor_paths.get(parent) if _ancestor_paths is not None else None
    if ancestors is None:
        ancestors = tuple(map(os.fspath, reversed(path.parents)))
        if _ancestor_paths is not None:
            _ancestor_paths[parent] = ancestors
    for ancestor in ancestors:
        need(not stat.S_ISLNK(os.lstat(ancestor).st_mode), 'package_symlink')
    st = path.lstat()
    need(not stat.S_ISLNK(st.st_mode), 'package_symlink')
    need(stat.S_ISREG(st.st_mode) and st.st_nlink == 1, 'package_nonregular')
    need(maximum is None or st.st_size <= maximum, 'package_size_limit')
    return path, st


def package_entries(root):
    """Enumerate without following links or silently skipping unreadable directories."""
    pending = [root]
    while pending:
        parent = pending.pop()
        with os.scandir(parent) as entries:
            for entry in entries:
                if entry.is_dir(follow_symlinks=False):
                    pending.append(entry.path)
                yield entry.path


def package_directories(root):
    """Children before parents for durability barriers."""
    directories = [Path(name) for name in package_entries(root) if stat.S_ISDIR(os.lstat(name).st_mode)]
    yield from reversed(directories)
    yield root


_UNPINNED = object()


def load(path, limit=16 * 1024 * 1024, *, expected=_UNPINNED, identity_error='manifest_identity'):
    with path.open('rb') as stream:
        raw = stream.read(limit + 1)
    need(len(raw) <= limit, 'package_size_limit')
    if expected is not _UNPINNED:
        need(digest(raw) == expected, identity_error)
    value = json.loads(raw)
    need(canonical(value) == raw, 'canonical_configuration_required')
    return value


ROOT_READABLE = 'root-owned-readable/1'


def code_modes(manifest):
    layout = manifest.get('code_layout')
    need(layout in [None, ROOT_READABLE], 'release_code_layout')
    return (0o444, 0o555) if layout == ROOT_READABLE else (0o400, 0o500)


def _installed_code_snapshot(package):
    """Identity only, never a reusable substitute for content verification."""
    snapshot = {}
    ancestors = tuple(package.parents)
    # Finish enumeration before observing metadata, including on failure.
    paths = [*map(os.fspath, ancestors), os.fspath(package), *package_entries(package)]
    for index, path in enumerate(paths):
        info = lstat(path)
        need(not stat.S_ISLNK(info.st_mode) and info.st_uid == 0 and not info.st_mode & 0o022,
             'root_code_custody')
        if stat.S_ISDIR(info.st_mode):
            need(info.st_mode & 0o055 == 0o055, 'system_code_directory_mode')
        # Ancestors can have unrelated children; retain their custody and inode
        # identity without treating unrelated sibling writes as package changes.
        stamp = (info.st_dev, info.st_ino, info.st_uid, info.st_gid, info.st_mode)
        if index >= len(ancestors):
            stamp += (info.st_nlink, info.st_size, info.st_mtime_ns, info.st_ctime_ns)
        snapshot[path] = stamp
    return snapshot


def _verification_identity():
    """A scope is usable only by its creating process and credentials."""
    return (os.getpid(), os.getuid(), os.geteuid(), os.getgid(), os.getegid(), tuple(sorted(os.getgroups())))


class _InstalledCodeScope:
    def __init__(self, package, expected, before, manifest, identity):
        self._package = package
        self._expected = expected
        self._before = before
        self._manifest = canonical(manifest)
        self._identity = identity
        self._closed = False

    def __reduce__(self):
        raise TypeError('installed_code_scope_not_serializable')

    def _live(self):
        need(not self._closed, 'installed_code_scope_closed')
        need(_verification_identity() == self._identity, 'installed_code_scope_identity_changed')

    @property
    def manifest(self):
        self._live()
        return json.loads(self._manifest)

    def _recheck(self, package=None, expected=None):
        self._live()
        need(package is None or Path(package).absolute() == self._package, 'installed_code_changed')
        need(expected is None or expected == self._expected, 'installed_code_changed')
        need(_installed_code_snapshot(self._package) == self._before, 'installed_code_changed')
        self._live()

    def check(self, package=None, expected=None):
        """Recheck bindings and return a copy, never mutable scope state."""
        self._recheck(package, expected)
        return json.loads(self._manifest)


@contextmanager
def installed_code_scope(package, expected):
    """One full release hash followed by explicit invocation-local checks.

    Exact inventory and existing custody metadata, including file ctime, bind
    the hash pass to every later check. Root tampering is outside the trusted
    host model; ordinary owners cannot restore inode ctime after writes. No
    positive result survives a closed scope, fork or credential transition.
    """
    package = Path(package).absolute()
    identity = _verification_identity()
    before = _installed_code_snapshot(package)
    manifest = verify_release(package, expected)
    need(manifest.get('code_layout') == ROOT_READABLE, 'system_code_layout_required')
    scope = _InstalledCodeScope(package, expected, before, manifest, identity)
    try:
        scope._recheck()
        yield scope
        scope._recheck()
    finally:
        scope._closed = True


class _VerifiedCatalogue:
    """Complete child-local content proofs; never serialized admission input."""
    def __init__(self, releases, retained, scopes):
        self._releases=Path(releases).absolute();self._retained=tuple(retained)
        self._scopes=dict(scopes);self._identity=_verification_identity();self._closed=False

    def __reduce__(self):
        raise TypeError('installed_code_scope_not_serializable')

    def _binding(self, releases, retained):
        need(not self._closed,'installed_code_scope_closed')
        need(_verification_identity()==self._identity,'installed_code_scope_identity_changed')
        need(Path(releases).absolute()==self._releases and tuple(retained)==self._retained,
             'installed_code_changed')

    def scope(self, package, expected):
        self._binding(self._releases,self._retained)
        need(expected in self._retained and Path(package).absolute()==self._releases/expected,
             'installed_code_changed')
        return self._scopes.get(expected) # Legacy roots retain independent fresh verification.

    def check(self, releases=None, retained=None):
        self._binding(self._releases if releases is None else releases,
                      self._retained if retained is None else retained)
        for identity, scope in self._scopes.items():
            scope._recheck(self._releases / identity, identity)
        self._binding(self._releases,self._retained)


@contextmanager
def verified_catalogue(releases, retained):
    """One content pass per modern root, held through the caller's publication.

    A preliminary manifest selects ONLY the legacy/modern verification route.
    Every modern proof is still made by installed_code_scope; integrity failure
    never falls back. Legacy roots retain their original independent validators.
    """
    releases=Path(releases).absolute();retained=tuple(retained)
    need(retained and len(retained)==len(set(retained))
         and all(isinstance(v,str) and DIGEST.fullmatch(v) for v in retained),'retained_roots')
    with ExitStack() as held:
        scopes={}
        for identity in retained:
            package=releases/identity
            if load(package/'manifest.json').get('code_layout')==ROOT_READABLE:
                scopes[identity]=held.enter_context(installed_code_scope(package,identity))
        # No behavior/API change for the existing legacy-only activation path.
        catalogue=_VerifiedCatalogue(releases,retained,scopes) if scopes else None
        try:
            yield catalogue
            if catalogue is not None:catalogue.check()
        finally:
            if catalogue is not None:catalogue._closed=True


@contextmanager
def installed_code_verification(package, expected):
    """Backward-compatible manifest-yield API for one checked code scope."""
    with installed_code_scope(package, expected) as scope:
        yield scope.manifest


def verify_installed_code(package, expected):
    """Standalone installed custody verification, without a reusable cache."""
    with installed_code_verification(package, expected) as manifest:
        return manifest


class _ReadonlyCustody:
    """Held-name proof for one observation, never execution admission.

    The trusted installer owns code bytes. This bounded observer reads the
    selected manifest and small mutable records, not the payload inventory.
    It deliberately does not detect pre-existing, root-owned payload corruption.
    Descriptors, ancestor/name proofs and the process/credential identity live
    only until this scope closes; no positive result is reusable after fork.
    """
    def __init__(self, anchor=Path('/')):
        self.anchor = Path(anchor).absolute()
        self.identity = self._identity()
        self.directories = {}
        self.files = {}
        self.missing = {}
        self.closed = False

    @staticmethod
    def _identity():
        return (os.getpid(), os.getuid(), os.geteuid(), os.getgid(), os.getegid(), tuple(sorted(os.getgroups())))

    @staticmethod
    def _stamp(info, *, file=False):
        result = (info.st_dev, info.st_ino, info.st_uid, info.st_gid, info.st_mode)
        return result + (info.st_nlink, info.st_size, info.st_mtime_ns, info.st_ctime_ns) if file else result

    def _live(self):
        need(not self.closed and self._identity() == self.identity, 'readonly_observation_identity_changed')

    def directory(self, path, owners):
        self._live()
        path = Path(path)
        need(path.is_absolute() and '..' not in path.parts and path.is_relative_to(self.anchor), 'readonly_observation_path')
        current = self.anchor
        for name in (None, *path.relative_to(self.anchor).parts):
            parent = None if name is None else self.directories[current][0]
            if name is not None:current = current / name
            if current not in self.directories:
                fd = os.open(current if name is None else name,
                             os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=parent)
                self.directories[current] = (fd, self._stamp(os.fstat(fd)), parent, name)
            fd = self.directories[current][0]
            info = os.fstat(fd)
            need(stat.S_ISDIR(info.st_mode) and info.st_uid in owners and not info.st_mode & 0o022,
                 'readonly_directory_custody')
        return fd

    def pin(self, path, *, uid, mode, limit, owners):
        self._live()
        path = Path(path);parent = self.directory(path.parent, owners)
        if path not in self.files:
            fd = os.open(path.name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC, dir_fd=parent)
            self.files[path] = (fd, self._stamp(os.fstat(fd), file=True), parent)
        fd = self.files[path][0];info = os.fstat(fd)
        need(stat.S_ISREG(info.st_mode) and info.st_uid == uid and info.st_nlink == 1
             and stat.S_IMODE(info.st_mode) == mode and 0 <= info.st_size <= limit,
             'readonly_file_custody')
        self.check()
        return fd

    def read(self, path, *, uid, mode, limit, owners):
        fd = self.pin(path, uid=uid, mode=mode, limit=limit, owners=owners)
        os.lseek(fd, 0, os.SEEK_SET)
        with os.fdopen(fd, 'rb', closefd=False) as file:raw = file.read(limit + 1)
        need(len(raw) == os.fstat(fd).st_size and len(raw) <= limit, 'readonly_file_changed')
        self.check()
        return raw

    def absent(self, path, owners):
        """Prove absence without following a pending/foreign entry."""
        path = Path(path);parent = self.directory(path.parent, owners)
        try:os.stat(path.name, dir_fd=parent, follow_symlinks=False)
        except FileNotFoundError:
            self.missing[path] = parent
            return True
        return False

    def check(self):
        self._live()
        for path, (fd, before, parent, name) in self.directories.items():
            named = os.stat(path if name is None else name, dir_fd=parent, follow_symlinks=False)
            need(self._stamp(os.fstat(fd)) == self._stamp(named) == before, 'readonly_directory_changed')
        for path, (fd, before, parent) in self.files.items():
            named = os.stat(path.name, dir_fd=parent, follow_symlinks=False)
            need(self._stamp(os.fstat(fd), file=True) == self._stamp(named, file=True) == before,
                 'readonly_file_changed')
        for path, parent in self.missing.items():
            try:os.stat(path.name, dir_fd=parent, follow_symlinks=False)
            except FileNotFoundError:continue
            raise ValueError('readonly_observation_changed')

    def __enter__(self):return self

    def __exit__(self, kind, value, traceback):
        try:
            if kind is None:self.check()
        finally:
            self.closed = True
            for fd, *_ in reversed(list(self.files.values()) + list(self.directories.values())):os.close(fd)


def _installed_manifest_observation(custody, package, expected, *, root_uid=0):
    """Trusted installed selection only. Never call this to admit an effect."""
    package = Path(package).absolute();owners = {root_uid}
    need(isinstance(expected, str) and DIGEST.fullmatch(expected), 'manifest_digest')
    raw = custody.read(package / 'manifest.json', uid=root_uid, mode=0o444,
                       limit=16 * 1024 * 1024, owners=owners)
    for path, (fd, *_) in custody.directories.items():
        if path == package or path in package.parents:
            need(os.fstat(fd).st_mode & 0o055 == 0o055, 'system_code_directory_mode')
    manifest = json.loads(raw)
    need(canonical(manifest) == raw and digest(raw) == expected, 'manifest_identity')
    need(manifest.get('schema') == 'climax.linux-release/1' and manifest.get('code_layout') == ROOT_READABLE,
         'system_code_layout_required')
    need(manifest.get('platform') in platform_contract.REGISTRY['targets'], 'release_platform')
    need(isinstance(manifest.get('files'), list) and len(manifest['files']) <= 65536, 'release_inventory')
    inventory = {}
    for row in manifest['files']:
        need(isinstance(row, dict) and set(row) == {'path', 'bytes', 'mode', 'sha256'}, 'inventory_fields')
        name = relative_path(row['path'])
        need(name != 'manifest.json' and name not in inventory, 'duplicate_file')
        need(type(row['bytes']) is int and row['bytes'] >= 0 and type(row['mode']) is int
             and row['mode'] in code_modes(manifest), 'inventory_value')
        need(isinstance(row['sha256'], str) and DIGEST.fullmatch(row['sha256']), 'inventory_digest')
        inventory[name] = row
    runtime = manifest.get('runtime_python')
    need(isinstance(runtime, dict) and set(runtime) == {'path', 'sha256'}, 'runtime_python_identity')
    python = relative_path(runtime['path'])
    need(python in inventory and inventory[python]['sha256'] == runtime['sha256']
         and inventory[python]['mode'] == 0o555, 'runtime_python_identity')
    # Pin exactly the code selected for the readonly facade/operator exec. The
    # manifest is the measured deployment contract; other payloads are not read.
    for name in (python, 'facade.py', 'setup.py'):
        need(name in inventory, 'readonly_entrypoint_missing')
        row = inventory[name]
        fd = custody.pin(package / name, uid=root_uid, mode=row['mode'], limit=row['bytes'], owners=owners)
        need(os.fstat(fd).st_size == row['bytes'], 'readonly_entrypoint_changed')
    return manifest


def verify_inventory(package, seen):
    actual = set()
    prefix = os.path.join(package, '')
    for file in package_entries(package):
        mode = os.lstat(file).st_mode
        need(not stat.S_ISLNK(mode), 'package_symlink')
        if stat.S_ISDIR(mode):
            need(not mode & 0o022, 'package_directory_unprotected')
            continue
        actual.add(file.removeprefix(prefix))
    need(actual == seen | {'manifest.json'}, 'package_inventory')


def verify_release(package, expected):
    package = Path(package).absolute()
    need(isinstance(expected, str) and DIGEST.fullmatch(expected), 'manifest_digest')
    info = package.lstat()
    need(stat.S_ISDIR(info.st_mode) and not info.st_mode & 0o022, 'package_directory_unprotected')
    ancestor_paths = {}
    path, _ = regular(package, 'manifest.json', 16 * 1024 * 1024, _ancestor_paths=ancestor_paths)
    manifest = load(path, expected=expected)
    need(manifest.get('schema') == 'climax.linux-release/1', 'release_format')
    need(manifest.get('platform') in platform_contract.REGISTRY['targets'], 'release_platform')
    need(isinstance(manifest.get('files'), list), 'release_inventory')
    modes = code_modes(manifest)
    seen = set()
    for row in manifest['files']:
        need(isinstance(row, dict) and set(row) == {'path', 'bytes', 'mode', 'sha256'}, 'inventory_fields')
        name = row['path']
        need(isinstance(name, str), 'package_path')  # regular checks each component
        need(name != 'manifest.json' and name not in seen, 'duplicate_file')
        seen.add(name)
        need(type(row['bytes']) is int and row['bytes'] >= 0 and type(row['mode']) is int and row['mode'] in modes, 'inventory_value')
        need(isinstance(row['sha256'], str) and DIGEST.fullmatch(row['sha256']), 'inventory_digest')
        file, st = regular(package, name, _ancestor_paths=ancestor_paths)
        reason = 'package_file_identity:' + name
        need(st.st_size == row['bytes'] and stat.S_IMODE(st.st_mode) == row['mode'], reason)
        need(file_digest(file, st.st_size) == row['sha256'], reason)
    verify_inventory(package, seen)
    return manifest


def require_runtime_closure(package, manifest, *, probe=True, predecessor=False):
    files = {row['path']: row for row in manifest['files']}
    need('runtime-closure.json' in files, 'runtime_closure_missing')
    closure = load(Path(package) / 'runtime-closure.json', expected=files['runtime-closure.json']['sha256'],
                   identity_error='runtime_closure_identity')
    need(set(closure) == {'schema', 'layout', 'platform', 'required_files', 'host_dependencies', 'unresolved', 'providers'}, 'runtime_closure_fields')
    need(closure['schema'] == 'climax.runtime-closure/2' and closure['layout'] == 'climax.private-runtime/1' and closure['platform'] == manifest['platform'], 'runtime_closure_platform')
    need(closure['unresolved'] == [], 'runtime_closure_incomplete')
    required = closure['required_files']
    need(isinstance(required, list) and required and len(required) == len(set(required)), 'runtime_closure_files')
    need(all(relative_path(name) in files for name in required), 'runtime_closure_asset_missing')
    need(closure['host_dependencies'] == manifest.get('host_dependencies'), 'runtime_closure_host_pins')
    for row in closure['host_dependencies']:
        need(set(row) == {'path', 'sha256'} and isinstance(row['path'], str) and Path(row['path']).is_absolute() and '..' not in Path(row['path']).parts and isinstance(row['sha256'], str) and DIGEST.fullmatch(row['sha256']), 'runtime_host_pin')
    from runtime_contract import tunnel_clients
    need(set(closure['providers']) == {'tailscale', *tunnel_clients(manifest)}, 'provider_closure')
    for provider in closure['providers']:
        item = closure['providers'][provider]
        need(set(item) == {'artifacts', 'host_shared', 'credential_policy'}, 'provider_closure_fields')
        need(item['credential_policy'] == 'external-scoped-reference', 'package_secret_policy')
        need(isinstance(item['artifacts'], list) and item['artifacts'] and all(name in files for name in item['artifacts']), 'provider_artifact_missing:' + provider)
        need(item['host_shared'] == (['tailscaled-localapi'] if provider == 'tailscale' else []), 'provider_ownership')
    from runtime_contract import runtime_contract
    runtime_contract(package, manifest, probe=probe, predecessor=predecessor)
    return closure


def compiled_capabilities(binary, timeout=10, *, include_raw=False, store_format=None):
    """Run only the maintained read-only metadata verb, with bounded framing."""
    arguments = ['--reader-capabilities'] if store_format is None else capability_arguments('broker', store_format)
    child = subprocess.Popen([str(binary), *arguments], stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                             env={'PATH': '/usr/bin:/bin', 'LANG': 'C', 'LC_ALL': 'C'})
    raw = bytearray()
    deadline = time.monotonic() + timeout
    try:
        with selectors.DefaultSelector() as events:
            events.register(child.stdout, selectors.EVENT_READ)
            while True:
                need(events.select(max(0, deadline - time.monotonic())), 'native_capability_timeout')
                chunk = os.read(child.stdout.fileno(), 65536)
                if not chunk:
                    break
                raw.extend(chunk)
                need(len(raw) <= 1_048_580, 'native_capability_limit')
        need(child.wait(timeout=max(0.01, deadline - time.monotonic())) == 0, 'native_capability_failed')
        need(len(raw) >= 4 and struct.unpack('!I', raw[:4])[0] == len(raw) - 4, 'native_capability_frame')
        def unique(pairs):
            value={}
            for key,item in pairs:
                need(key not in value,'native_capability_duplicate_key');value[key]=item
            return value
        def invalid_constant(value):raise ValueError('native_capability_json')
        value=json.loads(raw[4:],object_pairs_hook=unique,parse_constant=invalid_constant)
        return {'response':value,'frame_hex':bytes(raw).hex()} if include_raw else value
    finally:
        if child.poll() is None:
            child.kill()
        child.wait()
        child.stdout.close()


NATIVE = {'broker': 'bin/climax-broker-service', 'supervisor': 'bin/climax-supervisor-service', 'authority': 'bin/climax-authority'}


def _retained_manifests(releases, selected, retained, catalogue=None):
    need(isinstance(retained, list) and bool(retained), 'retained_roots')
    need(all(isinstance(identity, str) and DIGEST.fullmatch(identity) for identity in retained), 'retained_digest')
    need(len(retained) == len(set(retained)) and all(identity in retained for identity in selected), 'retained_roots')
    if catalogue is not None:
        need(isinstance(catalogue,_VerifiedCatalogue),'installed_code_changed')
        catalogue._binding(releases,retained)
    manifests = {}
    for identity in retained:
        package = Path(releases) / identity
        scope=catalogue.scope(package,identity) if catalogue is not None else None
        manifests[identity] = scope.check(package,identity) if scope is not None else verify_release(package, identity)
    return manifests


def _compiled_policy(releases, identity, manifest, read_capabilities):
    package = Path(releases) / identity
    entry = next((row for row in manifest['files'] if row['path'] == 'compatibility.json'), None)
    need(entry is not None, 'compatibility_missing')
    policy = validate_policy(load(package / 'compatibility.json', expected=entry['sha256'],
                                  identity_error='compatibility_identity'), allow_legacy=False)
    # Requirements are owner facts, not permission to omit an entire shipped
    # native domain from the independent current/pair verifier.
    need(set(policy['domains']) == set(NATIVE), 'native_capability_domains')
    require_runtime_closure(package, manifest)
    for domain in policy['domains']:
        need(domain in NATIVE, 'native_domain_unsupported:' + domain)
        relative = NATIVE[domain]
        need(any(row['path'] == relative and row['mode'] == code_modes(manifest)[1] for row in manifest['files']), 'native_image_missing:' + domain)
        store_format = policy['domains'][domain]['store_format']
        query = {'store_format': store_format} if domain == 'broker' and store_format != 'climax.broker-store/1' else {}
        require_native_capabilities(policy, domain, read_capabilities(package / relative, **query))
    return policy


def verify_current(releases, current, requirements, retained, *, read_capabilities=compiled_capabilities, catalogue=None):
    """Verify one real selected closure; report no fallback and no authorization.

    The caller still proves an eligible fresh or existing installation and
    supplies independent qualification before any activation or native write.
    """
    need(isinstance(current, str) and DIGEST.fullmatch(current), 'manifest_digest')
    manifests = _retained_manifests(releases, [current], retained, catalogue)
    policy = _compiled_policy(releases, current, manifests[current], read_capabilities)
    result = require_current(policy, requirements)
    if catalogue is not None:catalogue.check(releases,retained)
    return dict(result, current=current, retained=sorted(retained), offline_closure_verified=True,
                required_qualification='current-reader-and-interrupted-transition-real-process-fixtures')


def verify_pair(releases, candidate, fallback, requirements, retained, *, read_capabilities=compiled_capabilities, catalogue=None):
    """Verify the exact retained closure and actual compiled metadata of both builds."""
    need(candidate != fallback, 'distinct_fallback_required')
    need(all(isinstance(identity, str) and DIGEST.fullmatch(identity) for identity in [candidate, fallback]), 'manifest_digest')
    manifests = _retained_manifests(releases, [candidate, fallback], retained, catalogue)
    policies = [_compiled_policy(releases, identity, manifests[identity], read_capabilities) for identity in [candidate, fallback]]
    need(manifests[candidate]['platform'] == manifests[fallback]['platform'] and manifests[candidate]['profile'] == manifests[fallback]['profile'], 'fallback_target_mismatch')
    result = require_pair(*policies, requirements)
    if catalogue is not None:catalogue.check(releases,retained)
    # Do not label static metadata as post-expansion boot/crash qualification.
    return dict(result, candidate=candidate, fallback=fallback, retained=sorted(retained), offline_closure_verified=True,
                activation_authorized=False, required_qualification='post-expansion-and-interrupted-transition-real-process-fixtures')


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--releases', required=True, type=Path)
    selected = p.add_mutually_exclusive_group(required=True)
    selected.add_argument('--candidate')
    selected.add_argument('--current')
    p.add_argument('--fallback')
    p.add_argument('--requirements', required=True, type=Path)
    p.add_argument('--requirements-sha256', required=True)
    p.add_argument('--retain', action='append', default=[])
    args = p.parse_args()
    requirements = load(args.requirements, expected=args.requirements_sha256, identity_error='requirements_identity')
    need((args.current is None) == (args.fallback is not None), 'explicit_pair_or_current_required')
    if args.current is not None:
        result = verify_current(args.releases, args.current, requirements,
                                list(dict.fromkeys([args.current, *args.retain])))
    else:
        result = verify_pair(args.releases, args.candidate, args.fallback, requirements,
                             list(dict.fromkeys([args.candidate, args.fallback, *args.retain])))
    print(canonical(result).decode())


if __name__ == '__main__':
    main()
