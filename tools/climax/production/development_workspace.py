"""One cooperative development writer, one source tree and one Cargo target.

This is not binary reuse or installation authority. Cargo runs normally. Existing
outputs and failed/interrupted work require explicit evidence-preserving operator
disposition; no old candidate, cache, or failure evidence is automatically erased.
Size admission is a preflight/headroom check, NOT a filesystem quota.
"""
import fcntl
import argparse
import hashlib
import json
import os
from pathlib import Path
import shutil
import signal
import stat
import subprocess
import time
import uuid

SCHEMA = 'climax.development-workspace/1'
GENERATED = ('packages/ingress/bundle', 'src/arch_gpt/_climax_verity',
             'build', 'src/arch_gpt.egg-info')
CHECKOUT_SCHEMA = 'climax.development-checkout/1'
# Exact setuptools package-data inputs whose source modes survive copying.
# The regression binds this list to pyproject.toml; do not broaden to all src/.
COPIED_PACKAGE_DATA = frozenset('src/arch_gpt/native_kernel/pi_driver/' + name
    for name in ('driver.mjs', 'package.json', 'pi-dependency-lock.json'))
GIT_ENV = {'GIT_DIR': '/dev/null', 'GIT_CONFIG_NOSYSTEM': '1',
           'GIT_CONFIG_GLOBAL': '/dev/null', 'GIT_CONFIG_SYSTEM': '/dev/null'}
ACCOUNT_VENDOR = 'packages/workspace/vendor/pi-ai-staged/'
ACCOUNT_ASSETS = frozenset(ACCOUNT_VENDOR + 'dist/auth/oauth/' + module + suffix
    for module in ('device-code', 'openai-codex') for suffix in ('.js', '.js.map', '.d.ts', '.d.ts.map'))


def need(ok, code):
    if not ok:
        raise ValueError(code)


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(',', ':'), allow_nan=False).encode()


def digest(raw):
    return hashlib.sha256(raw).hexdigest()


def traversal_failed(error):
    raise error


def write_new(path, raw):
    with Path(path).open('xb') as stream:
        stream.write(raw); stream.flush(); os.fsync(stream.fileno())
    sync_directory(Path(path).parent)


def sync_directory(path):
    fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
    try: os.fsync(fd)
    finally: os.close(fd)


def plain_directory(path):
    path = Path(path)
    need(path.is_absolute() and path.resolve(strict=True) == path, 'workspace_directory_alias')
    info = path.stat()
    need(stat.S_ISDIR(info.st_mode) and info.st_uid == os.getuid()
         and not info.st_mode & 0o022, 'workspace_directory_custody')
    return path


def files(root):
    """Closed regular-file inventory; never traverse a symlink or special file."""
    root = Path(root); result = {}
    if not root.exists():
        need(not root.is_symlink(), 'workspace_generated_alias')
        return result
    need(root.is_dir() and not root.is_symlink(), 'workspace_generated_type')
    for directory, names, leaves in os.walk(root, followlinks=False, onerror=traversal_failed):
        for name in names + leaves:
            path = Path(directory)/name; info = path.lstat()
            need(stat.S_ISDIR(info.st_mode) or stat.S_ISREG(info.st_mode), 'workspace_generated_type')
            need(info.st_uid == os.getuid() and not info.st_mode & 0o022, 'workspace_generated_custody')
            if stat.S_ISREG(info.st_mode):
                need(info.st_nlink == 1, 'workspace_generated_hardlink')
                result[path.relative_to(root).as_posix()] = {'sha256': digest(path.read_bytes()),
                    'bytes': info.st_size, 'mode': stat.S_IMODE(info.st_mode)}
    return result


def allocated(root):
    """Count physical project entries once; do not follow directory aliases."""
    total = 0; seen = set()
    for directory, names, leaves in os.walk(root, followlinks=False, onerror=traversal_failed):
        for path in [Path(directory), *(Path(directory)/name for name in names + leaves)]:
            info = path.lstat(); key = (info.st_dev, info.st_ino)
            if key not in seen:
                seen.add(key); total += info.st_blocks * 512
    return total


def checkout_inventory(source):
    """Account for the full checkout, including dirty/untracked files and modes.

    Git control pointers are read as bytes, never followed. Git-derived build
    inputs are not supported; ordinary discovery is disabled in child tools.
    Only independently verified npm inputs and fixed producer outputs are apart.
    """
    rows = []
    for directory, names, leaves in os.walk(source, followlinks=False, onerror=traversal_failed):
        relative = Path(directory).relative_to(source)
        for name in names[:]:
            key = (relative/name).as_posix()
            if key in ('node_modules', *GENERATED):
                names.remove(name)
            else:
                need(not (Path(directory)/name).is_symlink(), 'workspace_source_alias')
                need(key != '.git', 'workspace_git_directory_requires_explicit_binding')
        for name in leaves:
            path = Path(directory)/name; key = (relative/name).as_posix()
            if key == 'node_modules': continue
            info = path.lstat()
            need(stat.S_ISREG(info.st_mode) and info.st_nlink == 1, 'workspace_source_type')
            # Setuptools preserves these package-data modes in build/lib. Reject
            # unsafe inputs before compiling, rather than failing only at the
            # generated-output custody guard. Never normalize source modes.
            need(key not in COPIED_PACKAGE_DATA or not info.st_mode & 0o022,
                 'workspace_package_source_writable:' + key)
            raw = path.read_bytes()
            if key == '.git':
                need(len(raw) <= 4096 and raw.startswith(b'gitdir: ') and raw.count(b'\n') <= 1
                     and b'\0' not in raw, 'workspace_git_pointer')
            rows.append({'path': key, 'sha256': digest(raw), 'mode': stat.S_IMODE(info.st_mode)})
    return {'schema': CHECKOUT_SCHEMA, 'files': sorted(rows, key=lambda row: row['path'])}


class Session:
    def __init__(self, root, source, project, reserve, limit, *, checkout_manifest=None, checkout_sha256=None, defer_project_accounting=False, project_accounting_known_incomplete=False):
        self.root = Path(root).absolute(); self.source = Path(source).absolute()
        self.project = Path(project).absolute(); self.reserve = reserve; self.limit = limit
        self.held = []; self.attempt = None; self.done = False; self.bound = None
        self.defer_project_accounting = defer_project_accounting
        self.project_accounting_known_incomplete = project_accounting_known_incomplete
        self.command_index = 0
        self.checkout_path = None if checkout_manifest is None else Path(checkout_manifest).absolute()
        self.checkout_sha256 = checkout_sha256; self.checkout = None; self.checkout_raw = None
        self.build_prefixes = ()
        self.retained_assets = None
        self.work = self.root/'work'; self.output = self.root/'candidate'
        self.pending = self.root/'pending.json'; self.state_path = self.root/'cache-context.json'

    def budget(self):
        if self.defer_project_accounting:
            need(shutil.disk_usage(self.project).free >= self.reserve, 'workspace_free_space')
            return None
        used = allocated(self.project)
        need(used + self.reserve <= self.limit, 'workspace_project_budget')
        need(shutil.disk_usage(self.project).free >= self.reserve, 'workspace_free_space')
        return used

    def final_accounting(self):
        # Resource reporting only; never a source/cache/integrity admission bypass.
        report = {'schema': 'climax.deferred-project-accounting/1',
                  'boundary': 'after_producer_cleanup_before_cache_commit',
                  'project_limit_bytes': self.limit, 'reserve_bytes': self.reserve}
        if self.project_accounting_known_incomplete:
            # The operator already documented denied accounting traversal. Do not
            # touch those paths again, or turn an unknown total into a zero.
            report.update(status='unavailable', allocated_bytes=None,
                          over_project_limit=None, reason='prior_access_denial',
                          traversal_attempted=False)
            write_new(self.attempt/'project-accounting.json', canonical(report))
            return
        try:
            used = allocated(self.project)
            report.update(status='measured', allocated_bytes=used,
                          over_project_limit=used > self.limit)
        except OSError as error:
            # Do not retry denied paths or silently count them as zero.
            report.update(status='unavailable', allocated_bytes=None,
                          over_project_limit=None, error_type=type(error).__name__, errno=error.errno)
        write_new(self.attempt/'project-accounting.json', canonical(report))

    def __enter__(self):
        need(os.getuid() == os.geteuid() != 0, 'workspace_owner')
        need(type(self.defer_project_accounting) is bool
             and type(self.project_accounting_known_incomplete) is bool, 'workspace_accounting_argument')
        need(not self.project_accounting_known_incomplete or self.defer_project_accounting,
             'workspace_incomplete_requires_deferred_accounting')
        need(type(self.reserve) is int and self.reserve > 0 and type(self.limit) is int and self.limit > 0,
             'workspace_budget_arguments')
        for path in (self.project, self.source, self.root):
            plain_directory(path)
        need(self.source.is_relative_to(self.project) and self.root.is_relative_to(self.project)
             and not self.root.is_relative_to(self.source) and not self.source.is_relative_to(self.root),
             'workspace_layout')
        try:
            # Directory-inode locks avoid replacing/unlinking a lock file. All
            # cooperative source mutators must also lock the source directory.
            for path in sorted((self.root, self.source)):
                fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
                self.held.append((fd, path, os.fstat(fd)))
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            need(not self.pending.exists() and not self.pending.is_symlink(), 'workspace_interrupted_requires_disposition')
            need(not self.output.exists() and not self.output.is_symlink(), 'workspace_candidate_requires_retirement')
            for name in GENERATED:
                need(not (self.source/name).exists() and not (self.source/name).is_symlink(),
                     'workspace_generated_requires_disposition:' + name)
            self.budget()
            for path in (self.work, self.root/'evidence'):
                if not path.exists(): path.mkdir(mode=0o700)
                plain_directory(path)
            need(not (self.work/'wheel').exists() and not (self.work/'wheel').is_symlink(),
                 'workspace_wheel_requires_disposition')
            need({path.name for path in self.work.iterdir()} <= {'cargo', 'home'},
                 'workspace_work_requires_disposition')
            if (self.work/'home').exists() or (self.work/'home').is_symlink():
                plain_directory(self.work/'home')
                need(not any((self.work/'home').iterdir()), 'workspace_home_requires_disposition')
            self.attempt = self.root/'evidence'/uuid.uuid4().hex
            self.attempt.mkdir(mode=0o700)
            sync_directory(self.attempt.parent)
            write_new(self.pending, canonical({'schema': SCHEMA, 'attempt': self.attempt.name,
                'source': str(self.source), 'work': str(self.work), 'candidate': str(self.output),
                **({'project_accounting': 'deferred', 'project_limit_bytes': self.limit,
                    'reserve_bytes': self.reserve,
                    'known_incomplete': self.project_accounting_known_incomplete} if self.defer_project_accounting else {})}))
            return self
        except BaseException:
            self.close()
            raise

    def close(self):
        for fd, _, _ in reversed(self.held): os.close(fd)
        self.held.clear()

    def __exit__(self, kind, error, traceback):
        try:
            if self.attempt is not None and not self.done:
                # Leave pending, outputs, and compile cache untouched. A failed
                # attempt cannot be mistaken for a valid reusable cache context.
                write_new(self.attempt/'failed.json', canonical({'schema': SCHEMA,
                    'exception': None if kind is None else kind.__name__,
                    'requires_explicit_disposition': True}))
        finally:
            self.close()

    def configure(self, args):
        need(args.source == self.source and args.scratch == self.work and args.out == self.output,
             'workspace_fixed_paths')
        need(args.native_reuse is None and args.stage_reuse is None and args.cargo_cache is None,
             'workspace_not_artifact_reuse')
        need(self.checkout_path is not None and self.checkout_sha256 is not None,
             'workspace_checkout_manifest_required')
        need(self.checkout_path.resolve(strict=True).is_relative_to(self.project)
             and not self.checkout_path.resolve().is_relative_to(self.source), 'workspace_checkout_manifest_location')
        self.checkout_raw = self.checkout_path.read_bytes()
        need(digest(self.checkout_raw) == self.checkout_sha256, 'workspace_checkout_manifest_identity')
        self.checkout = json.loads(self.checkout_raw)
        need(set(self.checkout) == {'schema', 'files'} and self.checkout['schema'] == CHECKOUT_SCHEMA,
             'workspace_checkout_manifest_format')
        need(canonical(self.checkout) == self.checkout_raw, 'workspace_checkout_manifest_canonical')
        # Exact equality with a constructed inventory validates row structure,
        # duplicates, canonical relative paths, types, modes and all membership.
        need(self.checkout == checkout_inventory(self.source), 'workspace_checkout_changed')
        write_new(self.attempt/'checkout.json', self.checkout_raw)
        for name in ('archive_cache', 'npm_cache', 'cargo_home', 'toolchain_roots',
                     'source_manifest', 'runtime_lock', 'build_lock'):
            path = Path(getattr(args, name)).absolute()
            need(path.resolve(strict=True).is_relative_to(self.project), 'workspace_external_input:' + name)
        modules = self.source/'node_modules'
        if modules.exists() or modules.is_symlink():
            need(modules.resolve(strict=True).is_relative_to(self.project), 'workspace_external_node_modules')

    def record_inputs(self, admitted, roots, prefixes):
        need(all(Path(value).resolve(strict=True).is_relative_to(self.project) for value in roots.values()),
             'workspace_external_toolchain')
        self.build_prefixes = prefixes
        for name, raw in admitted.items():
            write_new(self.attempt/(name + '.json'), raw)

    def verify_source(self, snapshot):
        expected = {row['path']: row['sha256'] for row in snapshot['files']}
        if self.checkout is not None:
            need(digest(self.checkout_path.read_bytes()) == self.checkout_sha256,
                 'workspace_checkout_manifest_changed')
            observed = checkout_inventory(self.source)
            need(observed == self.checkout, 'workspace_checkout_changed')
            complete = {row['path']: row['sha256'] for row in observed['files']}
            need(all(complete.get(name) == sha for name, sha in expected.items()),
                 'workspace_build_source_changed')
            admitted_assets = self.verify_retained_assets(expected, complete)
            # A complete inventory is not permission to smuggle additional code
            # into Cargo/setuptools/esbuild discovery. Preserve the old build
            # manifest's admitted source scopes; metadata/docs/tests elsewhere
            # are additional measured inputs, not arbitrary ignored files.
            need(not any(name.startswith(self.build_prefixes) or name in ('setup.py', 'setup.cfg', 'MANIFEST.in')
                         for name in complete.keys() - expected.keys() - admitted_assets), 'workspace_unlisted_build_input')
            need(not any(name == generated or name.startswith(generated + '/')
                         for name in complete for generated in GENERATED), 'workspace_generated_is_source')
            return
        observed = set()
        for directory, names, leaves in os.walk(self.source, followlinks=False, onerror=traversal_failed):
            relative = Path(directory).relative_to(self.source)
            for name in names[:]:
                path = relative/name
                if path.as_posix() in ('node_modules', *GENERATED):
                    names.remove(name)
                else:
                    need(not (self.source/path).is_symlink(), 'workspace_source_alias')
            for name in leaves:
                path = relative/name; key = path.as_posix()
                if key == 'node_modules': continue  # Independently verified npm closure.
                need(key in expected, 'workspace_unlisted_source:' + key)
                info = (self.source/path).lstat()
                need(stat.S_ISREG(info.st_mode) and info.st_nlink == 1, 'workspace_source_type')
                need(key not in COPIED_PACKAGE_DATA or not info.st_mode & 0o022,
                     'workspace_package_source_writable:' + key)
                need(digest((self.source/path).read_bytes()) == expected[key], 'source_changed:' + key)
                observed.add(key)
        need(observed == set(expected), 'workspace_source_membership')
        need(not any(name == generated or name.startswith(generated + '/')
                     for name in expected for generated in GENERATED), 'workspace_generated_is_source')

    def verify_retained_assets(self, expected, complete):
        """The exact tracked Account overlay is source evidence, not build debris.

        The ordinary build manifest authenticates its lock. Only these eight
        lock-backed paths can additionally remain in the full dev checkout;
        source_file/default copy_snapshot exclusions are deliberately unchanged.
        """
        present = ACCOUNT_ASSETS & complete.keys()
        if not present:
            self.retained_assets = None
            return set()
        need(present == ACCOUNT_ASSETS, 'workspace_account_asset_set')
        lock_path = ACCOUNT_VENDOR + 'overlay-lock.json'
        need(lock_path in expected and complete.get(lock_path) == expected[lock_path],
             'workspace_account_lock_unbound')
        raw = (self.source/lock_path).read_bytes()
        need(digest(raw) == expected[lock_path], 'workspace_account_lock_changed')
        def pairs(values):
            result = {}
            for key, value in values:
                need(key not in result, 'workspace_account_lock_duplicate')
                result[key] = value
            return result
        lock = json.loads(raw, object_pairs_hook=pairs)
        need(lock.get('schema') == 'climax.pi-native-overlay/1'
             and lock.get('package') == '@earendil-works/pi-ai' and lock.get('version') == '1.3.0',
             'workspace_account_lock_contract')
        rows = lock.get('outputs'); need(isinstance(rows, list), 'workspace_account_lock_outputs')
        outputs = {}
        for row in rows:
            need(isinstance(row, dict) and set(row) == {'path', 'bytes', 'sha256'}
                 and isinstance(row['path'], str) and row['path'] not in outputs,
                 'workspace_account_lock_outputs')
            outputs[row['path']] = row
        relative = {name.removeprefix(ACCOUNT_VENDOR) for name in ACCOUNT_ASSETS}
        need(set(outputs) == relative | {'package.json'}, 'workspace_account_lock_outputs')
        admitted = []
        for name in sorted(ACCOUNT_ASSETS):
            row = outputs[name.removeprefix(ACCOUNT_VENDOR)]
            need(type(row['bytes']) is int and row['bytes'] >= 0
                 and row['sha256'] == complete[name]
                 and (self.source/name).stat().st_size == row['bytes'], 'workspace_account_asset_changed')
            admitted.append({'path': name, 'bytes': row['bytes'], 'sha256': row['sha256']})
        self.retained_assets = {'lock_path': lock_path, 'lock_sha256': expected[lock_path], 'files': admitted}
        return set(ACCOUNT_ASSETS)

    def bind_cache(self, *, build_lock, runtime_lock, roots, cargo, npm, command, environment, snapshot):
        context = {'schema': SCHEMA, 'source': str(self.source), 'build_lock': digest(build_lock),
            'runtime_lock': digest(runtime_lock), 'roots': digest(roots), 'cargo': cargo, 'npm': npm,
            'command': command, 'environment': environment,
            'cargo_lock_sha256': digest((self.source/'Cargo.lock').read_bytes())}
        previous = None
        need(not (self.work/'cargo').is_symlink(), 'workspace_cache_alias')
        need(not self.state_path.is_symlink(), 'workspace_cache_context_alias')
        if self.state_path.exists():
            info = self.state_path.lstat()
            need(stat.S_ISREG(info.st_mode) and info.st_uid == os.getuid()
                 and not info.st_mode & 0o022 and info.st_nlink == 1, 'workspace_cache_context_custody')
            previous = json.loads(self.state_path.read_bytes())
            need(previous['context'] == context, 'workspace_cache_context_changed_requires_disposition')
        else:
            need(not (self.work/'cargo').exists(), 'workspace_unbound_cache')
        before = {} if previous is None else previous['source']
        after = ({row['path']: digest(canonical(row)) for row in self.checkout['files']}
                 if self.checkout is not None else {row['path']: row['sha256'] for row in snapshot['files']})
        # Removed inputs cannot be timestamp-repaired. Do not guess that Cargo's
        # previous dependency graph did not consume them.
        need(not (before.keys() - after.keys()), 'workspace_removed_source_requires_cache_disposition')
        changed = sorted(name for name in after if before.get(name) != after[name])
        latest = 0
        if (self.work/'cargo').exists():
            plain_directory(self.work/'cargo')
            for directory, names, leaves in os.walk(self.work/'cargo', followlinks=False, onerror=traversal_failed):
                for name in names + leaves:
                    path = Path(directory)/name; info = path.lstat()
                    need(stat.S_ISDIR(info.st_mode) or stat.S_ISREG(info.st_mode), 'workspace_cache_type')
                    need(info.st_uid == os.getuid() and not info.st_mode & 0o022, 'workspace_cache_custody')
                    latest = max(latest, info.st_mtime_ns)
        now = time.time_ns()
        need(now > latest, 'workspace_cache_clock_reversed')
        for name in changed:
            # A cold cache needs no timestamp repair. Git's inventoried control
            # pointer is read-only metadata, never a build input.
            if previous is None or name == '.git':
                continue
            path = self.source/name
            os.utime(path, ns=(path.stat().st_atime_ns, now), follow_symlinks=False)
            need(path.stat().st_mtime_ns > latest, 'workspace_source_timestamp_resolution')
        self.bound = {'context': context, 'source': after}
        write_new(self.attempt/'cache-input.json', canonical({'context': context,
            'previous_context_sha256': None if previous is None else digest(canonical(previous)),
            'changed_source': changed, 'source': after}))

    def run(self, command, *, cwd, env, **kwargs):
        self.budget()
        index = self.command_index; self.command_index += 1
        prefix = self.attempt/('command-%04d' % index)
        argv = [str(word) for word in command]
        write_new(prefix.with_suffix('.json'), canonical({'argv': argv, 'cwd': str(cwd), 'environment': env}))
        # File-backed logs avoid buffering potentially large compiler output.
        # Return captured text only when the assembler explicitly requests it.
        capture = kwargs.pop('capture_output', False)
        text = kwargs.pop('text', False)
        requested_stdout = kwargs.pop('stdout', None)
        need(not kwargs and requested_stdout in (None, subprocess.PIPE), 'workspace_command_options')
        with prefix.with_suffix('.stdout').open('xb') as stdout, prefix.with_suffix('.stderr').open('xb') as stderr:
            process = subprocess.Popen(argv, cwd=cwd, env=env, stdin=subprocess.DEVNULL,
                stdout=stdout, stderr=stderr, start_new_session=True)
            try:
                try:
                    start = Path('/proc/%d/stat' % process.pid).read_text().rpartition(')')[2].split()[19]
                except FileNotFoundError:
                    start = None  # A short-lived child may already have exited.
                write_new(prefix.with_suffix('.process.json'), canonical({'pid': process.pid,
                    'process_group': process.pid, 'start_ticks': start,
                    'boot_id': Path('/proc/sys/kernel/random/boot_id').read_text().strip()}))
                status = process.wait()
            except BaseException:
                try: os.killpg(process.pid, signal.SIGKILL)
                except ProcessLookupError: pass
                process.wait()
                raise
        write_new(prefix.with_suffix('.exit'), str(status).encode())
        self.budget()
        result = subprocess.CompletedProcess(argv, status)
        if capture or requested_stdout == subprocess.PIPE:
            result.stdout = prefix.with_suffix('.stdout').read_text() if text else prefix.with_suffix('.stdout').read_bytes()
        if capture:
            result.stderr = prefix.with_suffix('.stderr').read_text() if text else prefix.with_suffix('.stderr').read_bytes()
        result.check_returncode()
        return result

    def proof(self):
        need(self.bound is not None, 'workspace_cache_unbound')
        return {'schema': SCHEMA, 'attempt': self.attempt.name,
                'context_sha256': digest(canonical(self.bound['context'])),
                'checkout_manifest_sha256': self.checkout_sha256,
                'retained_source_assets': self.retained_assets,
                'cargo_ran_in_this_assembly': True, 'artifact_reuse': False}

    def write_provenance(self, output):
        need(self.checkout_raw is not None, 'workspace_checkout_manifest_required')
        write_new(Path(output)/'provenance/development-checkout.json', self.checkout_raw)

    def complete(self, identity):
        need(self.bound is not None, 'workspace_cache_unbound')
        for fd, path, before in self.held:
            named = path.stat()
            need((named.st_dev, named.st_ino) == (before.st_dev, before.st_ino)
                 == (os.fstat(fd).st_dev, os.fstat(fd).st_ino), 'workspace_directory_changed')
        self.budget()
        generated = {name: files(self.source/name) for name in GENERATED}
        wheel = files(self.work/'wheel')
        home = files(self.work/'home')
        write_new(self.attempt/'complete.json', canonical({'schema': SCHEMA,
            'candidate_manifest_sha256': identity, 'generated': generated, 'wheel': wheel, 'home': home}))
        # Only successful owned producer scratch is removed. Candidate artifacts,
        # logs, source versions/patches and failed outputs are never retired here.
        for name in GENERATED:
            path = self.source/name
            need(files(path) == generated[name], 'workspace_generated_changed')
            if path.exists(): shutil.rmtree(path)
        need(files(self.work/'wheel') == wheel, 'workspace_generated_changed')
        if (self.work/'wheel').exists(): shutil.rmtree(self.work/'wheel')
        need(files(self.work/'home') == home, 'workspace_generated_changed')
        if (self.work/'home').exists(): shutil.rmtree(self.work/'home')
        if self.defer_project_accounting: self.final_accounting()
        temporary = self.root/'cache-context.next'
        write_new(temporary, canonical(self.bound)); os.replace(temporary, self.state_path)
        # A durable new cache context must precede removal of the pending fence.
        # Otherwise power loss could pair a newer cache with an older source map.
        sync_directory(self.root)
        self.pending.unlink(); sync_directory(self.root); self.done = True


def main():
    parser = argparse.ArgumentParser(description='Measure the existing full checkout; not acceptance or source authentication.')
    parser.add_argument('action', choices=['capture-checkout'])
    parser.add_argument('--source', type=Path, required=True)
    parser.add_argument('--out', type=Path, required=True)
    args = parser.parse_args()
    source = plain_directory(args.source.absolute()); out = args.out.absolute()
    plain_directory(out.parent)
    need(not out.is_relative_to(source), 'workspace_checkout_manifest_location')
    fd = os.open(source, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        value = checkout_inventory(source)
        need(value == checkout_inventory(source), 'workspace_checkout_changed')
        raw = canonical(value); write_new(out, raw)
        print(json.dumps({'sha256': digest(raw), 'files': len(value['files']), 'qualification': 'measurement_only'}))
    finally:
        os.close(fd)


if __name__ == '__main__':
    main()
