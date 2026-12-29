"""Optional, pinned copy of a trusted build's Cargo cache. Never binary admission.

The origin receipt describes the prior build context, not every current cache
artifact. Capture hashes the selected cache's current bytes. The assembler still
cleans local packages in its private copy and runs its normal checked Cargo build.
"""
import argparse
from contextlib import contextmanager
import hashlib
import json
import os
from pathlib import Path
import re
import stat

SCHEMA = 'climax.cargo-cache-input/1'
LIMIT = 64 * 1024 * 1024
SELECTED = {'release', '.rustc_info.json', 'CACHEDIR.TAG'}


def need(ok, code):
    if not ok:
        raise ValueError(code)


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(',', ':'), allow_nan=False).encode()


def digest(raw):
    return hashlib.sha256(raw).hexdigest()


def parse(raw):
    def pairs(values):
        result = {}
        for key, value in values:
            need(key not in result, 'cargo_cache_duplicate_key')
            result[key] = value
        return result
    return json.loads(raw, object_pairs_hook=pairs,
                      parse_constant=lambda _: need(False, 'cargo_cache_json_constant'))


def identity(info):
    return {name: str(getattr(info, 'st_' + name)) for name in
            ('dev', 'ino', 'mode', 'uid', 'gid', 'nlink', 'size', 'mtime_ns', 'ctime_ns')}


def custody(info, name, *, directory=False):
    need(info.st_uid in (0, os.getuid()) and not info.st_mode & 0o7022,
         'cargo_cache_custody:' + name)
    need(stat.S_ISDIR(info.st_mode) if directory else stat.S_ISREG(info.st_mode),
         'cargo_cache_type:' + name)


def absolute(path):
    path = Path(path)
    need(path.is_absolute() and '..' not in path.parts and str(path) == os.fspath(path),
         'cargo_cache_absolute_path')
    return path


@contextmanager
def root_directory(path):
    """Hold and recheck all original directory bindings; never follow aliases."""
    path = absolute(path); held = []; bindings = []
    try:
        fd = os.open('/', os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
        held.append(fd); before = os.fstat(fd); custody(before, '/', directory=True)
        bindings.append((None, '/', fd, identity(before)))
        current = Path('/')
        for part in path.parts[1:]:
            child = os.open(part, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=fd)
            current /= part
            held.append(child); info = os.fstat(child); custody(info, str(current), directory=True)
            bindings.append((fd, part, child, identity(info))); fd = child
        yield fd
        for parent, name, child, original in bindings:
            current = os.fstat(child)
            # Parent contents can legitimately change while a new build scratch
            # is created. Pin custody/inode, not unrelated directory timestamps.
            fields = ('dev', 'ino', 'mode', 'uid', 'gid')
            need(all(identity(current)[key] == original[key] for key in fields), 'cargo_cache_ancestor_changed')
            if parent is not None:
                named = os.stat(name, dir_fd=parent, follow_symlinks=False)
                need(all(identity(named)[key] == original[key] for key in fields), 'cargo_cache_ancestor_changed')
    finally:
        for fd in reversed(held):
            os.close(fd)


def read_file(path):
    path = absolute(path)
    with root_directory(path.parent) as parent:
        fd = os.open(path.name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC, dir_fd=parent)
        try:
            info = os.fstat(fd); custody(info, str(path)); need(info.st_size <= LIMIT, 'cargo_cache_manifest_size')
            chunks = []; size = 0
            while block := os.read(fd, min(1024 * 1024, LIMIT + 1 - size)):
                chunks.append(block); size += len(block); need(size <= LIMIT, 'cargo_cache_manifest_size')
            need(identity(info) == identity(os.fstat(fd)) == identity(os.stat(path.name, dir_fd=parent, follow_symlinks=False)),
                 'cargo_cache_manifest_changed')
            return b''.join(chunks)
        finally:
            os.close(fd)


def inventory(root, destination=None):
    """Measure/copy only the native release profile; no shared destination inode."""
    root = absolute(root); result = []
    with root_directory(root) as root_fd:
        def visit(fd, relative, target):
            info = os.fstat(fd); custody(info, relative or '/', directory=True)
            names = sorted(os.listdir(fd))
            selected = [name for name in names if relative or name in SELECTED]
            if not relative:
                need('release' in selected, 'cargo_cache_release_missing')
            result.append({'path': relative, 'kind': 'directory', 'identity': identity(info)})
            need(len(result) <= 200000, 'cargo_cache_entry_limit')
            for name in selected:
                need(name not in ('.', '..') and '/' not in name and '\x00' not in name, 'cargo_cache_path')
                path = name if not relative else relative + '/' + name
                need(len(Path(path).parts) <= 64, 'cargo_cache_depth')
                before = os.stat(name, dir_fd=fd, follow_symlinks=False)
                is_dir = stat.S_ISDIR(before.st_mode); custody(before, path, directory=is_dir)
                flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK
                if is_dir:
                    flags |= os.O_DIRECTORY
                child = os.open(name, flags, dir_fd=fd)
                try:
                    need(identity(before) == identity(os.fstat(child)), 'cargo_cache_changed:' + path)
                    output = None if target is None else target / name
                    if is_dir:
                        if output is not None:
                            output.mkdir(mode=0o700)
                        visit(child, path, output)
                    else:
                        value = hashlib.sha256(); size = 0
                        out = None if output is None else os.open(output, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_CLOEXEC, 0o600)
                        try:
                            while block := os.read(child, 1024 * 1024):
                                size += len(block); need(size <= before.st_size, 'cargo_cache_changed:' + path)
                                value.update(block)
                                if out is not None:
                                    remaining = memoryview(block)
                                    while remaining:
                                        written = os.write(out, remaining); need(written > 0, 'cargo_cache_short_write')
                                        remaining = remaining[written:]
                            need(size == before.st_size, 'cargo_cache_changed:' + path)
                            if out is not None:
                                os.fchmod(out, stat.S_IMODE(before.st_mode))
                                os.utime(out, ns=(before.st_atime_ns, before.st_mtime_ns))
                        finally:
                            if out is not None:
                                os.close(out)
                        result.append({'path': path, 'kind': 'file', 'identity': identity(before), 'sha256': value.hexdigest()})
                    need(identity(before) == identity(os.fstat(child)) == identity(os.stat(name, dir_fd=fd, follow_symlinks=False)),
                         'cargo_cache_changed:' + path)
                finally:
                    os.close(child)
            need(names == sorted(os.listdir(fd)) and identity(info) == identity(os.fstat(fd)), 'cargo_cache_directory_changed:' + relative)
            if target is not None:
                target.chmod(stat.S_IMODE(info.st_mode)); os.utime(target, ns=(info.st_atime_ns, info.st_mtime_ns))
        visit(root_fd, '', destination)
    return result


def capture(cache, execution, build_lock, cargo_lock, payloads):
    execution_raw = read_file(execution); receipt = parse(execution_raw)
    observed = receipt['observed_build_processes']['cargo']
    lock_raw = read_file(build_lock); lock = parse(lock_raw)
    need(receipt['native_lock_sha256'] == digest(lock_raw), 'cargo_cache_origin_lock')
    need(observed['uid'] == os.getuid(), 'cargo_cache_origin_owner')
    command = observed['argv']; environment = observed['environment']
    need(isinstance(command, list) and command[1:5] == ['build', '--release', '--frozen', '--offline'], 'cargo_cache_origin_command')
    need(isinstance(environment, dict) and all(isinstance(k, str) and isinstance(v, str) for k, v in environment.items()), 'cargo_cache_environment')
    need(environment.get('CARGO_INCREMENTAL') == '0', 'cargo_cache_incremental')
    return {'schema': SCHEMA, 'root': str(absolute(cache)),
            'origin_receipt_sha256': digest(execution_raw), 'target': lock['target'],
            'build_lock_sha256': digest(lock_raw), 'cargo_lock_sha256': digest(read_file(cargo_lock)),
            'cargo_inputs_sha256': digest(canonical(parse(read_file(payloads))['cargo'])),
            'command': command, 'environment': environment, 'entries': inventory(cache)}


def _flags(value):
    # These are the builder's complete fixed flags. Only the two build-path
    # spellings may differ; no arbitrary flag is normalized away.
    match = re.fullmatch(r'(--sysroot=\S+) --remap-path-prefix=(/\S+)=/climax-build --remap-path-prefix=(/\S+)=/climax-source', value)
    need(match is not None, 'cargo_cache_rustflags')
    return match.groups()


def validate(manifest, expected, *, target, build_lock_raw, cargo_lock_raw, cargo, environment, command):
    raw = read_file(manifest); need(digest(raw) == expected, 'cargo_cache_identity')
    value = parse(raw)
    need(canonical(value) == raw and set(value) == {'schema', 'root', 'origin_receipt_sha256', 'target', 'build_lock_sha256',
         'cargo_lock_sha256', 'cargo_inputs_sha256', 'command', 'environment', 'entries'} and value['schema'] == SCHEMA, 'cargo_cache_manifest')
    need(value['target'] == target and value['build_lock_sha256'] == digest(build_lock_raw)
         and value['cargo_lock_sha256'] == digest(cargo_lock_raw)
         and value['cargo_inputs_sha256'] == digest(canonical(cargo)), 'cargo_cache_inputs_changed')
    need(value['command'] == command, 'cargo_cache_command_changed')
    old = value['environment']; old_flags = _flags(old['RUSTFLAGS']); new_flags = _flags(environment['RUSTFLAGS'])
    need(old_flags[0] == new_flags[0], 'cargo_cache_flags_changed')
    relocated = dict(old)
    for key in ('HOME', 'TMPDIR', 'CARGO_TARGET_DIR', 'RUSTFLAGS'):
        relocated[key] = environment[key]
    need(relocated == environment, 'cargo_cache_environment_changed')
    need(value['entries'] == inventory(value['root']), 'cargo_cache_snapshot_changed')
    value['manifest_sha256'] = expected
    value['rustflags_equal'] = old['RUSTFLAGS'] == environment['RUSTFLAGS']
    return value


def seed(value, destination):
    destination = absolute(destination); source = absolute(value['root'])
    need(not destination.is_relative_to(source) and not source.is_relative_to(destination), 'cargo_cache_overlap')
    need(not destination.exists() and not destination.is_symlink(), 'cargo_cache_destination_exists')
    with root_directory(destination.parent) as parent:
        os.mkdir(destination.name, mode=0o700, dir_fd=parent)
        need(inventory(source, destination) == value['entries'], 'cargo_cache_snapshot_changed')
        # A second complete pass catches a previously copied file modified while
        # a later one was copied. No external cache FD is used after this barrier.
        need(inventory(source) == value['entries'], 'cargo_cache_snapshot_changed')
    return {'schema': 'climax.cargo-cache-use/1', 'manifest_sha256': value['manifest_sha256'],
            'origin_receipt_sha256': value['origin_receipt_sha256'], 'rustflags_equal': value['rustflags_equal'],
            'cache_expectation': 'cargo_decides' if value['rustflags_equal'] else 'path_remap_changed_likely_cold',
            'copied_files': sum(row['kind'] == 'file' for row in value['entries']),
            'cargo_ran_in_this_assembly': True}


def clean_local_packages(run, cargo_binary, source, snapshot):
    """Use Cargo's public interface, never edit its internal fingerprints."""
    result = run([cargo_binary, 'metadata', '--frozen', '--offline', '--format-version', '1'], capture_output=True, text=True)
    need(len(result.stdout) <= LIMIT, 'cargo_cache_metadata_size')
    metadata = parse(result.stdout); names = {row['path'] for row in snapshot['files']}; packages = []
    source = Path(source)
    for package in metadata['packages']:
        if package['source'] is not None:
            continue
        path = Path(package['manifest_path'])
        need(path.is_absolute() and path.is_relative_to(source) and path.relative_to(source).as_posix() in names
             and not path.is_symlink(), 'cargo_cache_local_manifest')
        need(isinstance(package['id'], str) and package['id'] and package['id'] not in packages, 'cargo_cache_package_id')
        packages.append(package['id'])
    need(packages, 'cargo_cache_no_local_packages')
    command = [cargo_binary, 'clean', '--release', '--frozen', '--offline']
    for package in sorted(packages):
        command += ['-p', package]
    run(command)
    return sorted(packages)


def main():
    parser = argparse.ArgumentParser(description='Inventory an explicitly selected trusted native release cache; this is not qualification.')
    for name in ('cache', 'execution-receipt', 'build-lock', 'cargo-lock', 'cargo-payloads', 'out'):
        parser.add_argument('--' + name, type=Path, required=True)
    args = parser.parse_args()
    need(os.getuid() == os.geteuid() != 0, 'cargo_cache_owner')
    value = capture(args.cache, args.execution_receipt, args.build_lock, args.cargo_lock, args.cargo_payloads)
    raw = canonical(value); output = absolute(args.out)
    need(not output.is_relative_to(absolute(args.cache)), 'cargo_cache_manifest_inside_cache')
    with root_directory(output.parent) as parent:
        fd = os.open(output.name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600, dir_fd=parent)
        try:
            with os.fdopen(fd, 'wb', closefd=False) as stream:
                stream.write(raw); stream.flush(); os.fsync(fd)
            os.fsync(parent)
        finally:
            os.close(fd)
    print(json.dumps({'manifest': str(output), 'sha256': digest(raw), 'files': sum(row['kind'] == 'file' for row in value['entries'])}))


if __name__ == '__main__':
    main()
