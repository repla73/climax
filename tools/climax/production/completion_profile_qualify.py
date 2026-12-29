"""Retain narrow native checks and calculate complete ordinary capacity evidence.

Maintainer-only: run in an existing authorized build workspace, then combine
the actual results with the existing isolated-owner checkpoint receipt. This
does not install, enroll, configure, publish or qualify a release for production.
The installed reader imports only the pure retained-receipt verifier.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import subprocess

from release_closure import canonical, digest, regular, verify_release
from release_compatibility import need
from completion_ordinary_receipt import (
    RECEIPT, CHECK, BUILD, LIMIT,
    CHECKS, BASE_ARTIFACTS, RAW_ARTIFACTS, IMAGES,
    artifacts, _absolute, _read, build_command,
    test_command, expected_environment, verify_check, verify_ordinary_receipt,
)
import completion_profile_source as calculation


def _write(path, raw):
    need(not path.exists() and not path.is_symlink(), 'completion_source_check_output_exists')
    with path.open('xb') as output:
        output.write(raw)
        output.flush()
        os.fsync(output.fileno())
    path.chmod(0o444)


def rebuilt_image_digest(release, name, expected_bytes):
    """Read only Cargo's private rebuilt image; packaged files stay single-link.

    Cargo creates release/<bin> and release/deps/<bin_with_underscores>-<hash>
    as two hard links to one inode. Prove that both names are inside the same
    protected Cargo output before permitting nlink=2. Do not use this helper
    for installed or packaged artifacts.
    """
    need(name in {Path(image).name for image in IMAGES}
         and type(expected_bytes) is int and 0 < expected_bytes <= 256 * 1024 * 1024,
         'completion_source_check_rebuilt_image')
    release = _absolute(release)
    deps = release / 'deps'
    path = release / name
    need(release.resolve(strict=True) == release and deps.resolve(strict=True) == deps,
         'completion_source_check_rebuilt_custody')
    for directory in (release.parent.parent, release.parent, release, deps):
        row = directory.lstat()
        need(stat.S_ISDIR(row.st_mode) and row.st_uid == os.geteuid()
             and not row.st_mode & 0o022, 'completion_source_check_rebuilt_custody')
    before = path.lstat()
    need(stat.S_ISREG(before.st_mode) and before.st_uid == os.geteuid()
         and not before.st_mode & 0o022 and before.st_nlink in (1, 2)
         and before.st_size == expected_bytes, 'completion_source_check_rebuilt_image')
    twin = None
    if before.st_nlink == 2:
        matches = []
        with os.scandir(deps) as entries:
            for entry in entries:
                st = entry.stat(follow_symlinks=False)
                if stat.S_ISREG(st.st_mode) and (st.st_dev, st.st_ino) == (before.st_dev, before.st_ino):
                    matches.append(entry.name)
        need(len(matches) == 1 and re.fullmatch(re.escape(name.replace('-', '_'))
             + r'-[0-9a-f]{16}', matches[0]) is not None,
             'completion_source_check_rebuilt_hardlink')
        twin = deps / matches[0]
    stamp = lambda row: (row.st_dev, row.st_ino, row.st_size, row.st_mode, row.st_uid,
                         row.st_gid, row.st_nlink, row.st_mtime_ns, row.st_ctime_ns)
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK)
    with os.fdopen(fd, 'rb') as stream:
        need(stamp(os.fstat(stream.fileno())) == stamp(before),
             'completion_source_check_rebuilt_image_changed')
        value = hashlib.sha256()
        size = 0
        while chunk := stream.read(1024 * 1024):
            size += len(chunk)
            need(size <= expected_bytes, 'completion_source_check_rebuilt_image_changed')
            value.update(chunk)
        need(size == expected_bytes and stamp(os.fstat(stream.fileno())) == stamp(before),
             'completion_source_check_rebuilt_image_changed')
    need(stamp(path.lstat()) == stamp(before)
         and (twin is None or stamp(twin.lstat()) == stamp(before)),
         'completion_source_check_rebuilt_image_changed')
    return value.hexdigest()


def retain_command_output(log_dir, label, stdout, stderr):
    """Preserve bounded raw diagnostics even if a later verifier check fails."""
    need(label == 'native-build' or label in {'check-' + str(i) for i in range(len(CHECKS))},
         'completion_source_check_diagnostic_label')
    for stream, raw in (('stdout', stdout), ('stderr', stderr)):
        need(type(raw) is bytes, 'completion_source_check_diagnostic_type')
        _write(log_dir / (label + '.' + stream), raw[:LIMIT])
        if len(raw) > LIMIT:
            _write(log_dir / (label + '.' + stream + '.truncated'), b'truncated\n')


def package_subject(package, expected):
    import platform_contract
    package = Path(package).absolute(); manifest = verify_release(package, expected)
    need(manifest['profile'] == calculation.EXECUTION_PROFILE, 'completion_source_check_profile')
    platform_contract.require_target_build(manifest)
    platform_contract.require_target_provenance(package, manifest)
    source_path, _ = regular(package, 'provenance/source.json', 16 * 1024 * 1024)
    raw = source_path.read_bytes(); source = json.loads(raw); calculation.verify_source(source)
    images = {name: digest(regular(package, name)[0].read_bytes()) for name in sorted(IMAGES)}
    return manifest, source, raw, images


def run_source_checks(package, expected, source, roots, cargo_home, scratch, out):
    """Build/check exact native source. Never called by install/update/repair."""
    import inputs
    import platform_contract
    import target_build
    from release_builder import copy_snapshot
    need(os.getuid() == os.geteuid() != 0, 'completion_source_check_build_owner')
    package = Path(package).absolute(); source = Path(source).resolve(strict=True)
    scratch = Path(scratch).absolute(); out = Path(out).absolute(); cargo_home = Path(cargo_home).absolute()
    need(not scratch.exists() and not out.exists() and not scratch.is_relative_to(out)
         and not out.is_relative_to(scratch) and not source.is_relative_to(scratch)
         and not scratch.is_relative_to(source), 'completion_source_check_workspace')
    manifest, snapshot, raw_source, images = package_subject(package, expected)
    source_sha = digest(raw_source); target = manifest['platform']; selected = platform_contract.target(target)
    raw_lock = (package / 'provenance/native-target-build-lock.json').read_bytes()
    lock = json.loads(raw_lock); runtime_path = package / 'provenance/runtime-inputs.json'
    proof = json.loads((package / 'provenance/build-inputs.json').read_bytes())
    target_build.verify(lock, roots, source, runtime_lock=runtime_path, scratch=scratch.parent)
    scratch.mkdir(mode=0o700); copied = scratch / 'source'
    copy_snapshot(source, copied, package / 'provenance/source.json', source_sha)
    need(calculation.schema_bounds(copied) == calculation.RECORD_BYTES,
         'completion_source_check_record_bounds')
    cargo = inputs.verify_cargo(copied, cargo_home)
    need(cargo == proof['cargo'], 'completion_source_check_cargo_changed')
    (scratch / 'home').mkdir(mode=0o700)
    command_logs = scratch / 'command-logs'; command_logs.mkdir(mode=0o700)
    compiler = lock['tools']['compiler']; archiver = lock['tools']['archiver']
    env = {'PATH': roots['rust'] + '/bin:' + roots['node'] + '/bin:/usr/bin:/bin',
        'HOME': str(scratch / 'home'), 'LANG': 'C', 'LC_ALL': 'C', 'CARGO_HOME': str(cargo_home),
        'CARGO_TARGET_DIR': str(scratch / 'cargo'), 'CARGO_NET_OFFLINE': 'true', 'CARGO_INCREMENTAL': '0',
        'CARGO_BUILD_JOBS': str(lock['cargo_jobs']), 'RUSTC': roots['rust'] + '/bin/rustc',
        'RUSTDOC': roots['rust'] + '/bin/rustdoc', 'RUSTFLAGS': '--sysroot=' + roots['rust']
        + ' --remap-path-prefix=' + str(scratch) + '=/climax-build --remap-path-prefix=' + str(source) + '=/climax-source',
        'SQLITE3_LIB_DIR': roots['sqlite'] + '/lib', 'SQLITE3_INCLUDE_DIR': roots['sqlite'] + '/include',
        'SQLITE3_STATIC': '1', 'CC': compiler, 'AR': archiver, 'TMPDIR': str(scratch),
        'SOURCE_DATE_EPOCH': '315532800', 'PYTHONDONTWRITEBYTECODE': '1', 'PYTHONNOUSERSITE': '1',
        'CARGO_TARGET_' + selected['rust_target'].upper().replace('-', '_') + '_LINKER': compiler}
    replacements = sorted([(str(scratch), '<scratch>'), (str(source), '<source>'),
        (str(cargo_home), '<cargo-home>'), *[(value, '<' + key + '>') for key, value in roots.items()]],
        key=lambda row: -len(row[0]))
    def normalized(value):
        if isinstance(value, str):
            for old, new in replacements: value = value.replace(old, new)
            return value
        if isinstance(value, list): return [normalized(item) for item in value]
        if isinstance(value, dict): return {key: normalized(item) for key, item in value.items()}
        return value
    def execute(command, label):
        try:
            result = subprocess.run(command, cwd=copied, env=env, stdin=subprocess.DEVNULL,
                                    stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=3600)
        except subprocess.TimeoutExpired as error:
            retain_command_output(command_logs, label, error.output or b'', error.stderr or b'')
            raise
        retain_command_output(command_logs, label, result.stdout, result.stderr)
        need(len(result.stdout) + len(result.stderr) <= 2 * LIMIT, 'completion_source_check_output_bound')
        record = {'command': normalized(command), 'cwd': '<scratch>/source', 'environment': normalized(env),
                  'returncode': result.returncode, 'stdout': result.stdout.decode('utf-8', 'strict'),
                  'stderr': result.stderr.decode('utf-8', 'strict')}
        record['invocation_sha256'] = digest(canonical({key: record[key] for key in ('command', 'cwd', 'environment')}))
        return record
    identity = {'source_sha256': source_sha, 'build_lock_sha256': digest(raw_lock),
                'runtime_lock_sha256': digest(runtime_path.read_bytes()), 'cargo_sha256': digest(canonical(cargo))}
    records = {}
    build = execute(build_command(roots['rust'], admin=any(row['path'] == 'bin/climax-admin-launcher' for row in manifest['files'])), 'native-build')
    need(build['returncode'] == 0, 'completion_source_check_build_failed')
    image_rows = {row['path']: row for row in manifest['files']}
    rebuilt = {name: rebuilt_image_digest(scratch / 'cargo/release', Path(name).name,
               image_rows[name]['bytes']) for name in sorted(IMAGES)}
    need(rebuilt == images, 'completion_source_check_native_images_changed')
    build.update(schema=BUILD, rebuilt_images=rebuilt, cargo=cargo, before=identity, after=identity)
    records['native_build'] = canonical(build)
    for i, (name, selector) in enumerate(CHECKS):
        record = execute(test_command(roots['rust'], name, selector), 'check-' + str(i))
        record.update(schema=CHECK, package=name, selector=selector)
        verify_check(record, name, selector); records['check-' + str(i)] = canonical(record)
    # Re-verify actual source/tools/dependencies after execution. Stored before
    # and after values are emitted only after these real checks both succeed.
    target_build.verify(lock, roots, source, runtime_lock=runtime_path, scratch=scratch)
    need(inputs.verify_cargo(copied, cargo_home) == cargo, 'completion_source_check_input_drift')
    for row in snapshot['files']:
        need(digest((source / row['path']).read_bytes()) == row['sha256']
             and digest((copied / row['path']).read_bytes()) == row['sha256'], 'completion_source_check_input_drift')
    verify_release(package, expected)
    records.update(manifest=canonical(manifest), source=raw_source, build_lock=raw_lock,
                   toolchain_roots=canonical(roots),
                   runtime_lock=runtime_path.read_bytes(), build_proof=canonical(proof))
    out.mkdir(mode=0o700)
    for name, raw in records.items(): _write(out / (name + '.json'), raw)
    receipt = {'schema': RECEIPT, 'scope': 'source-calculation-and-native-edge-checks/1',
        'source_sha256': source_sha, 'platform': target, 'native_images': images,
        'artifacts': {name: {'path': name + '.json', 'sha256': digest(raw)} for name, raw in records.items()}}
    _write(out / 'receipt.json', canonical(receipt))
    verify_ordinary_receipt(out / 'receipt.json', source_sha, images, target)
    return out / 'receipt.json'


def produce_evidence(package, expected, ordinary_receipt, storage_receipt, out, *, maximum_output_bytes=None):
    """Combine real retained results with the pinned calculation; no pass input."""
    import completion_storage as completion
    import completion_profile_native as native
    package = Path(package).absolute(); out = Path(out).absolute()
    manifest, source, raw_source, images = package_subject(package, expected)
    source_sha = digest(raw_source); platform = manifest['platform']
    policy = json.loads((package / 'compatibility.json').read_bytes())
    broker_format = policy['domains']['broker']['store_format']
    calculated = calculation.calculate(source, source_sha, images, platform, broker_format, profile=manifest['profile'])
    captured = {}
    def capture(reader):
        def read(path, **kwargs):
            value, raw = reader(path, **kwargs)
            name = str(_absolute(path)); need(name not in captured or captured[name] == raw,
                                             'completion_source_check_artifact_changed')
            captured[name] = raw
            return value, raw
        return read
    checks = verify_ordinary_receipt(ordinary_receipt, source_sha, images, platform, reader=capture(_read))
    checks += native.verify_receipt(storage_receipt, source_sha, images, platform, reader=capture(native._read))
    evidence = {'schema': 'climax.completion-qualification-evidence/1', 'source_sha256': source_sha,
        'platform': platform, 'native_images': images, 'broker_format': broker_format,
        **{key: calculated[key] for key in ('stores', 'profiles', 'derivations', 'max_owners')},
        'native_checks': checks, 'coverage': {'scope': 'complete-unchanged-reservation-contract/1',
            'routes': ['maintenance', 'ordinary', 'recovery'], 'native_owner_identity': True,
            'database_headroom': True, 'completion_minimum': True, 'original_recovery': True},
        'native_artifacts': [{'original_path': name, 'path': 'provenance/completion-native/' + str(i) + '.json',
                              'sha256': digest(raw)} for i, (name, raw) in enumerate(sorted(captured.items()))],
        'native_receipts': {'ordinary': str(_absolute(ordinary_receipt)), 'storage': str(_absolute(storage_receipt))}}
    by_path = {row['path']: captured[row['original_path']] for row in evidence['native_artifacts']}
    reader = completion.evidence_artifact_reader(evidence, lambda name, limit: by_path[name])
    raw = canonical(evidence)
    if maximum_output_bytes is not None:
        need(type(maximum_output_bytes) is int and maximum_output_bytes>0
             and len(raw)+sum(len(content) for content in by_path.values())<=maximum_output_bytes,
             'completion_source_check_output_bound')
    completion.release_profile_from_evidence(source_sha, images,
        {'path': 'provenance/completion-evidence.json', 'sha256': digest(raw)}, evidence, platform=platform,
        source=source, execution_profile=manifest['profile'], artifact_reader=reader)
    need(not out.exists(), 'completion_source_check_output_exists'); out.mkdir(mode=0o700)
    for name, content in by_path.items():
        path = out / name; path.parent.mkdir(mode=0o700, parents=True, exist_ok=True); _write(path, content)
    _write(out / 'completion-evidence.json', raw)
    return {'path': str(out / 'completion-evidence.json'), 'sha256': digest(raw),
            'native_checks': checks, 'production_qualification': 'not_established'}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('action', choices=('check-source', 'assemble'))
    parser.add_argument('--package', required=True, type=Path)
    parser.add_argument('--manifest-sha256', required=True)
    parser.add_argument('--out', required=True, type=Path)
    for name in ('source', 'toolchain-roots', 'cargo-home', 'scratch', 'ordinary-receipt', 'storage-receipt'):
        parser.add_argument('--' + name, type=Path)
    args = parser.parse_args()
    if args.action == 'check-source':
        need(all(getattr(args, name) is not None for name in ('source', 'toolchain_roots', 'cargo_home', 'scratch'))
             and args.ordinary_receipt is None and args.storage_receipt is None, 'completion_source_check_arguments')
        result = {'receipt': str(run_source_checks(args.package, args.manifest_sha256, args.source,
            json.loads(args.toolchain_roots.read_bytes()), args.cargo_home, args.scratch, args.out)),
            'production_qualification': 'not_established'}
    else:
        need(args.ordinary_receipt is not None and args.storage_receipt is not None
             and all(getattr(args, name) is None for name in ('source', 'toolchain_roots', 'cargo_home', 'scratch')),
             'completion_source_check_arguments')
        result = produce_evidence(args.package, args.manifest_sha256, args.ordinary_receipt, args.storage_receipt, args.out)
    print(json.dumps(result, sort_keys=True))


if __name__ == '__main__':
    main()
