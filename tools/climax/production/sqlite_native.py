"""Provision pinned SQLite in a fresh private prefix on a declared native target.

Consumes the existing reviewed target capture specification and offline archive
cache. Does not alter historical ARM inputs, capture a lock, install a library,
or qualify a release. Run target_build.py capture and verify separately.
"""
import argparse
import io
import json
import os
from pathlib import Path
import zipfile

import target_build as target
from platform_contract import canonical, digest, need, require_host


def provision(spec, roots, archive_cache, scratch, source):
    required = {'target', 'tools', 'trees', 'search_directories', 'system_files', 'official_archives'}
    need(set(spec) in [required, required | {'cargo_jobs'}], 'target_capture_spec')
    need(os.getuid() == os.geteuid() != 0, 'sqlite_native_user')
    require_host(spec['target'])
    need(set(roots) == target.ROOTS and set(spec['tools']) == target.TOOLS, 'target_roots')
    paths = {name: target.absolute(value) for name, value in roots.items()}
    need(all(path == path.resolve() for path in paths.values()), 'target_root_directory')
    prefix = paths['sqlite']
    need(not prefix.exists() and not prefix.is_symlink() and prefix.parent.is_dir(), 'sqlite_native_fresh_prefix')
    need(all(not prefix.is_relative_to(paths[name]) and not paths[name].is_relative_to(prefix)
             for name in ['rust', 'node']), 'sqlite_native_separate_prefix')
    scratch = target.absolute(scratch)
    need(scratch.is_dir() and scratch == scratch.resolve()
         and all(not scratch.is_relative_to(path) for path in paths.values()), 'target_probe_scratch')
    tools = spec['tools']
    for path in tools.values():
        target.absolute(path)
    target.validate_archives(spec['official_archives'])
    contract_path = Path(source)/'tools/climax/sqlite.json'
    raw_contract = contract_path.read_bytes()
    lock = json.loads(raw_contract)
    need([row for row in spec['official_archives'] if row['family'] == 'sqlite'] == [
        {'family': 'sqlite', 'url': lock['url'], 'sha256': lock['archive_sha256']}], 'target_official_version')
    archive = target.absolute(archive_cache)/lock['archive_sha256']
    need(archive.is_file() and not archive.is_symlink(), 'target_archive_identity')
    raw_archive = archive.read_bytes()
    need(digest(raw_archive) == lock['archive_sha256'], 'target_archive_identity')
    need(set(lock['files']) == {'sqlite3.c', 'sqlite3.h'}, 'sqlite_native_source_files')
    with zipfile.ZipFile(io.BytesIO(raw_archive)) as source_zip:
        files = {name: source_zip.read('sqlite-amalgamation-3530400/' + name) for name in lock['files']}
    need(all(digest(raw) == lock['files'][name] for name, raw in files.items()), 'sqlite_native_source_identity')
    need(target.command([tools['compiler'], '-dumpmachine'], roots)
         == target.target(spec['target'])['rust_target'].replace('unknown-', ''), 'target_host_receipt')
    # mkdir is exclusive. A failed attempt remains incomplete and must never be
    # retried in place or confused with a successful provisioning receipt.
    prefix.mkdir(mode=0o700)
    (prefix/'lib').mkdir(mode=0o700)
    (prefix/'include').mkdir(mode=0o700)
    for name, raw in files.items():
        (prefix/name).write_bytes(raw)
    (prefix/'include/sqlite3.h').write_bytes(files['sqlite3.h'])
    compile_command = [tools['compiler'], *lock['cflags'], '-c', str(prefix/'sqlite3.c'), '-o', str(prefix/'sqlite3.o')]
    archive_command = [tools['archiver'], 'crs', str(prefix/'lib/libsqlite3.a'), str(prefix/'sqlite3.o')]
    target.command(compile_command, roots, cwd=prefix)
    target.command(archive_command, roots, cwd=prefix)
    measured = target.sqlite_measurement(source, roots, tools, scratch)
    need(contract_path.read_bytes() == raw_contract
         and target.file_digest(prefix/'include/sqlite3.h') == lock['files']['sqlite3.h'], 'sqlite_native_source_changed')
    receipt = {'schema': 'climax.sqlite-native-build/1', 'target': spec['target'],
               'qualification': 'candidate_inputs_only',
               **{key: lock[key] for key in ['sqlite', 'source_id', 'archive_sha256', 'cflags']},
               'source_contract_sha256': digest(raw_contract),
               'compiler': target.command([tools['compiler'], '--version'], roots).splitlines()[0],
               'archiver': target.command([tools['archiver'], '--version'], roots).splitlines()[0],
               'compile_command': compile_command, 'archive_command': archive_command,
               'library_sha256': measured['library_sha256'], 'sqlite_contract': measured}
    with (prefix/'build.json').open('xb') as output:
        output.write(canonical(receipt))
    return receipt


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ['input', 'toolchain-roots', 'archive-cache', 'scratch']:
        parser.add_argument('--' + name, type=Path, required=True)
    parser.add_argument('--input-sha256', required=True)
    args = parser.parse_args()
    raw = args.input.read_bytes()
    need(digest(raw) == args.input_sha256, 'target_input_identity')
    receipt = provision(json.loads(raw), json.loads(args.toolchain_roots.read_bytes()),
                        args.archive_cache, args.scratch, Path(__file__).resolve().parents[3])
    print(json.dumps({'target': receipt['target'], 'sqlite': receipt['sqlite'],
                      'sha256': digest(canonical(receipt)), 'qualification': receipt['qualification']}, sort_keys=True))


if __name__ == '__main__':
    main()
