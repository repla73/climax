"""Fixed Authority correction and isolated-Python refresh in the same assembler.

A pinned complete stage is an immutable input, never a writable cache. This
branch does not generalize source-to-producer selection, edit a wheel, or admit
an executable development profile. The normal assembler finalizer still runs.
"""
import json
import os
from pathlib import Path
import re
import stat
import tempfile
import tomllib

import platform_contract
import runtime_host
from release_closure import canonical, digest, relative_path, verify_release, require_runtime_closure, ROOT_READABLE
from release_compatibility import need

AUTHORITY = 'crates/coordinator/src/bin/climax-authority.rs'
PAYLOADS = {name: 'tools/climax/production/' + name for name in
            ('activation.py', 'install.py', 'host.py', 'release_closure.py', 'runtime_host.py')}
TOOLS = {'tools/climax/production/' + name for name in
         ('release_builder.py', 'stage_reuse.py', 'test_stage_reuse.py', 'test_cargo_cache.py', 'test_native_reuse.py')}
TESTS = {'tools/climax/production/' + name for name in
         ('test_cohort_verification.py', 'test_verified_scopes.py', 'test_install.py')}
BINS = {'climax-broker-service': 'climax-broker', 'climax-supervisor-service': 'climax-supervisor',
        'climax-authority': 'climax-coordinator', 'climax-admin': 'climax-coordinator',
        'climax-workload-launcher': 'climax-helper'}
PYTHON_PAYLOADS = {name: 'tools/climax/production/' + name for name in
                   ('host.py', 'activation.py', 'local_cli.py', 'guided_access.py', 'facade.py',
                    'release_closure.py', 'setup.py', 'install.py')}
PYTHON_TOOLS = {'tools/climax/production/' + name for name in
                ('release_builder.py', 'stage_reuse.py', 'test_stage_reuse.py',
                 'native_reuse.py', 'test_native_reuse.py', 'test_cargo_cache.py')}
# Fixed reviewed policy-read continuation; no wildcard Python/test admission.
PYTHON_TESTS = {'tools/climax/production/test_isolated_lifecycle_imports.py',
                'tools/climax/production/test_policy_read_scope.py',
                'tools/climax/production/test_verifier_lexical.py',
                'tools/climax/production/test_setup.py',
                'tools/climax/production/test_cohort_switch.py',
                'tools/climax/production/test_cohort_verification.py'}
PYTHON_PREFIX = 'provenance/python-refresh/'
PREFIX = 'provenance/stage-reuse/'
EVIDENCE = {'origin-manifest.json', 'origin-receipt.json', 'origin-source.json',
            'origin-build-inputs.json', 'dependency-graph.json', 'derivation.json'}
REGENERATED = {'provenance/source.json', 'provenance/build-inputs.json',
               'runtime-host-contract.json', 'runtime-closure.json',
               'provenance/compiled-capabilities.json',
               *('provenance/' + domain + '-reader-capabilities.frame'
                 for domain in ('authority', 'broker', 'supervisor'))}


def parse(raw):
    def pairs(rows):
        value = {}
        for key, item in rows:
            need(key not in value, 'stage_reuse_duplicate_key')
            value[key] = item
        return value
    return json.loads(raw, object_pairs_hook=pairs,
                      parse_constant=lambda _: need(False, 'stage_reuse_json_constant'))


def sha(value):
    need(isinstance(value, str) and re.fullmatch('[0-9a-f]{64}', value), 'stage_reuse_digest')
    return value


def read(path, expected=None):
    raw, _ = runtime_host._file(Path(path).absolute(), root_owned=False)
    if expected is not None:
        need(digest(raw) == sha(expected), 'stage_reuse_input_identity')
    return raw


def source_rows(raw):
    value = parse(raw)
    need(set(value) == {'schema', 'base_revision', 'files'}
         and value['schema'] == 'climax.development-source/1'
         and isinstance(value['base_revision'], str)
         and re.fullmatch('[0-9a-f]{40}', value['base_revision']), 'stage_reuse_source')
    rows = {}
    for row in value['files']:
        need(isinstance(row, dict) and set(row) == {'path', 'sha256'}, 'stage_reuse_source_row')
        name = relative_path(row['path'])
        need(name not in rows, 'stage_reuse_source_duplicate')
        rows[name] = sha(row['sha256'])
    need(AUTHORITY in rows and set(PAYLOADS.values()) <= rows.keys(), 'stage_reuse_source_missing')
    return value, rows


def source_delta(before_raw, after_raw, *, python_only=False):
    _, before = source_rows(before_raw); _, after = source_rows(after_raw)
    changed = {name for name in before.keys() | after.keys() if before.get(name) != after.get(name)}
    allowed = (set(PYTHON_PAYLOADS.values()) | PYTHON_TOOLS | PYTHON_TESTS if python_only
               else {AUTHORITY, *PAYLOADS.values()} | TOOLS | TESTS)
    need(changed <= allowed and (bool(changed & set(PYTHON_PAYLOADS.values())) if python_only
                                else AUTHORITY in changed), 'stage_reuse_source_delta')
    additions = PYTHON_TESTS if python_only else TOOLS | TESTS
    need(before.keys() <= after.keys() and after.keys() - before.keys() <= additions,
         'stage_reuse_source_set')
    # All other source and dependency inputs remain byte-identical, including
    # shared Rust, Cargo/build scripts, schemas, wheel/JS generators and C.
    return [{'path': name, 'before_sha256': before.get(name), 'sha256': after[name]}
            for name in sorted(changed)]


def authority_command(cargo):
    return [cargo, 'build', '--release', '--frozen', '--offline',
            '-p', 'climax-coordinator', '--bin', 'climax-authority']


def verify_graph(metadata, source, snapshot, notices):
    """Check Cargo's actual selected normal/build closure, not a filename guess."""
    source = Path(source); bound = {row['path'] for row in snapshot['files']}
    packages = {row['id']: row for row in metadata['packages']}
    nodes = {row['id']: row for row in metadata['resolve']['nodes']}
    need(len(packages) == len(metadata['packages']) and len(nodes) == len(metadata['resolve']['nodes']),
         'stage_reuse_graph_duplicate')
    selected = set(); found = {}; local = []
    for package in packages.values():
        if package['source'] is not None:
            continue
        manifest = Path(package['manifest_path'])
        need(manifest.is_relative_to(source) and manifest.relative_to(source).as_posix() in bound,
             'stage_reuse_local_manifest')
        targets = []
        for target in package['targets']:
            path = Path(target['src_path'])
            need(path.is_relative_to(source), 'stage_reuse_local_target')
            name = path.relative_to(source).as_posix()
            # Test sources may be outside the production inventory; they are not
            # dependencies of this --bin build. Every executable/lib/build input is bound.
            if set(target['kind']) & {'bin', 'lib', 'rlib', 'proc-macro', 'custom-build'}:
                need(name in bound, 'stage_reuse_unbound_target')
                need('custom-build' not in target['kind'], 'stage_reuse_local_build_script')
                need(name != AUTHORITY or target['name'] == 'climax-authority'
                     and target['kind'] == ['bin'] and package['name'] == 'climax-coordinator',
                     'stage_reuse_authority_shared_target')
                targets.append({'name': target['name'], 'kind': target['kind'], 'path': name})
            if target['name'] in BINS and target['kind'] == ['bin']:
                need(target['name'] not in found and package['name'] == BINS[target['name']],
                     'stage_reuse_binary_target')
                found[target['name']] = name; selected.add(package['id'])
        local.append({'name': package['name'], 'manifest': manifest.relative_to(source).as_posix(),
                      'targets': targets})
    need(set(found) == set(BINS) and found['climax-authority'] == AUTHORITY, 'stage_reuse_binary_targets')
    pending = list(selected)
    while pending:
        key = pending.pop(); need(key in nodes and key in packages, 'stage_reuse_graph_missing')
        for row in nodes[key]['deps']:
            if any(kind['kind'] != 'dev' for kind in row['dep_kinds']) and row['pkg'] not in selected:
                selected.add(row['pkg']); pending.append(row['pkg'])
    registry = {(packages[key]['name'], packages[key]['version']) for key in selected if packages[key]['source'] is not None}
    need(notices.get('schema') == 'climax.native-dependency-notices/1'
         and notices.get('scope') == 'selected-platform-normal-and-build-dependency-closure', 'stage_reuse_notice_scope')
    old = {(row['name'], row['version']): row['crate_sha256'] for row in notices['packages']}
    lock = tomllib.loads((source / 'Cargo.lock').read_text())
    checksums = {(row['name'], row['version']): row.get('checksum') for row in lock['package'] if row.get('source')}
    need(len(old) == len(notices['packages']) and set(old) == registry
         and all(checksums.get(key) == old[key] for key in old), 'stage_reuse_dependency_graph_changed')
    # Full metadata is retained, including resolve features/edges and target
    # source paths. The unchanged source manifests and registry payload proofs
    # bind how this exact graph was obtained; no inferred all-native reuse claim.
    return {'schema': 'climax.stage-reuse-dependency-graph/1', 'metadata': metadata,
            'local_inputs': sorted(local, key=lambda row: row['manifest']),
            'binary_targets': found, 'registry': [dict(name=k[0], version=k[1], sha256=old[k]) for k in sorted(old)]}


def receipt_binding(receipt, manifest_raw, source_raw, proof_raw, command, environment):
    """Bind the original successful native-package receipt to this exact stage.

    Receipt bytes are independently SHA-pinned by prepare. Its manifest binding
    transitively authenticates the original source/build proof and every output.
    The archive is historical evidence only; it is never opened or regenerated.
    """
    manifest = parse(manifest_raw); source, files = source_rows(source_raw); proof = parse(proof_raw)
    need(receipt.get('schema') == 'climax.exact-native-package-receipt/1'
         and receipt.get('result') == 'PASS' and receipt.get('accepted') is False
         and receipt.get('release_class') == platform_contract.CANDIDATE,
         'stage_reuse_origin_receipt')
    need(receipt.get('source_commit') == source['base_revision']
         and receipt.get('source_manifest_sha256') == digest(source_raw)
         and receipt.get('source_verification', {}).get('build_manifest_sha256') == digest(source_raw)
         and receipt.get('source_files_unchanged') is True, 'stage_reuse_origin_source')
    after = receipt.get('source_after', {})
    need(after.get('all_source_bytes_and_modes_verified') is True
         and after.get('source_manifest_sha256') == sha(receipt.get('full_source_manifest_sha256'))
         and isinstance(receipt.get('source_tree'), str) and re.fullmatch('[0-9a-f]{40}', receipt['source_tree'])
         and after.get('source_tree') == receipt['source_tree']
         and type(after.get('files')) is int and after['files'] >= len(files)
         and after.get('cargo_lock_sha256') == receipt.get('Cargo_lock_sha256') == files['Cargo.lock'],
         'stage_reuse_origin_source_after')
    release = receipt.get('release_manifest', {}); probes = receipt.get('probes', {})
    need(release.get('sha256') == probes.get('manifest_sha256') == digest(manifest_raw)
         and release.get('bytes') == len(manifest_raw)
         and release.get('path') == receipt.get('package_directory', '') + '/manifest.json'
         and probes.get('inventory_files') == len(manifest['files']) and probes.get('unresolved') == [],
         'stage_reuse_origin_manifest')
    target = manifest['target_build']
    need(receipt.get('build_lock_sha256') == receipt.get('native_lock_sha256') == target['build_lock_sha256']
         and receipt.get('runtime_lock_sha256') == target['runtime_lock_sha256']
         and receipt.get('architecture') == platform_contract.target(manifest['platform'])['machine'],
         'stage_reuse_origin_locks')
    need(proof.get('schema') == 'climax.native-target-build-proof/1'
         and proof.get('source_manifest_sha256') == digest(source_raw), 'stage_reuse_origin_proof')
    reuse = receipt.get('dependency_reuse', {})
    steps = [row for row in receipt.get('steps', []) if row.get('name') == 'native-release-build']
    need(len(steps) == 1 and type(steps[0].get('exit_code')) is int and steps[0]['exit_code'] == 0 and steps[0].get('stopped_reason') is None
         and reuse.get('builder_reverifies_all_inputs') is True
         and reuse.get('native_binary_reuse') is False
         and reuse.get('package_locks_and_manifests_identical') is True,
         'stage_reuse_origin_build')
    observed = receipt.get('observed_build_processes', {}).get('cargo', {})
    need(observed.get('argv') == command and receipt.get('jobs') == 2
         and observed.get('uid') == receipt.get('uid') == os.geteuid(), 'stage_reuse_origin_command')
    import cargo_cache
    old = observed.get('environment', {})
    need(cargo_cache._flags(old.get('RUSTFLAGS', ''))[0] == cargo_cache._flags(environment['RUSTFLAGS'])[0],
         'stage_reuse_origin_flags')
    relocated = dict(old)
    for key in ('HOME', 'TMPDIR', 'CARGO_TARGET_DIR', 'RUSTFLAGS'):
        relocated[key] = environment[key]
    need(relocated == environment and environment.get('CARGO_BUILD_JOBS') == '2'
         and environment.get('CARGO_INCREMENTAL') == '0' and environment.get('CARGO_NET_OFFLINE') == 'true'
         and environment.get('SQLITE3_STATIC') == '1', 'stage_reuse_origin_environment')
    rows = receipt.get('fresh_native_outputs', [])
    expected = {'bin/' + name for name in BINS}; seen = set()
    inventory = {row['path']: row for row in manifest['files']}
    for row in rows:
        path = row.get('path')
        need(path in expected and path not in seen
             and row.get('sha256') == row.get('fresh_cargo_sha256') == inventory.get(path, {}).get('sha256'),
             'stage_reuse_origin_binary')
        seen.add(path)
    need(seen == expected, 'stage_reuse_origin_binary_set')


def python_receipt_binding(receipt, manifest_raw, source_raw, proof_raw, stage, command, environment):
    """One Python-only refresh of the receipt-bound Authority correction stage.

    Keep the original derivation/evidence intact; this is not arbitrary chained
    reuse. The passed receipt is independently pinned before parsing.
    """
    manifest = parse(manifest_raw); source, files = source_rows(source_raw); proof = parse(proof_raw)
    need(receipt.get('schema') == 'climax.integrated-source-first-stage/1'
         and receipt.get('result') == 'PASS' and receipt.get('archive_created') is False
         and receipt.get('dependency_installations') == 0
         and receipt.get('manifest_sha256') == digest(manifest_raw)
         and receipt.get('inventory_files') == len(manifest['files'])
         and receipt.get('architecture') == platform_contract.target(manifest['platform'])['machine']
         and receipt.get('native_build_proof_sha256') == digest(proof_raw), 'stage_reuse_python_receipt')
    origin = receipt.get('source', {}); after = receipt.get('source_after', {})
    need(origin.get('commit') == source['base_revision']
         and origin.get('build_source_snapshot_sha256') == after.get('build_source_snapshot_sha256') == digest(source_raw)
         and origin.get('bound_files') == len(files)
         and type(origin.get('full_files')) is int and origin['full_files'] >= len(files)
         and after.get('files') == origin['full_files']
         and after.get('all_source_bytes_and_modes_verified') is True
         and after.get('full_source_manifest_sha256') == sha(origin.get('full_source_manifest_sha256')),
         'stage_reuse_python_source')
    for name in ('targeted-stage-assembly', 'stage-probes'):
        steps = [row for row in receipt.get('steps', []) if row.get('name') == name]
        need(len(steps) == 1 and type(steps[0].get('exit_code')) is int and steps[0]['exit_code'] == 0
             and steps[0].get('stopped_reason') is None, 'stage_reuse_python_step')
    derivation_raw = read(stage / PREFIX / 'derivation.json'); derivation = parse(derivation_raw)
    need(derivation.get('schema') == 'climax.authority-lifecycle-stage-reuse/1'
         and receipt.get('derivation') == derivation and receipt.get('derivation_sha256') == digest(derivation_raw)
         and proof.get('stage_reuse') == {'path': PREFIX + 'derivation.json', 'sha256': digest(derivation_raw)}
         and derivation.get('current_source_manifest_sha256') == digest(source_raw)
         and derivation.get('rebuilt') == ['bin/climax-authority']
         and derivation.get('reused_native') == ['bin/' + n for n in sorted(BINS) if n != 'climax-authority'],
         'stage_reuse_python_derivation')
    need(derivation.get('build_steps_ran') == {'cargo_authority': True, 'application_wheel': False,
            'javascript_bundle': False, 'runtime_assembly': False, 'c_compiler': False}
         and proof.get('native_compile') == {'mode': 'authority-only', 'cargo_ran_in_this_assembly': True,
            'rebuilt': derivation['authority'], 'reused_native': derivation['reused_native']},
         'stage_reuse_python_original_compile')
    observed = receipt.get('observed_cargo', [])
    need(len(observed) == 1 and observed[0].get('uid') == os.geteuid()
         and observed[0].get('argv') == derivation.get('cargo_command') == authority_command(command[0])
         and observed[0].get('environment') == derivation.get('environment')
         and proof.get('cargo_command') == authority_command('<rust>/bin/cargo'), 'stage_reuse_python_observed')
    import cargo_cache
    old_env = dict(derivation['environment'])
    need(cargo_cache._flags(old_env['RUSTFLAGS'])[0] == cargo_cache._flags(environment['RUSTFLAGS'])[0],
         'stage_reuse_python_environment')
    for key in ('HOME', 'TMPDIR', 'CARGO_TARGET_DIR', 'RUSTFLAGS'): old_env[key] = environment[key]
    need(old_env == environment, 'stage_reuse_python_environment')
    # Authenticate the retained ordinary-build evidence using its existing
    # parser. It binds every unchanged original native image and producer input.
    original_manifest = read(stage / PREFIX / 'origin-manifest.json')
    original_source = read(stage / PREFIX / 'origin-source.json')
    original_proof = read(stage / PREFIX / 'origin-build-inputs.json')
    original_receipt = read(stage / PREFIX / 'origin-receipt.json')
    need(derivation.get('origin_manifest_sha256') == digest(original_manifest)
         and receipt.get('origin_receipt_sha256') == derivation.get('origin_receipt_sha256') == digest(original_receipt)
         and origin.get('parent') == parse(original_source)['base_revision']
         and derivation.get('source_changes') == source_delta(original_source, source_raw)
         and origin.get('changes') == [row['path'] for row in derivation['source_changes']],
         'stage_reuse_python_origin')
    receipt_binding(parse(original_receipt), original_manifest, original_source, original_proof, command, environment)
    before = {row['path']: row for row in parse(original_manifest)['files']}
    current = {row['path']: row for row in manifest['files']}
    allowed = set(PAYLOADS) | {'bin/climax-authority'} | REGENERATED
    need(set(current) == set(before) | {PREFIX + n for n in EVIDENCE}
         and all(current[name] == before[name] for name in before.keys() - allowed)
         and derivation.get('preserved_output_inventory_sha256') == digest(canonical(
             [before[name] for name in sorted(before) if name not in allowed]))
         and derivation.get('authority') == {'path': 'bin/climax-authority', 'sha256': current['bin/climax-authority']['sha256']}
         and all(current[name]['sha256'] == files[path] for name, path in PAYLOADS.items()),
         'stage_reuse_python_origin_outputs')


def ordinary_python_receipt_binding(receipt, manifest_raw, source_raw, proof_raw, stage, command, environment):
    """Bind an externally pinned ordinary assembly without inventing Cargo metadata.

    The task-local receipt is historical observation, not self-authenticating
    authority. prepare pins its raw bytes and verifies the complete packaged
    inventory and target provenance before this consistency check. Historical
    paths and producer script hashes are never executed or opened here.
    """
    manifest = parse(manifest_raw); source, files = source_rows(source_raw); proof = parse(proof_raw)
    need(receipt.get('schema') == 'climax.ordinary-native-assembly/1'
         and receipt.get('result') == 'PASS'
         and type(receipt.get('exit_code')) is int and receipt['exit_code'] == 0
         and 'error' in receipt and receipt['error'] is None
         and 'source_after_error' in receipt and receipt['source_after_error'] is None
         and receipt.get('maintained_package_probes_and_closure_passed') is True
         and receipt.get('artifact_class') == platform_contract.CANDIDATE
         and receipt.get('installation_performed') is False
         and receipt.get('stage_native_reuse_flags') is False
         and receipt.get('architecture') == platform_contract.target(manifest['platform'])['machine']
         and type(receipt.get('uid')) is int and receipt['uid'] == os.geteuid()
         and type(receipt.get('jobs_max')) is int and receipt['jobs_max'] == 2,
         'stage_reuse_ordinary_receipt')
    inventory = {row['path']: row for row in manifest['files']}
    need(receipt.get('manifest_sha256') == digest(manifest_raw)
         and type(receipt.get('files')) is int and receipt['files'] == len(inventory)
         and type(receipt.get('bytes')) is int and receipt['bytes'] == sum(row['bytes'] for row in inventory.values())
         and receipt.get('build_inputs_sha256') == digest(proof_raw), 'stage_reuse_ordinary_manifest')
    before = receipt.get('source_before', {}); after = receipt.get('source_after', {})
    need(isinstance(before, dict) and isinstance(after, dict) and canonical(before) == canonical(after)
         and before.get('commit') == source['base_revision']
         and before.get('source_manifest_sha256') == digest(source_raw)
         and before.get('complete_tracked_bytes_modes_unchanged') is True
         and before.get('allowed_untracked_inputs') == ['node_modules']
         and isinstance(before.get('tree'), str) and re.fullmatch('[0-9a-f]{40}', before['tree'])
         and type(before.get('tracked_files')) is int and before['tracked_files'] >= len(files)
         and type(before.get('test_corpus_files')) is int and 0 < before['test_corpus_files'] <= before['tracked_files'],
         'stage_reuse_ordinary_source')
    sha(before.get('full_inventory_sha256'))
    for field in ('script_sha256', 'source_gate_receipt_sha256', 'stdout_sha256', 'stderr_sha256', 'original_receipt_sha256'):
        sha(receipt.get(field))
    need(not any(name.startswith((PREFIX, PYTHON_PREFIX, 'provenance/facade-repack/', 'provenance/bootstrap-repack/'))
                 for name in inventory), 'stage_reuse_already_derived')
    for path, raw in (('provenance/source.json', source_raw), ('provenance/build-inputs.json', proof_raw)):
        row = inventory.get(path, {})
        need(row.get('sha256') == digest(raw) and row.get('bytes') == len(raw), 'stage_reuse_ordinary_proof_identity')
    lock_raw = read(stage / 'provenance/native-target-build-lock.json')
    need(receipt.get('native_lock_sha256') == manifest['target_build']['build_lock_sha256'] == digest(lock_raw)
         and proof.get('schema') == 'climax.native-target-build-proof/1'
         and set(proof) == {'schema', 'build_lock', 'source_manifest_sha256', 'npm', 'cargo',
                           'private_modules', 'application_wheel', 'cargo_command', 'cargo_cache'}
         and proof.get('source_manifest_sha256') == digest(source_raw)
         and canonical(proof.get('build_lock')) == canonical(parse(lock_raw)), 'stage_reuse_ordinary_proof')
    rust = str(Path(environment['RUSTC']).parent.parent)
    expected_command = [rust + '/bin/cargo', 'build', '--release', '--frozen', '--offline']
    for name in ('climax-broker', 'climax-supervisor', 'climax-coordinator', 'climax-helper'):
        expected_command += ['-p', name]
    for name in BINS:
        expected_command += ['--bin', name]
    observed = receipt.get('observed_build_processes', {})
    need(isinstance(observed, dict) and set(observed) == {'cargo'}, 'stage_reuse_ordinary_observed')
    observed = observed['cargo']
    need(command == expected_command and observed.get('argv') == expected_command
         and observed.get('executable') == expected_command[0]
         and type(observed.get('uid')) is int and observed['uid'] == os.geteuid()
         and type(observed.get('pid')) is int and observed['pid'] > 0
         and proof.get('cargo_command') == [word.replace(rust, '<rust>') for word in expected_command],
         'stage_reuse_ordinary_command')
    import cargo_cache
    old = observed.get('environment', {})
    need(isinstance(old, dict) and set(old) == set(environment)
         and all(isinstance(key, str) and isinstance(value, str) for key, value in old.items())
         and cargo_cache._flags(old.get('RUSTFLAGS', ''))[0] == cargo_cache._flags(environment['RUSTFLAGS'])[0],
         'stage_reuse_ordinary_environment')
    relocated = dict(old)
    for key in ('HOME', 'TMPDIR', 'CARGO_TARGET_DIR', 'RUSTFLAGS'):
        relocated[key] = environment[key]
    need(relocated == environment and environment.get('CARGO_BUILD_JOBS') == '2'
         and environment.get('CARGO_INCREMENTAL') == '0' and environment.get('CARGO_NET_OFFLINE') == 'true'
         and environment.get('SQLITE3_STATIC') == '1', 'stage_reuse_ordinary_environment')
    cache = proof.get('cargo_cache', {})
    need(isinstance(cache, dict) and canonical(cache) == canonical(receipt.get('cargo_cache_proof'))
         and cache.get('schema') == 'climax.cargo-cache-use/1'
         and cache.get('cargo_ran_in_this_assembly') is True
         and type(cache.get('copied_files')) is int and cache['copied_files'] > 0
         and isinstance(cache.get('local_packages_cleaned'), list) and bool(cache['local_packages_cleaned'])
         and all(isinstance(name, str) and name for name in cache['local_packages_cleaned'])
         and cache.get('manifest_sha256') == sha(receipt.get('cargo_cache_manifest_sha256'))
         and cache.get('origin_receipt_sha256') == receipt['original_receipt_sha256'],
         'stage_reuse_ordinary_cache')
    outputs = receipt.get('native_outputs', {})
    need(isinstance(outputs, dict) and set(outputs) == set(BINS), 'stage_reuse_ordinary_binary_set')
    for name, row in outputs.items():
        expected = inventory.get('bin/' + name, {})
        need(row.get('sha256') == expected.get('sha256')
             and type(row.get('bytes')) is int and row['bytes'] == expected.get('bytes')
             and row.get('fresh_cargo_output') is True
             and type(row.get('cargo_output_mtime_ns')) is int and row['cargo_output_mtime_ns'] > 0,
             'stage_reuse_ordinary_binary')
        sha(row.get('origin_sha256'))
    notice_path = 'provenance/native-dependencies.json'
    notice_raw = read(stage / notice_path); notices = parse(notice_raw)
    row = inventory.get(notice_path, {})
    need(row.get('sha256') == digest(notice_raw) and row.get('bytes') == len(notice_raw)
         and isinstance(notices, dict)
         and notices.get('schema') == 'climax.native-dependency-notices/1'
         and notices.get('scope') == 'selected-platform-normal-and-build-dependency-closure'
         and isinstance(notices.get('packages'), list), 'stage_reuse_ordinary_notices')
    need(isinstance(proof['cargo'], list), 'stage_reuse_ordinary_cargo')
    cargo = {}
    for row in proof['cargo']:
        need(isinstance(row, dict) and isinstance(row.get('package'), str)
             and row['package'] not in cargo, 'stage_reuse_ordinary_cargo')
        cargo[row['package']] = sha(row.get('archive_sha256'))
    seen = set()
    for row in notices['packages']:
        need(isinstance(row, dict) and isinstance(row.get('name'), str)
             and isinstance(row.get('version'), str), 'stage_reuse_ordinary_notice_row')
        key = (row['name'], row['version'])
        need(key not in seen and cargo.get(row['name'] + '-' + row['version']) == sha(row.get('crate_sha256')),
             'stage_reuse_ordinary_notice_archive')
        seen.add(key)
    # The ordinary producer retained notices and verified inputs, not full Cargo
    # metadata. Preserve that distinction in the otherwise unchanged envelope.
    return {'schema': 'climax.retained-ordinary-native-inputs/1',
            'origin_manifest_sha256': digest(manifest_raw),
            'origin_source_manifest_sha256': digest(source_raw),
            'origin_build_inputs_sha256': digest(proof_raw), 'path': notice_path,
            'sha256': digest(notice_raw), 'cargo_metadata_preserved': False}


def prepare(stage, expected, receipt_path, receipt_sha, *, source_raw, build_lock_raw,
            runtime_lock_raw, cargo, npm, command, environment, compatibility, python_only=False):
    stage = Path(stage).absolute()
    manifest_raw = read(stage / 'manifest.json', expected)
    manifest = verify_release(stage, expected)
    need(manifest.get('qualification') == platform_contract.CANDIDATE
         and manifest.get('code_layout') == ROOT_READABLE, 'stage_reuse_candidate_required')
    platform_contract.require_target_provenance(stage, manifest)
    require_runtime_closure(stage, manifest)
    old_source = read(stage / 'provenance/source.json')
    old_proof_raw = read(stage / 'provenance/build-inputs.json'); old_proof = parse(old_proof_raw)
    receipt_raw = read(receipt_path, receipt_sha)
    native_evidence = None
    if python_only:
        receipt = parse(receipt_raw)
        if receipt.get('schema') == 'climax.ordinary-native-assembly/1':
            native_evidence = ordinary_python_receipt_binding(receipt, manifest_raw, old_source, old_proof_raw, stage, command, environment)
        else:
            python_receipt_binding(receipt, manifest_raw, old_source, old_proof_raw, stage, command, environment)
            native_evidence = {'schema': 'climax.retained-native-graph/1',
                               'origin_manifest_sha256': expected,
                               'path': PREFIX + 'dependency-graph.json',
                               'sha256': digest(read(stage / PREFIX / 'dependency-graph.json'))}
    else:
        receipt_binding(parse(receipt_raw), manifest_raw, old_source, old_proof_raw, command, environment)
    changes = source_delta(old_source, source_raw, python_only=python_only)
    need(read(stage / 'provenance/native-target-build-lock.json') == build_lock_raw
         and read(stage / 'provenance/runtime-inputs.json') == runtime_lock_raw, 'stage_reuse_lock_changed')
    need(old_proof.get('cargo') == cargo and old_proof.get('npm') == npm,
         'stage_reuse_dependency_payload_changed')
    rust = str(Path(environment['RUSTC']).parent.parent)
    if not python_only:
        need(old_proof.get('cargo_command') == [word.replace(rust, '<rust>') for word in command] and 'native_compile' not in old_proof
             and 'stage_reuse' not in old_proof, 'stage_reuse_original_compile_required')
    need(read(stage / 'compatibility.json') == compatibility, 'stage_reuse_policy_changed')
    before = {row['path']: row for row in manifest['files']}
    _, old_rows = source_rows(old_source)
    need(not any(name.startswith(PYTHON_PREFIX if python_only else PREFIX) or name.startswith(('provenance/facade-repack/', 'provenance/bootstrap-repack/'))
                 for name in before), 'stage_reuse_already_derived')
    payloads = PYTHON_PAYLOADS if python_only else PAYLOADS
    for output, name in payloads.items():
        need(before.get(output, {}).get('sha256') == old_rows[name], 'stage_reuse_payload_preimage')
        need(not any(path == output + 'c' or path.startswith('__pycache__/' + output[:-3] + '.')
                     for path in before), 'stage_reuse_stale_bytecode')
    return {'stage': stage, 'python_only': python_only, 'prefix': PYTHON_PREFIX if python_only else PREFIX,
            'payloads': payloads, 'manifest': manifest, 'manifest_sha256': expected, 'before': before,
            'source_raw': source_raw, 'changes': changes, 'old_proof': old_proof, 'native_evidence': native_evidence,
            'evidence': {'origin-manifest.json': manifest_raw, 'origin-receipt.json': receipt_raw,
                         'origin-source.json': old_source, 'origin-build-inputs.json': old_proof_raw}}


def copy_stage(state, destination):
    destination = Path(destination)
    need(destination.is_dir() and not list(destination.iterdir()) and not destination.is_symlink(), 'stage_reuse_destination')
    need(not destination.is_relative_to(state['stage']) and not state['stage'].is_relative_to(destination), 'stage_reuse_overlap')
    for name, row in sorted(state['before'].items()):
        raw = read(state['stage'] / name)
        need(len(raw) == row['bytes'] and digest(raw) == row['sha256'], 'stage_reuse_copy_identity:' + name)
        target = destination / name; target.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        with target.open('xb') as stream:
            stream.write(raw)
        target.chmod(0o700 if row['mode'] & 0o111 else 0o600)
        need(target.stat().st_nlink == 1 and (target.stat().st_dev, target.stat().st_ino)
             != ((state['stage'] / name).stat().st_dev, (state['stage'] / name).stat().st_ino), 'stage_reuse_shared_inode')
    # Recheck the complete original after copy. No input is retained as a link.
    need(verify_release(state['stage'], state['manifest_sha256']) == state['manifest'], 'stage_reuse_origin_changed')


def record(state, output, source, graph, command, environment):
    _, current = source_rows(state['source_raw'])
    source = Path(source)
    actual = set()
    for path in source.rglob('*'):
        if path == source / 'node_modules': continue  # Existing assembler's verified npm input alias.
        need(not path.is_symlink(), 'stage_reuse_source_alias')
        if path.is_file(): actual.add(path.relative_to(source).as_posix())
    need(actual == set(current), 'stage_reuse_private_source_inventory')
    for name, expected in current.items():
        need(digest(read(source / name)) == expected, 'stage_reuse_private_source_changed:' + name)
    payloads = state.get('payloads', PAYLOADS); python_only = state.get('python_only', False)
    for name, path in payloads.items():
        raw = read(Path(source) / path)
        need(digest(raw) == current[path], 'stage_reuse_payload_changed')
        (output / name).write_bytes(raw)
    proof = {'schema': ('climax.isolated-python-stage-refresh/1' if python_only else 'climax.authority-lifecycle-stage-reuse/1'),
             'origin_manifest_sha256': state['manifest_sha256'],
             'origin_receipt_sha256': digest(state['evidence']['origin-receipt.json']),
             'current_source_manifest_sha256': digest(state['source_raw']),
             'source_changes': state['changes'], 'cargo_command': command, 'environment': environment,
             'rebuilt': [] if python_only else ['bin/climax-authority'],
             'reused_native': ['bin/' + name for name in sorted(BINS) if python_only or name != 'climax-authority'],
             'build_steps_ran': {'cargo_authority': not python_only, 'application_wheel': False, 'javascript_bundle': False,
                                 'runtime_assembly': False, 'c_compiler': False}}
    preserved = [state['before'][name] for name in sorted(state['before'])
                 if name not in set(payloads) | (set() if python_only else {'bin/climax-authority'}) | REGENERATED]
    proof['preserved_output_inventory_sha256'] = digest(canonical(preserved))
    if not python_only:
        proof['authority'] = {'path': 'bin/climax-authority', 'sha256': digest(read(output / 'bin/climax-authority'))}
    evidence = dict(state['evidence'], **{'dependency-graph.json': canonical(graph), 'derivation.json': canonical(proof)})
    root = output / state.get('prefix', PREFIX); root.mkdir(parents=True, mode=0o700)
    for name, raw in evidence.items():
        (root / name).write_bytes(raw)
    state['derivation'] = proof
    state['emitted_evidence'] = evidence
    return proof


def verify_result(state, output, manifest):
    """Enforce the entire old-to-new output closure after the common verifier."""
    need(verify_release(output, digest(canonical(manifest))) == manifest, 'stage_reuse_final_identity')
    old = state['before']; new = {row['path']: row for row in manifest['files']}
    prefix = state.get('prefix', PREFIX); payloads = state.get('payloads', PAYLOADS)
    python_only = state.get('python_only', False)
    need(set(new) == set(old) | {prefix + name for name in EVIDENCE}, 'stage_reuse_output_inventory')
    allowed = set(payloads) | (set() if python_only else {'bin/climax-authority'}) | REGENERATED
    for name, raw in state['emitted_evidence'].items():
        need(read(Path(output) / prefix / name) == raw, 'stage_reuse_evidence_changed')
    preserved = [old[name] for name in sorted(old) if name not in allowed]
    need(digest(canonical(preserved)) == state['derivation']['preserved_output_inventory_sha256'], 'stage_reuse_preserved_proof')
    for name in old.keys() - allowed:
        need(new[name] == old[name], 'stage_reuse_unchanged_output:' + name)
    _, source = source_rows(state['source_raw'])
    for name, path in payloads.items():
        need(new[name]['sha256'] == source[path] and new[name]['mode'] == old[name]['mode'], 'stage_reuse_output_source')
    if not python_only:
        need(new['bin/climax-authority']['sha256'] == state['derivation']['authority']['sha256']
             and new['bin/climax-authority']['mode'] == old['bin/climax-authority']['mode'], 'stage_reuse_output_authority')
    need(verify_release(state['stage'], state['manifest_sha256']) == state['manifest'], 'stage_reuse_origin_changed')


def _output_parent(destination):
    need(destination.is_absolute() and not destination.exists() and not destination.is_symlink()
         and destination.parent.resolve(strict=True) == destination.parent, 'stage_reuse_output_path')
    for parent in [destination.parent, *destination.parent.parents]:
        info = parent.lstat(); sticky = info.st_uid == 0 and info.st_mode & stat.S_ISVTX
        need(stat.S_ISDIR(info.st_mode) and info.st_uid in (0, os.geteuid())
             and (not info.st_mode & 0o022 or sticky), 'stage_reuse_output_custody')


def construction(destination, origin):
    destination = Path(destination); origin = Path(origin)
    _output_parent(destination)
    need(not destination.is_relative_to(origin) and not origin.is_relative_to(destination), 'stage_reuse_overlap')
    return Path(tempfile.mkdtemp(prefix='.' + destination.name + '-construct-', dir=destination.parent))


def select(construction, destination):
    """Publish a complete directory with Linux no-replace rename, never a link."""
    import ctypes
    construction = Path(construction); destination = Path(destination)
    need(construction.parent == destination.parent and construction.is_dir()
         and not construction.is_symlink() and not destination.exists() and not destination.is_symlink(),
         'stage_reuse_selection')
    _output_parent(destination)
    # Flush each independent final file, then directories, before publication.
    for path in sorted(construction.rglob('*'), key=lambda p: len(p.parts), reverse=True) + [construction]:
        flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK
        if path.is_dir(): flags |= os.O_DIRECTORY
        fd = os.open(path, flags)
        try:
            info = os.fstat(fd)
            need(stat.S_ISDIR(info.st_mode) or stat.S_ISREG(info.st_mode) and info.st_nlink == 1, 'stage_reuse_selection_type')
            os.fsync(fd)
        finally: os.close(fd)
    # Linux is already a builder precondition. RENAME_NOREPLACE closes the race
    # between the absent-name check and selection; an existing stage is untouched.
    libc = ctypes.CDLL(None, use_errno=True)
    rename = libc.renameat2
    rename.argtypes = [ctypes.c_int, ctypes.c_char_p, ctypes.c_int, ctypes.c_char_p, ctypes.c_uint]
    rename.restype = ctypes.c_int
    parent = os.open(destination.parent, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
    try:
        if rename(parent, os.fsencode(construction.name), parent, os.fsencode(destination.name), 1) != 0:
            error = ctypes.get_errno()
            raise OSError(error, os.strerror(error), str(destination))
        os.fsync(parent)
    finally:
        os.close(parent)
