"""Read and verify retained completion receipts from earlier releases."""
import json
from pathlib import Path
import re
import stat

import completion_profile_source as calculation
from release_closure import canonical,digest
from release_compatibility import need


RECEIPT = 'climax.completion-ordinary-check-receipt/1'
CHECK = 'climax.completion-source-check/1'
BUILD = 'climax.completion-native-rebuild/1'
LIMIT = 4 * 1024 * 1024
CHECKS = (
    ('climax-supervisor', 'native::capture_tests::one_byte_fragments_preserve_both_full_streams_with_bounded_events'),
    ('climax-supervisor', 'native::capture_tests::partial_capture_is_forwarded_before_eof_or_failure'),
    ('climax-broker', 'production::capacity::tests::policy_replacement_only_cancellation_is_maintenance'),
    ('climax-broker', 'production::capacity::tests::continuity_replacement_and_local_trust_change_are_bounded_maintenance'),
    ('climax-broker', 'production::capacity::tests::clock_and_admission_bookkeeping_do_not_select_policy_maintenance'),
    ('climax-broker', 'production::capacity::tests::mixed_policy_replacement_rejects_every_other_domain_or_operation_change'),
    ('climax-broker', 'production::capacity::tests::cancellation_policy_rejects_accounting_changes_and_cancellation_regression'),
    ('climax-broker', 'sqlite::completion_bounds_tests::terminal_history_only_completes_after_durable_broker_eof'),
    ('climax-broker', 'sqlite::completion_bounds_tests::prior_absence_proof_and_new_unconsumed_attempt_are_both_reported'),
    ('climax-broker', 'sqlite::completion_bounds_tests::admitted_old_plan_without_supervisor_attempt_retains_its_command_bound'),
    ('climax-supervisor', 'storage::capacity::completion_bounds_tests::every_retained_attempt_keeps_exact_original_order_and_replayed_facts'),
    ('climax-supervisor', 'storage::capacity::completion_bounds_tests::old_short_read_batches_are_counted_without_coalescing_or_retrieval_inference'),
    ('climax-supervisor', 'storage::capacity::completion_bounds_tests::historical_sixty_four_command_plan_is_not_replaced_by_new_admission_limit'),
    ('climax-supervisor', 'storage::capacity::completion_bounds_tests::unmatched_retained_exchange_fails_instead_of_omitting_history'),
    ('climax-ipc', 'completion_capacity::tests::initial_closed_history_retires_sequentially_before_unfinished_admission'),
    ('climax-ipc', 'completion_capacity::tests::initial_closed_history_resumes_original_allocation_retirement_and_release_cuts'),
    ('climax-ipc', 'completion_capacity::tests::initial_retirement_rejects_foreign_original_and_replacement_receipt'),
)
BASE_ARTIFACTS = ('manifest', 'source', 'build_lock', 'runtime_lock', 'build_proof', 'toolchain_roots', 'native_build')
RAW_ARTIFACTS = {'source', 'build_lock', 'runtime_lock'}
IMAGES = {'bin/climax-broker-service', 'bin/climax-supervisor-service', 'bin/climax-workload-launcher'}


def artifacts():
    return (*BASE_ARTIFACTS, *('check-' + str(i) for i in range(len(CHECKS))))


def _absolute(path):
    path = Path(path)
    need(path.is_absolute() and '..' not in path.parts and str(path) == str(path.absolute()),
         'completion_source_check_path')
    return path


def _read(path, *, root_owned=False, canonical_required=True, limit=LIMIT):
    path = _absolute(path)
    before = path.lstat()
    need(path.resolve(strict=True) == path and stat.S_ISREG(before.st_mode)
         and before.st_nlink == 1 and stat.S_IMODE(before.st_mode) in (0o400, 0o444)
         and 0 < before.st_size <= limit and (not root_owned or before.st_uid == before.st_gid == 0),
         'completion_source_check_artifact')
    for parent in path.parents:
        row = parent.lstat()
        need(stat.S_ISDIR(row.st_mode) and (not row.st_mode & 0o022 or row.st_mode & stat.S_ISVTX),
             'completion_source_check_artifact_custody')
    raw = path.read_bytes(); after = path.lstat()
    identity = lambda row: (row.st_dev, row.st_ino, row.st_size, row.st_mode, row.st_uid,
                            row.st_gid, row.st_nlink, row.st_mtime_ns, row.st_ctime_ns)
    need(identity(before) == identity(after) and len(raw) == before.st_size,
         'completion_source_check_artifact_changed')
    value = json.loads(raw)
    need(not canonical_required or canonical(value) == raw, 'completion_source_check_canonical')
    return value, raw


def build_command(rust, *, admin=False):
    command = [str(Path(rust) / 'bin/cargo'), 'build', '--release', '--frozen', '--offline']
    for name in ('climax-broker', 'climax-supervisor', 'climax-coordinator', 'climax-helper'):
        command += ['-p', name]
    for name in ('climax-broker-service', 'climax-supervisor-service', 'climax-authority',
                 'climax-admin', 'climax-workload-launcher', *(['climax-admin-launcher'] if admin else [])):
        command += ['--bin', name]
    return command


def test_command(rust, package, selector):
    need((package, selector) in CHECKS, 'completion_source_check_selector')
    return [str(Path(rust) / 'bin/cargo'), 'test', '--release', '--frozen', '--offline',
            '-p', package, '--lib', selector, '--', '--exact', '--nocapture']


def expected_environment(lock, roots, platform):
    import platform_contract
    need(type(roots) is dict and set(roots) == {'rust', 'node', 'sqlite'}
         and all(type(value) is str and Path(value).is_absolute() and '..' not in Path(value).parts
                 for value in roots.values()), 'completion_source_check_roots')
    def tool(name):
        value = lock['tools'][name]
        for key, root in sorted(roots.items(), key=lambda row: -len(row[1])):
            if value == root or value.startswith(root + '/'):
                return '<' + key + '>' + value[len(root):]
        return value
    compiler = tool('compiler')
    return {'PATH': '<rust>/bin:<node>/bin:/usr/bin:/bin', 'HOME': '<scratch>/home',
        'LANG': 'C', 'LC_ALL': 'C', 'CARGO_HOME': '<cargo-home>', 'CARGO_TARGET_DIR': '<scratch>/cargo',
        'CARGO_NET_OFFLINE': 'true', 'CARGO_INCREMENTAL': '0', 'CARGO_BUILD_JOBS': str(lock['cargo_jobs']),
        'RUSTC': '<rust>/bin/rustc', 'RUSTDOC': '<rust>/bin/rustdoc',
        'RUSTFLAGS': '--sysroot=<rust> --remap-path-prefix=<scratch>=/climax-build --remap-path-prefix=<source>=/climax-source',
        'SQLITE3_LIB_DIR': '<sqlite>/lib', 'SQLITE3_INCLUDE_DIR': '<sqlite>/include', 'SQLITE3_STATIC': '1',
        'CC': compiler, 'AR': tool('archiver'), 'TMPDIR': '<scratch>', 'SOURCE_DATE_EPOCH': '315532800',
        'PYTHONDONTWRITEBYTECODE': '1', 'PYTHONNOUSERSITE': '1',
        'CARGO_TARGET_' + platform_contract.target(platform)['rust_target'].upper().replace('-', '_') + '_LINKER': compiler}


def verify_check(value, package, selector):
    need(type(value) is dict and set(value) == {'schema', 'package', 'selector', 'command',
         'cwd', 'environment', 'returncode', 'stdout', 'stderr', 'invocation_sha256'}
         and value['schema'] == CHECK and value['package'] == package and value['selector'] == selector
         and value['command'] == test_command('<rust>', package, selector)
         and value['cwd'] == '<scratch>/source' and type(value['environment']) is dict,
         'completion_source_check_invocation')
    invocation = {key: value[key] for key in ('command', 'cwd', 'environment')}
    need(value['invocation_sha256'] == digest(canonical(invocation))
         and type(value['returncode']) is int and value['returncode'] == 0
         and type(value['stdout']) is str and type(value['stderr']) is str,
         'completion_source_check_result')
    # Cargo can successfully select zero tests. That is not evidence. An ignored
    # test, filtered selector or merely a successful compile is also insufficient.
    need(re.search(r'^running 1 test\r?$', value['stdout'], re.M) is not None
         and re.search(r'^test ' + re.escape(selector) + r' \.\.\. ok\r?$', value['stdout'], re.M) is not None
         and len(re.findall(r'^test result:', value['stdout'], re.M)) == 1
         and re.search(r'^test result: ok\. 1 passed; 0 failed; 0 ignored; 0 measured; [0-9]+ filtered out;',
                       value['stdout'], re.M) is not None,
         'completion_source_check_not_executed')
    return True


def verify_ordinary_receipt(path, source_sha256, native_images, platform, *, reader=None, source_pins=None):
    """Recompute bindings and inspect retained process results, not a PASS flag."""
    read = _read if reader is None else reader
    path = _absolute(path); receipt, raw = read(path, root_owned=False)
    need(type(receipt) is dict and set(receipt) == {'schema', 'source_sha256', 'platform',
         'native_images', 'artifacts', 'scope'} and receipt['schema'] == RECEIPT
         and receipt['scope'] == 'source-calculation-and-native-edge-checks/1'
         and receipt['source_sha256'] == source_sha256 and receipt['platform'] == platform
         and receipt['native_images'] == native_images and set(native_images) == IMAGES
         and set(receipt['artifacts']) == set(artifacts()), 'completion_source_check_receipt')
    values = {}
    for name in artifacts():
        ref = receipt['artifacts'][name]
        need(type(ref) is dict and set(ref) == {'path', 'sha256'} and ref['path'] == name + '.json',
             'completion_source_check_artifact_path')
        value, encoded = read(path.parent / ref['path'], root_owned=False,
                              canonical_required=name not in RAW_ARTIFACTS,
                              limit=16 * 1024 * 1024 if name == 'source' else LIMIT)
        need(digest(encoded) == ref['sha256'], 'completion_source_check_artifact_changed')
        values[name] = value
    source = values['source']; calculation.verify_source(source, source_pins=source_pins)
    manifest = values['manifest']; lock = values['build_lock']; proof = values['build_proof']
    indexed = {row['path']: row for row in manifest['files']}
    need(len(indexed) == len(manifest['files']) and manifest['platform'] == platform
         and manifest['profile'] == calculation.EXECUTION_PROFILE
         and receipt['artifacts']['source']['sha256'] == source_sha256
         and indexed['provenance/source.json']['sha256'] == source_sha256
         and all(indexed[name]['sha256'] == expected for name, expected in native_images.items()),
         'completion_source_check_subject_changed')
    for artifact, name in (('build_lock', 'provenance/native-target-build-lock.json'),
                           ('runtime_lock', 'provenance/runtime-inputs.json'),
                           ('build_proof', 'provenance/build-inputs.json')):
        need(indexed[name]['sha256'] == receipt['artifacts'][artifact]['sha256'],
             'completion_source_check_build_changed')
    need(lock['schema'] == 'climax.native-target-build-inputs/2' and lock['target'] == platform
         and lock['runtime_lock_sha256'] == receipt['artifacts']['runtime_lock']['sha256']
         and proof['schema'] == 'climax.native-target-build-proof/1'
         and proof['source_manifest_sha256'] == source_sha256 and proof['build_lock'] == lock,
         'completion_source_check_build_changed')
    build = values['native_build']
    need(type(build) is dict and set(build) == {'schema', 'command', 'cwd', 'environment', 'returncode',
         'stdout', 'stderr', 'invocation_sha256', 'rebuilt_images', 'cargo', 'before', 'after'}
         and build['schema'] == BUILD and build['command'] == build_command('<rust>', admin='bin/climax-admin-launcher' in indexed)
         and build['cwd'] == '<scratch>/source' and build['rebuilt_images'] == native_images
         and build['cargo'] == proof['cargo'] and type(build['returncode']) is int and build['returncode'] == 0
         and type(build['stdout']) is str and type(build['stderr']) is str,
         'completion_source_check_rebuild')
    identity = {'source_sha256': source_sha256, 'build_lock_sha256': receipt['artifacts']['build_lock']['sha256'],
                'runtime_lock_sha256': receipt['artifacts']['runtime_lock']['sha256'],
                'cargo_sha256': digest(canonical(proof['cargo']))}
    need(build['before'] == build['after'] == identity
         and build['environment'] == expected_environment(lock, values['toolchain_roots'], platform)
         and build['invocation_sha256'] == digest(canonical({key: build[key] for key in ('command', 'cwd', 'environment')})),
         'completion_source_check_input_drift')
    for i, (package, selector) in enumerate(CHECKS):
        check = values['check-' + str(i)]; verify_check(check, package, selector)
        need(check['environment'] == build['environment'], 'completion_source_check_input_drift')
    return [{'route': 'ordinary', 'result': 'pass', 'artifact_sha256': digest(raw)}]
