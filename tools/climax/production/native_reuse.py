"""Exact retained-native import for the closed offline assembler.

The caller pins an independently reviewed execution-evidence bundle. This is
build provenance, not artifact qualification or a new source of authority.
Only the fixed Rust outputs are reused; all remaining assembly still runs.
"""
import ast
import json
import os
from pathlib import Path
import re

import elf_contract
import runtime_host
from release_closure import canonical, digest, relative_path, ROOT_READABLE
from release_compatibility import need

SCHEMA = 'climax.native-build-reuse/1'
CORE = {'source.json', 'target-lock.json', 'execution.json', 'compile.log', 'dependency-payloads.json'}
META_LIMIT = 8 * 1024 * 1024
BINS = ['climax-broker-service', 'climax-supervisor-service', 'climax-authority', 'climax-admin', 'climax-workload-launcher']


def _json(raw):
    def pairs(values):
        out = {}
        for name, value in values:
            need(name not in out, 'native_reuse_duplicate_key')
            out[name] = value
        return out
    def constant(_):
        raise ValueError('native_reuse_json_constant')
    return json.loads(raw, object_pairs_hook=pairs, parse_constant=constant)


def _read(path, limit=META_LIMIT):
    path = Path(path)
    need(path.stat().st_size <= limit, 'native_reuse_file_limit')
    raw, _ = runtime_host._file(path, root_owned=False)
    need(len(raw) <= limit, 'native_reuse_file_limit')
    return raw


def _snapshot(raw, root):
    value = _json(raw)
    need(set(value) == {'schema', 'base_revision', 'files'} and value['schema'] == 'climax.development-source/1', 'native_reuse_source')
    result = {}
    for row in value['files']:
        need(set(row) == {'path', 'sha256'}, 'native_reuse_source')
        name = relative_path(row['path'])
        need(name not in result, 'native_reuse_source')
        path = root / name
        need(not path.is_symlink() and path.resolve(strict=True).is_relative_to(root), 'native_reuse_source_path')
        raw = _read(path)
        need(digest(raw) == row['sha256'], 'native_reuse_source_changed:' + name)
        result[name] = row['sha256']
    return value, result


def _python_only(name):
    return name.endswith('.py') and name.startswith(('tools/climax/production/', 'src/arch_gpt/'))


def _equivalence(proof, files, before, after, old_root, new_root):
    """Consume exact reviewed overlay pairs and their independently bound guards.

    The selected bundle digest is the review boundary. There is no inference
    that arbitrary Rust test-looking code is harmless, or Rust source rewriting.
    """
    need(set(proof) == {'schema', 'overlays', 'reviews', 'guards'} and proof['schema'] == 'climax.native-test-equivalence/1', 'native_reuse_equivalence')
    need(1 <= len(proof['overlays']) <= 2 and proof['reviews'] and proof['guards'], 'native_reuse_equivalence')
    for name in proof['reviews']:
        need(name in files and files[name], 'native_reuse_review_required')
    accepted = {}
    for name in proof['overlays']:
        need(name in files, 'native_reuse_overlay_required')
        overlay = _json(files[name])
        need(overlay.get('schema') == 'climax.test-harness-overlay/1', 'native_reuse_overlay')
        need(overlay.get('base_build_manifest_sha256') == digest(files['source.json']), 'native_reuse_overlay_source')
        patch = overlay['patch']; patch_name = relative_path(patch['path'])
        need(patch_name in files and digest(files[patch_name]) == patch['sha256'] and len(files[patch_name]) == patch['bytes'], 'native_reuse_overlay_patch')
        for row in overlay['files']:
            path = relative_path(row['path'])
            need(path not in accepted and path.startswith('crates/') and path.endswith('.rs'), 'native_reuse_overlay')
            need(before.get(path) == row['preimage_sha256'] and after.get(path) == row['sha256'], 'native_reuse_overlay_changed:' + path)
            accepted[path] = row['preimage_sha256']
    need(1 <= len(accepted) <= 3, 'native_reuse_overlay_limit')
    for guard in proof['guards']:
        path = relative_path(guard['path'])
        need(path in before and path in after, 'native_reuse_guard_path')
        old = _read(old_root / path); new = _read(new_root / path)
        need(digest(old) == before[path] and digest(new) == after[path], 'native_reuse_guard_source_changed:' + path)
        kind = guard['kind']
        if kind == 'file':
            need(set(guard) == {'kind', 'path', 'sha256'} and digest(old) == digest(new) == guard['sha256'], 'native_reuse_guard_changed:' + path)
        elif kind == 'prefix':
            need(set(guard) == {'kind', 'path', 'bytes', 'sha256'} and type(guard['bytes']) is int and 0 < guard['bytes'] <= min(len(old), len(new)), 'native_reuse_guard')
            need(digest(old[:guard['bytes']]) == digest(new[:guard['bytes']]) == guard['sha256'], 'native_reuse_guard_changed:' + path)
        elif kind == 'unique_text':
            need(set(guard) == {'kind', 'path', 'text'} and isinstance(guard['text'], str) and guard['text'], 'native_reuse_guard')
            text = guard['text'].encode()
            need(old.count(text) == new.count(text) == 1, 'native_reuse_guard_changed:' + path)
        else:
            raise ValueError('native_reuse_guard')
    return accepted


def _compile_receipt(receipt, files, old_root, original_source_sha, lock_sha, runtime_sha):
    need(receipt['source_verification']['build_manifest_sha256'] == original_source_sha and receipt['source_files_unchanged'] is True,
         'native_reuse_original_source')
    need(receipt['native_lock_sha256'] == lock_sha, 'native_reuse_original_lock')
    commands = [row for row in receipt['commands'] if row.get('name') == 'native-build']
    need(len(commands) == 1, 'native_reuse_original_command')
    build = commands[0]; argv = build['argv']
    need(len(argv) > 5 and argv[1:4] == ['-E', '-s', '-B'] and argv[4].endswith('/tools/climax/production/build-native.py'), 'native_reuse_original_command')
    options = argv[5:]
    need(len(options) % 2 == 0 and len(set(options[::2])) == len(options[::2]), 'native_reuse_original_command')
    options = dict(zip(options[::2], options[1::2]))
    required = {'--source', '--source-manifest', '--source-manifest-sha256', '--build-lock', '--build-lock-sha256',
                '--toolchain-roots', '--runtime-lock', '--runtime-lock-sha256', '--archive-cache', '--npm-cache', '--cargo-home', '--scratch', '--out'}
    need(required <= set(options) <= required | {'--code-layout'} and options.get('--code-layout', ROOT_READABLE) == ROOT_READABLE, 'native_reuse_original_command')
    need(argv[4] == options['--source'] + '/tools/climax/production/build-native.py', 'native_reuse_original_command')
    need(options.get('--source-manifest-sha256') == original_source_sha and options.get('--build-lock-sha256') == lock_sha
         and options.get('--runtime-lock-sha256') == runtime_sha, 'native_reuse_original_command')
    need(build['log_sha256'] == digest(files['compile.log']) and build['log_bytes'] == len(files['compile.log']), 'native_reuse_original_log')
    # Authenticate the checked Cargo call and its later continuation in the
    # original source. A success-looking log line alone is never sufficient.
    original = _read(old_root / 'tools/climax/production/release_builder.py')
    tree = ast.parse(original)
    mains = [node for node in tree.body if isinstance(node, ast.FunctionDef) and node.name == 'main']
    need(len(mains) == 1, 'native_reuse_original_builder')
    main = mains[0]
    def cargo_call(node):
        return (isinstance(node, ast.Expr) and isinstance(node.value, ast.Call)
                and isinstance(node.value.func, ast.Name) and node.value.func.id == 'run'
                and len(node.value.args) == 1 and isinstance(node.value.args[0], ast.Name)
                and node.value.args[0].id == 'cargo_command')
    # Original fresh builders called Cargo directly. A fresh build by this
    # importer-aware builder uses the exact else branch; the original argv
    # above deliberately excludes reuse options, so reuse cannot be chained.
    condition = ast.dump(ast.parse('native and args.native_reuse is not None', mode='eval').body)
    def fresh_compile(branch):
        if not branch: return False
        if cargo_call(branch[0]): return True
        # The Python refresh guard is false only with stage-reuse options; those
        # are excluded by the exact original command check above. No other skip
        # condition is accepted as proof of a completed ordinary native build.
        guard = ast.dump(ast.parse("not (stage is not None and stage.get('python_only'))", mode='eval').body)
        node = branch[0]
        return (len(branch) == 1 and isinstance(node, ast.If) and ast.dump(node.test) == guard
                and not node.orelse and node.body and cargo_call(node.body[0]))
    calls = [(i, node) for i, node in enumerate(main.body) if cargo_call(node) or
             (isinstance(node, ast.If) and ast.dump(node.test) == condition and fresh_compile(node.orelse))]
    need(len(calls) == 1 and not any(isinstance(node, ast.Try) for node in ast.walk(main)), 'native_reuse_original_builder')
    helpers = [node for node in main.body if isinstance(node, ast.FunctionDef) and node.name == 'run']
    need(len(helpers) == 1 and any(isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute)
         and isinstance(node.func.value, ast.Name) and node.func.value.id == 'subprocess' and node.func.attr == 'run'
         and any(k.arg == 'check' and isinstance(k.value, ast.Constant) and k.value.value is True for k in node.keywords)
         for node in ast.walk(helpers[0])), 'native_reuse_original_builder')
    if build['exit_code'] != 0:
        pattern = r'File "' + re.escape(options['--source'] + '/tools/climax/production/release_builder.py') + r'", line ([0-9]+), in main'
        frames = [int(value) for value in re.findall(pattern, files['compile.log'].decode())]
        later = main.body[calls[0][0] + 1:]
        need(frames and any(node.lineno <= frames[-1] <= node.end_lineno for node in later), 'native_reuse_compile_not_completed')
    observed = receipt['observed_build_processes']['cargo']
    need(build['uid'] == observed['uid'] == os.getuid() and observed['cwd'] == options['--scratch'] + '/source', 'native_reuse_original_owner')
    return build, options, observed, digest(original)


def import_binaries(bundle, expected, *, source, snapshot, source_manifest_sha256, build_lock_raw, runtime_sha, cargo, command, environment, locations, binaries, output):
    bundle = Path(bundle).absolute(); source = Path(source).absolute()
    need(binaries == BINS, 'native_reuse_binary_set')
    raw = _read(bundle / 'manifest.json')
    need(digest(raw) == expected, 'native_reuse_identity')
    manifest = _json(raw)
    need(canonical(manifest) == raw and set(manifest) == {'schema', 'source_root', 'binary_root', 'files'} and manifest['schema'] == SCHEMA, 'native_reuse_manifest')
    need(isinstance(manifest['files'], list) and len(manifest['files']) <= 16, 'native_reuse_files')
    files = {}
    for row in manifest['files']:
        need(set(row) == {'path', 'bytes', 'sha256'}, 'native_reuse_file')
        name = relative_path(row['path']); need(name not in files and name != 'manifest.json', 'native_reuse_file')
        body = _read(bundle / name)
        need(len(body) == row['bytes'] and digest(body) == row['sha256'], 'native_reuse_file_changed:' + name)
        files[name] = body
    need(CORE <= set(files) and len(files) <= 16, 'native_reuse_files')
    old_root = Path(manifest['source_root']); binary_root = Path(manifest['binary_root'])
    need(old_root.is_absolute() and binary_root.is_absolute(), 'native_reuse_roots')
    old_snapshot, before = _snapshot(files['source.json'], old_root)
    _, after = _snapshot(canonical(snapshot), source)
    accepted = _equivalence(_json(files['test-equivalence.json']), files, before, after, old_root, source) if 'test-equivalence.json' in files else {}
    normalized = dict(after); normalized.update(accepted)
    prior_native = {k:v for k,v in before.items() if not _python_only(k)}
    current_native = {k:v for k,v in normalized.items() if not _python_only(k)}
    need(prior_native == current_native, 'native_reuse_native_source_changed')
    need(files['target-lock.json'] == build_lock_raw, 'native_reuse_build_lock_changed')
    need(_json(files['dependency-payloads.json'])['cargo'] == cargo, 'native_reuse_cargo_payload_changed')
    receipt = _json(files['execution.json'])
    build, options, observed, builder_sha = _compile_receipt(receipt, files, old_root, digest(files['source.json']), digest(build_lock_raw), runtime_sha)
    need(builder_sha == before['tools/climax/production/release_builder.py'], 'native_reuse_original_builder_changed')
    need(observed['argv'] == command, 'native_reuse_command_changed')
    replacements = {options['--source']: locations['source'], options['--scratch']: locations['scratch'], options['--cargo-home']: locations['cargo_home']}
    def relocate(value):
        for old, new in sorted(replacements.items(), key=lambda row: -len(row[0])):
            value = re.sub(re.escape(old) + r'(?=/|=|:|$)', lambda _: new, value)
        return value
    need({k:relocate(v) for k,v in observed['environment'].items()} == environment, 'native_reuse_environment_changed')
    rows = receipt['binary_evidence']; selected = {}; imported = []
    machine = runtime_host.platform.target(_json(build_lock_raw)['target'])['runtime_abi']['elf_machine']
    for name in binaries:
        package_path = options['--out'] + '/bin/' + name
        cargo_path = observed['environment']['CARGO_TARGET_DIR'] + '/release/' + name
        package_rows = [r for r in rows if r['path'] == package_path]; cargo_rows = [r for r in rows if r['path'] == cargo_path]
        need(len(package_rows) == len(cargo_rows) == 1, 'native_reuse_binary_evidence:' + name)
        row = package_rows[0]
        need(all(row[k] == cargo_rows[0][k] for k in ['bytes', 'sha256']), 'native_reuse_binary_evidence:' + name)
        selected[name] = row
    for name, row in selected.items():
        body = _read(binary_root / name, 128 * 1024 * 1024)
        need(len(body) == row['bytes'] and digest(body) == row['sha256'], 'native_reuse_binary_changed:' + name)
        need(elf_contract.ELF(body).machine == machine, 'native_reuse_binary_target:' + name)
        (output / 'bin' / name).write_bytes(body); (output / 'bin' / name).chmod(0o700)
        imported.append({'name': name, 'bytes': len(body), 'sha256': digest(body)})
    proof_root = output / 'provenance/native-reuse'; proof_root.mkdir(mode=0o700)
    for name, body in {'manifest.json': raw, **files}.items():
        destination = proof_root / name; destination.parent.mkdir(parents=True, exist_ok=True, mode=0o700); destination.write_bytes(body)
    return {'mode': 'reused', 'receipt_sha256': expected, 'original_source_manifest_sha256': digest(files['source.json']),
            'current_source_manifest_sha256': source_manifest_sha256, 'native_inputs_sha256': digest(canonical(prior_native)),
            'original_builder_sha256': builder_sha, 'original_execution_sha256': digest(files['execution.json']),
            'original_log_sha256': digest(files['compile.log']), 'original_assembly_exit_code': build['exit_code'],
            'original_cargo': observed, 'test_equivalence_sha256': digest(files['test-equivalence.json']) if accepted else None,
            'binaries': imported, 'cargo_ran_in_this_assembly': False}
