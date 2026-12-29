"""Arithmetic/source coverage checks; these are not native qualification."""
from copy import deepcopy
import hashlib
import re
import tempfile
import tomllib
from pathlib import Path
import unittest

import completion_profile_source as p

ROOT = Path(__file__).resolve().parents[3]


def subject():
    return {'files': [{'path': name, 'sha256': digest} for name, digest in p.SOURCE_PINS.items()]}


def images():
    return {name: 'b'*64 for name in ('bin/climax-broker-service',
            'bin/climax-supervisor-service', 'bin/climax-workload-launcher')}


def calculation(format='climax.broker-store/2'):
    return p.calculate(subject(), 'a'*64, images(), 'linux-x86_64-glibc', format)


def evidence():
    value = calculation()
    return {'schema': 'climax.completion-qualification-evidence/1',
            'source_sha256': 'a'*64, 'native_images': images(),
            'platform': 'linux-x86_64-glibc', 'broker_format': 'climax.broker-store/2',
            **{key: value[key] for key in ('stores', 'profiles', 'derivations', 'max_owners')}}


def rust_input_literals(source):
    """Audit the supported literal Rust forms; new forms need explicit review."""
    token = re.compile(r'''//[^\n]*|/\*|(?:b|c)?r(?P<hashes>#+)?"|(?:b|c)?"(?:\\.|[^"\\])*"|(?:b)?'(?:\\(?:u\{[^}]*\}|x[0-9a-fA-F]{2}|.)|[^'\\])'|[A-Za-z_][A-Za-z_0-9]*|[^\s]''', re.S)
    tokens = []
    offset = 0
    while (match := token.search(source, offset)) is not None:
        value = match[0]
        offset = match.end()
        if value.startswith('//'):
            continue
        if value == '/*':
            depth = 1
            while depth:
                boundary = re.search(r'/\*|\*/', source[offset:])
                if boundary is None:
                    raise ValueError('unsupported_rust_input: unterminated comment')
                depth += 1 if boundary[0] == '/*' else -1
                offset += boundary.end()
            continue
        if re.fullmatch(r'(?:b|c)?r#*"', value):
            ending = '"' + (match['hashes'] or '')
            end = source.find(ending, offset)
            if end < 0:
                raise ValueError('unsupported_rust_input: unterminated string')
            value = source[match.start():end + len(ending)]
            offset = end + len(ending)
        tokens.append(value)
    rows = []
    for i, value in enumerate(tokens):
        if value in ('include', 'include_str', 'include_bytes') and tokens[i + 1:i + 2] == ['!']:
            tail = tokens[i + 2:i + 6]
            if (len(tail) < 3 or tail[0] != '(' or not re.fullmatch(r'"[^"\\\r\n]+"', tail[1])
                    or not (tail[2] == ')' or tail[2:] == [',', ')'])):
                raise ValueError('unsupported_rust_input: ' + value)
            rows.append((value, tail[1][1:-1]))
        if tokens[i:i + 3] == ['#', '[', 'path']:
            tail = tokens[i + 3:i + 6]
            if (len(tail) != 3 or tail[0] != '=' or tail[2] != ']'
                    or not re.fullmatch(r'"[^"\\\r\n]+"', tail[1])):
                raise ValueError('unsupported_rust_input: path')
            rows.append(('path', tail[1][1:-1]))
        if tokens[i:i + 3] == ['#', '[', 'cfg_attr']:
            end = tokens.index(']', i + 3)
            if 'path' in tokens[i + 3:end]:
                raise ValueError('unsupported_rust_input: cfg_attr path')
    return rows


def native_snapshot():
    import release_builder as build
    return {'schema': 'climax.development-source/1', 'base_revision': 'f' * 40,
            'files': [{'path': name, 'sha256': hashlib.sha256((ROOT / name).read_bytes()).hexdigest()}
                      for name in sorted(build.REQUIRED_SOURCE_FILES)]}


def copy_native_snapshot(source, destination, manifest_path, manifest):
    import release_builder as build
    raw = build.canonical(manifest)
    manifest_path.write_bytes(raw)
    return build.copy_snapshot(source, destination, manifest_path, hashlib.sha256(raw).hexdigest())


class SourceCalculationTests(unittest.TestCase):
    def test_pinned_native_sources_equal_the_current_checkout(self):
        names = set(p.SOURCE_PINS) | {path.relative_to(ROOT).as_posix()
            for path in (ROOT / 'crates').rglob('*') if path.is_file()
            and (path.suffix in ('.rs', '.sql') or path.name == 'Cargo.toml')}
        actual = {'files': [{'path': name, 'sha256': hashlib.sha256((ROOT / name).read_bytes()).hexdigest()}
                            for name in sorted(names)]}
        self.assertTrue(p.verify_source(actual))

    def test_actual_rust_include_and_path_inputs_are_authenticated(self):
        import release_builder as build
        rust = {path.relative_to(ROOT).as_posix(): path
                for path in (ROOT / 'crates').rglob('*.rs')}
        self.assertEqual(set(rust), {name for name in p.SOURCE_PINS
                                    if name.startswith('crates/') and name.endswith('.rs')})
        compiled = set()
        pending = dict(rust)
        inspected = set()
        while pending:
            name = min(pending)
            path = pending.pop(name)
            inspected.add(name)
            for kind, relative in rust_input_literals(path.read_text()):
                with self.subTest(consumer=name, kind=kind, input=relative):
                    target = path.parent / relative
                    resolved = target.resolve(strict=True)
                    self.assertTrue(resolved.is_relative_to(ROOT))
                    self.assertTrue(target.is_file())
                    self.assertFalse(target.is_symlink())
                    dependency = resolved.relative_to(ROOT).as_posix()
                    self.assertTrue(dependency in p.SOURCE_PINS, dependency)
                    if dependency.endswith('.rs') and dependency not in inspected:
                        pending[dependency] = target.resolve()
                    self.assertEqual(hashlib.sha256(target.read_bytes()).hexdigest(),
                                     p.SOURCE_PINS[dependency])
                    if kind != 'path':
                        compiled.add(dependency)
        data = {name for name in compiled if not name.endswith('.rs')}
        self.assertEqual(data, set(p.RUST_COMPILE_INPUTS))
        self.assertEqual({name for name in data if name.startswith('tests/')},
                         set(build.REQUIRED_TEST_FIXTURES))
        for name in data:
            build.source_file(name)

    def test_unsupported_rust_input_expressions_fail_the_audit(self):
        for source in (
                'include_str!(concat!(env!("CARGO_MANIFEST_DIR"), "/fixture.json"));',
                'include_bytes!(fixture_name);',
                'include!(concat!(env!("OUT_DIR"), "/generated.rs"));',
                'include_str!{ "fixture.json" }',
                'include_bytes!(r#"fixture.json"#);',
                '#[path = concat!("fixture", ".rs")] mod fixture;',
                '#[cfg_attr(feature = "fixture", path = "fixture.rs")] mod fixture;'):
            with self.subTest(source=source), self.assertRaisesRegex(ValueError, 'unsupported_rust_input'):
                rust_input_literals(source)
        self.assertEqual(rust_input_literals(
            '// include_str!(unknown)\n/* outer /* nested */ include!(unknown) */\n'
            "let quote = '\"'; "
            'let example = r#"include_bytes!(unknown)"#; '
            '#[path = "nested/module.rs"] mod child; include_str!("fixture.json",);'),
            [('path', 'nested/module.rs'), ('include_str', 'fixture.json')])

    def test_cargo_targets_and_generated_input_assumptions_are_explicit(self):
        workspace = tomllib.loads((ROOT / 'Cargo.toml').read_text())['workspace']
        manifests = {'Cargo.toml'}
        target_roots = set()
        for member in workspace['members']:
            self.assertNotRegex(member, r'[*?\[]')
            crate = ROOT / member
            manifest = (crate / 'Cargo.toml').relative_to(ROOT).as_posix()
            manifests.add(manifest)
            metadata = tomllib.loads((ROOT / manifest).read_text())
            self.assertIn(metadata['package'].get('build'), (None, False))
            self.assertFalse((crate / 'build.rs').exists())
            self.assertFalse(metadata.get('lib', {}).get('proc-macro', False))
            explicit = [metadata['lib']] if 'lib' in metadata else []
            for kind in ('bin', 'test', 'example', 'bench'):
                explicit += metadata.get(kind, [])
            for target in explicit:
                if 'path' in target:
                    target_roots.add((crate / target['path']).resolve())
            for name in ('src/lib.rs', 'src/main.rs'):
                if (crate / name).is_file():
                    target_roots.add((crate / name).resolve())
            for directory in ('src/bin', 'tests', 'examples', 'benches'):
                target_roots.update(path.resolve() for path in (crate / directory).glob('*.rs'))
                target_roots.update(path.resolve() for path in (crate / directory).glob('*/main.rs'))
        self.assertEqual(manifests, {name for name in p.SOURCE_PINS
                                    if name == 'Cargo.toml' or name.endswith('/Cargo.toml')})
        self.assertTrue(any('/tests/' in path.as_posix() for path in target_roots))
        for path in target_roots:
            self.assertTrue(path.is_relative_to(ROOT))
            self.assertTrue(path.is_file())
            self.assertIn(path.relative_to(ROOT).as_posix(), p.SOURCE_PINS)
        for path in (ROOT / 'crates').rglob('*.rs'):
            self.assertNotRegex(path.read_text(), r'(?:env|option_env)!\s*\(\s*"OUT_DIR"')

    def test_complete_native_snapshot_copies_every_required_hash(self):
        import release_builder as build
        manifest = native_snapshot()
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            copy_native_snapshot(ROOT, root / 'copied', root / 'source.json', manifest)
            actual = {path.relative_to(root / 'copied').as_posix():
                      hashlib.sha256(path.read_bytes()).hexdigest()
                      for path in (root / 'copied').rglob('*') if path.is_file()}
            self.assertEqual(actual, {row['path']: row['sha256'] for row in manifest['files']})
            self.assertEqual(set(actual), set(build.REQUIRED_SOURCE_FILES))
            self.assertTrue(p.verify_source(manifest))

    def test_each_required_input_is_required_before_snapshot_creation(self):
        import release_builder as build
        manifest = native_snapshot()
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            for missing in sorted(build.REQUIRED_SOURCE_FILES):
                changed = deepcopy(manifest)
                changed['files'] = [row for row in changed['files'] if row['path'] != missing]
                with self.subTest(missing=missing), self.assertRaisesRegex(ValueError, 'source_snapshot_incomplete'):
                    copy_native_snapshot(ROOT, root / 'refused', root / 'source.json', changed)
                self.assertFalse((root / 'refused').exists())

    def test_missing_changed_and_rehashed_compile_input_refuse(self):
        manifest = native_snapshot()
        name = 'tests/conformance/climax/v1/historical/vectors.json'
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            source = root / 'source'
            copy_native_snapshot(ROOT, source, root / 'original.json', manifest)
            selected = source / name
            raw = selected.read_bytes()
            selected.unlink()
            with self.assertRaisesRegex(ValueError, 'source_file_type'):
                copy_native_snapshot(source, root / 'missing', root / 'source.json', manifest)
            selected.write_bytes(raw + b'\n')
            with self.assertRaisesRegex(ValueError, 'source_changed'):
                copy_native_snapshot(source, root / 'changed', root / 'source.json', manifest)
            rehashed = deepcopy(manifest)
            next(row for row in rehashed['files'] if row['path'] == name)['sha256'] = hashlib.sha256(selected.read_bytes()).hexdigest()
            with self.assertRaisesRegex(ValueError, 'completion_calculation_source_changed'):
                copy_native_snapshot(source, root / 'rehashed', root / 'source.json', rehashed)
            self.assertFalse((root / 'rehashed').exists())

    def test_unauthorized_duplicate_and_symlink_inputs_refuse(self):
        manifest = native_snapshot()
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            for name in ('tests/conformance/climax/v3/corpus.json', 'docs/unbound.json',
                         'crates/../outside.json', '/absolute.json'):
                changed = deepcopy(manifest)
                changed['files'].append({'path': name, 'sha256': 'f' * 64})
                with self.subTest(path=name), self.assertRaises(ValueError):
                    copy_native_snapshot(ROOT, root / 'unbound', root / 'source.json', changed)
                self.assertFalse((root / 'unbound').exists())
            duplicate = deepcopy(manifest)
            duplicate['files'].append(duplicate['files'][0])
            with self.assertRaisesRegex(ValueError, 'duplicate_source_file'):
                copy_native_snapshot(ROOT, root / 'duplicate', root / 'source.json', duplicate)
            self.assertFalse((root / 'duplicate').exists())
            source = root / 'source'
            copy_native_snapshot(ROOT, source, root / 'source.json', manifest)
            selected = source / 'tests/conformance/climax/v1/historical/vectors.json'
            outside = root / 'outside.json'
            selected.rename(outside)
            selected.symlink_to(outside)
            with self.assertRaisesRegex(ValueError, 'source_file_type'):
                copy_native_snapshot(source, root / 'symlink', root / 'source.json', manifest)
            selected.unlink()
            outside.rename(selected)
            directory = selected.parent
            external_directory = root / 'outside-directory'
            directory.rename(external_directory)
            directory.symlink_to(external_directory, target_is_directory=True)
            with self.assertRaisesRegex(ValueError, 'source_file_type'):
                copy_native_snapshot(source, root / 'parent-symlink', root / 'source.json', manifest)

    def test_schema_record_ceilings_are_reproduced_from_both_exact_sources(self):
        self.assertEqual(p.schema_bounds(ROOT), p.RECORD_BYTES)

    def test_every_premise_is_required_and_source_changes_refuse(self):
        for name in p.SOURCE_PINS:
            changed = subject()
            changed['files'] = [row for row in changed['files'] if row['path'] != name]
            with self.subTest(path=name), self.assertRaisesRegex(ValueError, 'source_changed'):
                p.verify_source(changed)
        changed = subject(); changed['files'][0]['sha256'] = 'f'*64
        with self.assertRaisesRegex(ValueError, 'source_changed'):
            p.verify_source(changed)
        changed = subject(); changed['files'].append(changed['files'][0])
        with self.assertRaisesRegex(ValueError, 'source_changed'):
            p.verify_source(changed)
        changed = subject(); changed['files'].append({'path': 'crates/supervisor/src/new_tail.rs', 'sha256': 'f'*64})
        with self.assertRaisesRegex(ValueError, 'source_changed'):
            p.verify_source(changed)

    def test_uint_arithmetic_rejects_bool_negative_float_and_overflow(self):
        for value in (True, -1, 1.0, p.UINT+1):
            with self.subTest(value=value), self.assertRaises(ValueError):
                p.integer(value)
        for operation in (lambda: p.add(p.UINT, 1), lambda: p.mul(p.UINT, 2),
                          lambda: p.ceildiv(p.UINT, p.PAGE), lambda: p.aligned(p.UINT)):
            with self.assertRaises(ValueError):
                operation()

    def test_changed_profile_images_and_future_platform_refuse(self):
        for profile in ('climax-host-user-verity-v1', 'climax-linux-host-root-verity-v1', ''):
            with self.subTest(profile=profile), self.assertRaisesRegex(ValueError, 'profile'):
                p.calculate(subject(), 'a'*64, images(), p.PLATFORMS[0],
                            'climax.broker-store/2', profile=profile)
        bad = images(); bad['bin/unknown-owner'] = 'c'*64
        with self.assertRaisesRegex(ValueError, 'images'):
            p.calculate(subject(), 'a'*64, bad, p.PLATFORMS[0], 'climax.broker-store/2')
        with self.assertRaisesRegex(ValueError, 'profile'):
            p.calculate(subject(), 'a'*64, images(), 'linux-riscv64-glibc', 'climax.broker-store/2')

    def test_optional_admin_profile_preserves_ordinary_projection(self):
        from completion_storage import select_profile, validate_release_profile

        ordinary = calculation()
        native = images()
        native['bin/climax-admin-launcher'] = 'c'*64
        bounds = p.calculate(subject(), 'a'*64, native, p.PLATFORMS[0],
                             'climax.broker-store/2')
        full = validate_release_profile({
            'schema': 'climax.completion-release-profile/2', 'source_sha256': 'a'*64,
            'native_images': native, 'broker_format': 'climax.broker-store/2',
            **{key: bounds[key] for key in ('stores', 'profiles', 'max_owners')},
        })
        selected = select_profile(full, {'broker', 'supervisor'})
        self.assertEqual(selected['stores'], ordinary['stores'])
        def bounds_only(profile):
            return {key: value for key, value in profile.items() if key != 'derivation_sha256'}
        self.assertEqual([bounds_only(row) for row in selected['profiles']],
                         [bounds_only(row) for row in ordinary['profiles']])
        self.assertEqual(selected['native_images'], images())
        route = next(row for row in full['profiles'] if row['route'] == 'admin')
        self.assertEqual({row['store'] for row in route['parts']}, {'broker', 'admin'})
        store = full['stores']['admin']
        self.assertEqual(store['limits'], {'events': p.ADMIN_EVENTS, 'attempts': p.ADMIN_OWNERS, 'exchanges': 0})
        self.assertIsNone(store['image_limit_bytes'])
        maintenance = next(row['parts'][0] for row in full['profiles']
                           if row['route'] == 'maintenance' and row['parts'][0]['store'] == 'admin')
        self.assertEqual(maintenance['slots']['exchanges'], 0)
        self.assertGreater(maintenance['database_growth_bytes'], store['database']['write_bytes'])

    def test_packaged_admin_profile_requires_both_assets(self):
        from completion_storage import canonical, load_release_profile

        with tempfile.TemporaryDirectory() as directory:
            release = Path(directory)
            (release / 'provenance').mkdir()
            assets = {name: b'native' for name in images()}
            assets.update({
                'provenance/source.json': canonical(subject()),
                'compatibility.json': canonical({
                    'domains': {'broker': {'store_format': 'climax.broker-store/2'}},
                }),
            })
            manifest = {'files': [], 'platform': p.PLATFORMS[0], 'profile': p.EXECUTION_PROFILE}

            def add_file(name, data):
                path = release / name
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_bytes(data)
                manifest['files'].append({'path': name, 'sha256': hashlib.sha256(data).hexdigest()})

            for name, data in assets.items():
                add_file(name, data)
            ordinary = load_release_profile(release, manifest)
            add_file('bin/climax-admin-launcher', b'administrative')
            with self.assertRaisesRegex(ValueError, 'completion_profile_images'):
                load_release_profile(release, manifest, administrative=True)
            add_file('linux-host-root-profile.json', b'root profile')
            self.assertEqual(load_release_profile(release, manifest), ordinary)
            packaged = dict(manifest, storage_defaults=ordinary)
            full = load_release_profile(release, packaged, administrative=True)
            self.assertEqual(set(full['stores']), {'broker', 'supervisor', 'admin'})
            self.assertEqual(load_release_profile(release, dict(manifest, storage_defaults=full)), full)
            self.assertEqual(load_release_profile(release, packaged), ordinary)

    def test_fragmentation_and_many_partial_command_tails_fit(self):
        for commands in (1, 2, 15, 16):
            count = p.counts(commands)
            for prefix in (0, 1, 7, p.CHUNK-1, p.CHUNK, p.STREAM//commands):
                amounts = [min(prefix, p.STREAM//commands)]*(commands-1)
                amounts.append(p.STREAM-sum(amounts))
                events = sum((size+p.CHUNK-1)//p.CHUNK for size in amounts)
                self.assertLessEqual(events*2, count['output_batches'])
        with self.assertRaises(ValueError):
            p.counts(64)
        self.assertEqual(p.counts()['output_events'], p.counts()['output_batches']+1)

    def test_status_retrieval_and_empty_eof_have_separate_tail_credit(self):
        value = p.counts()
        self.assertEqual(value['status_observations'], value['progress_events']+2)
        self.assertEqual(value['collection_events'], value['output_batches']+1)
        self.assertEqual(value['supervisor_tail_events'],
                         value['progress_events']+value['status_observations']+value['collection_events'])
        self.assertEqual(value['supervisor_tail_exchanges'],
                         value['status_observations']+value['collection_events']+2)

    def test_sqlite_rounding_and_balance_are_not_sample_peaks(self):
        for payload in (0, 1, 4091, 4092, 4093, p.CANONICAL, p.IMAGE):
            bound = p.sqlite_growth(payload, 1, trees=2)
            self.assertGreaterEqual(bound['overflow_pages']*4092, payload+512)
            self.assertEqual(bound['balancing_pages'], 2*(5*33+2))
            self.assertEqual(bound['bytes'] % p.PAGE, 0)
        small = p.sqlite_growth(p.CANONICAL, 1, trees=2)
        large = p.sqlite_growth(2*p.CANONICAL, 2, trees=2)
        self.assertGreater(large['bytes'], small['bytes'])
        self.assertLess(large['bytes'], 2*small['bytes'])

    def test_supervisor_tail_and_two_grants_fit_unchanged_ceiling(self):
        value = calculation(); store = value['stores']['supervisor']
        row = next(row for row in value['profiles'][0]['parts'] if row['store']=='supervisor')
        floor = next(row for row in value['profiles'][0]['completion_minimum']['parts']
                     if row['store']=='supervisor')
        self.assertEqual(row['database_growth_bytes'],
                         floor['database_growth_bytes']+2*store['database']['write_bytes'])
        self.assertLess(row['database_growth_bytes']+store['database']['write_bytes'],
                        store['database']['max_bytes'])
        self.assertEqual(row['slots']['events'], floor['slots']['events']+2)
        self.assertEqual(row['slots']['exchanges'], floor['slots']['exchanges']+2)

    def test_supervisor_maintenance_covers_the_checkpoint_without_raising_ordinary_grants(self):
        value = calculation('climax.broker-store/2')
        store = value['stores']['supervisor']
        part = next(profile['parts'][0] for profile in value['profiles']
                    if profile['route']=='maintenance' and profile['parts'][0]['store']=='supervisor')
        self.assertEqual(part['database_growth_bytes'], p.sqlite_growth(24*p.CANONICAL, 1, trees=2)['bytes'])
        self.assertEqual(store['database']['write_bytes'], p.sqlite_growth(p.CANONICAL, 1, trees=2)['bytes'])
        self.assertLess(part['database_growth_bytes'], store['database']['max_bytes'])

    def test_original_minimum_survives_each_initial_grant_peak(self):
        for format in ('climax.broker-store/1', 'climax.broker-store/2'):
            value = calculation(format); ordinary = value['profiles'][0]
            for part in ordinary['parts']:
                store = value['stores'][part['store']]
                minimum = next(row for row in ordinary['completion_minimum']['parts']
                               if row['store']==part['store'])
                physical = part['bytes']; database = part['database_growth_bytes']
                for grant in range(2):
                    self.assertGreaterEqual(physical-store['write_bytes'], minimum['bytes'])
                    self.assertGreaterEqual(database-store['database']['write_bytes'],
                                            minimum['database_growth_bytes'])
                    physical -= store['database']['write_bytes']+4*p.CANONICAL
                    database -= store['database']['write_bytes']
                self.assertGreaterEqual(part['inodes']-2*store['write_inodes'], minimum['inodes'])

    def test_pooled_database_never_borrows_legacy_page_credit(self):
        value = calculation(); broker = value['stores']['broker']
        self.assertEqual(broker['database']['max_bytes'], 64*p.CANONICAL)
        self.assertEqual(broker['database']['write_bytes'], 0)
        for profile in value['profiles']:
            for row in profile['parts']:
                if row['store']=='broker':
                    self.assertEqual(row['database_growth_bytes'], 0)

    def test_legacy_full_image_cost_is_calculated_and_visible(self):
        value = calculation('climax.broker-store/1'); proof = value['calculation']
        tail = proof['broker_tail_database']
        self.assertEqual(tail['payload_bytes'], proof['counts']['broker_tail_events']*p.IMAGE)
        self.assertEqual(tail['records'], 2*proof['counts']['broker_tail_events'])
        self.assertGreater(tail['bytes'], 2*1024**3)
        self.assertGreater(value['stores']['broker']['write_bytes'], 20*1024**3)
        self.assertLess(value['stores']['broker']['database']['max_bytes'], (2**32-2)*4096)

    def test_edited_recipe_rejects_even_with_recomputed_hash(self):
        original = evidence(); p.verify_calculation(original, subject())
        for key in ('bytes', 'database_growth_bytes', 'inodes'):
            changed = deepcopy(original); changed['profiles'][0]['parts'][1][key] += 4096
            with self.subTest(field=key), self.assertRaisesRegex(ValueError, 'calculation_changed'):
                p.verify_calculation(changed, subject())
        changed = deepcopy(original)
        changed['derivations'][0]['calculation']['counts']['collection_events'] -= 1
        changed['profiles'][0]['derivation_sha256'] = p.sha(changed['derivations'][0])
        with self.assertRaisesRegex(ValueError, 'calculation_changed'):
            p.verify_calculation(changed, subject())

    def test_calculation_has_no_native_pass_or_platform_qualification(self):
        value = calculation()
        self.assertNotIn('native_checks', value)
        self.assertNotIn('qualification', value)
        self.assertEqual(value['calculation']['admin'], 'not_qualified')
        self.assertTrue(value['calculation']['retained_originals']['authenticated_inspection_required'])


if __name__ == '__main__':
    unittest.main()
