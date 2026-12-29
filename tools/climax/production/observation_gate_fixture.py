"""Disposable qualification fixture, never an installation or admission bypass.

Port of crates/ipc/tests/support/activation_fixture.rs for the source-only
cross-language gate. The caller supplies a compiled authority image and the
owner/floor returned by its actual init/inspect ceremony. No processes, network,
UID changes, existing-file updates, accepted attestations or production paths.
"""
from __future__ import annotations

import copy
from dataclasses import dataclass
import hashlib
import json
import os
from pathlib import Path
import platform
import re
import stat
import sys


AUTHORITY_CAPABILITIES = (
    'control-authority/2', 'configuration/3', 'owner-connection/1',
    'owner-connection/2', 'owner-connection/3', 'owner-connection/4',
    'provider-verified-local-session/1', 'permission-group/1',
    'authority-restore-intent/1',
)
AUTHORITY_RECOVERY = ('authority-recovery/1', 'configuration-adoption/1')
SOURCE_INPUT_PATHS = (
    'crates/ipc/tests/support/activation_fixture.rs',
    'crates/coordinator/src/control/tests.rs',
    'crates/coordinator/src/control/configuration_tests.rs',
    'schemas/climax/v1/linux-targets.json',
    'tools/climax/production/runtime-inputs.linux-x86_64-development.json',
    'tools/climax/production/runtime-inputs.linux-aarch64-development.json',
    'schemas/climax/v1/linux-separated-workload-profile.x86_64.json',
    'schemas/climax/v1/linux-separated-workload-profile.json',
    'tests/conformance/climax/v2/corpus.json',
    'src/arch_gpt/personal_chatgpt.py',
)


def canonical(value):
    """Established native/production JSON encoding, not OpenAI ensure_ascii."""
    return json.dumps(value, sort_keys=True, separators=(',', ':'),
                      ensure_ascii=False, allow_nan=False).encode('utf-8')


def digest(value):
    """SHA-256 of canonical JSON. Use raw_digest for already encoded bytes."""
    return raw_digest(canonical(value))


def raw_digest(raw):
    return hashlib.sha256(raw).hexdigest()


def _need(condition, code):
    if not condition:
        raise ValueError(code)


def _absolute(path):
    path = Path(path)
    _need(path.is_absolute() and '..' not in path.parts, 'fixture_absolute_path')
    return path


def _fresh_file(path, raw, mode):
    """Only newly created files can be written or chmodded."""
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, mode)
    try:
        os.fchmod(fd, mode)
        with os.fdopen(fd, 'wb', closefd=False) as stream:
            stream.write(raw)
            stream.flush()
            os.fsync(fd)
    finally:
        os.close(fd)


def _fresh_directory(path):
    path.mkdir(mode=0o700)
    # mkdir succeeded exclusively; never chmod an existing directory.
    path.chmod(0o700)


@dataclass(frozen=True)
class ActivationFixture:
    root: Path
    path: Path
    value: dict
    installation: dict


def create_activation_fixture(source, root, authority_image, owner, floor):
    """Create one absent child tree using the established synthetic test layout.

    The owner/floor are copied unchanged from real authority inspection. This
    helper cannot attest that inspection occurred; the orchestrator owns it.
    Failure leaves an incomplete disposable tree, which is never overwritten.
    """
    source, root, authority_image = map(_absolute, (source, root, authority_image))
    _need(source.resolve(strict=True) == source, 'fixture_source_path')
    parent = root.parent
    parent_stat = parent.lstat()
    _need(parent.resolve(strict=True) == parent and stat.S_ISDIR(parent_stat.st_mode)
          and parent_stat.st_uid == os.geteuid() and not parent_stat.st_mode & 0o022,
          'fixture_parent_custody')
    # lexists rejects dangling symlinks too; mkdir below is the atomic guard.
    if os.path.lexists(root):
        raise FileExistsError(root)
    image_stat = authority_image.lstat()
    _need(stat.S_ISREG(image_stat.st_mode), 'fixture_authority_image')
    _need(isinstance(owner, dict) and set(owner) == {
        'schema', 'authority', 'public_key', 'database_binding',
        'protection_binding', 'local_uid'}
        and owner['schema'] == 'climax.authority-activation-owner/1'
        and type(owner['local_uid']) is int and owner['local_uid'] == os.geteuid(),
        'fixture_inspected_owner')
    _need(isinstance(floor, dict) and set(floor) == {'sequence', 'digest'}
          and type(floor['sequence']) is int and floor['sequence'] >= 0
          and isinstance(floor['digest'], str)
          and re.fullmatch('[0-9a-f]{64}', floor['digest']), 'fixture_inspected_floor')
    owner, floor = copy.deepcopy(owner), copy.deepcopy(floor)
    registry_raw = (source / 'schemas/climax/v1/linux-targets.json').read_bytes()
    registry = json.loads(registry_raw)
    machine = platform.machine()
    _need(machine in ('x86_64', 'aarch64'), 'fixture_platform')
    target_name = f'linux-{machine}-glibc'
    target = registry['targets'][target_name]
    runtime = (source / 'tools/climax/production' / target['runtime_inputs']['file']).read_bytes()
    profile_name = target['separated_profile']['file']
    profile = (source / 'schemas/climax/v1' / profile_name).read_bytes()
    image = authority_image.read_bytes()
    policy = dict(schema='climax.runtime-compatibility/3',
        runtime_abi='climax.production-runtime/2', version='0.4.2',
        durable_contract='climax.production-owner/1', reads=['climax.production-owner/1'],
        writes='climax.production-owner/1', domains={'authority': {
            'store_format': 'climax.authority-image-control/2',
            'reads': list(AUTHORITY_CAPABILITIES), 'writes': list(AUTHORITY_CAPABILITIES),
            'recovery': list(AUTHORITY_RECOVERY), 'migration_id': None}})
    sqlite = {'schema': 'climax.sqlite-target-contract/1', 'source_contract_sha256': 'a' * 64}
    build_lock = dict(schema='climax.native-target-build-inputs/2',
        qualification='candidate_inputs_only', target=target_name,
        registry_sha256=raw_digest(registry_raw), runtime_lock_sha256=raw_digest(runtime),
        sqlite_source_sha256='a' * 64, sqlite=sqlite)
    # Preserve the exact source label; it makes no production provenance claim.
    synthetic_source = {'schema': 'synthetic.unit-test-source/1'}
    proof = dict(schema='climax.native-target-build-proof/1', build_lock=build_lock,
                 source_manifest_sha256=digest(synthetic_source))
    image_name = 'bin/climax-authority'
    closure = dict(schema='climax.runtime-closure/2', layout='climax.private-runtime/1',
        platform=target_name, required_files=[image_name, 'compatibility.json'],
        host_dependencies=[], unresolved=[], providers={})
    common = {
        image_name: image,
        'compatibility.json': canonical(policy),
        'runtime-closure.json': canonical(closure),
        'linux-targets.json': registry_raw,
        f'provenance/{profile_name}': profile,
        'provenance/runtime-inputs.json': runtime,
        'provenance/native-target-build-lock.json': canonical(build_lock),
        'provenance/sqlite-target-contract.json': canonical(sqlite),
        'provenance/source.json': canonical(synthetic_source),
        'provenance/build-inputs.json': canonical(proof),
    }
    # Match Rust fixture array ordering, as arrays are part of manifest identity.
    order = [image_name, 'fixture.txt', 'compatibility.json', 'runtime-closure.json',
             'linux-targets.json', f'provenance/{profile_name}',
             'provenance/runtime-inputs.json', 'provenance/native-target-build-lock.json',
             'provenance/sqlite-target-contract.json', 'provenance/source.json',
             'provenance/build-inputs.json']
    _fresh_directory(root)
    for name in ('releases', 'lifecycle', 'run'):
        _fresh_directory(root / name)
    ids = []
    for label in ('candidate', 'fallback'):
        payloads = {**common, 'fixture.txt': label.encode()}
        files = [dict(path=name, mode=0o500 if name == image_name else 0o400,
                      bytes=len(payloads[name]), sha256=raw_digest(payloads[name])) for name in order]
        manifest = dict(schema='climax.linux-release/1', platform=target_name,
            profile='climax-separated-workload-verity-v1', qualification='native_target_candidate',
            target_build=dict(schema='climax.native-target-build/1',
                registry_sha256=raw_digest(registry_raw), build_lock_sha256=digest(build_lock),
                runtime_lock_sha256=raw_digest(runtime), sqlite_contract_sha256=digest(sqlite)),
            files=files, host_dependencies=[])
        release_id = digest(manifest)
        directory = root / 'releases' / release_id
        _fresh_directory(directory)
        for name in ('bin', 'provenance'):
            _fresh_directory(directory / name)
        for row in files:
            _fresh_file(directory / row['path'], payloads[row['path']], row['mode'])
        _fresh_file(directory / 'manifest.json', canonical(manifest), 0o600)
        ids.append(release_id)
    qualification = dict(schema='climax.disposable-target-test/1', current=ids[0],
        candidate=ids[0], fallback=ids[1], platform=target_name,
        purpose='qualification_in_progress', result='not_qualified')
    spec = policy['domains']['authority']
    requirements = {'authority': dict(store_format=spec['store_format'],
        history=spec['reads'], enabled_writes=spec['writes'], recovery=spec['recovery'])}
    value = dict(schema='climax.production-activation/1', purpose='qualification',
        root=str(root), release_store=str(root / 'releases'), transaction_id='test-activation-1',
        epoch=1, previous=None, mode='active', initialization=None, current=ids[0],
        candidate=ids[0], fallback=ids[1], retained=ids,
        requirements={'schema': 'climax.recovery-requirements/1', 'domains': requirements},
        domains={'authority': {'owner': owner, 'floor': floor}},
        qualification={'sha256': digest(qualification), 'record': qualification})
    installation = dict(schema='climax.installation/3', purpose='qualification',
        release_store=str(root / 'releases'), hostname='disposable-fixture', release=ids[0],
        revision=1, durable_release=ids[0], durable_contract='climax.production-owner/1',
        bootstrap_sha256=None, previous=None, activation_epoch=1, activation_digest=digest(value))
    path = root / 'lifecycle/activation.json'
    _fresh_file(root / 'lifecycle/writer.lock', b'', 0o600)
    _fresh_file(path, canonical(value), 0o600)
    _fresh_file(root / 'lifecycle/floor.json', canonical(dict(
        schema='climax.activation-floor/1', epoch=1, activation_digest=digest(value))), 0o600)
    _fresh_file(root / 'installation.json', canonical(installation), 0o600)
    return ActivationFixture(root, path, value, installation)


def whole_tunnel_configuration(source, root, *, authority_id, principal_id,
        operator_uid, backend_uid, shared_gid, expiry_ms=None, session_ms=60_000):
    """Pure one-connection configured_state_count fixture, using real digest code.

    root is the caller's disposable case root. No paths are created or opened
    there. arch_gpt must already resolve to the explicit supplied source tree.
    """
    source, root = map(_absolute, (source, root))
    for name, value in (('authority', authority_id), ('principal', principal_id)):
        _need(isinstance(value, str) and re.fullmatch('[0-9a-f]{32}', value), f'fixture_{name}')
    _need(all(type(uid) is int and 0 <= uid <= 0xffffffff
              for uid in (operator_uid, backend_uid, shared_gid))
          and backend_uid not in (0, operator_uid), 'fixture_uid_separation')
    _need(type(session_ms) is int and 1000 <= session_ms <= 86_400_000, 'fixture_session')
    _need(expiry_ms is None or type(expiry_ms) is int and 0 < expiry_ms <= 9_007_199_254_740_991,
          'fixture_expiry')
    # Import the maintained implementation without creating cache files in the
    # supplied source checkout. Launchers should also use Python -B for this
    # helper's own import.
    previous_bytecode = sys.dont_write_bytecode
    sys.dont_write_bytecode = True
    try:
        from arch_gpt import personal_chatgpt
    finally:
        sys.dont_write_bytecode = previous_bytecode
    _need(Path(personal_chatgpt.__file__).resolve() ==
          (source / 'src/arch_gpt/personal_chatgpt.py').resolve(strict=True), 'fixture_python_source')
    corpus = json.loads((source / 'tests/conformance/climax/v2/corpus.json').read_bytes())
    identity = copy.deepcopy(corpus['fixtures']['public-request']['target_identity'])
    identity['principal'] = dict(schema='climax.native-subject/1',
                                authority_id=authority_id, principal_id=principal_id)
    identity['run_as']['ref'] = 'uid-1001'
    bounds = copy.deepcopy(corpus['fixtures']['execution-entitlement']['bounds'])
    bounds.update(native_privilege='host_user', trust='trusted_host', run_as='uid-1001',
                  lifetime={'kind': 'until_revoked'})
    target = dict(host_ref=identity['host_ref'], host_generation=identity['host_generation'],
                  broker_ref=identity['broker']['ref'], broker_generation=identity['broker']['generation'])
    connection, app, profile = 'connection-0', 'configured-0', 'normal'
    tunnel = 'tunnel_' + '0' * 32
    backend = root / 'backend'
    metadata, tunnel_secret = str(backend / 'metadata.secret'), str(backend / 'tunnel.secret')
    settings = {
        'authentication': {'schema': 'climax.authentication-config/1', 'mode': 'single_owner',
            'owner_principal': principal_id, 'carriers': {'chatgpt': {
                'identity': 'owner_binding', 'tunnel_id': tunnel, 'app_id': app, 'boundary_ref': 'stdio-0'}}},
        'native': dict(uid=operator_uid, gid=shared_gid, application=app,
            application_generation=1, session_ms=session_ms, socket=str(root / 'run/a.sock')),
        'boundary': dict(uid=backend_uid, transport='tunnel_stdio',
            audit_path=str(backend / 'audit.jsonl'), context_digest='a' * 64),
        'connection': dict(schema='climax.dedicated-tunnel/2', scope='provider_permitted_callers',
            trust_mode='provider_tunnel_id', tunnel={'id': tunnel, 'organization_id': None},
            metadata_credential=metadata),
        'brokers': {target['host_ref']: dict(socket=str(root / 'run/broker.sock'), uid=operator_uid,
            project_id='fixture', host_generation=target['host_generation'], owner={
                'broker_ref': target['broker_ref'], 'broker_generation': target['broker_generation']})},
    }
    _need(len(settings['native']['socket'].encode()) < 108, 'fixture_socket_path')
    settings['boundary']['context_digest'] = personal_chatgpt.connection_digest(settings)
    instance = dict(generation=1, exposure='provider_permitted_callers', routes={
        'primary': dict(project_id='fixture', target=copy.deepcopy(target),
                        protocol='climax.native/1', profile=profile)},
        lifecycle=dict(on_disable='finish', drain_timeout_ms=30000, reconnect_backoff_ms=1000),
        health=dict(interval_ms=10000, timeout_ms=2000), secret_refs={
            name: dict(provider='openai_tunnel', instance=connection, operation=name, path=path)
            for name, path in [('metadata', metadata), ('tunnel', tunnel_secret)]})
    validity = {'kind': 'until_revoked'} if expiry_ms is None else {
        'kind': 'expires_at', 'expires_ms': expiry_ms}
    return {'schema': 'climax.configuration/3', 'connections': {connection: dict(
        enabled=True, transport='openai_tunnel', principal=principal_id, application=app,
        application_generation=1, peer_uid=backend_uid, admission='admission-0', profile=profile,
        configuration_ref=str(backend / 'projection.json'), settings=settings,
        session_ms=session_ms, validity=validity, instance=instance)},
        'profiles': {profile: dict(target=target, identity=identity, bounds=bounds,
            workspace=str(backend / 'workspace'), shell='/bin/sh', timeout_ms=1000,
            validity={'kind': 'until_revoked'})},
        'diagnostics': dict(enabled=True, max_events=100, retention_ms=60000)}
