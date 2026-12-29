"""Bounded recovery of the existing selected installer checkpoint.

One root-owned .pending intent precedes each SQLite write. It binds the entire
preimage, the intended logical successor and real completion reservations.
Recovery first replays a private copy; it never runs application/native effects.
An older journal without this intent remains outside this recovery contract.
"""
from __future__ import annotations
from contextlib import contextmanager
import copy
import hashlib
import json
import os
from pathlib import Path
import stat

from installer_storage import (Store, Custody, StorageError, canonical, digest,
                               need, capacity_runtime, CAPACITY_SQLITE_SOURCES,
                               MAX_METADATA, SCHEMA_SHA, DIGEST)

SCHEMA = 'climax.installer-checkpoint-intent/1'
SOURCE_MODULES = ('install.py', 'installer_storage.py', 'installer_state_adapter.py',
                  'installer_capacity.py', 'installer_checkpoint.py')
REPLAY_FILES = frozenset(('database', 'database-journal'))


def _source(sqlite_source_id):
    root = Path(__file__).absolute().parent
    return dict(contract=_recovery_contract(sqlite_source_id),
                modules={name: digest((root / name).read_bytes()) for name in SOURCE_MODULES})


def _recovery_contract(sqlite_source_id):
    from installer_capacity import BOUND_SCHEMA_SHA
    # Writer source hashes are immutable provenance. Recovery is an explicitly
    # versioned reader contract so release B can finish release A's checkpoint.
    return dict(schema='climax.installer-checkpoint-recovery/1', storage_schema_sha256=SCHEMA_SHA,
                sqlite_source_id=sqlite_source_id, capacity_schema_sha256=BOUND_SCHEMA_SHA)


def _capacity_plan(scope, anchor, device, block):
    from installer_capacity import sqlite_growth_bound
    model = scope['derivation']; before = scope['before']
    need(type(model) is dict and set(model) == {'inputs', 'bound'} and
         model['bound'] == sqlite_growth_bound(**model['inputs']), 'installer_checkpoint_bound_changed')
    need(type(block) is int and block > 0 and block == scope['allocation_block_bytes'] and
         type(before['bytes']) is int and before['bytes'] ==
         model['inputs']['current_pages'] * model['inputs']['page_size'], 'installer_checkpoint_bound_changed')
    binding = digest(canonical(scope)); growth = model['bound']['database_growth_bytes']
    journal = model['bound']['rollback_bytes']; maximum = before['bytes'] + growth
    def step(name, size, inodes):
        return dict(name=name, bytes=((size + block - 1) // block) * block + inodes * block,
                    inodes=inodes, derivation_sha256=digest(canonical([binding, name, size, inodes])))
    return dict(schema='climax.installer-capacity/1', transaction='checkpoint-' + binding[:48],
        binding_sha256=binding, filesystems=[dict(key='fs-' + str(device), directory=str(anchor),
        device=device, steps=[step('checkpoint-write', growth + journal, 1),
                             step('checkpoint-recovery', 2 * maximum + journal, 3)])])


def _pin(info):
    return dict(device=info.st_dev, inode=info.st_ino, uid=info.st_uid,
                gid=info.st_gid, mode=info.st_mode, links=info.st_nlink)


def _hash(fd):
    before = os.fstat(fd); result = hashlib.sha256(); offset = 0
    while offset < before.st_size:
        raw = os.pread(fd, min(65536, before.st_size - offset), offset)
        need(bool(raw), 'installer_checkpoint_source_changed')
        result.update(raw); offset += len(raw)
    after = os.fstat(fd)
    need((_pin(before), before.st_size, before.st_mtime_ns, before.st_ctime_ns) ==
         (_pin(after), after.st_size, after.st_mtime_ns, after.st_ctime_ns),
         'installer_checkpoint_source_changed')
    return dict(bytes=offset, sha256=result.hexdigest())


def _next(state):
    """Only current metadata and explicitly touched records, no history scan."""
    import installer_state_adapter as a
    value = copy.deepcopy(dict(state)); resources = value.pop('resources', None)
    cohort = value.pop('cohort_switch', None)
    value['journal_revision'] = value.get('journal_revision', 0) + 1
    metadata = copy.deepcopy(state.store.root()['metadata']); metadata['value'] = value
    changes = []
    if resources is not None:
        for key in sorted(resources.deleted):
            if resources.original.get(key) is not None:
                changes.append(dict(kind=key[0], path=key[1], sha256=None))
        for key, row in sorted(resources.cache.items()):
            if key not in resources.deleted and resources.original[key] != a.logical_identity(row)[0]:
                changes.append(dict(kind=key[0], path=key[1], sha256=a.logical_identity(row)[0]))
    histories = [dict(namespace=key[0], transaction=key[1], sha256=a.logical_identity(row)[0])
                 for key, row in sorted(state.history_updates.items())]
    return dict(revision=state.engine_revision + 1, metadata_sha256=digest(canonical(metadata)),
                cohort_sha256=None if cohort is None else a.logical_identity(cohort)[0],
                resources=changes, histories=histories)


def _bound(state):
    """Conservative typed-row bound for this exact serializer invocation.

    Counts new rows even when SQLite can deduplicate them. It uses the existing
    qualified schema/tree model and the maximum supported VFS sector; no probe
    transaction is needed before the checkpoint's recovery intent exists.
    """
    import installer_state_adapter as a
    from installer_capacity import sqlite_growth_bound
    from installer_storage import metadata as bounded_metadata
    store = state.store
    observation = store.capacity_observation()
    payload_bytes = payload_count = metadata_bytes = metadata_count = descriptor_bytes = 0
    operations = {}; maximum = 2**63 - 1; sha = 'f' * 64

    def meta(value):
        nonlocal metadata_bytes, metadata_count
        metadata_bytes += len(bounded_metadata(value).encode()); metadata_count += 1

    def rows(table, action, count, values):
        nonlocal descriptor_bytes
        if not count: return
        entry = operations.setdefault(table, {})
        entry[action] = entry.get(action, 0) + count
        descriptor_bytes += count * len(canonical(values))

    def snapshot(transaction, kind, phase, value, files=(), links=()):
        meta(value)
        rows('transactions', 'insert', 1, [transaction, kind, transaction, maximum])
        rows('transactions', 'update', 1, [transaction, maximum])
        rows('snapshots', 'insert', 1, [maximum, transaction, maximum, phase, sha, sha, sha])
        for row in files:
            rows('snapshot_files', 'insert', 1, [maximum, maximum, row['kind'], row['path'],
                 maximum, maximum, maximum, sha, sha])
        for name in links: rows('snapshot_links', 'insert', 1, [maximum, name, maximum])

    def cohort(value, depth=0):
        nonlocal payload_bytes, payload_count
        need(type(value) is dict and depth <= 4, 'installer_cohort_record')
        previous = store.transaction('cohort:' + value['transaction'])
        if previous is not None and previous.logical_sha256 == a.logical_identity(value)[0]: return
        body = copy.deepcopy(value); files = body.pop('files', ...)
        file_state = 'absent' if files is ... else 'null' if files is None else 'list'
        records = [] if file_state != 'list' else files
        for row in records:
            need(type(row) is dict and set(row) == a.FILE_FIELDS, 'installer_file_record')
            for side in ('before_hex', 'after_hex'):
                value = row[side]
                if value is None or type(value) is a.HexPayload: continue
                need(type(value) is str and len(value) % 2 == 0, 'installer_payload_encoding')
                payload_bytes += len(value) // 2; payload_count += 1
        links = []
        recovery = body.get('recovery_code')
        if type(recovery) is dict and 'cohort' in recovery:
            cohort(recovery.pop('cohort'), depth + 1); links.append('recovery_cohort')
        snapshot('cohort:' + body['transaction'], 'installer-cohort', body['phase'],
                 dict(schema=a.COHORT_SCHEMA, value=body, files_state=file_state), records, links)

    for (namespace, key), entry in state.history_updates.items():
        if a.history_record(store, namespace, key) is not None: continue
        value = copy.deepcopy(entry)
        if namespace in ('continuity_recovery_history', 'setup_successor_originals'):
            cohort(value); receipt = {}
        else:
            if namespace == 'guided_update_cancellations':
                cohort(value['original'].pop('cohort_switch'))
                transaction, kind, phase, schema = ('cancellation:' + key, 'installer-cancellation',
                    'cancelled', a.CANCELLATION_SCHEMA)
            elif namespace == a.SUPERSESSION_NAMESPACE:
                cohort(value['original_slot'].pop('cohort'))
                transaction, kind, phase, schema = ('supersession:' + key, 'installer-supersession',
                    'superseded', 'climax.installer-supersession-record/1')
            elif namespace == a.COMPLETED_CODE_NAMESPACE:
                cohort(value['original_slot'].pop('cohort'))
                transaction, kind, phase, schema = ('completed-code:' + key, 'installer-completed-code',
                    'complete', 'climax.installer-completed-code-record/1')
            else: raise StorageError('installer_history_namespace')
            snapshot(transaction, kind, phase, dict(schema=schema, value=value), links=['original_cohort'])
            receipt = entry['receipt']
        meta(receipt); rows('history', 'insert', 1, [namespace, key, maximum, sha, sha, sha])

    value = copy.deepcopy(dict(state)); resources = value.pop('resources', None)
    current = value.pop('cohort_switch', None)
    if current is not None: cohort(current)
    value['journal_revision'] = value.get('journal_revision', 0) + 1
    root = copy.deepcopy(store.root()['metadata']); root['value'] = value; meta(root)
    rows('root_versions', 'insert', 1, [maximum, sha, sha])
    if current is not None: rows('root_refs', 'insert', 1, [maximum, 'cohort_switch', maximum])
    rows('current', 'update', 1, [maximum] * 7)
    if resources is not None:
        for key in sorted(set(resources.cache) | resources.deleted):
            deleted = key in resources.deleted
            if deleted and resources.original.get(key) is None: continue
            if not deleted and resources.original[key] == a.logical_identity(resources.cache[key])[0]: continue
            if not deleted: meta(resources.cache[key])
            rows('resource_versions', 'insert', 1, [key[0], key[1], maximum, maximum, sha, sha])
            if deleted: rows('resources_current', 'delete', 1, [key[0], key[1], maximum, maximum])
            else:
                # Upper-bound both UPSERT branches; no existing row is assumed absent.
                rows('resources_current', 'insert', 1, [key[0], key[1], maximum, maximum])
                rows('resources_current', 'update', 1, [key[0], key[1], maximum, maximum])
                rows('resource_order', 'insert', 1, [maximum, key[0], key[1]])
    inputs = dict(payload_bytes=payload_bytes, payload_count=payload_count,
        metadata_bytes=metadata_bytes, metadata_count=metadata_count,
        descriptor_bytes=descriptor_bytes,
        descriptor_rows=sum(sum(counts.values()) for counts in operations.values()),
        descriptor_operations=operations, page_size=observation['page_size'],
        current_pages=observation['page_count'], sector_size=65536)
    return dict(inputs=inputs, bound=sqlite_growth_bound(**inputs))


def _guard(system):
    import install as i
    path = system.path('/etc/climax-completion-install-in-progress.json')
    if not path.exists() and not path.is_symlink(): return None
    raw = i.file_bytes(path, system, uid=system.root_uid, mode=0o444, limit=16384)
    value = json.loads(raw)
    need(canonical(value) == raw and value.get('schema') == 'climax.completion-install-guard/1',
         'completion_install_guard_invalid')
    return value


def _publish(path, raw, system):
    """Anonymous complete publication cannot strand a truncated first intent."""
    need(len(raw) <= MAX_METADATA, 'installer_checkpoint_intent_limit')
    with system.directory(path.parent) as parent:
        fd = os.open('.', os.O_TMPFILE | os.O_RDWR | os.O_CLOEXEC, 0o600, dir_fd=parent)
        try:
            os.posix_fallocate(fd, 0, len(raw)); offset = 0
            while offset < len(raw):
                written = os.pwrite(fd, raw[offset:], offset)
                need(written > 0, 'installer_checkpoint_write_failed'); offset += written
            system.owner_fd(fd, 0, 0); os.fchmod(fd, 0o600); os.fsync(fd)
            system.publish_anonymous_checkpoint(fd, parent, path.name)
            need(_pin(os.fstat(fd)) == _pin(os.stat(path.name, dir_fd=parent, follow_symlinks=False)),
                 'installer_checkpoint_intent_changed')
            os.fsync(fd); os.fsync(parent)
        finally: os.close(fd)


def prepare(path, state, system):
    import installer_state_adapter as a
    from installer_capacity import admit_capacity, consume_capacity
    system.installer_lease_check(); held = state.store._custody; held.check()
    need(not state.store._db.in_transaction and not held.sidefiles(), 'storage_recovery_required')
    pending = path.with_name(path.name + '.pending')
    need(not pending.exists() and not pending.is_symlink(), 'installer_checkpoint_pending')
    need(state.store.revision == state.engine_revision, 'storage_revision_changed')
    _, sqlite_source_id = capacity_runtime(state.store._db)
    model = _bound(state); image = _hash(held.file_fd); anchor, device = a._capacity_anchor(system, held.path)
    need(device == os.fstat(held.file_fd).st_dev, 'capacity_filesystem_changed')
    before = dict(identity=state.store.database_identity(), revision=state.engine_revision,
                  root_sha256=a.logical_identity(state.store.root())[0], **image)
    block = os.statvfs(anchor).f_frsize
    scope = dict(schema=SCHEMA, selector_sha256=digest(state.selector_raw), database=str(held.path),
                 database_pin=_pin(os.fstat(held.file_fd)), before=before, after=_next(state),
                 source=_source(sqlite_source_id), completion_guard=_guard(system), derivation=model,
                 allocation_block_bytes=block)
    # A retained recovery step pays for a full private replay pair AND actual
    # original destination allocation. The first pre-policy marker is covered.
    plan = _capacity_plan(scope, anchor, device, block)
    intent = dict(scope=scope, plan=plan)
    _publish(pending, canonical(intent), system)
    admit_capacity(plan, system.installer_lease_check, owner_uid=system.journal_uid)
    consume_capacity(plan, plan['filesystems'][0]['key'], 'checkpoint-write',
                     system.installer_lease_check, owner_uid=system.journal_uid)
    held.check(); need(_hash(held.file_fd) == image and not held.sidefiles(),
                       'installer_checkpoint_source_changed')
    return intent


@contextmanager
def allocation_probe(path, system, selector_raw, store):
    """The VFS sector probe is a write too; protect its exact rollback preimage."""
    from installer_state_adapter import selected_state
    state = selected_state(store, selector_raw, writable=True)
    intent = prepare(path, state, system)
    try:
        yield
    except BaseException:
        try: finish(path, state, system, intent)
        except (ValueError, OSError): pass
        raise
    finish(path, state, system, intent)


def read_intent(path, system, selector_raw):
    """Authenticate the pending owner before opening a possibly hot DB."""
    try: return _read_intent(path, system, selector_raw)
    except (KeyError, TypeError, OverflowError, UnicodeError):
        raise StorageError('installer_checkpoint_intent_invalid') from None


def _read_intent(path, system, selector_raw):
    import install as i
    from installer_capacity import validate_plan
    from installer_storage_migration import DATABASE, parse_selector
    parse_selector(selector_raw)
    raw = i.file_bytes(path.with_name(path.name + '.pending'), system,
                       uid=system.journal_uid, mode=0o600, limit=MAX_METADATA)
    try: intent = json.loads(raw); scope = intent['scope']; plan = intent['plan']
    except (ValueError, KeyError, TypeError): raise StorageError('installer_checkpoint_intent_invalid') from None
    need(type(intent) is dict and set(intent) == {'scope', 'plan'} and canonical(intent) == raw
         and type(scope) is dict and set(scope) == {'schema', 'selector_sha256', 'database',
             'database_pin', 'before', 'after', 'source', 'completion_guard', 'derivation', 'allocation_block_bytes'}
         and scope['schema'] == SCHEMA and scope['selector_sha256'] == digest(selector_raw)
         and scope['database'] == str(path.with_name(DATABASE)),
         'installer_checkpoint_intent_changed')
    source = scope['source']
    # Preserve the actual writer in the immutable scope. The successor can
    # finish a legacy DELETE journal under the same bound, never the reverse.
    version, current = capacity_runtime(error='installer_checkpoint_reader_required')
    need(type(source) is dict and set(source) == {'contract', 'modules'} and
         (source['contract'] == _recovery_contract(current) or
          (version == '3.55.0' and source['contract'] == _recovery_contract(CAPACITY_SQLITE_SOURCES['3.53.1']))),
         'installer_checkpoint_reader_required')
    need(type(source['modules']) is dict and set(source['modules']) == set(SOURCE_MODULES) and
         all(type(value) is str and DIGEST.fullmatch(value) for value in source['modules'].values()),
         'installer_checkpoint_intent_changed')
    binding = digest(canonical(scope)); validate_plan(plan)
    need(plan['binding_sha256'] == binding and plan['transaction'] == 'checkpoint-' + binding[:48]
         and len(plan['filesystems']) == 1 and
         [s['name'] for s in plan['filesystems'][0]['steps']] == ['checkpoint-write', 'checkpoint-recovery'],
         'installer_checkpoint_intent_changed')
    from installer_state_adapter import _capacity_anchor
    anchor, device = _capacity_anchor(system, path.with_name(DATABASE))
    fs = plan['filesystems'][0]
    need(fs['directory'] == str(anchor) and fs['device'] == device == scope['database_pin']['device'],
         'capacity_filesystem_changed')
    need(plan == _capacity_plan(scope, anchor, device, os.statvfs(anchor).f_frsize),
         'installer_checkpoint_bound_changed')
    with _held(scope, system.journal_uid): pass
    return intent


class _held:
    def __init__(self, scope, uid): self.scope, self.uid = scope, uid
    def __enter__(self):
        self.custody = Custody(self.scope['database'], self.uid)
        try:
            need(_pin(os.fstat(self.custody.file_fd)) == self.scope['database_pin'],
                 'installer_checkpoint_database_changed')
            return self.custody
        except BaseException: self.custody.close(); raise
    def __exit__(self, *args): self.custody.close()


def _settled(store, intent, selector_raw):
    """Prove either exact rollback or the exact intended committed successor."""
    import installer_state_adapter as a
    from installer_storage_migration import parse_selector
    scope = intent['scope']; before, after = scope['before'], scope['after']
    store._custody.check()
    need(not store._db.in_transaction and not store._custody.sidefiles(), 'storage_recovery_required')
    a.selected_identity(store, parse_selector(selector_raw))
    need(store.database_identity() == before['identity'], 'installer_storage_identity')
    root = store.root(); revision = store.revision
    if revision == before['revision']:
        need(a.logical_identity(root)[0] == before['root_sha256'] and
             _hash(store._custody.file_fd) == {key: before[key] for key in ('bytes', 'sha256')},
             'installer_checkpoint_preimage_changed')
        return dict(outcome='rolled_back', root_sha256=before['root_sha256'])
    need(revision == after['revision'] and digest(canonical(root['metadata'])) == after['metadata_sha256'],
         'installer_checkpoint_successor_changed')
    current = a.current_state(store); cohort = current.get('cohort_switch')
    need((None if cohort is None else a.logical_identity(cohort)[0]) == after['cohort_sha256'],
         'installer_checkpoint_successor_changed')
    for row in after['resources']:
        actual = store.resource_at(row['kind'], row['path'], revision)
        need((None if actual is None else a.logical_identity(actual)[0]) == row['sha256'],
             'installer_checkpoint_successor_changed')
    for row in after['histories']:
        actual = a.history_record(store, row['namespace'], row['transaction'])
        need(actual is not None and a.logical_identity(actual)[0] == row['sha256'],
             'installer_checkpoint_successor_changed')
    need(os.fstat(store._custody.file_fd).st_size <= before['bytes'] +
         scope['derivation']['bound']['database_growth_bytes'], 'capacity_database_bound_changed')
    return dict(outcome='committed', root_sha256=a.logical_identity(root)[0])


def _replay_directory(intent, system, create=False):
    from installer_capacity import _directory, validate_plan
    fs = intent['plan']['filesystems'][0]; parent = _directory(fs['directory'], system.journal_uid)
    name = '.climax-checkpoint-' + validate_plan(intent['plan'])
    fd = None
    try:
        if create:
            try: os.mkdir(name, 0o700, dir_fd=parent); os.fsync(parent)
            except FileExistsError: pass
        fd = os.open(name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=parent)
        info = os.fstat(fd)
        need(info.st_uid == system.journal_uid and stat.S_IMODE(info.st_mode) == 0o700
             and info.st_dev == fs['device'], 'installer_checkpoint_replay_custody')
        need(set(os.listdir(fd)) <= REPLAY_FILES, 'installer_checkpoint_replay_residue')
        return parent, name, fd
    except BaseException:
        if fd is not None: os.close(fd)
        os.close(parent); raise


def _scratch_file(parent, name, system, maximum, create=False):
    fd = os.open(name, os.O_RDWR | os.O_NOFOLLOW | os.O_CLOEXEC |
                 (os.O_CREAT if create else 0), 0o600, dir_fd=parent)
    info = os.fstat(fd)
    try:
        need(stat.S_ISREG(info.st_mode) and info.st_uid == system.journal_uid and info.st_nlink == 1
             and stat.S_IMODE(info.st_mode) == 0o600 and info.st_size <= maximum,
             'installer_checkpoint_replay_custody')
        return fd
    except BaseException: os.close(fd); raise


def _clear_replay(intent, system):
    try: parent, name, directory = _replay_directory(intent, system)
    except FileNotFoundError: return
    try:
        scope = intent['scope']; maximum = scope['before']['bytes'] + scope['derivation']['bound']['database_growth_bytes']
        limits = {'database': maximum, 'database-journal': scope['derivation']['bound']['rollback_bytes']}
        for child in os.listdir(directory):
            fd = _scratch_file(directory, child, system, limits[child])
            try: pin = _pin(os.fstat(fd)); need(pin == _pin(os.stat(child, dir_fd=directory, follow_symlinks=False)),
                                              'installer_checkpoint_replay_custody')
            finally: os.close(fd)
            os.unlink(child, dir_fd=directory)
        os.fsync(directory)
        need(_pin(os.fstat(directory)) == _pin(os.stat(name, dir_fd=parent, follow_symlinks=False)),
             'installer_checkpoint_replay_custody')
        os.rmdir(name, dir_fd=parent); os.fsync(parent)
    finally: os.close(directory); os.close(parent)


def finish(path, state, system, intent):
    from installer_capacity import release_capacity
    raw = state.selector_raw; expected = read_intent(path, system, raw)
    need(expected == intent, 'installer_checkpoint_intent_changed')
    result = _settled(state.store, intent, raw)
    os.fsync(state.store._custody.file_fd); os.fsync(state.store._custody.parent)
    _clear_replay(intent, system)
    plan = intent['plan']
    def terminal():
        system.installer_lease_check(); current = _settled(state.store, intent, raw)
        need(current == result, 'installer_checkpoint_source_changed')
        return dict(transaction=plan['transaction'], binding_sha256=plan['binding_sha256'],
                    terminal_sha256=result['root_sha256'], reservation_retired=True)
    options = {}
    if result['outcome'] == 'rolled_back':
        before = intent['scope']['before']
        options['checkpoint_preimage'] = dict(schema='climax.installer-checkpoint-preimage/1',
            database_bytes=before['bytes'], database_sha256=before['sha256'], root_revision=before['revision'],
            root_sha256=before['root_sha256'], scope_sha256=plan['binding_sha256'])
    release_capacity(plan, system.installer_lease_check, terminal, owner_uid=system.journal_uid, **options)
    pending = path.with_name(path.name + '.pending')
    need(read_intent(path, system, raw) == intent, 'installer_checkpoint_intent_changed')
    with system.directory(path.parent) as parent:
        os.unlink(pending.name, dir_fd=parent); os.fsync(parent)
    return result


def _copy(source, destination, expected):
    if expected['bytes']: os.posix_fallocate(destination, 0, expected['bytes'])
    offset = 0
    while offset < expected['bytes']:
        raw = os.pread(source, min(65536, expected['bytes'] - offset), offset)
        need(bool(raw), 'installer_checkpoint_source_changed')
        end = 0
        while end < len(raw):
            written = os.pwrite(destination, raw[end:], offset + end)
            need(written > 0, 'installer_checkpoint_write_failed'); end += written
        offset += len(raw)
    os.ftruncate(destination, expected['bytes']); os.fsync(destination)
    need(_hash(destination) == expected and _hash(source) == expected,
         'installer_checkpoint_source_changed')


def recover(path, system, selector_raw, *, admit_replayed_state=None):
    """Replay a proved copy before touching the original journal or database."""
    import installer_state_adapter as a
    from installer_capacity import admit_capacity, consume_capacity
    intent = read_intent(path, system, selector_raw); scope = intent['scope']; plan = intent['plan']
    system.installer_lease_check()
    need(scope['completion_guard'] == _guard(system), 'completion_original_lifecycle_required')
    with _held(scope, system.journal_uid) as held:
        sides = held.sidefiles()
        need(not any(s in sides for s in ('-wal', '-shm')), 'storage_format')
        if sides:
            need(sides == ['-journal'], 'storage_recovery_required')
            journal = os.open(held.name + '-journal', os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC,
                              dir_fd=held.parent)
            try:
                journal_pin = _pin(os.fstat(journal)); db_bytes = _hash(held.file_fd); journal_bytes = _hash(journal)
                maximum = scope['before']['bytes'] + scope['derivation']['bound']['database_growth_bytes']
                need(scope['before']['bytes'] <= db_bytes['bytes'] <= maximum and
                     journal_bytes['bytes'] <= scope['derivation']['bound']['rollback_bytes'],
                     'capacity_database_bound_changed')
                # This same exact admission may have been interrupted before
                # the write. A hot original cannot authorize reserve re-arming.
                admit_capacity(plan, system.installer_lease_check, owner_uid=system.journal_uid)
                consume_capacity(plan, plan['filesystems'][0]['key'], 'checkpoint-recovery',
                                 system.installer_lease_check, owner_uid=system.journal_uid)
                parent, name, directory = _replay_directory(intent, system, create=True)
                try:
                    destination = _scratch_file(directory, 'database', system, maximum, create=True)
                    saved_journal = _scratch_file(directory, 'database-journal', system,
                                                 scope['derivation']['bound']['rollback_bytes'], create=True)
                    try:
                        _copy(held.file_fd, destination, db_bytes); _copy(journal, saved_journal, journal_bytes)
                    finally: os.close(destination); os.close(saved_journal)
                    os.fsync(directory)
                    replay_path = Path(plan['filesystems'][0]['directory']) / name / 'database'
                    with Store.open_writer(replay_path, system.installer_lease_check,
                                           owner_uid=system.journal_uid, recover=True) as replay:
                        # A cold, incomplete journal may remain. It is disposable
                        # only after the complete preimage is independently proved.
                        need(_hash(replay._custody.file_fd) ==
                             {key: scope['before'][key] for key in ('bytes', 'sha256')},
                             'installer_checkpoint_preimage_changed')
                        if replay._custody.sidefiles():
                            need(replay._custody.sidefiles() == ['-journal'], 'storage_format')
                            os.unlink('database-journal', dir_fd=directory); os.fsync(directory)
                        need(_settled(replay, intent, selector_raw)['outcome'] == 'rolled_back',
                             'installer_checkpoint_preimage_changed')
                        if admit_replayed_state is not None:
                            # The verified preimage identifies the named owner
                            # before the original hot database is recovered.
                            admit_replayed_state(a.selected_state(replay,selector_raw))
                finally: os.close(directory); os.close(parent)
                held.check(); system.installer_lease_check()
                need(_hash(held.file_fd) == db_bytes and _hash(journal) == journal_bytes and
                     _pin(os.stat(held.name + '-journal', dir_fd=held.parent, follow_symlinks=False)) == journal_pin,
                     'installer_checkpoint_source_changed')
                destination = os.open(held.name, os.O_RDWR | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=held.parent)
                try:
                    need(_pin(os.fstat(destination)) == scope['database_pin'], 'installer_checkpoint_database_changed')
                    os.posix_fallocate(destination, 0, db_bytes['bytes']); os.fsync(destination)
                    need(_hash(destination) == db_bytes, 'installer_checkpoint_source_changed')
                finally: os.close(destination)
            finally: os.close(journal)
    if admit_replayed_state is not None and not sides:
        with Store.open_readonly(scope['database'],owner_uid=system.journal_uid) as observed:
            # End only this observer's read snapshot. Settlement must not be
            # confused with an open transaction; the custody FD and enclosing
            # exclusive installer lease remain held throughout admission.
            observed._db.execute('ROLLBACK')
            _settled(observed,intent,selector_raw)
            admit_replayed_state(a.selected_state(observed,selector_raw))
    with Store.open_writer(scope['database'], system.installer_lease_check,
                           owner_uid=system.journal_uid, recover=True) as store:
        if store._custody.sidefiles():
            need(store._custody.sidefiles() == ['-journal'] and
                 _hash(store._custody.file_fd) == {key: scope['before'][key] for key in ('bytes', 'sha256')},
                 'installer_checkpoint_preimage_changed')
            os.unlink(store._custody.name + '-journal', dir_fd=store._custody.parent)
            os.fsync(store._custody.parent)
        state = a.selected_state(store, selector_raw, writable=True)
        return finish(path, state, system, intent)
