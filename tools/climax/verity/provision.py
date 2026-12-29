"""Product material API over the accepted fs-verity store.

The common management CLI calls this module. Acquisition is an explicit, bounded
catalog approval, never executable discovery at runtime. No mount, privilege,
network, process launch, or unsealed execution fallback is implemented here.
"""
import contextlib
import fcntl
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import stat
import struct
import sys

_spec = importlib.util.spec_from_file_location('climax_product_verity_store', Path(__file__).with_name('store.py'))
store = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(store)
require, canonical, commitment = store.require, store.canonical, store.commitment


def platform_api():
    here = Path(__file__).absolute()
    source = here.with_name('platform_contract.py')
    if not source.is_file():
        require(here.parent.name == 'verity' and here.parent.parent.name == 'climax'
                and here.parent.parent.parent.name == 'tools', 'material_target_module')
        source = here.parent.parent/'production/platform_contract.py'
    spec = importlib.util.spec_from_file_location('climax_material_platform', source)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _private(path, directory=False):
    path = Path(path)
    require(path.is_absolute() and path == path.resolve(strict=True), 'material_path')
    require(all(not p.is_symlink() for p in [path, *path.parents]), 'material_symlink')
    m = path.lstat()
    require(m.st_uid == os.geteuid() and not stat.S_IMODE(m.st_mode) & 0o077
            and (stat.S_ISDIR(m.st_mode) if directory else stat.S_ISREG(m.st_mode) and m.st_nlink == 1), 'material_private_owner')
    return path


def _read(path):
    _private(path)
    fd = store.read_regular(-100, str(path), 0o600)
    try:
        raw = store.read_all(fd, 1024 * 1024)
        value = json.loads(raw)
        require(raw == canonical(value), 'material_noncanonical')
        return value
    finally:
        os.close(fd)


def _pending_path(path):
    path = Path(path)
    return path.with_name(path.name + '-pending')


def _checkpoint_name(value, maximum=128):
    # Checkpoint filenames are not generation/object identifiers. In particular
    # the installed fixed name is materials.json; dots never permit traversal.
    require(isinstance(value, str) and 1 <= len(value) <= maximum
            and value[0] in 'abcdefghijklmnopqrstuvwxyz0123456789'
            and all(c in 'abcdefghijklmnopqrstuvwxyz0123456789_.-' for c in value),
            'material_checkpoint_name')
    return value


def _checkpoint_file(parent, name, raw):
    _checkpoint_name(name, 255)
    fd = os.open(name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC,
                 0o600, dir_fd=parent)
    try:
        cursor = 0
        while cursor < len(raw):
            count = os.write(fd, raw[cursor:])
            require(count > 0, 'material_checkpoint_short_write')
            cursor += count
        os.fchmod(fd, 0o600)
        os.fsync(fd)
    finally:
        os.close(fd)


def _publish_pending(path, value, old=None, fault=lambda _: None):
    """Publish only the exact previously written bytes, never replace a stranger."""
    path = Path(path)
    _private(path.parent, True)
    if old is None:
        require(not path.exists(), 'material_checkpoint_exists')
    else:
        require(_read(path) == old, 'material_checkpoint_changed')
    pending = _pending_path(path)
    require(commitment(_read(pending)) == commitment(value), 'material_checkpoint_publication_changed')
    fd = store.pin_directory(path.parent)
    try:
        if old is None:
            store.rename_new(fd, pending.name, fd, path.name)
        else:
            os.replace(pending.name, path.name, src_dir_fd=fd, dst_dir_fd=fd)
        fault('checkpoint_replaced')
        os.fsync(fd)
        fault('checkpoint_published')
    finally:
        os.close(fd)


def _write(path, value, old=None, fault=lambda _: None):
    path = Path(path)
    _private(path.parent, True)
    if old is None:
        require(not path.exists(), 'material_checkpoint_exists')
    else:
        require(_read(path) == old, 'material_checkpoint_changed')
    fd = store.pin_directory(path.parent)
    try:
        # An interrupted write is retained. Only explicit recovery can publish
        # a legal intent/completion bound to the old checkpoint and store head.
        _checkpoint_file(fd, _pending_path(path).name, canonical(value))
        fault('checkpoint_pending_fsync')
        os.fsync(fd)
        fault('checkpoint_pending_directory_fsync')
    finally:
        os.close(fd)
    _publish_pending(path, value, old, fault)


def _source(path):
    """Acquire a pinned explicit ordinary executable, not a PATH search."""
    raw_path = Path(path)
    require(raw_path.is_absolute(), 'material_explicit_path')
    path = raw_path.resolve(strict=True)
    # Resolve a distribution's /bin symlink once for the review record; the
    # actual read is beneath a no-symlink pin and the resolved name is approved.
    fd = store.open_beneath(-100, str(path), os.O_RDONLY | os.O_NONBLOCK)
    try:
        before = os.fstat(fd)
        require(stat.S_ISREG(before.st_mode) and before.st_nlink == 1
                and before.st_uid in (0, os.geteuid()) and before.st_gid in (0, os.getegid())
                and stat.S_IMODE(before.st_mode) & 0o111 and not before.st_mode & 0o6022,
                'material_source_identity')
        require(before.st_size <= store.LIMIT, 'material_source_size')
        data = store.read_all(fd)
        after = os.fstat(fd)
        require((before.st_dev, before.st_ino, before.st_size, before.st_mtime_ns, before.st_ctime_ns)
                == (after.st_dev, after.st_ino, after.st_size, after.st_mtime_ns, after.st_ctime_ns), 'material_source_changed')
        require(data.startswith(b'\x7fELF'), 'material_elf_required')
        return path, data
    finally:
        os.close(fd)


def catalog(entries, store_id, generation_id, candidate_sha256, compatibility='climax-native-v1'):
    """Return a reviewable plan. Calling this does not authorize prepare/activate."""
    require(isinstance(entries, list) and 1 <= len(entries) <= 32, 'material_catalog_bounds')
    objects, sources = {}, {}
    for row in entries:
        store.keys(row, ('name', 'role', 'path'))
        key = store.name(row['name'])
        require(key not in objects, 'material_duplicate_name')
        path, data = _source(row['path'])
        objects[key] = store.descriptor(data, row['role'])
        sources[key] = str(path)
    manifest = dict(schema='climax.execution-generation/1', store_id=store_id,
                    generation_id=generation_id, candidate_sha256=candidate_sha256,
                    compatibility=compatibility, objects=objects)
    store.validate_manifest(manifest)
    plan = dict(schema='climax.material-catalog/1', manifest=manifest, sources=sources)
    return dict(plan=plan, catalog_sha256=commitment(plan))


def _validate_plan(plan, expected):
    store.keys(plan, ('schema', 'manifest', 'sources'))
    require(plan['schema'] == 'climax.material-catalog/1' and commitment(plan) == expected, 'material_approval_required')
    store.validate_manifest(plan['manifest'])
    require(set(plan['sources']) == set(plan['manifest']['objects']), 'material_source_set')
    for path in plan['sources'].values():
        require(isinstance(path, str) and Path(path).is_absolute(), 'material_explicit_path')


def _uuid(path):
    fd = store.pin_directory(path)
    try:
        value = store.filesystem_uuid(fd)
        store.filesystem(fd, value, False)
        return value
    finally:
        os.close(fd)


def initialize(checkpoint, root, control, store_id, separated=True):
    """Initialize only on an already authorized dedicated ext4-verity mount.

    No OS user, mount, service or existing directory is created/reconfigured by
    this API. Checkpoint is outside both store roots and is an external floor.
    """
    require(os.getuid() == os.geteuid() != 0, 'material_nonprivileged_manager')
    checkpoint, root, control = map(Path, (checkpoint, root, control))
    _checkpoint_name(checkpoint.name)
    _private(checkpoint.parent, True)
    require(root.is_absolute() and control.is_absolute() and not root.exists() and not control.exists(), 'material_new_store_required')
    require(not checkpoint.is_relative_to(root) and not checkpoint.is_relative_to(control)
            and not root.is_relative_to(control) and not control.is_relative_to(root), 'material_floor_separation')
    filesystem_uuid = _uuid(root.parent)
    initial = dict(schema='climax.material-provisioning/1', root=str(root), control=str(control),
                   store_id=store_id, filesystem_uuid=filesystem_uuid, separated=separated,
                   policy_sha256=None, head=None, snapshot=None, pending={'action': 'initialize'})
    _write(checkpoint, initial)
    receipt = store.Store.initialize(root, control, store_id, filesystem_uuid, separated=separated)
    current = dict(initial, **receipt, pending=None)
    current['snapshot'] = _read(control/'head')
    _write(checkpoint, current, initial)
    return inspect(checkpoint)


@contextlib.contextmanager
def _manager(checkpoint, allow_pending=False):
    checkpoint = _private(Path(checkpoint))
    lock = checkpoint.with_name(checkpoint.name + '-lease')
    fd = os.open(lock, os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
    try:
        m = os.fstat(fd)
        require(stat.S_ISREG(m.st_mode) and m.st_uid == os.geteuid() and m.st_nlink == 1
                and stat.S_IMODE(m.st_mode) == 0o600, 'material_manager_lease')
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        value = _read(checkpoint)
        store.keys(value, ('schema', 'root', 'control', 'store_id', 'filesystem_uuid', 'separated',
                           'policy_sha256', 'head', 'snapshot', 'pending'))
        require(value['schema'] in ('climax.material-provisioning/1', 'climax.material-provisioning/2'), 'material_checkpoint_version')
        publication = _pending_path(checkpoint)
        require(allow_pending or (value['pending'] is None and not publication.exists()
                                 and not publication.is_symlink()), 'material_recovery_required')
        require(value['head'] is not None, 'material_initialization_recovery_required')
        require(commitment(value['snapshot']) == value['head']
                and value['snapshot']['policy_sha256'] == value['policy_sha256'], 'material_checkpoint_hash')
        yield checkpoint, value
    finally:
        os.close(fd)


def _begin(path, value, pending):
    intent = dict(value, pending=pending)
    _write(path, intent, value)
    return intent


def _finish(path, value, manager):
    finished = dict(value, head=manager.head, snapshot=manager.state, pending=None)
    _write(path, finished, value)
    return finished


def prepare(checkpoint, catalog_plan, expected_catalog_sha256):
    _validate_plan(catalog_plan, expected_catalog_sha256)
    with _manager(checkpoint) as (path, value):
        require(catalog_plan['manifest']['store_id'] == value['store_id'], 'material_store_binding')
        intent = _begin(path, value, dict(action='prepare', catalog=catalog_plan, approved_sha256=expected_catalog_sha256))
        # Sources are copied into a new private acquisition directory. This is
        # never an executable catalog path; only activated sealed objects are.
        snapshot = path.with_name(path.name + '-acquire-' + catalog_plan['manifest']['generation_id'])
        snapshot.mkdir(mode=0o700)
        fd = store.pin_directory(snapshot)
        copies = {}
        try:
            for key, source in catalog_plan['sources'].items():
                actual, data = _source(source)
                require(str(actual) == source and store.descriptor(data, catalog_plan['manifest']['objects'][key]['role'])
                        == catalog_plan['manifest']['objects'][key], 'material_source_changed_after_approval')
                store.write_new(fd, key, data, 0o700)
                copies[key] = str(snapshot/key)
            os.fsync(fd)
        finally:
            os.close(fd)
        with store.Store(value['root'], value['control'], value['policy_sha256'], value['head']) as manager:
            manager.prepare(catalog_plan['manifest'], commitment(catalog_plan['manifest']), copies)
            _finish(path, intent, manager)
        return dict(prepared=True, generation_id=catalog_plan['manifest']['generation_id'],
                    next='Seal the dedicated execution filesystem read-only through authorized host administration, then activate.')


def activate(checkpoint, generation_id):
    store.name(generation_id)
    with _manager(checkpoint) as (path, value):
        with store.Store(value['root'], value['control'], value['policy_sha256'], value['head']) as manager:
            # Visible precondition failures do not create ambiguous activation.
            store.filesystem(manager.rfd, value['filesystem_uuid'], True)
            require(generation_id in manager.state['generations'], 'material_unknown_generation')
            intent = _begin(path, value, dict(action='activate', generation_id=generation_id))
            authority = manager.activate(generation_id)
            _finish(path, intent, manager)
            return dict(activated=True, authority=authority, executables=[dict(
                path=str(Path(value['root'])/'generations'/generation_id/key),
                sha256=obj['source_sha256'], role=obj['role'], material=store.material(authority, key))
                for key, obj in authority['generation']['objects'].items()])


def retain(checkpoint, generation_id, reference):
    store.name(generation_id); store.name(reference)
    with _manager(checkpoint) as (path, value):
        with store.Store(value['root'], value['control'], value['policy_sha256'], value['head']) as manager:
            intent = _begin(path, value, dict(action='retain', generation_id=generation_id, reference=reference))
            result = manager.retain(generation_id, reference)
            _finish(path, intent, manager)
            return result


def inspect(checkpoint):
    with _manager(checkpoint, True) as (_, value):
        with store.Store(value['root'], value['control'], value['policy_sha256'], value['head']) as manager:
            return dict(store_id=value['store_id'], head=value['head'], pending=value['pending'],
                        active=manager.state['active'], generations=list(manager.state['generations']),
                        retained=manager.state['retained'], separated=value['separated'],
                        authority=manager.authority() if manager.state['active'] else None)


def _validate_intent(value, pending):
    require(isinstance(pending, dict), 'material_no_pending')
    action = pending.get('action')
    fields = {'prepare': ('action', 'catalog', 'approved_sha256'),
              'activate': ('action', 'generation_id'),
              'retain': ('action', 'generation_id', 'reference')}
    require(action in fields, 'material_recovery_action')
    store.keys(pending, fields[action])
    if action == 'prepare':
        _validate_plan(pending['catalog'], pending['approved_sha256'])
        manifest = pending['catalog']['manifest']
        require(manifest['store_id'] == value['store_id'], 'material_store_binding')
        require(manifest['generation_id'] not in value['snapshot']['generations'], 'material_generation_collision')
    else:
        generation = store.name(pending['generation_id'])
        require(generation in value['snapshot']['generations']
                and not value['snapshot']['generations'][generation]['retired'], 'material_recovery_generation')
        if action == 'retain': store.name(pending['reference'])


def _publication(path, value):
    """Recognize one exact legal checkpoint publication without changing bytes."""
    path = _pending_path(path)
    if not path.exists() and not path.is_symlink():
        return None
    candidate = _read(path)
    store.keys(candidate, tuple(value))
    if value['pending'] is None:
        _validate_intent(value, candidate['pending'])
        require(candidate == dict(value, pending=candidate['pending']), 'material_checkpoint_publication_unrelated')
        kind = 'intent'
    else:
        _validate_intent(value, value['pending'])
        require(candidate['pending'] is None and candidate == dict(value, head=candidate['head'],
                snapshot=candidate['snapshot'], pending=None), 'material_checkpoint_publication_unrelated')
        require(candidate['head'] == commitment(candidate['snapshot']), 'material_checkpoint_publication_hash')
        kind = 'completion'
    return dict(kind=kind, previous_sha256=commitment(value), next_sha256=commitment(candidate),
                value=candidate)


def _successor(value, candidate):
    """Validate one intended transition, never adopt an arbitrary on-disk head."""
    before = value['snapshot']; pending = value['pending']
    _validate_intent(value, pending)
    require(candidate['previous_sha256'] == value['head'] and candidate['sequence'] == before['sequence'] + 1
            and candidate['policy_sha256'] == before['policy_sha256'], 'material_recovery_floor')
    expected = json.loads(canonical(before))
    expected.update(sequence=candidate['sequence'], previous_sha256=value['head'])
    if pending['action'] == 'prepare':
        plan = pending['catalog']; _validate_plan(plan, pending['approved_sha256'])
        generation = plan['manifest']['generation_id']
        require(generation not in before['generations'], 'material_generation_collision')
        record = candidate['generations'].get(generation)
        require(isinstance(record, dict) and set(record) == {'manifest', 'physical', 'retired'}
                and record['manifest'] == plan['manifest'] and record['retired'] is False, 'material_recovery_manifest')
        expected['generations'][generation] = record
    elif pending['action'] == 'activate':
        generation = pending['generation_id']
        require(generation in expected['generations'], 'material_recovery_generation')
        expected['active'] = generation
        expected['retained'].setdefault(generation, []).append('activation-' + str(candidate['sequence']))
    elif pending['action'] == 'retain':
        references = expected['retained'].setdefault(pending['generation_id'], [])
        require(pending['reference'] not in references, 'material_recovery_unchanged')
        references.append(pending['reference'])
    else:
        raise ValueError('material_recovery_action')
    require(expected == candidate, 'material_recovery_unrelated_change')


def recover(checkpoint, accept=False):
    require(type(accept) is bool, 'material_recovery_approval')
    with _manager(checkpoint, True) as (path, value):
        publication = _publication(path, value)
        current = _read(Path(value['control'])/'head')
        changed = commitment(current) != value['head']
        if publication and publication['kind'] == 'intent':
            # The intent was never published, so its action could not start.
            # A changed store is not evidence authorizing that uncommitted intent.
            require(not changed, 'material_unpublished_intent_changed_store')
        if changed:
            _successor(value, current)
        else:
            require(current == value['snapshot'], 'material_checkpoint_hash')
        if publication and publication['kind'] == 'completion':
            require(publication['value'] == dict(value, head=commitment(current), snapshot=current, pending=None),
                    'material_checkpoint_publication_store')
        with store.Store(value['root'], value['control'], value['policy_sha256'], commitment(current)) as manager:
            report = manager.recover()  # Remeasures every committed generation.
            report.update(checkpoint_changed=changed, expected_action=(publication['value']['pending']
                          if publication and publication['kind'] == 'intent' else value['pending']), accepted=False,
                          checkpoint_publication=({k: v for k, v in publication.items() if k != 'value'}
                                                  if publication else None))
            if accept:
                require(not report['incomplete'], 'material_incomplete_retained')
                # Reacquire the material lease and verify the same head before
                # publishing the external floor. No material action is replayed.
                with manager.exclusive(writable=False):
                    if publication:
                        _publish_pending(path, publication['value'], value)
                        if publication['kind'] == 'intent':
                            _finish(path, publication['value'], manager)
                    elif value['pending'] is not None:
                        _validate_intent(value, value['pending'])
                        _finish(path, value, manager)
                    # An already current checkpoint is an idempotent response
                    # to lost recovery acknowledgement, not a new transition.
                    report['accepted'] = True
            return report


_OWNED_SCHEMA = 'climax.material-owned-work/1'


@contextlib.contextmanager
def _owned_lease(checkpoint):
    """The same external material-manager lease, including before genesis."""
    checkpoint = Path(checkpoint)
    _private(checkpoint.parent, True)
    require(checkpoint.is_absolute() and checkpoint == checkpoint.parent.resolve()/checkpoint.name,
            'material_path')
    _checkpoint_name(checkpoint.name)
    fd = os.open(checkpoint.with_name(checkpoint.name + '-lease'),
                 os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
    try:
        info = os.fstat(fd)
        require(stat.S_ISREG(info.st_mode) and info.st_uid == os.geteuid()
                and info.st_gid == os.getegid() and info.st_nlink == 1
                and stat.S_IMODE(info.st_mode) == 0o600, 'material_manager_lease')
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        yield checkpoint
    finally:
        os.close(fd)


def _stable_checkpoint(value):
    return value['schema'] == 'climax.material-provisioning/2'


def _policy_version(value):
    return ('climax.execution-store/3' if _stable_checkpoint(value) else
            'climax.execution-store/2' if value['separated'] else 'climax.execution-store/1')


def _owned_identity(fd, filesystem_uuid=None):
    value = store.material_identity(fd, filesystem_uuid) if filesystem_uuid else store.identity(fd)
    return {key: item for key, item in value.items() if key != 'mode'}


def _resource_identity(value, key, fd):
    material = key in ('root', 'generations', 'staging', 'quarantine', 'generation', 'manifest') or key.startswith('object:')
    return _owned_identity(fd, value['filesystem_uuid'] if material and _stable_checkpoint(value) else None)


def _root_identity(value, fd):
    return store.material_identity(fd, value['filesystem_uuid']) if _stable_checkpoint(value) else store.identity(fd)


def _owned_work(action, parents, stable=False):
    return dict(schema='climax.material-owned-work/2' if stable else _OWNED_SCHEMA, action=action, revision=0, parents=parents,
                resources={}, publication=None)


def _owned_validate(value):
    pending = value['pending']
    require(isinstance(pending, dict) and pending.get('action') in ('initialize', 'prepare')
            and isinstance(pending.get('owned'), dict), 'material_owned_resume_required')
    fields = ('action', 'owned') if pending['action'] == 'initialize' else ('action', 'catalog', 'approved_sha256', 'owned')
    store.keys(pending, fields)
    owned = pending['owned']
    store.keys(owned, ('schema', 'action', 'revision', 'parents', 'resources', 'publication'))
    require(owned['schema'] == ('climax.material-owned-work/2' if _stable_checkpoint(value) else _OWNED_SCHEMA) and owned['action'] == pending['action']
            and type(owned['revision']) is int and 0 <= owned['revision'] <= 10000,
            'material_owned_version')
    require(isinstance(owned['parents'], dict) and isinstance(owned['resources'], dict)
            and owned['publication'] in (None, 'moving', 'published'), 'material_owned_shape')
    if pending['action'] == 'initialize':
        require(set(owned['parents']) == {'root', 'control'} and owned['publication'] is None,
                'material_owned_initialization')
        names = {'root', 'control', 'generations', 'staging', 'quarantine', 'lease', 'policy', 'head'}
    else:
        _validate_plan(pending['catalog'], pending['approved_sha256'])
        require(pending['catalog']['manifest']['store_id'] == value['store_id'], 'material_store_binding')
        require(set(owned['parents']) == {'acquisition', 'staging', 'generations'}, 'material_owned_preparation')
        objects = pending['catalog']['manifest']['objects']
        require('manifest' not in objects, 'material_reserved_object_name')
        names = {'acquisition', 'generation', 'manifest'} | {'source:' + name for name in objects} | {'object:' + name for name in objects}
    require(set(owned['resources']) <= names, 'material_owned_resource_scope')
    def validate_identity(identity, stable, parent=False):
        numbers = ('inode', 'uid', 'gid') + (('mode',) if parent else ()) + (() if stable else ('device',))
        store.keys(identity, numbers + (('filesystem_uuid',) if stable else ()))
        require(all(type(identity[k]) is int and identity[k] >= 0 for k in numbers)
                and identity['inode'] > 0 and identity['uid'] == os.geteuid()
                and identity['gid'] == os.getegid() and (not parent or identity['mode'] == 0o700)
                and (not stable or identity['filesystem_uuid'] == value['filesystem_uuid']),
                'material_owned_parent_identity' if parent else 'material_owned_resource_identity')
    for key, identity in owned['parents'].items():
        material = key in ('root', 'staging', 'generations')
        validate_identity(identity, _stable_checkpoint(value) and material, True)
    for key, row in owned['resources'].items():
        store.keys(row, ('kind', 'identity', 'published'))
        require(row['kind'] in ('directory', 'file') and type(row['published']) is bool,
                'material_owned_resource')
        if row['identity'] is not None:
            material = key in ('root', 'generations', 'staging', 'quarantine', 'generation', 'manifest') or key.startswith('object:')
            validate_identity(row['identity'], _stable_checkpoint(value) and material)
        require(not row['published'] or row['identity'] is not None, 'material_owned_publication')
    return owned


def _owned_barrier(path):
    fd = store.read_regular(-100, str(_private(path)), 0o600)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)
    parent = store.pin_directory(Path(path).parent)
    try:
        os.fsync(parent)
    finally:
        os.close(parent)


def _owned_transition(before, after):
    """Check one exact material-checkpoint successor before publishing it."""
    if before is None:
        owned = _owned_validate(after)
        require(after['head'] is None and after['policy_sha256'] is None and after['snapshot'] is None
                and after['pending']['action'] == 'initialize' and owned['revision'] == 0
                and not owned['resources'] and not Path(after['root']).exists()
                and not Path(after['control']).exists(), 'material_owned_initial_publication')
        return
    store.keys(after, tuple(before))
    require(all(after[k] == before[k] for k in ('schema', 'root', 'control', 'store_id', 'filesystem_uuid', 'separated')),
            'material_owned_checkpoint_binding')
    if after['pending'] is None:
        _owned_validate(before)
        if before['head'] is None:
            truth = _owned_initial_truth(before)
            require(after == dict(before, **truth, pending=None), 'material_owned_initial_completion')
        else:
            current = _read(Path(before['control'])/'head')
            old = dict(before, pending={k: v for k, v in before['pending'].items() if k != 'owned'})
            _successor(old, current)
            require(after == dict(before, head=commitment(current), snapshot=current, pending=None),
                    'material_owned_prepare_completion')
            with store.Store(before['root'], before['control'], before['policy_sha256'], commitment(current)) as manager:
                require(not manager.recover()['incomplete'], 'material_owned_incomplete_completion')
                with manager.exclusive(writable=False):
                    _owned_native_barrier(manager)
        return
    current = _owned_validate(after)
    require(all(after[k] == before[k] for k in ('policy_sha256', 'head', 'snapshot')),
            'material_owned_floor_changed')
    if before['pending'] is None:
        require(after['pending']['action'] == 'prepare' and current['revision'] == 0
                and not current['resources'] and current['publication'] is None, 'material_owned_new_intent')
        return
    previous = _owned_validate(before)
    require({k: v for k, v in before['pending'].items() if k != 'owned'}
            == {k: v for k, v in after['pending'].items() if k != 'owned'}, 'material_owned_intent_changed')
    require(current['revision'] == previous['revision'] + 1 and current['parents'] == previous['parents']
            and set(previous['resources']) <= set(current['resources']), 'material_owned_progress')
    changed = [name for name in current['resources'] if current['resources'][name] != previous['resources'].get(name)]
    publication_changed = current['publication'] != previous['publication']
    require(len(changed) + int(publication_changed) == 1, 'material_owned_single_transition')
    if publication_changed:
        require((previous['publication'], current['publication']) in ((None, 'moving'), ('moving', 'published')),
                'material_owned_generation_publication')
    for name in changed:
        old, new = previous['resources'].get(name), current['resources'][name]
        if old is None:
            require(new['identity'] is None and not new['published'], 'material_owned_resource_intent')
        else:
            require(old['kind'] == new['kind'] and not old['published'], 'material_owned_resource_changed')
            if old['identity'] is None:
                require(new['identity'] is not None and not new['published'], 'material_owned_inode_binding')
            elif old['identity'] != new['identity']:
                # Only an unpublished anonymous regular file can have vanished.
                require(new['kind'] == 'file' and new['identity'] is not None and not new['published'],
                        'material_owned_unpublished_replacement')
            else:
                require(new['published'], 'material_owned_resource_completion')


def _owned_load(path):
    value = _read(path) if path.exists() or path.is_symlink() else None
    if value is not None:
        _owned_checkpoint_shape(value)
    pending = _pending_path(path)
    if pending.exists() or pending.is_symlink():
        candidate = _read(pending)
        _owned_checkpoint_shape(candidate)
        _owned_transition(value, candidate)
        _owned_barrier(pending)
        _publish_pending(path, candidate, value)
        value = candidate
    if value is not None:
        _owned_barrier(path)
    return value


def _owned_checkpoint_shape(value):
    store.keys(value, ('schema', 'root', 'control', 'store_id', 'filesystem_uuid', 'separated',
                       'policy_sha256', 'head', 'snapshot', 'pending'))
    require(value['schema'] in ('climax.material-provisioning/1', 'climax.material-provisioning/2')
            and type(value['separated']) is bool and (not _stable_checkpoint(value) or value['separated']),
            'material_checkpoint_version')
    store.name(value['store_id'])
    require(isinstance(value['filesystem_uuid'], str) and len(value['filesystem_uuid']) == 32
            and all(c in '0123456789abcdef' for c in value['filesystem_uuid']), 'material_filesystem_uuid')
    for key in ('root', 'control'):
        require(isinstance(value[key], str) and Path(value[key]).is_absolute(), 'material_path')
    if value['head'] is None:
        require(value['policy_sha256'] is None and value['snapshot'] is None
                and isinstance(value['pending'], dict) and value['pending'].get('action') == 'initialize',
                'material_initialization_checkpoint')
    else:
        require(isinstance(value['snapshot'], dict) and commitment(value['snapshot']) == value['head']
                and value['snapshot']['policy_sha256'] == value['policy_sha256'], 'material_checkpoint_hash')


class _OwnedWork:
    """Progress in the existing checkpoint, never another authority/store."""
    def __init__(self, path, value, fault):
        self.path, self.value, self.fault = path, value, fault
        _owned_validate(value)

    @property
    def owned(self):
        return self.value['pending']['owned']

    def update(self, *, resource=None, row=None, publication=None):
        candidate = json.loads(canonical(self.value))
        owned = candidate['pending']['owned']
        if resource is not None:
            owned['resources'][resource] = row
        else:
            owned['publication'] = publication
        owned['revision'] += 1
        _owned_transition(self.value, candidate)
        _write(self.path, candidate, self.value)
        self.value = candidate
        self.fault('owned_checkpoint')

    def begin(self, key, kind, parent, name):
        if key not in self.owned['resources']:
            require(name not in os.listdir(parent), 'material_owned_foreign_resource')
            self.update(resource=key, row=dict(kind=kind, identity=None, published=False))
        row = self.owned['resources'][key]
        require(row['kind'] == kind, 'material_owned_resource_kind')
        return row


@contextlib.contextmanager
def _owned_parent(path, expected):
    fd = store.pin_directory(path)
    try:
        store.check_dir(fd, expected)
        yield fd
    finally:
        os.close(fd)


def _owned_directory(work, key, parent, name):
    row = work.begin(key, 'directory', parent, name)
    if name not in os.listdir(parent):
        require(row['identity'] is None, 'material_owned_directory_missing')
        os.mkdir(name, 0o700, dir_fd=parent)
        work.fault('owned_mkdir')
    fd = store.open_beneath(parent, name, os.O_RDONLY | os.O_DIRECTORY)
    try:
        store.check_dir(fd)
        if row['identity'] is None:
            # The before-mkdir intent and both private parent identities were
            # durable. No nonempty unrecorded directory is accepted.
            require(not os.listdir(fd), 'material_owned_unrecorded_directory')
            os.fsync(fd)
            os.fsync(parent)
            work.update(resource=key, row=dict(row, identity=_resource_identity(work.value, key, fd)))
            row = work.owned['resources'][key]
        require(_resource_identity(work.value, key, fd) == row['identity'], 'material_owned_directory_replaced')
        os.fsync(fd)
        os.fsync(parent)
        if not row['published']:
            work.update(resource=key, row=dict(row, published=True))
        return fd
    except BaseException:
        os.close(fd)
        raise


def _owned_file(work, key, parent, name, data, mode, allowed_modes=None):
    """Complete bytes are anonymous until their inode is durably bound."""
    row = work.begin(key, 'file', parent, name)
    if name not in os.listdir(parent):
        require(not row['published'], 'material_owned_file_missing')
        fd = os.open('.', os.O_TMPFILE | os.O_RDWR | os.O_CLOEXEC, 0o600, dir_fd=parent)
        try:
            cursor = 0
            while cursor < len(data):
                count = os.write(fd, data[cursor:])
                require(count > 0, 'material_owned_short_write')
                cursor += count
                work.fault('owned_file_write')
            os.fchmod(fd, mode)
            os.fsync(fd)
            work.update(resource=key, row=dict(row, identity=_resource_identity(work.value, key, fd)))
            row = work.owned['resources'][key]
            # AT_SYMLINK_FOLLOW on our held anonymous FD works for the ordinary
            # control UID; unlike AT_EMPTY_PATH it needs no root capability.
            import ctypes
            result = store.LIBC.linkat(-100, os.fsencode('/proc/self/fd/' + str(fd)),
                                       parent, os.fsencode(name), 0x400)
            if result != 0:
                raise OSError(ctypes.get_errno(), 'material_owned_publish_file')
            work.fault('owned_file_link')
            os.fsync(fd)
            os.fsync(parent)
        finally:
            os.close(fd)
    require(row['identity'] is not None, 'material_owned_unrecorded_file')
    fd = store.read_regular(parent, name)
    try:
        require(_resource_identity(work.value, key, fd) == row['identity'] and store.read_all(fd) == data
                and stat.S_IMODE(os.fstat(fd).st_mode) in (allowed_modes or (mode,)),
                'material_owned_file_changed')
        os.fsync(fd)
        os.fsync(parent)
        if not row['published']:
            work.update(resource=key, row=dict(row, published=True))
        return fd
    except BaseException:
        os.close(fd)
        raise


def _owned_initial_truth(value):
    owned = _owned_validate(value)
    require(value['head'] is None and value['pending']['action'] == 'initialize'
            and set(owned['resources']) == {'root', 'control', 'generations', 'staging', 'quarantine', 'lease', 'policy', 'head'}
            and all(row['published'] for row in owned['resources'].values()), 'material_owned_initialization_incomplete')
    with _owned_parent(Path(value['root']).parent, owned['parents']['root']), \
         _owned_parent(Path(value['control']).parent, owned['parents']['control']):
        rfd = store.pin_directory(value['root'])
        cfd = None
        try:
            cfd = store.pin_directory(value['control'])
            store.check_dir(rfd)
            store.check_dir(cfd)
            require(_resource_identity(value, 'root', rfd) == owned['resources']['root']['identity']
                    and _owned_identity(cfd) == owned['resources']['control']['identity'], 'material_owned_initial_roots')
            require(set(os.listdir(rfd)) == {'generations', 'staging', 'quarantine'}
                    and set(os.listdir(cfd)) == {'lease', 'policy', 'head'}, 'material_owned_initial_membership')
            for name in ('generations', 'staging', 'quarantine'):
                fd = store.open_beneath(rfd, name, os.O_RDONLY | os.O_DIRECTORY)
                try:
                    store.check_dir(fd)
                    require(_resource_identity(value, name, fd) == owned['resources'][name]['identity'] and not os.listdir(fd),
                            'material_owned_initial_directory')
                    os.fsync(fd)
                finally:
                    os.close(fd)
            lease = store.read_regular(cfd, 'lease', 0o600)
            try:
                require(_owned_identity(lease) == owned['resources']['lease']['identity']
                        and store.read_all(lease) == b'', 'material_owned_initial_lease')
                policy = dict(schema=_policy_version(value),
                              store_id=value['store_id'], filesystem_profile='ext4-verity-v1',
                              filesystem_uuid=value['filesystem_uuid'], root_identity=_root_identity(value, rfd),
                              control_identity=store.identity(cfd), lease_identity=store.identity(lease))
                if value['separated']:
                    policy['object_mode'] = 0o555
            finally:
                os.close(lease)
            initial = dict(schema='climax.execution-store-state/1', sequence=0, previous_sha256=None,
                           policy_sha256=commitment(policy), active=None, generations={}, retained={})
            for name, expected in [('policy', policy), ('head', initial)]:
                fd = store.read_regular(cfd, name, 0o600)
                try:
                    require(_resource_identity(value, name, fd) == owned['resources'][name]['identity']
                            and store.read_all(fd) == canonical(expected), 'material_owned_initial_control')
                    os.fsync(fd)
                finally:
                    os.close(fd)
            store.filesystem(rfd, value['filesystem_uuid'], False)
            os.fsync(rfd)
            os.fsync(cfd)
            return dict(policy_sha256=commitment(policy), head=commitment(initial), snapshot=initial)
        finally:
            os.close(rfd)
            if cfd is not None:
                os.close(cfd)


def _owned_inspect(value):
    with store.Store(value['root'], value['control'], value['policy_sha256'], value['head']) as manager:
        with manager.exclusive(writable=False):
            require(manager.policy['store_id'] == value['store_id']
                    and manager.policy['filesystem_uuid'] == value['filesystem_uuid']
                    and manager.policy['schema'] == _policy_version(value),
                    'material_owned_store_binding')
            return dict(store_id=value['store_id'], head=value['head'], pending=None,
                        active=manager.state['active'], generations=list(manager.state['generations']),
                        retained=manager.state['retained'], separated=value['separated'],
                        authority=manager.authority() if manager.state['active'] else None)


def resume_owned_initialize(checkpoint, root, control, store_id, separated=True, *, stable_identity=False, fault=lambda _: None):
    """Start/resume exact fresh producer initialization, with the same checkpoint.

    Old partial initialization without resource bindings is never adopted. A
    completed checkpoint is verified and returned without creating new identity.
    """
    require(os.getuid() == os.geteuid() != 0, 'material_nonprivileged_manager')
    require(type(separated) is bool, 'separated_profile')
    require(type(stable_identity) is bool and (not stable_identity or separated), 'stable_material_profile')
    store.name(store_id)
    checkpoint, root, control = map(Path, (checkpoint, root, control))
    require(root.is_absolute() and control.is_absolute()
            and root == root.parent.resolve()/root.name and control == control.parent.resolve()/control.name,
            'material_path')
    store.name(root.name)
    store.name(control.name)
    require(not checkpoint.is_relative_to(root) and not checkpoint.is_relative_to(control)
            and not root.is_relative_to(control) and not control.is_relative_to(root), 'material_floor_separation')
    with _owned_lease(checkpoint) as path:
        value = _owned_load(path)
        if value is None:
            require(not root.exists() and not root.is_symlink() and not control.exists() and not control.is_symlink(),
                    'material_new_store_required')
            filesystem_uuid = _uuid(root.parent)
            parents = {}
            for key, parent in [('root', root.parent), ('control', control.parent)]:
                fd = store.pin_directory(parent)
                try:
                    store.check_dir(fd)
                    parents[key] = store.material_identity(fd, filesystem_uuid) if stable_identity and key == 'root' else store.identity(fd)
                finally:
                    os.close(fd)
            value = dict(schema='climax.material-provisioning/2' if stable_identity else 'climax.material-provisioning/1', root=str(root), control=str(control),
                         store_id=store_id, filesystem_uuid=filesystem_uuid, separated=separated,
                         policy_sha256=None, head=None, snapshot=None,
                         pending=dict(action='initialize', owned=_owned_work('initialize', parents, stable_identity)))
            _write(path, value)
            fault('owned_initial_intent')
        require(value['schema'] == ('climax.material-provisioning/2' if stable_identity else 'climax.material-provisioning/1')
                and value['root'] == str(root)
                and value['control'] == str(control) and value['store_id'] == store_id
                and value['separated'] == separated, 'material_owned_initialize_binding')
        if value['pending'] is None:
            return _owned_inspect(value)
        work = _OwnedWork(path, value, fault)
        require(value['pending']['action'] == 'initialize' and value['head'] is None,
                'material_owned_initialize_action')
        with _owned_parent(root.parent, work.owned['parents']['root']) as parent:
            store.filesystem(parent, value['filesystem_uuid'], False)
            rfd = _owned_directory(work, 'root', parent, root.name)
        try:
            with _owned_parent(control.parent, work.owned['parents']['control']) as parent:
                cfd = _owned_directory(work, 'control', parent, control.name)
            try:
                require(set(os.listdir(rfd)) <= {'generations', 'staging', 'quarantine'}
                        and set(os.listdir(cfd)) <= {'lease', 'policy', 'head'}, 'material_owned_initial_membership')
                for name in ('generations', 'staging', 'quarantine'):
                    fd = _owned_directory(work, name, rfd, name)
                    os.close(fd)
                lease = _owned_file(work, 'lease', cfd, 'lease', b'', 0o600)
                try:
                    policy = dict(schema=_policy_version(value),
                                  store_id=store_id, filesystem_profile='ext4-verity-v1',
                                  filesystem_uuid=value['filesystem_uuid'], root_identity=_root_identity(value, rfd),
                                  control_identity=store.identity(cfd), lease_identity=store.identity(lease))
                    if separated:
                        policy['object_mode'] = 0o555
                finally:
                    os.close(lease)
                fd = _owned_file(work, 'policy', cfd, 'policy', canonical(policy), 0o600)
                os.close(fd)
                head = dict(schema='climax.execution-store-state/1', sequence=0, previous_sha256=None,
                            policy_sha256=commitment(policy), active=None, generations={}, retained={})
                fd = _owned_file(work, 'head', cfd, 'head', canonical(head), 0o600)
                os.close(fd)
            finally:
                os.close(cfd)
        finally:
            os.close(rfd)
        truth = _owned_initial_truth(work.value)
        completed = dict(work.value, **truth, pending=None)
        _write(path, completed, work.value)
        fault('owned_initial_complete')
        return _owned_inspect(completed)


def _owned_seal(fd, expected_digest, final_mode, fault):
    try:
        measured = store.measure(fd)
    except ValueError as exc:
        require(str(exc) == 'object_not_verity', 'material_owned_verity_observation')
        store.enable(fd)
        fault('owned_verity_enabled')
        measured = store.measure(fd)
    require(measured == expected_digest, 'material_owned_verity_digest')
    os.fchmod(fd, final_mode)
    fault('owned_verity_mode')
    os.fsync(fd)


def _owned_prepared_result(generation):
    return dict(prepared=True, generation_id=generation,
                next='Seal the dedicated execution filesystem read-only through authorized host administration, then activate.')


def _owned_committed(manager, manifest):
    require(manifest['store_id'] == manager.policy['store_id'], 'material_store_binding')
    generation = manifest['generation_id']
    record = manager.state['generations'].get(generation)
    require(isinstance(record, dict) and record['manifest'] == manifest and record['retired'] is False,
            'material_owned_generation_changed')
    fd = store.open_beneath(manager.rfd, 'generations/' + generation, os.O_RDONLY | os.O_DIRECTORY)
    try:
        require(manager.verify_generation(fd, manifest) == record['physical'], 'material_owned_generation_identity')
    finally:
        os.close(fd)


def _owned_native_barrier(manager):
    # A visible post-rename head can still precede its interrupted directory
    # fsync. Never advance the external checkpoint until that barrier is redone.
    fd = store.read_regular(manager.cfd, 'head', 0o600)
    try:
        require(store.read_all(fd) == canonical(manager.state)
                and commitment(manager.state) == manager.head, 'material_owned_native_head_changed')
        os.fsync(fd)
    finally:
        os.close(fd)
    os.fsync(manager.cfd)


def resume_owned_prepare(checkpoint, catalog_plan, expected_catalog_sha256, *, fault=lambda _: None):
    """Resume only the original approved catalog; no discovered material promotion."""
    _validate_plan(catalog_plan, expected_catalog_sha256)
    manifest = catalog_plan['manifest']
    generation = manifest['generation_id']
    require('manifest' not in manifest['objects'], 'material_reserved_object_name')
    with _owned_lease(checkpoint) as path:
        value = _owned_load(path)
        require(value is not None and value['head'] is not None, 'material_initialization_recovery_required')
        require(value['store_id'] == manifest['store_id'], 'material_store_binding')
        if value['pending'] is not None:
            _owned_validate(value)
            require(value['pending']['action'] == 'prepare' and value['pending']['catalog'] == catalog_plan
                    and value['pending']['approved_sha256'] == expected_catalog_sha256,
                    'material_owned_prepare_binding')
        current = _read(Path(value['control'])/'head')
        if commitment(current) != value['head']:
            require(value['pending'] is not None, 'material_owned_unexplained_head')
            old = dict(value, pending={k: v for k, v in value['pending'].items() if k != 'owned'})
            _successor(old, current)
            with store.Store(value['root'], value['control'], value['policy_sha256'], commitment(current)) as manager:
                with manager.exclusive(writable=False):
                    _owned_committed(manager, manifest)
                    _owned_native_barrier(manager)
                    _finish(path, value, manager)
            return _owned_prepared_result(generation)
        with store.Store(value['root'], value['control'], value['policy_sha256'], value['head']) as manager:
            require(manager.policy['store_id'] == value['store_id']
                    and manager.policy['filesystem_uuid'] == value['filesystem_uuid']
                    and manager.policy['schema'] == _policy_version(value),
                    'material_owned_store_binding')
            if value['pending'] is None and generation in manager.state['generations']:
                with manager.exclusive(writable=False):
                    _owned_committed(manager, manifest)
                return _owned_prepared_result(generation)
            with manager.exclusive():
                require(generation not in manager.state['generations'] and len(manager.state['generations']) < 64,
                        'material_generation_collision')
                snapshot = path.with_name(path.name + '-acquire-' + generation)
                sf = pf = af = None
                try:
                    sf = store.open_beneath(manager.rfd, 'staging', os.O_RDONLY | os.O_DIRECTORY)
                    pf = store.open_beneath(manager.rfd, 'generations', os.O_RDONLY | os.O_DIRECTORY)
                    af = store.pin_directory(snapshot.parent)
                    for fd in (sf, pf, af):
                        store.check_dir(fd)
                    parents = dict(acquisition=store.identity(af), staging=manager.material_identity(sf), generations=manager.material_identity(pf))
                    if value['pending'] is None:
                        require(snapshot.name not in os.listdir(af) and generation not in os.listdir(sf)
                                and generation not in os.listdir(pf) and 'pending' not in os.listdir(manager.cfd),
                                'material_owned_foreign_preparation')
                        value = _begin(path, value, dict(action='prepare', catalog=catalog_plan,
                            approved_sha256=expected_catalog_sha256, owned=_owned_work('prepare', parents, _stable_checkpoint(value))))
                        fault('owned_prepare_intent')
                    work = _OwnedWork(path, value, fault)
                    require(work.owned['parents'] == parents, 'material_owned_prepare_parents')
                    acquisition = _owned_directory(work, 'acquisition', af, snapshot.name)
                    try:
                        require(set(os.listdir(acquisition)) <= set(manifest['objects']), 'material_owned_acquisition_membership')
                        for key, descriptor in manifest['objects'].items():
                            resource = work.owned['resources'].get('source:' + key)
                            if key in os.listdir(acquisition):
                                require(resource is not None and resource['identity'] is not None,
                                        'material_owned_unrecorded_source')
                                source = store.read_regular(acquisition, key, 0o700)
                                try:
                                    require(_owned_identity(source) == resource['identity'], 'material_owned_source_identity')
                                    data = store.read_all(source)
                                finally:
                                    os.close(source)
                            else:
                                actual, data = _source(catalog_plan['sources'][key])
                                require(str(actual) == catalog_plan['sources'][key], 'material_source_changed_after_approval')
                            require(store.descriptor(data, descriptor['role']) == descriptor, 'material_source_changed_after_approval')
                            fd = _owned_file(work, 'source:' + key, acquisition, key, data, 0o700)
                            os.close(fd)
                        if generation in os.listdir(pf):
                            require(work.owned['publication'] in ('moving', 'published')
                                    and generation not in os.listdir(sf), 'material_owned_unexpected_generation')
                            gfd = store.open_beneath(pf, generation, os.O_RDONLY | os.O_DIRECTORY)
                        else:
                            require(work.owned['publication'] != 'published', 'material_owned_published_generation_missing')
                            gfd = _owned_directory(work, 'generation', sf, generation)
                        try:
                            require(_resource_identity(value, 'generation', gfd) == work.owned['resources']['generation']['identity'],
                                    'material_owned_published_generation_identity')
                            require(set(os.listdir(gfd)) <= set(manifest['objects']) | {'manifest'},
                                    'material_owned_generation_membership')
                            for key, descriptor in manifest['objects'].items():
                                source = store.read_regular(acquisition, key, 0o700)
                                try:
                                    data = store.read_all(source)
                                finally:
                                    os.close(source)
                                require(store.descriptor(data, descriptor['role']) == descriptor, 'material_owned_source_changed')
                                fd = _owned_file(work, 'object:' + key, gfd, key, data, 0o700, (0o700, manager.object_mode))
                                try:
                                    _owned_seal(fd, descriptor['verity_digest'], manager.object_mode, fault)
                                    require(store.descriptor(store.read_all(fd), descriptor['role']) == descriptor,
                                            'material_owned_verified_read')
                                finally:
                                    os.close(fd)
                            raw = canonical(manifest)
                            fd = _owned_file(work, 'manifest', gfd, 'manifest', raw, 0o600, (0o600, 0o400))
                            try:
                                _owned_seal(fd, store.expected_verity(raw), 0o400, fault)
                            finally:
                                os.close(fd)
                            os.fsync(gfd)
                            observation = manager.verify_generation(gfd, manifest)
                            if work.owned['publication'] is None:
                                work.update(publication='moving')
                            if generation in os.listdir(sf):
                                store.rename_new(sf, generation, pf, generation)
                                fault('owned_generation_renamed')
                            os.fsync(pf)
                            os.fsync(sf)
                            os.fsync(manager.rfd)
                            if work.owned['publication'] != 'published':
                                work.update(publication='published')
                            new = json.loads(canonical(manager.state))
                            new['generations'][generation] = dict(manifest=manifest, physical=observation, retired=False)
                            expected = dict(new, sequence=manager.state['sequence']+1, previous_sha256=manager.head)
                            if 'pending' in os.listdir(manager.cfd):
                                # Existing Store.advance's exact interrupted
                                # publication, never a replacement or new state.
                                fd = store.read_regular(manager.cfd, 'pending', 0o600)
                                try:
                                    require(store.read_all(fd) == canonical(expected), 'material_owned_native_pending_changed')
                                    os.fsync(fd)
                                finally:
                                    os.close(fd)
                                os.fsync(manager.cfd)
                                os.replace('pending', 'head', src_dir_fd=manager.cfd, dst_dir_fd=manager.cfd)
                                fault('owned_head_replaced')
                                os.fsync(manager.cfd)
                                manager.state, manager.head = expected, commitment(expected)
                            else:
                                manager.advance(new, fault)
                            _owned_native_barrier(manager)
                            _finish(path, work.value, manager)
                            fault('owned_prepare_complete')
                        finally:
                            os.close(gfd)
                    finally:
                        os.close(acquisition)
                finally:
                    for fd in (sf, pf, af):
                        if fd is not None:
                            os.close(fd)
        return _owned_prepared_result(generation)


def _release_directories(path):
    """Installed code custody only; mutable/private paths use _private unchanged."""
    for directory in [path, *path.parents]:
        fd = store.open_beneath(-100, str(directory), os.O_PATH | os.O_DIRECTORY)
        try:
            info = os.fstat(fd)
            require(stat.S_ISDIR(info.st_mode) and info.st_uid == 0
                    and not info.st_mode & 0o022 and info.st_mode & 0o055 == 0o055,
                    'material_release_directory_custody')
        finally:
            os.close(fd)


def _release_bytes(root, name, mode, maximum, installed, *, owner_gid=None):
    relative = Path(name)
    require(isinstance(name, str) and name and not relative.is_absolute()
            and str(relative) == name and not {'.', '..'} & set(relative.parts), 'material_release_path')
    path = root/relative
    if installed:
        _release_directories(path.parent)
    else:
        _private(path)
    pin = store.open_beneath(-100, str(path), os.O_PATH | os.O_NOFOLLOW)
    try:
        before = os.fstat(pin)
        require(stat.S_ISREG(before.st_mode) and before.st_nlink == 1
                and before.st_uid == (0 if installed else os.geteuid())
                and (owner_gid is None or before.st_gid == owner_gid)
                and stat.S_IMODE(before.st_mode) == mode and before.st_size <= maximum,
                'material_release_file_custody')
        fd = os.open(f'/proc/self/fd/{pin}', os.O_RDONLY | os.O_CLOEXEC | os.O_NONBLOCK)
        try:
            fields = ('st_dev', 'st_ino', 'st_mode', 'st_uid', 'st_gid', 'st_nlink',
                      'st_size', 'st_mtime_ns', 'st_ctime_ns')
            identity = lambda value: tuple(getattr(value, field) for field in fields)
            require(identity(os.fstat(fd)) == identity(before), 'material_release_file_changed')
            raw = store.read_all(fd, maximum)
            require(identity(os.fstat(fd)) == identity(before), 'material_release_file_changed')
            return raw
        finally:
            os.close(fd)
    finally:
        os.close(pin)


def _installed_plan():
    # No caller-selected receipt, GID, environment override or privilege change.
    raw = _release_bytes(Path('/etc/climax'), 'install-plan.json', 0o644, 1024 * 1024, True, owner_gid=0)
    receipt = json.loads(raw)
    store.keys(receipt, ('schema', 'plan', 'plan_sha256'))
    plan = receipt['plan']
    require(canonical(receipt) == raw and receipt['schema'] == 'climax.installed-plan/1'
            and commitment(plan) == receipt['plan_sha256'] and plan['schema'] == 'climax.system-install-plan/1',
            'material_installed_plan_binding')
    if plan.get('defer_execution') is True:
        # Account and layout custody stay rooted in genesis. A staged update
        # commits the executable release through the root-owned locator.
        raw = _release_bytes(Path('/etc/climax'), 'installation.json', 0o644, 1024 * 1024, True, owner_gid=0)
        locator = json.loads(raw)
        selected = locator.get('release_sha256')
        require(canonical(locator) == raw and locator.get('schema') == 'climax.installation-locator/1'
                and all(locator.get(key) == plan[key] for key in ('hostname', 'accounts', 'layout', 'native_group'))
                and locator.get('purpose', 'production') == plan.get('purpose', 'production')
                and isinstance(selected, str) and store.HEX.fullmatch(selected)
                and locator.get('release') == str(Path('/opt/climax/releases') / selected),
                'material_installed_plan_binding')
        return dict(plan, release=locator['release'], release_sha256=selected)
    return plan


def _installed_control(enrollment, release_root, release_sha256, workload_user, workspace):
    plan = _installed_plan()
    operator, host, workload = (plan['accounts'][role] for role in ('operator', 'host', 'workload'))
    for account in (operator, host, workload):
        store.keys(account, ('name', 'uid', 'gid'))
        require(isinstance(account['name'], str) and account['name']
                and all(type(account[k]) is int and 0 < account[k] < 2**32 for k in ('uid', 'gid')),
                'material_installed_account')
    group = plan['native_group']
    store.keys(group, ('name', 'gid', 'members'))
    require(host == operator and operator['uid'] == os.getuid() == os.geteuid()
            and group['name'] == 'climax-api' and type(group['gid']) is int and 0 < group['gid'] < 2**32
            and group['members'] == [operator['name']]
            and group['gid'] not in (operator['gid'], workload['gid'])
            and workload['uid'] != operator['uid'], 'material_installed_control_identity')
    require(plan['release'] == str(release_root) and plan['release_sha256'] == release_sha256
            and plan['hostname'] == enrollment['hostname']
            and enrollment['workspace'] == str(Path(plan['layout']['host_root'])/'workspace')
            and workload_user == workload['name'] and str(workspace) == plan['layout']['workload_root'],
            'material_installed_plan_binding')
    require(group['gid'] in {os.getgid(), os.getegid(), *os.getgroups()}, 'material_installed_group_membership_required')
    # A supplementary membership is not the material owner's effective GID.
    # Enter through the supported installed group context; never substitute
    # metadata for the process identity or relax Store's private-GID checks.
    require(os.getegid() == group['gid'], 'material_installed_effective_group_required')
    return operator['uid'], group['gid'], workload, plan['layout']['authority_parent']


def _installed_runtime(release_sha256):
    plan = _installed_plan()
    require(plan['release_sha256'] == release_sha256, 'material_installed_plan_binding')
    root = _private(Path(plan['layout']['host_root']), True)
    installation = _read(root/'installation.json')
    activation = _read(root/'lifecycle/activation.json')
    floor = _read(root/'lifecycle/floor.json')
    require(installation.get('schema') == 'climax.installation/3'
            and activation.get('schema') == 'climax.production-activation/1'
            and floor.get('schema') == 'climax.activation-floor/1'
            and activation['current'] == installation['release'] == release_sha256
            and commitment(activation) == installation['activation_digest'] == floor['activation_digest']
            and activation['epoch'] == installation['activation_epoch'] == floor['epoch']
            and activation['root'] == str(root)
            and activation['release_store'] == installation['release_store']
            and not (root/'lifecycle/transition.json').exists(), 'material_runtime_activation')
    receipt = activation.get('runtime_host')
    require(isinstance(receipt, dict) and receipt.get('features') == activation.get('deployment', {}).get('features'),
            'material_runtime_receipt')
    return receipt


@contextlib.contextmanager
def _runtime_host_api(release_root, asset):
    # Fixed, manifested sibling modules only. Compile the already verified bytes
    # rather than reopening paths or importing an ambient module. The selected validator
    # verifies current compatibility while leaving the original receipt intact.
    names = ('release_compatibility', 'platform_contract', 'elf_contract', 'runtime_contract', 'release_closure', 'runtime_host')
    sources = {name: asset(name+'.py')[1] for name in names}
    _, registry = asset('linux-targets.json')
    previous = {name: sys.modules.get(name) for name in names}
    try:
        for name in names:
            path = release_root/(name+'.py')
            spec = importlib.util.spec_from_file_location(name, path)
            module = importlib.util.module_from_spec(spec)
            sys.modules[name] = module
            exec(compile(sources[name], str(path), 'exec'), module.__dict__)
            if name == 'platform_contract':
                require(module.REGISTRY_RAW == registry, 'material_runtime_registry')
        yield sys.modules['runtime_host']
    finally:
        for name, old in previous.items():
            if old is None:sys.modules.pop(name, None)
            else:sys.modules[name] = old


def _runtime_projection(release_root, manifest, runtime_host, asset, *, installed):
    if 'runtime_host_contract' not in manifest:
        require(runtime_host is None, 'material_runtime_unexpected')
        return [dict(path=row['path'], sha256=row['sha256']) for row in manifest['host_dependencies']]
    if runtime_host is None and installed:
        runtime_host = _installed_runtime(platform_api().digest(platform_api().canonical(manifest)))
    require(isinstance(runtime_host, dict), 'material_runtime_receipt_required')
    with _runtime_host_api(release_root, asset) as api:
        api.validate(release_root, manifest, runtime_host, features=runtime_host.get('features'))
        return api.projection(runtime_host)


def workload_plan(enrollment, release_root, expected_manifest_sha256, workload_user, workspace, extra_control_roots=(), *, installed=False, runtime_host=None):
    """Generate a fresh separated-profile enrollment and exact root-install plan.

    Uses an existing dedicated account/workspace and verified package artifacts.
    This read-only builder never creates an account, applies setuid, changes a
    service, migrates a native owner, or declares the target qualified.
    """
    import copy
    import pwd
    require(type(installed) is bool, 'material_installed_selector')
    release_root = Path(release_root)
    require(release_root.is_absolute() and release_root == release_root.resolve(strict=True), 'material_release_path')
    fd = store.open_beneath(-100, str(release_root), os.O_PATH | os.O_DIRECTORY)
    try: root_code = os.fstat(fd).st_uid == 0
    finally: os.close(fd)
    if root_code: _release_directories(release_root)
    else: _private(release_root, True)
    manifest_raw = _release_bytes(release_root, 'manifest.json', 0o444 if root_code else 0o400,
                                  16 * 1024 * 1024, root_code)
    manifest = json.loads(manifest_raw)
    require(json.dumps(manifest, sort_keys=True, separators=(',', ':'), ensure_ascii=False, allow_nan=False).encode() == manifest_raw, 'material_release_noncanonical')
    require(hashlib.sha256(manifest_raw).hexdigest() == expected_manifest_sha256
            and manifest['schema'] == 'climax.linux-release/1'
            and manifest.get('platform') in platform_api().REGISTRY['targets'], 'material_release_authority')
    require(manifest.get('qualification') not in ['development_only', 'candidate_only'], 'material_release_unqualified')
    if manifest.get('qualification') == platform_api().CANDIDATE:
        platform_api().require_target_provenance(release_root, manifest)
    require(manifest.get('code_layout') == ('root-owned-readable/1' if root_code else None),
            'material_release_layout')
    control_uid, control_gid, installed_workload = os.geteuid(), os.getegid(), None
    if installed:
        require(root_code, 'material_installed_release_required')
        control_uid, control_gid, installed_workload, authority_parent = _installed_control(
            enrollment, release_root, expected_manifest_sha256, workload_user, workspace)
        extra_control_roots = (*extra_control_roots, authority_parent)
    require(enrollment.get('schema') in ('climax.packaged-native-host/1', 'climax.packaged-native-host/2'), 'material_fresh_enrollment_required')
    authority = enrollment['execution_store']
    require(authority['policy']['schema'] in ('climax.execution-store/2', 'climax.execution-store/3')
            and authority['policy']['object_mode'] == 0o555, 'material_separated_store_required')
    # A supplied enrollment is reviewed intent, not proof that its material is
    # the current sealed generation. Reopen the actual store under its lease,
    # remeasure the pinned generation, and compare every enrolled descriptor.
    with store.Store(authority['root'], authority['control'], commitment(authority['policy']),
                     authority['head_sha256']) as manager:
        with manager.exclusive(writable=False):
            require(manager.authority() == authority, 'material_active_authority')
            store.filesystem(manager.rfd, manager.policy['filesystem_uuid'], True)
            generation = authority['generation']['generation_id']
            gfd = store.open_beneath(manager.rfd, 'generations/' + store.name(generation), os.O_RDONLY | os.O_DIRECTORY)
            try:
                require(manager.verify_generation(gfd, authority['generation']) == authority['physical'],
                        'material_physical_authority')
            finally:
                os.close(gfd)
            expected = [dict(path=str(Path(authority['root'])/'generations'/generation/name),
                             sha256=obj['source_sha256'], material=store.material(authority, name))
                        for name, obj in authority['generation']['objects'].items()]
            require(isinstance(enrollment['executables'], list) and 1 <= len(enrollment['executables']) <= 32,
                    'material_enrollment_catalog')
            require(sorted(enrollment['executables'], key=lambda row: row['path'])
                    == sorted(expected, key=lambda row: row['path']), 'material_enrollment_catalog')
    user = pwd.getpwnam(workload_user)
    if installed_workload is not None:
        require((user.pw_uid, user.pw_gid) == (installed_workload['uid'], installed_workload['gid']),
                'material_installed_workload_changed')
    require(user.pw_uid != 0 and user.pw_gid != 0 and user.pw_uid != os.geteuid()
            and user.pw_gid != os.getegid(), 'material_distinct_workload_user')
    require(set(os.getgrouplist(workload_user, user.pw_gid)) == {user.pw_gid}, 'material_workload_supplementary_groups')
    workspace = Path(workspace)
    require(workspace.is_absolute() and workspace == workspace.resolve(strict=True)
            and all(not p.is_symlink() for p in [workspace, *workspace.parents]), 'material_workspace_path')
    wm = workspace.stat()
    require(stat.S_ISDIR(wm.st_mode) and wm.st_uid == user.pw_uid and wm.st_gid == user.pw_gid
            and stat.S_IMODE(wm.st_mode) == 0o700, 'material_workspace_owner')
    native = _private(Path(enrollment['workspace']), True)
    require(not (native.parent/'state/bootstrap.json').exists(), 'material_new_install_required')
    roots = sorted({str(native), str(_private(native.parent, True)), authority['root'], authority['control'],
                    *(str(Path(root)) for root in extra_control_roots)})
    for path in roots:
        root = _private(Path(path), True)
        require(not root.is_relative_to(workspace) and not workspace.is_relative_to(root), 'material_workspace_control_overlap')

    def asset(name, executable=False):
        rows = [row for row in manifest['files'] if row['path'] == name]
        require(len(rows) == 1, 'material_release_asset')
        row = rows[0]
        store.keys(row, ('path', 'bytes', 'mode', 'sha256'))
        allowed = (0o444, 0o555) if root_code else (0o400, 0o500)
        require(type(row['mode']) is int and row['mode'] in allowed
                and (not executable or row['mode'] == allowed[1]), 'material_release_mode')
        raw = _release_bytes(release_root, name, row['mode'], store.LIMIT, root_code)
        require(len(raw) == row['bytes'] and hashlib.sha256(raw).hexdigest() == row['sha256'], 'material_release_image')
        return row['sha256'], raw

    helper, _ = asset('bin/climax-workload-launcher', executable=True)
    supervisor, _ = asset('bin/climax-supervisor-service', executable=True)
    # Packaged profile bytes are manifested too, never rederived from the host.
    name = platform_api().separated_profile_name(manifest['platform'])
    rows = [row for row in manifest['files'] if row['path'].endswith('/' + name)]
    require(len(rows) == 1, 'material_release_profile')
    _, profile_raw = asset(rows[0]['path'])
    profile = platform_api().require_profile(profile_raw, manifest['platform'])
    require(canonical(profile) == profile_raw and profile['ref'] == 'climax-separated-workload-verity-v1', 'material_release_profile')
    runtime = _runtime_projection(release_root, manifest, runtime_host, asset, installed=installed)
    require(1 <= len(runtime) <= 128 and len({row['path'] for row in runtime}) == len(runtime), 'material_host_runtime')
    target = dict(principal=enrollment['identity']['principal'], run_as=dict(ref=f'uid-{user.pw_uid}', generation='1'),
                  uid=user.pw_uid, gid=user.pw_gid, groups=[], workspace=dict(path=str(workspace), device=wm.st_dev, inode=wm.st_ino),
                  control_roots=roots)
    policy = dict(schema='climax.workload-launcher-policy/2', generation='1', release_sha256=expected_manifest_sha256, profile_sha256=rows[0]['sha256'], launcher_sha256=helper,
                  supervisors=[dict(uid=control_uid, gid=control_gid, image_sha256=supervisor)], targets=[target], host_runtime=runtime)
    context = dict(schema='climax.workload-context/2', profile_sha256=rows[0]['sha256'], target=target)
    fresh = copy.deepcopy(enrollment)
    fresh['schema'] = 'climax.packaged-native-host/2'
    fresh['workload'] = context
    fresh['identity']['run_as'] = target['run_as']
    fresh['identity']['profile'] = dict(ref=profile['ref'], generation='1', policy_digest=rows[0]['sha256'])
    fresh['identity']['workspace']['root_identity'] = hashlib.sha256(f'{wm.st_dev}:{wm.st_ino}'.encode()).hexdigest()
    plan = dict(schema='climax.workload-installation-plan/1', release_sha256=expected_manifest_sha256,
                root_policy=policy, fresh_enrollment=fresh,
                actions=[dict(action='install_verified_image', source=str(release_root/'bin/climax-workload-launcher'),
                              destination='/usr/libexec/climax/climax-workload-launcher', sha256=helper, uid=0, gid=0, mode=0o4755),
                         dict(action='install_canonical_policy', destination='/etc/climax/workload-launcher.json',
                              sha256=commitment(policy), uid=0, gid=control_gid, mode=0o640)],
                qualification='not_run_requires_authorized_privileged_'+platform_api().target(manifest['platform'])['machine']+'_ext4_verity_lifecycle_and_denial_tests',
                applying_existing_owner='forbidden_new_install_only')
    return dict(plan=plan, plan_sha256=commitment(plan))
