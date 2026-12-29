"""Typed installer storage/capacity adapters; no native effect authority.

Payload references are an internal representation, never a new plan schema.
Streaming reproduces legacy canonical JSON byte-for-byte without loading raw
payloads or historical collections. Callers must exhaust streams before trusting
their digest or publishing any staged destination.
"""
from dataclasses import dataclass, field
from pathlib import Path
import hashlib
import json
import re
import copy
import io

CHUNK = 65536
MAX_DEPTH = 64
MAX_METADATA_NODES = 16 * 1024 * 1024
MAX_SCALAR_BYTES = 16 * 1024 * 1024
SHA = re.compile(r'[0-9a-f]{64}\Z')
STORAGE_CONTRACT = {'schema':'climax.installer-storage-contract/1',
                    'read':['legacy-json/1','sqlite/1'],'write':['legacy-json/1','sqlite/1']}
STORAGE_MODULES = frozenset(('install.py','installer_storage.py','installer_state_adapter.py',
                            'installer_storage_migration.py','installer_storage_recovery.py','installer_capacity.py'))
STORAGE_COMMAND_MODULES = frozenset(('storage_cli.py','broker_migration_controller.py',
    'broker_migration_activation.py','broker_migration_publication.py','broker_history.py',
    'completion_storage.py','legacy_storage_maintenance.py'))


def need(ok, code):
    if not ok:
        raise ValueError(code)


def require_storage_contract(manifest):
    """Only after normal manifest/image verification; not qualification itself."""
    need(type(manifest) is dict and manifest.get('installer_storage_contract')==STORAGE_CONTRACT,
         'installer_storage_reader_required')
    rows=manifest.get('files')
    need(type(rows) is list,'installer_storage_reader_required')
    inventory={row.get('path'):row for row in rows if type(row) is dict}
    need(STORAGE_MODULES <= set(inventory)
         and all(type(inventory[name].get('sha256')) is str and SHA.fullmatch(inventory[name]['sha256'])
                 for name in STORAGE_MODULES),'installer_storage_reader_required')
    return manifest


def require_storage_command_contract(manifest):
    """The explicit storage entrance requires its complete selected code set.

    Do not retrospectively add this requirement to old installer-state readers;
    they retain their original storage contract and evidence.
    """
    require_storage_contract(manifest)
    inventory={row.get('path'):row for row in manifest['files'] if type(row) is dict}
    need(STORAGE_COMMAND_MODULES<=set(inventory) and all(
        type(inventory[name].get('sha256')) is str and SHA.fullmatch(inventory[name]['sha256'])
        for name in STORAGE_COMMAND_MODULES),'storage_command_code_required')
    return manifest


@dataclass(frozen=True)
class HexPayload:
    """One immutable raw BLOB rendered as the original lowercase hex string."""
    sha256: str
    size: int
    reader: object = field(compare=False,repr=False)

    def __post_init__(self):
        need(type(self.sha256) is str and SHA.fullmatch(self.sha256), 'installer_payload_identity')
        need(type(self.size) is int and self.size >= 0 and callable(self.reader), 'installer_payload_identity')

    def chunks(self):
        seen = 0
        digest = hashlib.sha256()
        for block in self.reader(self.sha256):
            need(type(block) is bytes and 0 < len(block) <= CHUNK, 'installer_payload_chunk')
            seen += len(block)
            need(seen <= self.size, 'installer_payload_length')
            digest.update(block)
            yield block
        need(seen == self.size, 'installer_payload_length')
        need(digest.hexdigest() == self.sha256, 'installer_payload_digest')

    def __deepcopy__(self, memo):
        # Immutable reference, not a request to copy the open SQLite connection.
        # Its reader remains usable only inside the owning storage scope.
        return self


def _scalar(value):
    try:
        raw = json.dumps(value, sort_keys=True, separators=(',', ':'),
                         ensure_ascii=False, allow_nan=False).encode('utf-8')
    except (ValueError, TypeError, UnicodeError):
        raise ValueError('installer_logical_value') from None
    need(len(raw) <= MAX_SCALAR_BYTES, 'installer_logical_scalar_limit')
    return raw


def iter_logical(value):
    """Stream exact legacy canonical bytes for one bounded logical record.

    Only explicit built-in records and internal HexPayload are accepted; no
    arbitrary mapping callbacks, lazy lifetime-map iteration or custom JSON
    encoding is invoked. Limits constrain metadata, not cumulative store age.
    """
    count = 0
    def emit(item, depth):
        nonlocal count
        count += 1
        need(count <= MAX_METADATA_NODES and depth <= MAX_DEPTH, 'installer_logical_limit')
        if type(item) is HexPayload:
            yield b'"'
            for raw in item.chunks():
                yield raw.hex().encode('ascii')
            yield b'"'
        elif type(item) is dict:
            need(all(type(key) is str for key in item), 'installer_logical_key')
            yield b'{'
            for ordinal, key in enumerate(sorted(item)):
                if ordinal:
                    yield b','
                yield _scalar(key)
                yield b':'
                yield from emit(item[key], depth + 1)
            yield b'}'
        elif type(item) in (list, ResourceView):
            yield b'['
            for ordinal, child in enumerate(item):
                if ordinal:
                    yield b','
                yield from emit(child, depth + 1)
            yield b']'
        else:
            need(item is None or type(item) in (str, int, float, bool), 'installer_logical_value')
            yield _scalar(item)
    yield from emit(value, 0)


class ResourceView:
    """Revision-bound indexed ownership, with only touched rows cached.

    Full iteration is explicit and streaming (migration audit/uninstall), not a
    prerequisite for current package/cohort reads. No retired evidence is erased.
    """
    def __init__(self,store,revision):
        self.store=store;self.revision=revision
        self.cache={};self.original={};self.deleted=set();self.added=[]

    def __deepcopy__(self,memo):
        result=ResourceView(self.store,self.revision)
        result.cache=copy.deepcopy(self.cache,memo);result.original=dict(self.original)
        result.deleted=set(self.deleted);result.added=list(self.added)
        return result

    def get(self,kind,path,default=None):
        key=(kind,path)
        if key in self.deleted:return default
        if key not in self.cache:
            value=self.store.resource_at(kind,path,self.revision)
            if value is None:return default
            self.cache[key]=value;self.original[key]=logical_identity(value)[0]
        return self.cache[key]

    def append(self,value):
        need(type(value) is dict and type(value.get('kind')) is str and type(value.get('path')) is str,
             'installer_resource_record')
        key=(value['kind'],value['path'])
        need(self.get(*key) is None,'installer_resource_exists')
        self.deleted.discard(key);self.cache[key]=value;self.original[key]=None
        if key not in self.added:self.added.append(key)

    def at_path(self,path):
        rows={row['kind']:row for row in self.store.resources_at_path(path,self.revision)
              if (row['kind'],path) not in self.deleted}
        for key in self.added:
            if key[1]==path and key not in self.deleted:rows[key[0]]=self.cache[key]
        need(len(rows)<=1,'installer_resource_path_conflict')
        return self.get(next(iter(rows)),path) if rows else None

    def remove(self,value):
        key=(value['kind'],value['path'])
        need(self.get(*key) is not None,'installer_resource_missing')
        self.deleted.add(key)

    def rows(self,kind=None):
        for row in self.store.iter_resources(self.revision,kind=kind):
            key=(row['kind'],row['path'])
            if key in self.deleted or key in self.added:continue
            yield self.cache.get(key,row)
        for key in self.added:
            if key not in self.deleted and (kind is None or key[0]==kind):yield self.cache[key]

    def __iter__(self):return self.rows()

    def flush(self,writer):
        for key in self.deleted:
            if self.original.get(key) is not None:writer.remove_resource(*key)
        for key,row in self.cache.items():
            if key in self.deleted:continue
            need((row.get('kind'),row.get('path'))==key,'installer_resource_identity_changed')
            if self.original[key]!=logical_identity(row)[0]:writer.upsert_resource(*key,row)

    def committed(self,revision):
        self.revision=revision;self.cache.clear();self.original.clear();self.deleted.clear();self.added.clear()

    def __eq__(self,other):
        if type(other) is not ResourceView:return False
        def changes(view):
            return ({key:logical_identity(row)[0] for key,row in view.cache.items()
                     if key not in view.deleted and view.original[key]!=logical_identity(row)[0]},
                    view.deleted,view.added)
        return self.store is other.store and self.revision==other.revision and changes(self)==changes(other)


class ResourceIndex:
    """Exact pair-key facade; deliberately no lifetime keys/items materializer."""
    def __init__(self,view):self.view=view
    def get(self,key,default=None):return self.view.get(*key,default)
    def __contains__(self,key):return self.get(key) is not None
    def __getitem__(self,key):
        value=self.get(key)
        if value is None:raise KeyError(key)
        return value


def resource_index(state):
    rows=state['resources']
    if type(rows) is ResourceView:return ResourceIndex(rows)
    return {(row['kind'],row['path']):row for row in rows}


def resource_rows(state,kind=None):
    rows=state['resources']
    if type(rows) is ResourceView:return rows.rows(kind)
    return (row for row in rows if kind is None or row['kind']==kind)


def resource_get(state,kind,path):
    return resource_index(state).get((kind,path))


def resource_at_path(state,path):
    rows=state['resources']
    if type(rows) is ResourceView:return rows.at_path(path)
    return next((row for row in rows if row['path']==path),None)


class ResourcePathIndex:
    def __init__(self,view):self.view=view
    def get(self,path,default=None):
        value=self.view.at_path(path)
        return default if value is None else value
    def __contains__(self,path):return self.get(path) is not None
    def __getitem__(self,path):
        value=self.get(path)
        if value is None:raise KeyError(path)
        return value
    def __setitem__(self,path,value):
        need(value.get('path')==path,'installer_resource_identity_changed')
        old=self.view.at_path(path)
        if old is None:self.view.append(value)
        else:
            need(old['kind']==value['kind'],'installer_resource_path_conflict')
            if old is not value:
                copied=copy.deepcopy(value);old.clear();old.update(copied)
    def update(self,values):
        for key,value in values.items():self[key]=value


def resource_path_index(state):
    rows=state['resources']
    if type(rows) is ResourceView:return ResourcePathIndex(rows)
    return {row['path']:row for row in rows}


def record_connection_publication(state, change, row):
    """One checkpoint commits the latest file version and its native receipt.

    The activation snapshot is historical. Root/resource versions already retain
    earlier checkpoints in SQLite. No rewrite of an activation or native owner.
    """
    from arch_gpt.configuration import native_digest, runtime_projection
    from local_cli import management_result
    plan = change['plans']['configuration']['plan']
    receipt = change['completed']['configuration']
    binding = plan['binding']
    current = state['service_publication']
    expected = plan['request']['mutation']['configuration']
    management_result(receipt, dict(request=plan['request'], review=dict(principal=plan['actor'])))
    need(change['identity'] == plan['original'] == plan['request']['request_id']
         and change['choices']['name'] == plan['connection']
         and change['approvals']['configuration'] == logical_identity(plan)[0]
         and current['activation_digest'] == binding['activation_digest']
         and current['release_sha256'] == binding['release']
         and row['kind'] == 'connection_projection'
         and row['path'] == expected['connections'][plan['connection']]['configuration_ref']
         and receipt['object_ids'] == ['configuration']
         and row['after_sha256'] == native_digest(runtime_projection(expected['connections'][plan['connection']]))
         and row['before_sha256'] == plan['projection']['sha256'],
         'connection_publication_changed')
    owned = resource_get(state, row['kind'], row['path'])
    need(owned is not None and owned['sha256'] == row['before_sha256'], 'connection_projection_owned_changed')
    owned.update(sha256=row['after_sha256'], publication=change['identity'], activation_digest=binding['activation_digest'])
    state['connection_publication'] = dict(original=change['identity'], activation_digest=binding['activation_digest'],
        release=binding['release'], connection=plan['connection'], desired_revision=receipt['committed_revision'],
        desired_sha256=native_digest(expected), projection_sha256=row['after_sha256'],
        approval=change['approvals']['configuration'], actor=copy.deepcopy(plan['actor']), receipt=copy.deepcopy(receipt))


def latest_connection_files(state, saved, configuration, raw):
    """Resolve a completed base receipt plus committed live projections only.

    Never use this view to authorize an unfinished activation. Historical rows
    and their digest stay intact, including the original desired commitment.
    """
    latest = state.get('connection_publication')
    if not latest or saved.get('phase') != 'complete' or latest['activation_digest'] != saved.get('activation_digest'):
        return saved['files']
    from arch_gpt.configuration import native_canonical, runtime_projection
    from local_cli import management_result
    current = state['service_publication']
    request = dict(request_id=latest['original'], expected_revision=latest['desired_revision'] - 1,
                   mutation=dict(operation='configure', configuration=configuration))
    need(latest['activation_digest'] == current['activation_digest']
         and latest['release'] == current['release_sha256'] == saved['request']['current']
         and latest['desired_revision'] == latest['receipt']['committed_revision']
         and latest['desired_sha256'] == hashlib.sha256(raw).hexdigest()
         and raw == native_canonical(configuration) and latest['receipt']['object_ids'] == ['configuration'],
         'connection_publication_changed')
    management_result(latest['receipt'], dict(request=request, review=dict(principal=latest['actor'])))
    result = []
    found = False
    for row in saved['files']:
        if row['kind'] == 'connection_projection':
            name = Path(row['path']).parent.name
            connection = configuration['connections'].get(name)
            owned = resource_get(state, row['kind'], row['path'])
            need(connection and connection['configuration_ref'] == row['path'] and owned,
                 'connection_projection_owned_changed')
            image = native_canonical(runtime_projection(connection))
            digest = hashlib.sha256(image).hexdigest()
            need(digest == owned['sha256'], 'connection_projection_owned_changed')
            if name == latest['connection']:
                need(owned.get('publication') == latest['original'] and latest['projection_sha256'] == digest,
                     'connection_projection_owned_changed')
                found = True
            if digest != row['after_sha256']:
                need(owned.get('activation_digest') == latest['activation_digest'] and owned.get('publication'),
                     'connection_projection_owned_changed')
                row = dict(row, after_hex=image.hex(), after_sha256=digest)
        result.append(row)
    need(found, 'connection_publication_changed')
    return result


def logical_identity(value):
    """Return SHA and byte count only after every referenced BLOB is verified."""
    digest = hashlib.sha256()
    count = 0
    for block in iter_logical(value):
        digest.update(block)
        count += len(block)
    return digest.hexdigest(), count


def materialize_payload(value, *, maximum):
    """Bounded per-file compatibility boundary; never aggregate snapshots."""
    need(type(value) is HexPayload and type(maximum) is int and 0 <= value.size <= maximum,
         'installer_payload_limit')
    # Join only after the iterator verifies all bytes. No destination effect.
    return b''.join(value.chunks())


FILE_FIELDS = frozenset(('kind', 'path', 'mode', 'uid', 'gid',
                         'before_sha256', 'after_sha256', 'before_hex', 'after_hex'))
COHORT_SCHEMA = 'climax.installer-cohort-record/1'


def _store_file(writer, row):
    from installer_storage import FileRef
    need(type(row) is dict and set(row) == FILE_FIELDS, 'installer_file_record')
    for side in ('before', 'after'):
        payload = row[side+'_hex']
        expected = row[side+'_sha256']
        if payload is None:
            need(expected is None, 'installer_payload_identity')
        elif type(payload) is HexPayload:
            need(payload.sha256 == expected, 'installer_payload_identity')
            # Existing immutable bytes are still fully verified. Writer dedup is
            # not permission to trust a stale or corrupt blob reference.
            writer.store.verify_blob(expected)
        else:
            need(type(payload) is str and len(payload) % 2 == 0,
                 'installer_payload_encoding')
            try: raw = bytes.fromhex(payload)
            except ValueError: raise ValueError('installer_payload_encoding') from None
            need(raw.hex() == payload and hashlib.sha256(raw).hexdigest() == expected,
                 'installer_payload_identity')
            writer.put_blob(io.BytesIO(raw), len(raw), expected)
    return FileRef(**{key:row[key] for key in FILE_FIELDS if not key.endswith('_hex')})


def put_cohort(writer, value, *, depth=0):
    """Store one typed cohort and its optional nested code-recovery cohort.

    This deliberately does not accept arbitrary recursive document graphs.
    Existing plans/receipts stay bounded metadata; only recognized file payloads
    and the recognized recovery cohort become typed storage references.
    """
    need(type(value) is dict and depth <= 4 and type(value.get('transaction')) is str
         and type(value.get('phase')) is str, 'installer_cohort_record')
    metadata = copy.deepcopy(value)
    files = metadata.pop('files', ...)
    state = 'absent' if files is ... else 'null' if files is None else 'list'
    need(state != 'list' or type(files) is list, 'installer_file_record')
    refs = [] if state != 'list' else [_store_file(writer, row) for row in files]
    links = {}
    recovery = metadata.get('recovery_code')
    if type(recovery) is dict and 'cohort' in recovery:
        child = recovery.pop('cohort')
        links['recovery_cohort'] = put_cohort(writer, child, depth=depth+1)
    logical = copy.deepcopy(metadata)
    if state == 'null': logical['files'] = None
    elif state == 'list': logical['files'] = _file_views(writer.store, refs)
    if 'recovery_cohort' in links:
        logical['recovery_code']['cohort'] = cohort_view(writer.store, links['recovery_cohort'], depth=depth+1)
    logical_sha, _ = logical_identity(logical)
    previous = writer.store.transaction('cohort:'+value['transaction'])
    if previous is not None and previous.logical_sha256 == logical_sha:
        return previous.snapshot_id
    return writer.put_snapshot('cohort:'+value['transaction'], 'installer-cohort', value['phase'],
        {'schema':COHORT_SCHEMA, 'value':metadata, 'files_state':state}, refs, links, logical_sha)


def _file_views(store, files):
    rows = []
    for item in files:
        row = item.value()
        for side in ('before','after'):
            sha = row[side+'_sha256']
            row[side+'_hex'] = None if sha is None else HexPayload(sha, store.blob_info(sha)['bytes'], store.iter_blob)
        rows.append(row)
    return rows


def cohort_view(store, snapshot_id, *, depth=0):
    """Return one current logical cohort with lazy immutable payload references.

    Caller owns the store scope. This never enumerates transaction/history heads.
    """
    need(depth <= 4, 'installer_cohort_record')
    snapshot = store.snapshot(snapshot_id)
    need(snapshot is not None and type(snapshot.metadata) is dict
         and set(snapshot.metadata) == {'schema','value','files_state'}
         and snapshot.metadata['schema'] == COHORT_SCHEMA, 'installer_cohort_record')
    value = copy.deepcopy(snapshot.metadata['value'])
    need(type(value) is dict and snapshot.transaction_id == 'cohort:'+value.get('transaction','')
         and snapshot.phase == value.get('phase') and 'files' not in value,
         'installer_cohort_record')
    state = snapshot.metadata['files_state']
    need(state in ('absent','null','list'), 'installer_cohort_record')
    need(state == 'list' or not snapshot.files, 'installer_file_record')
    if state == 'null': value['files'] = None
    elif state == 'list':
        value['files'] = _file_views(store, snapshot.files)
    need(set(snapshot.links) <= {'recovery_cohort'}, 'installer_cohort_record')
    if 'recovery_cohort' in snapshot.links:
        recovery = value.get('recovery_code')
        need(type(recovery) is dict and 'cohort' not in recovery, 'installer_cohort_record')
        recovery['cohort'] = cohort_view(store, snapshot.links['recovery_cohort'], depth=depth+1)
    # This verifies the original logical commitment, including all raw bytes,
    # before returning admission-relevant evidence. No native action occurs.
    need(logical_identity(value)[0] == snapshot.logical_sha256, 'installer_logical_digest')
    return value


ROOT_SCHEMA = 'climax.installer-root-record/1'
CANCELLATION_SCHEMA = 'climax.installer-cancellation-record/1'
HISTORY_NAMES = ('guided_update_cancellations','continuity_recovery_history','setup_successor_originals')
SUPERSESSION_NAMESPACE = 'recovery_code_supersessions'
COMPLETED_CODE_NAMESPACE = 'completed_recovery_code_children'
ALL_HISTORY_NAMES = HISTORY_NAMES + (SUPERSESSION_NAMESPACE,COMPLETED_CODE_NAMESPACE)
SUPERSESSION_RECEIPT_FIELDS = frozenset(('schema','original_transaction','original_native_request_id',
    'previous_transaction','new_transaction','previous_slot_sha256','new_plan_sha256','origin_sha256',
    'outcome','native_effects'))


def put_cancellation(writer, key, entry):
    need(type(entry) is dict and set(entry) == {'request','approval','original','receipt'},
         'installer_cancellation_record')
    original = entry['original']
    need(type(original) is dict and set(original) == {'guided_update','cohort_switch'}
         and original['cohort_switch'].get('transaction') == key
         and entry['receipt'].get('transaction') == key, 'installer_cancellation_record')
    cohort = put_cohort(writer, original['cohort_switch'])
    metadata = copy.deepcopy(entry)
    del metadata['original']['cohort_switch']
    logical = copy.deepcopy(metadata)
    logical['original']['cohort_switch'] = cohort_view(writer.store, cohort)
    need(logical_identity(logical['original'])[0] == entry['receipt'].get('original_sha256'),
         'installer_cancellation_original_digest')
    sha, _ = logical_identity(logical)
    snapshot = writer.put_snapshot('cancellation:'+key, 'installer-cancellation', 'cancelled',
        {'schema':CANCELLATION_SCHEMA,'value':metadata}, [], {'original_cohort':cohort},sha)
    writer.archive('guided_update_cancellations',key,snapshot,entry['receipt'],sha)
    return snapshot


def history_record(store, namespace, key):
    """Indexed exact-ID retrieval only; ordinary current reads do not call this."""
    need(namespace in ALL_HISTORY_NAMES, 'installer_history_namespace')
    entry = store.history(namespace,key)
    if entry is None:return None
    snapshot = store.snapshot(entry['snapshot_id'])
    need(snapshot is not None, 'installer_history_snapshot')
    if namespace in ('continuity_recovery_history','setup_successor_originals'):
        value = cohort_view(store,snapshot.snapshot_id)
        need(value.get('transaction') == key, 'installer_history_transaction')
    elif namespace == COMPLETED_CODE_NAMESPACE:
        need(snapshot.transaction_id=='completed-code:'+key and snapshot.phase=='complete'
             and set(snapshot.metadata)=={'schema','value'}
             and snapshot.metadata['schema']=='climax.completed-code-record/1'
             and not snapshot.files and set(snapshot.links)=={'original_cohort'},'installer_completed_code_record')
        value=copy.deepcopy(snapshot.metadata['value'])
        need(type(value.get('original_slot')) is dict and 'cohort' not in value['original_slot'],'installer_completed_code_record')
        value['original_slot']['cohort']=cohort_view(store,snapshot.links['original_cohort'])
        need(completed_code_receipt(key,value)==entry['receipt'],'installer_completed_code_record')
    elif namespace == SUPERSESSION_NAMESPACE:
        need(snapshot.transaction_id == 'supersession:'+key and snapshot.phase == 'superseded'
             and set(snapshot.metadata) == {'schema','value'}
             and snapshot.metadata['schema'] == 'climax.installer-supersession-record/1'
             and not snapshot.files and set(snapshot.links) == {'original_cohort'},
             'installer_supersession_record')
        value=copy.deepcopy(snapshot.metadata['value'])
        need(type(value.get('original_slot')) is dict and 'cohort' not in value['original_slot'],
             'installer_supersession_record')
        value['original_slot']['cohort']=cohort_view(store,snapshot.links['original_cohort'])
        _supersession_receipt(key,value)
        need(value['receipt']==entry['receipt'],'installer_supersession_record')
    else:
        need(snapshot.transaction_id == 'cancellation:'+key and snapshot.phase == 'cancelled'
             and set(snapshot.metadata) == {'schema','value'}
             and snapshot.metadata['schema'] == CANCELLATION_SCHEMA
             and not snapshot.files and set(snapshot.links) == {'original_cohort'},
             'installer_cancellation_record')
        value = copy.deepcopy(snapshot.metadata['value'])
        need(type(value.get('original')) is dict and set(value['original']) == {'guided_update'},
             'installer_cancellation_record')
        value['original']['cohort_switch'] = cohort_view(store,snapshot.links['original_cohort'])
        need(value.get('receipt') == entry['receipt']
             and value['receipt'].get('transaction') == key
             and logical_identity(value['original'])[0] == value['receipt'].get('original_sha256'),
             'installer_cancellation_original_digest')
    need(logical_identity(value)[0] == entry['logical_sha256'] == snapshot.logical_sha256,
         'installer_logical_digest')
    return value


def import_legacy(writer, legacy_state, migration_identity, legacy_raw, *, decode_completed=None):
    """First import only, inside the migration owner's single write(0) transaction.

    The source bounded legacy journal is retained exactly as an immutable BLOB.
    Typed logical records are independently committed; compressed audit envelopes
    are decoded only by the existing source-bound validation supplied by caller.
    This function does not select a store, mutate native state, or create files.
    """
    need(writer.revision == 1 and type(legacy_raw) is bytes and len(legacy_raw) <= 16*1024*1024,
         'installer_import_scope')
    need(type(legacy_state) is dict and type(migration_identity) is dict
         and legacy_state.get('schema') == 'climax.install-transaction/1'
         and type(legacy_state.get('journal_revision')) is int,
         'installer_import_scope')
    canonical = json.dumps(legacy_state,sort_keys=True,separators=(',',':'),ensure_ascii=False,allow_nan=False).encode()
    need(canonical == legacy_raw and hashlib.sha256(legacy_raw).hexdigest() == migration_identity.get('legacy_sha256'),
         'installer_import_source')
    # Reject duplicate legacy ownership keys before storing any imported object;
    # never collapse ordered historical evidence into an indexed current row.
    if 'resources' in legacy_state:
        rows=legacy_state['resources'];need(type(rows) is list,'installer_resource_record')
        keys=set()
        for row in rows:
            need(type(row) is dict and type(row.get('kind')) is str
                 and type(row.get('path')) is str,'installer_resource_record')
            key=(row['kind'],row['path'])
            need(key not in keys,'installer_resource_duplicate_key');keys.add(key)
    source_sha = writer.put_blob(io.BytesIO(legacy_raw),len(legacy_raw),migration_identity['legacy_sha256'])
    metadata = {key:copy.deepcopy(value) for key,value in legacy_state.items()
                if key not in HISTORY_NAMES and key not in ('cohort_switch','resources')}
    if 'resources' in legacy_state:
        need(type(legacy_state['resources']) is list,'installer_resource_record')
        for ordinal,row in enumerate(legacy_state['resources']):
            need(type(row) is dict,'installer_resource_record')
            writer.upsert_resource(row['kind'],row['path'],row,ordinal=ordinal)
    refs = {}
    for namespace in HISTORY_NAMES:
        entries = legacy_state.get(namespace,{})
        need(type(entries) is dict, 'installer_history_record')
        for key,entry in entries.items():
            if namespace == 'guided_update_cancellations':put_cancellation(writer,key,entry)
            else:
                need(callable(decode_completed), 'installer_history_decoder_required')
                value = decode_completed(key,entry)
                need(type(value) is dict and value.get('transaction') == key,'installer_history_transaction')
                snapshot = put_cohort(writer,value)
                sha = writer.store.snapshot(snapshot).logical_sha256
                writer.archive(namespace,key,snapshot,{},sha)
    if 'cohort_switch' in legacy_state:
        need(type(legacy_state['cohort_switch']) is dict, 'installer_cohort_record')
        refs['cohort_switch'] = put_cohort(writer,legacy_state['cohort_switch'])
    writer.set_root({'schema':ROOT_SCHEMA,'value':metadata,'migration':copy.deepcopy(migration_identity),
                     'legacy_source_sha256':source_sha,'legacy_source_bytes':len(legacy_raw),
                     'resources_present':'resources' in legacy_state},refs)
    return {'legacy_source_sha256':source_sha,'legacy_journal_revision':legacy_state['journal_revision'],
            'initial_revision':writer.revision}


def current_state(store, *, root=None):
    """Bounded active state only. Lifetime histories require exact-ID access."""
    root = store.root() if root is None else root
    metadata = root['metadata']
    need(type(metadata) is dict and set(metadata) == {'schema','value','migration','legacy_source_sha256','legacy_source_bytes','resources_present'}
         and metadata['schema'] == ROOT_SCHEMA and type(metadata['value']) is dict
         and not any(name in metadata['value'] for name in HISTORY_NAMES)
         and not {'cohort_switch','resources'} & set(metadata['value'])
         and type(metadata['resources_present']) is bool
         and set(root['refs']) <= {'cohort_switch'},'installer_root_record')
    value = copy.deepcopy(metadata['value'])
    if metadata['resources_present']:value['resources']=ResourceView(store,root['revision'])
    if 'cohort_switch' in root['refs']:value['cohort_switch'] = cohort_view(store,root['refs']['cohort_switch'])
    return value


def verify_import(store, migration_identity, *, decode_completed=None):
    """Verify a just-imported DB against its exact immutable legacy evidence.

    This bounded legacy audit is migration-only, not an ordinary current-state
    read or a fallback after DB selection. It checks immutable initial root1,
    never labels a later modified root as the original import. Native validation remains with the
    source-bound lifecycle code; this verifies lossless storage representation.
    """
    need(store.revision >= 1,'installer_import_incomplete')
    root = store.root_at(1);metadata=root['metadata']
    active = current_state(store,root=root)
    need(metadata['migration'] == migration_identity
         and metadata['legacy_source_sha256'] == migration_identity.get('legacy_sha256')
         and type(metadata['legacy_source_bytes']) is int
         and 0 < metadata['legacy_source_bytes'] <= 16*1024*1024,'installer_import_source')
    blob = HexPayload(metadata['legacy_source_sha256'],metadata['legacy_source_bytes'],store.iter_blob)
    raw = materialize_payload(blob,maximum=16*1024*1024)
    legacy = json.loads(raw)
    encoded = json.dumps(legacy,sort_keys=True,separators=(',',':'),ensure_ascii=False,allow_nan=False).encode()
    need(encoded == raw,'installer_import_source')
    expected = {key:value for key,value in legacy.items() if key not in HISTORY_NAMES}
    expected_raw = json.dumps(expected,sort_keys=True,separators=(',',':'),ensure_ascii=False,allow_nan=False).encode()
    need(logical_identity(active) == (hashlib.sha256(expected_raw).hexdigest(),len(expected_raw)),
         'installer_import_active_changed')
    counts = {}
    for namespace in HISTORY_NAMES:
        entries = legacy.get(namespace,{})
        # Exact original indexed keys only. Do not enumerate later lifetime
        # history to revalidate immutable imported provenance.
        for key,expected in entries.items():
            if namespace == 'continuity_recovery_history':
                need(callable(decode_completed),'installer_history_decoder_required')
                expected=decode_completed(key,expected)
            row=store.history(namespace,key)
            need(row is not None and store.snapshot(row['snapshot_id']).created_revision == 1,
                 'installer_import_history_changed')
            expected_raw=json.dumps(expected,sort_keys=True,separators=(',',':'),ensure_ascii=False,allow_nan=False).encode()
            actual=history_record(store,namespace,key)
            need(logical_identity(actual)==(hashlib.sha256(expected_raw).hexdigest(),len(expected_raw)),
                 'installer_import_history_changed')
        counts[namespace]=len(entries)
    return {'legacy_source_sha256':metadata['legacy_source_sha256'],
            'legacy_journal_revision':legacy['journal_revision'],'current_revision':store.revision,
            'history_counts':counts}


class SelectedState(dict):
    """Explicit current-state editing view, never a complete lifetime document."""
    def __init__(self, value, store, selector_raw, *, writable):
        super().__init__(value)
        self.store=store
        self.selector_raw=selector_raw
        self.engine_revision=store.revision
        self.writable=writable
        self.history_updates={}
        self.capacity_context=None
        self.capacity_step=None

    def __deepcopy__(self,memo):
        copied=SelectedState(copy.deepcopy(dict(self),memo),self.store,self.selector_raw,writable=self.writable)
        copied.engine_revision=self.engine_revision
        copied.history_updates=copy.deepcopy(self.history_updates,memo)
        copied.capacity_context=self.capacity_context
        copied.capacity_step=self.capacity_step
        return copied


def selected_identity(store, selector):
    identity=store.database_identity()
    need(identity == dict(schema='climax.installer-database-identity/1',
                         **{key:selector[key] for key in ('migration_id','legacy_sha256','initial_revision')}),
         'installer_storage_identity')


def selected_state(store, selector_raw, *, writable=False):
    from installer_storage_migration import parse_selector
    selector=parse_selector(selector_raw)
    selected_identity(store,selector)
    metadata=store.root()['metadata']
    need(metadata.get('migration')=={key:selector[key] for key in ('migration_id','legacy_sha256')}
         and metadata.get('legacy_source_sha256')==selector['legacy_sha256'],
         'installer_storage_identity')
    return SelectedState(current_state(store),store,selector_raw,writable=writable)


def lookup_history(state,namespace,key):
    need(namespace in ALL_HISTORY_NAMES,'installer_history_namespace')
    if type(state) is SelectedState:
        staged=state.history_updates.get((namespace,key))
        return staged if staged is not None else history_record(state.store,namespace,key)
    history=state.get(namespace,{})
    need(type(history) is dict,'installer_history_record')
    return history.get(key)


def stage_history(state,namespace,key,value):
    need(namespace in ALL_HISTORY_NAMES,'installer_history_namespace')
    if type(state) is SelectedState:
        need(state.writable,'installer_storage_readonly')
        old=lookup_history(state,namespace,key)
        need(old is None or logical_identity(old)==logical_identity(value),'installer_history_changed')
        state.history_updates[(namespace,key)]=copy.deepcopy(value)
    else:
        state.setdefault(namespace,{})[key]=value


def setup_successor_intent_database_bound(state,proposed,transaction):
    """Calculate, but do not admit, one exact archive-and-intent SQLite write.

    Both views must share the same held writer/lease and root revision. The
    completed management cohort must already be the transaction's current
    immutable snapshot, so archiving it inserts no new payloads or snapshot.
    The existing allocation-profile call performs its bounded rollback probe;
    no committed state is changed. This is not a reservation or authorization.
    """
    from installer_capacity import sqlite_growth_bound
    from installer_storage import metadata as bounded_metadata
    need(type(state) is SelectedState and type(proposed) is SelectedState
         and state.writable and proposed.writable and proposed.store is state.store
         and state.engine_revision==proposed.engine_revision==state.store.revision
         and proposed.get('journal_revision',0)==state.get('journal_revision',0)
         and durable_checkpoint_matches(state),'setup_successor_bound_state')
    original=state.get('cohort_switch');current=state.store.root()
    need(type(original) is dict and original.get('transaction')==transaction
         and original.get('phase')=='complete' and original.get('setup_phase')=='management'
         and 'recovery_code' not in original,'setup_successor_original_cohort')
    ref=current['refs'].get('cohort_switch');snapshot=state.store.snapshot(ref) if ref is not None else None
    latest=state.store.transaction('cohort:'+transaction)
    need(snapshot is not None and latest is not None and latest.snapshot_id==ref
         and snapshot.logical_sha256==logical_identity(original)[0]
         and state.store.history('setup_successor_originals',transaction) is None,
         'setup_successor_original_cohort')
    updates=proposed.history_updates;key=('setup_successor_originals',transaction)
    need(set(updates)=={key} and logical_identity(updates[key])[0]==snapshot.logical_sha256,
         'setup_successor_original_cohort')
    saved=proposed.get('cohort_switch');need(type(saved) is dict and saved.get('setup_phase')=='code_successor'
         and saved.get('phase')=='staging' and saved.get('files') is None and 'recovery_code' not in saved
         and type(saved.get('transaction')) is str and saved['transaction']!=transaction
         and state.store.transaction('cohort:'+saved['transaction']) is None,
         'setup_successor_bound_state')
    resources=proposed.get('resources');original_resources=state.get('resources')
    need((resources is None)==(original_resources is None) and
         (resources is None or (type(resources) is ResourceView and type(original_resources) is ResourceView
          and resources.store is original_resources.store is state.store
          and resources.revision==original_resources.revision==state.engine_revision
          and not resources.added and not resources.deleted
          and all(resources.original[k]==logical_identity(v)[0] for k,v in resources.cache.items()))),
         'setup_successor_bound_state')
    root_value=copy.deepcopy(dict(proposed));root_value.pop('resources',None);root_value.pop('cohort_switch')
    root_value['journal_revision']=state.get('journal_revision',0)+1
    root_meta=copy.deepcopy(current['metadata']);root_meta['value']=root_value
    cohort_value=copy.deepcopy(saved);cohort_value.pop('files')
    cohort_meta={'schema':COHORT_SCHEMA,'value':cohort_value,'files_state':'null'}
    # Each metadata object is bounded by the engine's actual serialization;
    # count the empty archive receipt even if an identical object is deduped.
    metadata_bytes=sum(len(bounded_metadata(v).encode()) for v in (root_meta,cohort_meta,{}))
    maximum=2**63-1;sha='f'*64;new_key='cohort:'+saved['transaction'];namespace='setup_successor_originals'
    # JSON adds separators and structural bytes to the lengths of the exact
    # typed SQL row values; integer and digest placeholders are maximal.
    descriptor={'transaction_insert':[new_key,'installer-cohort',None,None],
        'transaction_update':[maximum,new_key],
        'snapshot':[maximum,new_key,maximum,'staging',sha,sha,sha],
        'history':[namespace,transaction,maximum,sha,sha,sha],
        'root_version':[maximum,sha,sha],'root_ref':[maximum,'cohort_switch',maximum],
        'current_update':[maximum]*7}
    descriptor_bytes=len(json.dumps(descriptor,sort_keys=True,separators=(',',':'),ensure_ascii=False).encode())
    operations={'transactions':{'insert':1,'update':1},'snapshots':{'insert':1},'history':{'insert':1},
                'root_versions':{'insert':1},'root_refs':{'insert':1},'current':{'update':1}}
    profile=state.store.allocation_profile()
    inputs={'payload_bytes':0,'payload_count':0,'metadata_bytes':metadata_bytes,'metadata_count':3,
        'descriptor_bytes':descriptor_bytes,'descriptor_rows':7,'descriptor_operations':operations,
        'page_size':profile['page_size'],'current_pages':profile['current_pages'],'sector_size':profile['sector_size']}
    return {'schema':'climax.setup-successor-intent-database-bound/1','profile':profile,'inputs':inputs,
            'bound':sqlite_growth_bound(**inputs),'admitted':False}




def _successor_resources_sha(value):
    """Hash the bounded current ownership view without retaining its rows."""
    h=hashlib.sha256()
    if value is None:
        h.update(b'absent');return h.hexdigest()
    need(type(value) is ResourceView,'setup_successor_bound_state')
    h.update(b'present')
    for row in value:
        digest,size=logical_identity(row)
        h.update(str(size).encode());h.update(b':');h.update(digest.encode());h.update(b';')
    return h.hexdigest()


def setup_successor_intent_reserve_plan(system,state,proposed,original_transaction,approval):
    """Derive an exact first-checkpoint reserve without allocating or authorizing it."""
    import os
    from installer_capacity import SCHEMA,validate_plan
    need(type(approval) is str and SHA.fullmatch(approval),'setup_successor_plan')
    system.installer_lease_check()
    need(not state.store._db.in_transaction and not state.store._custody.sidefiles(),
         'storage_recovery_required')
    state.store._custody.check()
    model=setup_successor_intent_database_bound(state,proposed,original_transaction)
    marker=proposed.get('setup',{}).get('code_successor')
    need(type(marker) is dict and marker.get('approval')==approval and type(marker.get('plan')) is dict
         and logical_identity(marker['plan'])[0]==approval,'setup_successor_plan_changed')
    reviewed=marker['plan'];saved=proposed['cohort_switch']
    need(type(reviewed.get('request')) is dict and reviewed['request'].get('transaction_id')==saved['transaction']
         and type(reviewed.get('origin')) is dict and reviewed['origin'].get('management_transaction')==original_transaction
         and reviewed['origin'].get('management_cohort_sha256')==logical_identity(state['cohort_switch'])[0],
         'setup_successor_plan_changed')
    root=state.store.root();dbpath=state.store._custody.path
    dbstat=os.fstat(state.store._custody.file_fd);anchor,device=_capacity_anchor(system,dbpath)
    need(dbstat.st_dev==device,'capacity_filesystem_changed')
    value=copy.deepcopy(dict(proposed));value.pop('resources',None);value.pop('cohort_switch')
    observed=state.store.capacity_observation()
    counts={key:observed[key] for key in ('payload_bytes','payload_count','snapshot_count','history_count')}
    scope={'schema':'climax.setup-successor-intent-capacity-scope/1',
           'transaction':saved['transaction'],'approval':approval,
           'original_transaction':original_transaction,'root_sha256':logical_identity(root)[0],
           'root_revision':state.engine_revision,'database_path':str(dbpath),
           'database_device':dbstat.st_dev,'database_inode':dbstat.st_ino,
           'resources_sha256':_successor_resources_sha(state.get('resources')),'counts':counts,
           'proposed_root_sha256':logical_identity(value)[0],
           'proposed_cohort_sha256':logical_identity(saved)[0]}
    binding=logical_identity(scope)[0];block=os.statvfs(anchor).f_frsize
    need(type(block) is int and block>0,'capacity_filesystem_block')
    def step(name,size):
        return {'name':name,'bytes':((size+block-1)//block)*block+block,'inodes':1,
                'derivation_sha256':logical_identity({'scope':scope,'model':model,'step':name})[0]}
    plan={'schema':SCHEMA,'transaction':saved['transaction'],'binding_sha256':binding,
          'filesystems':[{'key':'fs-'+str(device),'directory':str(anchor),'device':device,
                          'steps':[step('intent-database',model['bound']['database_growth_bytes']),
                                   step('intent-journal',model['bound']['rollback_bytes']),
                                   step('intent-recovery',model['bound']['database_growth_bytes']+
                                        model['bound']['rollback_bytes'])]}]}
    plan_sha=validate_plan(plan);system.installer_lease_check();state.store._custody.check()
    need(not state.store._custody.sidefiles() and state.store.revision==scope['root_revision']
         and logical_identity(state.store.root())[0]==scope['root_sha256'],
         'setup_successor_bound_state')
    return {'schema':'climax.setup-successor-intent-reserve/1','scope':scope,'plan':plan,
            'plan_sha256':plan_sha,'derivation':model,'admitted':False}



def _successor_intent_settled(system,state,proposed,entry):
    """Prove the exact original root is still selected under the held lease."""
    system.installer_lease_check()
    need(not state.store._db.in_transaction and not state.store._custody.sidefiles(),
         'storage_recovery_required')
    state.store._custody.check();scope=entry['scope'];root=state.store.root()
    import os
    identity=os.fstat(state.store._custody.file_fd)
    need(logical_identity(scope)[0]==entry['plan']['binding_sha256']
         and str(state.store._custody.path)==scope['database_path']
         and (identity.st_dev,identity.st_ino)==(scope['database_device'],scope['database_inode']),
         'setup_successor_reserve_changed')
    need(state.store.revision==state.engine_revision==scope['root_revision']
         and logical_identity(root)[0]==scope['root_sha256'] and durable_checkpoint_matches(state),
         'setup_successor_original_required')
    old=state.get('cohort_switch')
    need(type(old) is dict and old.get('transaction')==scope['original_transaction']
         and state.store.history('setup_successor_originals',scope['original_transaction']) is None,
         'setup_successor_original_required')
    value=copy.deepcopy(dict(proposed));value.pop('resources',None);value.pop('cohort_switch',None)
    need(logical_identity(value)[0]==scope['proposed_root_sha256']
         and logical_identity(proposed.get('cohort_switch'))[0]==scope['proposed_cohort_sha256'],
         'setup_successor_plan_changed')
    marker=proposed.get('setup',{}).get('code_successor');key=('setup_successor_originals',scope['original_transaction'])
    need(type(marker) is dict and marker.get('approval')==scope['approval']
         and logical_identity(marker.get('plan'))[0]==scope['approval']
         and set(proposed.history_updates)=={key}
         and logical_identity(proposed.history_updates[key])[0]==logical_identity(old)[0],
         'setup_successor_plan_changed')
    resources=proposed.get('resources');original_resources=state.get('resources')
    need(proposed.store is state.store and proposed.engine_revision==state.engine_revision
         and (resources is None)==(original_resources is None)
         and (resources is None or (type(resources) is ResourceView and type(original_resources) is ResourceView
          and resources.store is original_resources.store is state.store
          and resources.revision==original_resources.revision==state.engine_revision
          and not resources.added and not resources.deleted
          and all(resources.original[k]==logical_identity(v)[0] for k,v in resources.cache.items()))),
         'setup_successor_bound_state')
    return {'transaction':scope['transaction'],'binding_sha256':entry['plan']['binding_sha256'],
            'checkpoint_sha256':scope['root_sha256']}



def _successor_intent_marker(entry):
    # The caller-selected reviewed operation owns exactly one stable marker.
    scope=entry['scope']
    return {'name':'setup-successor-'+logical_identity({'transaction':scope['transaction']})[0]}


def _successor_intent_marker_action(system,entry,*,publish):
    """Durably retain/read the exact derived entry using existing prefix recovery."""
    import os
    from installer_capacity import _directory,_publish_rearm,_read,_rearm_names,canonical
    fs=entry['plan']['filesystems'];need(len(fs)==1,'setup_successor_reserve_changed')
    fd=_directory(fs[0]['directory'],system.journal_uid)
    try:
        need(os.fstat(fd).st_dev==fs[0]['device'],'capacity_filesystem_changed')
        marker=_successor_intent_marker(entry);name=_rearm_names(marker)[0]
        if publish:_publish_rearm(fd,marker,entry,system.journal_uid)
        need(_read(fd,name,system.journal_uid)==canonical(entry),'setup_successor_reserve_changed')
    finally:os.close(fd)



def load_successor_intent_reserve(system,database_path,transaction,approval):
    """Discover the same durable intent before opening a possibly hot SQLite DB."""
    import os,stat
    from installer_capacity import _directory,_read,_rearm_names,canonical,validate_plan
    need(type(approval) is str and SHA.fullmatch(approval) and type(transaction) is str,
         'setup_successor_plan')
    system.installer_lease_check();anchor,device=_capacity_anchor(system,database_path)
    fd=_directory(str(anchor),system.journal_uid)
    try:
        need(os.fstat(fd).st_dev==device,'capacity_filesystem_changed')
        marker=_successor_intent_marker({'scope':{'transaction':transaction,'approval':approval}})
        raw=_read(fd,_rearm_names(marker)[0],system.journal_uid)
    finally:os.close(fd)
    try:entry=json.loads(raw)
    except (ValueError,UnicodeDecodeError):raise ValueError('setup_successor_reserve_changed') from None
    need(type(entry) is dict and canonical(entry)==raw
         and entry.get('schema')=='climax.setup-successor-intent-reserve/1'
         and type(entry.get('scope')) is dict and type(entry.get('plan')) is dict,
         'setup_successor_reserve_changed')
    scope=entry['scope'];plan=entry['plan']
    need(scope.get('transaction')==transaction and scope.get('approval')==approval
         and scope.get('database_path')==str(database_path) and scope.get('database_device')==device
         and logical_identity(scope)[0]==plan.get('binding_sha256')
         and validate_plan(plan)==entry.get('plan_sha256')
         and plan.get('transaction')==transaction and len(plan['filesystems'])==1
         and plan['filesystems'][0]['directory']==str(anchor)
         and plan['filesystems'][0]['device']==device,'setup_successor_reserve_changed')
    dbfd=os.open(database_path,os.O_RDONLY|os.O_NOFOLLOW|os.O_CLOEXEC)
    try:
        info=os.fstat(dbfd)
        need(stat.S_ISREG(info.st_mode) and info.st_uid==system.journal_uid and info.st_nlink==1
             and stat.S_IMODE(info.st_mode)==0o600
             and (info.st_dev,info.st_ino)==(scope['database_device'],scope['database_inode']),
             'setup_successor_reserve_changed')
    finally:os.close(dbfd)
    system.installer_lease_check()
    return entry



def recover_successor_intent_store(system,database_path,transaction,approval):
    """Open only a settled original; journal lineage is not yet established."""
    import os,stat
    from installer_storage import Store
    entry=load_successor_intent_reserve(system,database_path,transaction,approval)
    # New lifecycle checkpoints carry a complete preimage binding. The older
    # successor reservation alone still cannot authenticate a rollback journal.
    root=database_path.with_name('install-transaction.json')
    pending=root.with_name(root.name+'.pending')
    if pending.exists() or pending.is_symlink():
        import install,installer_checkpoint
        selector_raw=install.file_bytes(root,system,uid=system.journal_uid,mode=0o600)
        installer_checkpoint.recover(root,system,selector_raw)
    fs=entry['plan']['filesystems'][0]
    need([x['name'] for x in fs['steps']]==['intent-database','intent-journal','intent-recovery'],
         'setup_successor_reserve_changed')
    with system.directory(database_path.parent) as fd:
        for suffix in ('-journal','-wal','-shm'):
            try:info=os.stat(database_path.name+suffix,dir_fd=fd,follow_symlinks=False)
            except FileNotFoundError:continue
            need(stat.S_ISREG(info.st_mode) and info.st_uid==system.journal_uid
                 and info.st_nlink==1 and stat.S_IMODE(info.st_mode)==0o600,'storage_sidefile_custody')
            # Never let SQLite mutate a journal until its origin and its
            # allocation bound are tied to this exact unfinished operation.
            raise ValueError('setup_successor_journal_origin_unproven')
    store=Store.open_writer(database_path,system.installer_lease_check,owner_uid=system.journal_uid)
    try:
        scope=entry['scope'];root=store.root()
        if root['revision']==scope['root_revision']:
            need(logical_identity(root)[0]==scope['root_sha256'],'setup_successor_original_required')
        else:
            need(root['revision']==scope['root_revision']+1,'setup_successor_original_required')
            original=store.root_at(scope['root_revision'])
            need(logical_identity(original)[0]==scope['root_sha256']
                 and {k:v for k,v in root['metadata'].items() if k!='value'}==
                     {k:v for k,v in original['metadata'].items() if k!='value'},
                 'setup_successor_original_required')
            observed=store.capacity_observation();counts=scope['counts']
            need(observed['payload_bytes']==counts['payload_bytes']
                 and observed['payload_count']==counts['payload_count']
                 and observed['snapshot_count']==counts['snapshot_count']+1
                 and observed['history_count']==counts['history_count']+1,
                 'setup_successor_original_required')
            current=current_state(store,root=root);cohort=current.pop('cohort_switch',None)
            resources=current.pop('resources',None)
            need(_successor_resources_sha(resources)==scope['resources_sha256']
                 and store._db.execute('SELECT 1 FROM resources_current WHERE revision=? LIMIT 1',
                                      (root['revision'],)).fetchone() is None,
                 'setup_successor_original_required')
            need(type(current.get('journal_revision')) is int and current['journal_revision']>0,
                 'setup_successor_original_required')
            current['journal_revision']-=1
            oldref=original['refs'].get('cohort_switch')
            old=cohort_view(store,oldref) if oldref is not None else None
            archived=history_record(store,'setup_successor_originals',scope['original_transaction'])
            need(logical_identity(current)[0]==scope['proposed_root_sha256']
                 and logical_identity(cohort)[0]==scope['proposed_cohort_sha256']
                 and type(old) is dict and old.get('transaction')==scope['original_transaction']
                 and archived is not None and logical_identity(archived)[0]==logical_identity(old)[0],
                 'setup_successor_original_required')
        system.installer_lease_check();store._custody.check()
        return store,entry
    except BaseException:
        store.close();raise

def admit_successor_intent_reserve(system,state,proposed,original_transaction,approval,entry):
    """Admit only the freshly rederived exact reserve; never start the successor."""
    from installer_capacity import admit_capacity
    expected=setup_successor_intent_reserve_plan(system,state,proposed,original_transaction,approval)
    need(entry==expected,'setup_successor_reserve_changed')
    proof=lambda:_successor_intent_settled(system,state,proposed,entry)
    proof();_successor_intent_marker_action(system,entry,publish=True)
    admit_capacity(entry['plan'],system.installer_lease_check,owner_uid=system.journal_uid,settled_check=proof)
    proof()
    return entry['plan_sha256']


def consume_successor_intent_reserve(system,state,proposed,entry):
    """Consume exact first-checkpoint extents; rearm only after original settlement."""
    from installer_capacity import consume_capacity,replenish_capacity,validate_plan
    need(type(entry) is dict and entry.get('schema')=='climax.setup-successor-intent-reserve/1'
         and validate_plan(entry['plan'])==entry.get('plan_sha256'),'setup_successor_reserve_changed')
    proof=lambda:_successor_intent_settled(system,state,proposed,entry)
    proof();_successor_intent_marker_action(system,entry,publish=False)
    fs=entry['plan']['filesystems']
    need(len(fs)==1,'setup_successor_reserve_changed');key=fs[0]['key']
    need([s['name'] for s in fs[0]['steps']]==['intent-database','intent-journal','intent-recovery'],
         'setup_successor_reserve_changed')
    for step in ('intent-database','intent-journal'):
        result=consume_capacity(entry['plan'],key,step,system.installer_lease_check,owner_uid=system.journal_uid)
        if result['already_consumed']:
            replenish_capacity(entry['plan'],key,step,system.installer_lease_check,proof,owner_uid=system.journal_uid)
            consume_capacity(entry['plan'],key,step,system.installer_lease_check,owner_uid=system.journal_uid)
    proof()


def stage_setup_successor_original(state,transaction,cohort_sha256):
    """Stage the exact completed management cohort for one atomic checkpoint.

    The caller must first validate the setup origin and hold the installer lease.
    This stores no new current cohort and commits nothing by itself.
    """
    need(type(state) is SelectedState and state.writable,'installer_storage_readonly')
    cohort=state.get('cohort_switch')
    need(type(cohort) is dict and cohort.get('transaction')==transaction
         and cohort.get('phase')=='complete' and cohort.get('setup_phase')=='management'
         and logical_identity(cohort)[0]==cohort_sha256,'setup_successor_original_cohort')
    stage_history(state,'setup_successor_originals',transaction,cohort)


def setup_successor_original(state,transaction,cohort_sha256):
    """Reopen only the archived original management cohort for this successor."""
    need(type(state) is SelectedState,'installer_storage_required')
    need(('setup_successor_originals',transaction) not in state.history_updates,
         'setup_successor_original_not_durable')
    original=lookup_history(state,'setup_successor_originals',transaction)
    need(type(original) is dict and original.get('transaction')==transaction
         and original.get('phase')=='complete' and original.get('setup_phase')=='management'
         and logical_identity(original)[0]==cohort_sha256,'setup_successor_original_cohort')
    return original


def durable_checkpoint_matches(state):
    """Exact current logical no-op, never a native verification shortcut."""
    if type(state) is not SelectedState:return False
    need(state.engine_revision==state.store.revision,'storage_revision_changed')
    if state.history_updates:return False
    current=state.store.root();value=copy.deepcopy(dict(state))
    resources=value.pop('resources',None)
    if resources is not None:
        if resources.added or resources.deleted:return False
        if any(resources.original[key]!=logical_identity(row)[0] for key,row in resources.cache.items()):return False
    cohort=value.pop('cohort_switch',None)
    if value!=current['metadata']['value']:return False
    ref=current['refs'].get('cohort_switch')
    if cohort is None:return ref is None
    return ref is not None and logical_identity(cohort)[0]==state.store.snapshot(ref).logical_sha256


def serialize_checkpoint(writer,state,next_value,root):
    """Storage-only serialization shared by commit and capacity measurement.

    This receives an already admitted typed current view; it performs no file
    publication, native calls, services, or mutation of the caller's view.
    The engine owns rollback-only measurement and the actual write transaction.
    """
    resources=next_value.pop('resources',None)
    if resources is not None:
        need(type(resources) is ResourceView,'installer_resource_record')
        resources.flush(writer)
    refs={}
    for (namespace,key),value in state.history_updates.items():
        old=history_record(state.store,namespace,key)
        if old is not None:
            need(logical_identity(old)==logical_identity(value),'installer_history_changed')
            continue
        if namespace=='guided_update_cancellations':put_cancellation(writer,key,value)
        elif namespace==SUPERSESSION_NAMESPACE:put_supersession(writer,key,value)
        elif namespace==COMPLETED_CODE_NAMESPACE:put_completed_code(writer,key,value)
        else:
            ref=put_cohort(writer,value)
            writer.archive(namespace,key,ref,{},writer.store.snapshot(ref).logical_sha256)
    if 'cohort_switch' in next_value:
        refs['cohort_switch']=put_cohort(writer,next_value.pop('cohort_switch'))
    metadata=copy.deepcopy(root['metadata'])
    metadata['value']=next_value
    writer.set_root(metadata,refs)
    return resources


def checkpoint_selected(state):
    """One CAS commit, caller already holds lease and verifies selector custody."""
    need(type(state) is SelectedState and state.writable,'installer_storage_readonly')
    need(not any(key in state for key in ALL_HISTORY_NAMES),'installer_history_requires_indexed_api')
    next_value=copy.deepcopy(dict(state))
    next_value['journal_revision']=next_value.get('journal_revision',0)+1
    root=state.store.root()
    capacity=capacity_before_checkpoint(state)
    with state.store.write(state.engine_revision) as writer:
        resources=serialize_checkpoint(writer,state,next_value,root)
    state['journal_revision']=next_value['journal_revision']
    state.engine_revision=state.store.revision
    state.history_updates.clear()
    if resources is not None:state['resources'].committed(state.engine_revision)
    capacity_after_checkpoint(state,capacity)


def validate_current_shape(state):
    """Check current-record limits without serializing lifetime history/payloads."""
    from installer_storage import metadata as bounded_metadata
    def cohort(value,depth=0):
        need(type(value) is dict and depth<=4,'installer_cohort_record')
        remaining=copy.deepcopy(value)
        files=remaining.pop('files',None)
        need(files is None or type(files) is list,'installer_file_record')
        if files is not None:
            for row in files:need(type(row) is dict and set(row)==FILE_FIELDS,'installer_file_record')
        recovery=remaining.get('recovery_code')
        if type(recovery) is dict and 'cohort' in recovery:cohort(recovery.pop('cohort'),depth+1)
        bounded_metadata({'schema':COHORT_SCHEMA,'value':remaining,'files_state':'list'})
    root=copy.deepcopy(dict(state))
    need(not any(key in root for key in ALL_HISTORY_NAMES),'installer_history_requires_indexed_api')
    if 'cohort_switch' in root:cohort(root.pop('cohort_switch'))
    resources=root.pop('resources',None)
    need(resources is None or type(resources) is ResourceView,'installer_resource_record')
    bounded_metadata({'schema':ROOT_SCHEMA,'value':root,'migration':{},
                      'legacy_source_sha256':'0'*64,'legacy_source_bytes':0,'resources_present':resources is not None})
    return True


def _supersession_receipt(key,entry):
    need(type(entry) is dict and set(entry)=={'original_slot','receipt'},'installer_supersession_record')
    slot=entry['original_slot'];receipt=entry['receipt']
    need(type(slot) is dict and set(slot)=={'plan','approval','original_guided','cohort'}
         and type(receipt) is dict and set(receipt)==SUPERSESSION_RECEIPT_FIELDS
         and receipt['schema']=='climax.storage-code-supersession/1'
         and receipt['previous_transaction']==key==slot['cohort'].get('transaction')
         and receipt['outcome']=='superseded_uncommitted' and receipt['native_effects'] is False
         and logical_identity(slot)[0]==receipt['previous_slot_sha256'],
         'installer_supersession_record')
    return receipt


def put_supersession(writer,key,entry):
    receipt=_supersession_receipt(key,entry)
    value=copy.deepcopy(entry)
    cohort=value['original_slot'].pop('cohort')
    ref=put_cohort(writer,cohort)
    logical=copy.deepcopy(value)
    logical['original_slot']['cohort']=cohort_view(writer.store,ref)
    sha=logical_identity(logical)[0]
    snapshot=writer.put_snapshot('supersession:'+key,'installer-supersession','superseded',
        {'schema':'climax.installer-supersession-record/1','value':value},[],{'original_cohort':ref},sha)
    writer.archive(SUPERSESSION_NAMESPACE,key,snapshot,receipt,sha)


def completed_code_receipt(key,entry):
    need(type(entry) is dict and set(entry)=={'original_slot','publication','receipt'},'installer_completed_code_record')
    slot=entry['original_slot'];receipt=entry['receipt'];publication=entry['publication']
    need(type(slot) is dict and set(slot)=={'plan','approval','original_guided','cohort'}
         and slot['cohort'].get('transaction')==key and slot['cohort'].get('phase')=='complete'
         and type(publication) is dict and set(publication)=={'record','activation','floor','receipt'}
         and type(receipt) is dict and set(receipt)=={'schema','original_transaction','original_native_request_id',
            'previous_transaction','successor_transaction','origin_sha256','slot_sha256','activation_digest','record_sha256','outcome','native_effects'}
         and receipt['schema']=='climax.completed-code-child/1' and receipt['previous_transaction']==key
         and receipt['outcome']=='completed_code_selection' and receipt['native_effects'] is True
         and logical_identity(slot)[0]==receipt['slot_sha256']
         and logical_identity(publication['record'])[0]==receipt['record_sha256']
         and logical_identity(publication['activation'])[0]==receipt['activation_digest'], 'installer_completed_code_record')
    return receipt


def put_completed_code(writer,key,entry):
    receipt=completed_code_receipt(key,entry);value=copy.deepcopy(entry)
    ref=put_cohort(writer,value['original_slot'].pop('cohort'))
    logical=copy.deepcopy(value);logical['original_slot']['cohort']=cohort_view(writer.store,ref)
    sha=logical_identity(logical)[0]
    snapshot=writer.put_snapshot('completed-code:'+key,'installer-completed-code','complete',
        {'schema':'climax.completed-code-record/1','value':value},[],{'original_cohort':ref},sha)
    writer.archive(COMPLETED_CODE_NAMESPACE,key,snapshot,receipt,sha)


def stage_recovery_supersession(state,oldtransaction,entry,newslot):
    """Storage mutation only, after caller's original/native/candidate guards.

    Commits nothing itself. checkpoint_selected atomically archives this exact
    old slot and publishes the replacement under the same expected root revision.
    """
    need(type(state) is SelectedState and state.writable,'installer_storage_readonly')
    receipt=_supersession_receipt(oldtransaction,entry)
    saved=state.get('cohort_switch')
    need(type(saved) is dict and receipt['original_transaction']==saved.get('transaction')
         and logical_identity(saved.get('recovery_code'))==logical_identity(entry['original_slot']),
         'installer_supersession_original_changed')
    need(type(newslot) is dict and set(newslot)=={'plan','approval','original_guided'}
         and newslot['original_guided']==entry['original_slot']['original_guided']
         and logical_identity(newslot['plan'])[0]==newslot['approval']==receipt['new_plan_sha256']
         and newslot['plan'].get('origin_sha256')==receipt['origin_sha256']
         and newslot['plan'].get('code',{}).get('request',{}).get('transaction_id')==receipt['new_transaction']
         and receipt['new_transaction']!=oldtransaction,'installer_supersession_new_changed')
    stage_history(state,SUPERSESSION_NAMESPACE,oldtransaction,entry)
    saved['recovery_code']=copy.deepcopy(newslot)


def completion_steps(saved):
    """Finite successful publisher phases; repeated uncertainty has its own budget."""
    if saved.get('operation') == 'staged_install':
        return ['admitted','publishing',*('file-'+hashlib.sha256(row['path'].encode()).hexdigest()
                for row in saved['files']),'complete','release','reconcile']
    names=['admitted','publishing','activation-publish','activation-verify','complete','release','reconcile']
    if any(row['kind']=='unit' and row['path'].endswith('/climax-host.service') and row['before_hex'] is not None for row in saved['files']):
        names+=['stop_dispatched','stopped']
    if saved.get('runtime_capacity') is not None and saved.get('runtime_host') is None:names.append('runtime')
    if (saved.get('reconfigure') or {}).get('continuity'):
        names+=['authority_intent','authority_adopted','continuity_complete']
    if saved.get('setup_phase'):
        names.append('setup-prepared')
        for path in saved.get('setup_capacity_directories',[]):
            names += ['setup-directory-'+hashlib.sha256(path.encode()).hexdigest()+'-'+step for step in ('pending','inode','complete')]
    if saved.get('broker_migration') is not None:
        names+=['migration-M'+str(n) for n in range(7)]
        if saved.get('migration_helper') is not None:
            names+=['migration-helper-pending','migration-helper-complete']
        names+=['migration-directory-'+hashlib.sha256(path.encode()).hexdigest()+'-'+step
                for path in saved['migration_directories'] for step in ('pending','inode','complete')]
    names += ['file-'+hashlib.sha256(row['path'].encode()).hexdigest() for row in saved['files']]
    return names


def completion_database_bound(state,saved,*,phases=None,root_extra=0):
    """Phase-specific normalized producer envelopes, never parser ceilings."""
    from installer_capacity import sqlite_completion_bound
    encode=lambda value:json.dumps(value,sort_keys=True,separators=(',',':'),ensure_ascii=False).encode()
    profile=state.store.allocation_profile();cohorts=[];value=state['cohort_switch']
    while value is not None:
        cohorts.append(value);value=value.get('recovery_code',{}).get('cohort')
    need(len(cohorts)<=5,'installer_cohort_depth')
    phases=phases or completion_steps(saved)
    root=copy.deepcopy(state.store.root()['metadata']);root['value']=copy.deepcopy(dict(state))
    for key in ('resources','cohort_switch','storage_completion'):root['value'].pop(key,None)
    root['value']['journal_revision']=state.get('journal_revision',0)+len(phases)+1
    active=copy.deepcopy(saved);active.pop('files',None)
    if 'recovery_code' in active:active['recovery_code'].pop('cohort',None)
    paths=[row['path'] for row in saved['files']];file_phases={'file-'+hashlib.sha256(p.encode()).hexdigest():n for n,p in enumerate(paths)}
    descriptors=sum(len(encode({k:v for k,v in row.items() if not k.endswith('_hex')})) for c in cohorts for row in c.get('files') or [])
    rows=sum(len(c.get('files') or []) for c in cohorts);links=len(cohorts)-1
    scalar=descriptors+sum(2*len(('cohort:'+c['transaction']).encode())+2*len('installer-cohort')+len('authority_adopted')+6*64+6*20 for c in cohorts)+links*(len('recovery_cohort')+2*20)
    resources=[];new_resources=0;removed_resources=0
    for row in saved['files']:
        prior=resource_get(state,row['kind'],row['path'])
        if row['after_hex'] is None:
            need(prior is not None,'cohort_file_not_owned');removed_resources+=1
        elif prior is None:new_resources+=1
        value=copy.deepcopy(prior) if prior is not None else {'kind':row['kind'],'path':row['path']}
        value.update(sha256=row['after_sha256'],mode=row['mode'],uid=row['uid'],gid=row['gid']);resources.append(value)
    setup_directories=[{'kind':'directory','path':p,'uid':0,'gid':0,'mode':0o755,'device':2**64-1,'inode':2**64-1}
        for p in saved.get('setup_capacity_directories',[])]
    migration_directories=[{'kind':'directory','path':p,'uid':2**32-1,'gid':2**32-1,'mode':0o700,
        'device':2**64-1,'inode':2**64-1} for p in saved.get('migration_directories',[])]
    helper_path=saved.get('migration_helper')
    migration_helper=([{'kind':'file','path':helper_path,'uid':0,'gid':0,'mode':0o4755,
        'sha256':'f'*64,'device':2**64-1,'inode':2**64-1}] if helper_path is not None else [])
    runtime=saved.get('runtime_capacity');runtime_payload=0;runtime_count=0
    if runtime is not None and saved.get('runtime_host') is None:
        for row in saved['files']:
            if row['kind'] in ['workload_policy','launch_policy']:
                old=row['after_hex'];size=old.size if type(old) is HexPayload else len(old)//2
                runtime_payload+=size+(runtime['projection_bytes'] if row['kind']=='workload_policy' else runtime['receipt_bytes'])+len('"runtime_host":,');runtime_count+=1
    results={}
    for phase in phases:
        root_value=copy.deepcopy(root);meta=copy.deepcopy(active);extra=0
        if saved.get('broker_migration') is not None:
            # The closed controller bounds its persisted inventory/usage and
            # old/new runtime records. Include their full encoding in every
            # cohort snapshot before the first storage side effect.
            extra+=5*1024*1024
            if phase.startswith('migration-directory-'):
                root_value['value']['pending']={'operation':'mkdir','path':max(saved['migration_directories'],key=len),
                    'uid':2**32-1,'gid':2**32-1,'mode':0o700,'device':2**64-1,'inode':2**64-1}
            if phase=='migration-helper-pending':
                need(helper_path is not None,'migration_helper_capacity')
                root_value['value']['pending']={'operation':'write_file','path':helper_path,'sha256':'f'*64}
        cohort_changed=phase not in ('funding-intent','admitted','provision-complete','release')
        complete=phase in ('complete','provision-complete','release','authority_intent','authority_adopted','continuity_complete','reconcile')
        if complete and saved.get('operation')=='staged_install':
            meta.update(phase='complete',completed=paths)
            root_value['value'].update(staged_release=saved['request']['current'],
                phase='uninstalled_retained' if saved['plan']['action']=='uninstall' else 'awaiting_native_enrollment')
        elif complete:
            meta['phase']='complete';meta['completed']=paths;meta['activation_digest']='f'*64
            root_value['value']['phase']='services_published';root_value['value']['pending']=None
            root_value['value']['service_publication']={'release_sha256':saved['request']['current'],
                'activation_digest':'f'*64,'primary':(saved.get('reconfigure') or {}).get('primary',state.get('service_publication',{}).get('primary'))}
            if saved.get('corrects') is not None:
                import guided_connections, install, setup
                link=state['corrective_transaction']
                result=setup.corrective_result(link,saved['request']['current'])
                guided_connections.advance_record(root_value['value']['guided_configuration'],'complete',result)
                root_value['value']['service_publication'].update(install.published_initial_ready(saved['publication']))
                if phase in ('provision-complete','release','reconcile'):
                    root_value['value']['completion_lifecycle']['phase']='complete'
            for row in saved['files']:
                if row['kind']=='tailscale_verifiers':root_value['value']['tailscale_verifiers']={'sha256':row['after_sha256'],'gid':row['gid']}
            if (saved.get('reconfigure') or {}).get('local_execution') is not None:
                root_value['value']['module_selection']={'local_execution':saved['reconfigure']['local_execution']}
        elif phase.startswith('activation-'):
            meta['phase']='publishing';meta['completed']=paths;meta['activation_digest']='f'*64
        elif phase in file_phases:
            meta['phase']='publishing';meta['completed']=paths[:file_phases[phase]+1]
        elif phase=='publishing':meta['phase']='publishing'
        if phase not in ('admitted',) and saved.get('operation')!='staged_install':
            meta['safe_stop']={'phase':'stop_dispatched','token':'f'*64,
                'launcher':{key:2**64-1 for key in ('pid','uid','gid','start_ticks')}}
        if runtime and saved.get('runtime_host') is None and phase not in ('admitted','stop_dispatched','stopped'):
            # Exact readonly receipt appears in saved.runtime_host and launch
            # policy; stopped remeasurement must match before either is written.
            extra+=2*runtime['receipt_bytes']+len('"runtime_host":,')*2
        change=(saved.get('reconfigure') or {}).get('continuity')
        if change and complete:
            meta['continuity_phase']='complete' if phase in ('continuity_complete','release','reconcile') else phase if phase.startswith('authority_') else 'published'
            if phase in ('authority_adopted','continuity_complete','release','reconcile'):
                # Existing continuity_control enforces this reply byte bound
                # before retaining the full authority observation.
                extra+=262144+len('"continuity_authority":,')
                original=change.get('original_request')
                if original:
                    meta['continuity_receipt']={'schema':'climax.management-result/1','actor':change['authority']['actor'],
                        'request_id':original['request_id'],'change_digest':'f'*64,'expected_revision':original['expected_revision'],
                        'committed_revision':original['expected_revision']+1,'object_ids':[]}
                proof=copy.deepcopy(change['broker_before']);proof.update(version=3,fence_revision=2**64-1)
                meta['continuity_peers']=[proof]
        if saved.get('setup_phase'):
            meta['setup_prepared']=True
            if phase.startswith('setup-directory-'):
                # The pending mkdir proof is bounded by the exact fixed paths
                # and native-width filesystem identity; no lifetime resource map.
                root_value['value']['pending']={'operation':'mkdir','path':max(saved['setup_capacity_directories'],key=len),
                    'uid':0,'gid':0,'mode':0o755,'device':2**64-1,'inode':2**64-1}
        final_resources=resources if phase in ('complete','reconcile') else []
        directory_resources=list(setup_directories) if phase.startswith('setup-directory-') or phase=='reconcile' else []
        if phase.startswith('migration-directory-') or phase=='reconcile':directory_resources+=migration_directories
        helper_resources=migration_helper if phase in ('migration-helper-complete','complete','reconcile') else []
        final_resources=final_resources+directory_resources+helper_resources
        resource_bytes=sum(len(encode(row)) for row in final_resources)
        metadata_bytes=len(encode(root_value))+root_extra+resource_bytes
        if cohort_changed:metadata_bytes+=len(encode({'schema':COHORT_SCHEMA,'value':meta,'files_state':'list'}))+extra
        operations={'root_versions':{'insert':1},'root_refs':{'insert':1},'current':{'update':1}}
        if cohort_changed:
            operations.update(snapshots={'insert':len(cohorts)},snapshot_files={'insert':rows},
                              snapshot_links={'insert':links},transactions={'update':len(cohorts)})
        if final_resources:
            phase_new=(new_resources if phase in ('complete','reconcile') else 0)+len(directory_resources)+len(helper_resources)
            phase_removed=removed_resources if phase in ('complete','reconcile') else 0
            operations.update(resource_versions={'insert':len(final_resources)},
                              resources_current={'insert':phase_new,'update':len(final_resources)-phase_new-phase_removed,
                                                 'delete':phase_removed},
                              resource_order={'insert':phase_new})
        fields=dict(payload_bytes=runtime_payload if phase in ('runtime','setup-prepared','reconcile') else 0,
            payload_count=runtime_count if phase in ('runtime','setup-prepared','reconcile') else 0,
            metadata_bytes=metadata_bytes,metadata_count=1+int(cohort_changed)+len(final_resources),
            descriptor_bytes=(scalar if cohort_changed else 0)+3*(3*64+3*20)+
                3*sum(len(r['kind'].encode())+len(r['path'].encode())+2*64+2*20 for r in final_resources),
            descriptor_rows=sum(sum(counts.values()) for counts in operations.values()),
            descriptor_operations=operations,
            page_size=profile['page_size'],current_pages=profile['current_pages'],sector_size=profile['sector_size'])
        results[phase]={'inputs':fields}
    batch=sqlite_completion_bound([row['inputs'] for row in results.values()])
    for row,bound in zip(results.values(),batch['phases']):row['bound']=bound
    return {'profile':profile,'phases':results,'completion_bound':batch}

def _capacity_anchor(system,path):
    import stat
    path=path.parent
    while not path.exists():
        need(not path.is_symlink(),'capacity_directory_custody');path=path.parent
    device=path.stat().st_dev
    while True:
        info=path.lstat()
        need(stat.S_ISDIR(info.st_mode) and not stat.S_ISLNK(info.st_mode),'capacity_directory_custody')
        if info.st_uid==system.journal_uid and not info.st_mode&0o022:
            with system.directory(path):return path,device
        parent=path.parent
        need(parent!=path and parent.stat().st_dev==device,'capacity_root_anchor_required')
        path=parent


def _completion_binding(saved):
    scope={'transaction':saved['transaction'],'request':saved['request'],
           'stop_scope':saved.get('stop_scope_sha256',saved['cohort_sha256']),
           'runtime_capacity':saved.get('runtime_capacity')}
    return logical_identity(scope)[0]


def admit_completion(system,state,saved,native_bound,*,continuity_only=False,_root_extra=0,prepare_only=False,refresh=False,
                     published_prefix=()):
    """Admit this original finite completion before service/native effects."""
    if type(state) is not SelectedState:return
    need(state.writable,'installer_storage_readonly')
    import os
    from pathlib import Path
    from installer_capacity import admit_capacity
    binding=_completion_binding(saved)
    existing=state.get('storage_completion')
    if existing is not None and existing.get('released'):
        finish_completion(system,state,_completion_subject(state,existing['transaction']))
        state.pop('storage_completion');existing=None
    if existing is not None:
        need(existing['transaction']==saved['transaction'] and existing['binding_sha256']==binding,
             'capacity_original_required')
        linked=saved.get('corrects') is not None
        need(not linked or existing.get('admitted') is True,'capacity_not_admitted')
        admit_capacity(existing['plan'],system.installer_lease_check,owner_uid=system.journal_uid,
                       require_existing=linked,settled_check=lambda:_completion_settled(state,existing))
        state.capacity_context=(system,existing)
        return
    phases=(['admitted','authority_intent','authority_adopted','continuity_complete','release','reconcile']
            if continuity_only else completion_steps(saved))
    files=[] if continuity_only else saved['files']
    if published_prefix:
        need(list(published_prefix)==saved['completed']==[row['path'] for row in files[:len(published_prefix)]],
             'cohort_publication_prefix')
        published={'file-'+hashlib.sha256(path.encode()).hexdigest() for path in published_prefix}
        phases=[phase for phase in phases if phase not in published]
        files=files[len(published_prefix):]
    if saved.get('corrects') is not None:
        # This entry begins under stopped-owner exclusion: no stop dispatch
        # or second stop acknowledgement is a remaining transaction write.
        phases=['funding-intent']+[phase for phase in phases if phase not in ('stop_dispatched','stopped')]
        phases.insert(phases.index('release'),'provision-complete')
    if refresh:phases=['refresh-prepared','refresh-bound','refresh-retired']+phases
    measured=completion_database_bound(state,saved,phases=phases,root_extra=_root_extra);profile=measured['profile'];filesystems={}
    def add(path,name,size,inodes,derivation):
        anchor,device=_capacity_anchor(system,path);key='fs-'+str(device)
        fs=filesystems.setdefault(key,{'key':key,'directory':str(anchor),'device':device,'steps':[]})
        block=os.statvfs(anchor).f_frsize
        need(type(block) is int and block>0,'capacity_filesystem_block')
        rounded=((size+block-1)//block)*block+inodes*block
        fs['steps'].append({'name':name,'bytes':rounded,'inodes':inodes,
                           'derivation_sha256':logical_identity(derivation)[0]})
        return key
    db=state.store._custody.path
    for name in phases:
        # The first intent has its own exact checkpoint reserve. Its persistent
        # database growth still contributes to every later rollback bound.
        if name=='funding-intent':continue
        phase_bound=measured['phases'][name]
        dbkey=add(db,'db-'+name,phase_bound['bound']['database_growth_bytes'],1,phase_bound)
    # One shared rollback workspace covers the admitted maximum database size,
    # replenished only after a proved settled local checkpoint.
    maxpages=measured['completion_bound']['max_pages']
    journal_bound=measured['completion_bound']['rollback_bytes']
    add(db,'db-journal',journal_bound,0,{'profile':profile,'max_pages':maxpages})
    projections={}
    for row in files:
        payload=row['after_hex']
        if payload is None:continue
        size=payload.size if type(payload) is HexPayload else len(payload)//2
        runtime=saved.get('runtime_capacity')
        if runtime and saved.get('runtime_host') is None and row['kind'] in ['workload_policy','launch_policy']:
            size+=runtime['projection_bytes'] if row['kind']=='workload_policy' else runtime['receipt_bytes']
            size+=len('"runtime_host":,')
        name='projection-'+hashlib.sha256(row['path'].encode()).hexdigest()
        key=add(system.path(row['path']),name,size,2 if saved.get('setup_phase') or saved.get('operation')=='staged_install' else 1,{'path':row['path'],'bytes':size,'runtime':runtime})
        add(system.path(row['path']),'retry-'+name,size,2 if saved.get('setup_phase') or saved.get('operation')=='staged_install' else 1,{'path':row['path'],'bytes':size,'original_retry':True})
        projections[row['path']]={'filesystem':key,'step':name}
    if saved.get('corrects') is not None:
        # The guided owner publishes this existing bounded public status after
        # Provision completes. Compute that producer's actual remaining bytes.
        import install, setup
        terminal=dict(state,phase='services_published',cohort_switch=dict(saved,phase='complete'),
            completion_lifecycle=dict(state['completion_lifecycle'],phase='complete'),
            service_publication=dict(release_sha256=saved['request']['current']))
        if (saved.get('reconfigure') or {}).get('local_execution') is not None:
            terminal['module_selection']={'local_execution':saved['reconfigure']['local_execution']}
        size=len(setup.setup_status_projection(terminal))
        path=str(install.CONFIG/'setup-status.json');name='projection-'+hashlib.sha256(path.encode()).hexdigest()
        key=add(system.path(path),name,size,2,{'path':path,'bytes':size})
        add(system.path(path),'retry-'+name,size,2,{'path':path,'bytes':size,'original_retry':True})
        projections[path]={'filesystem':key,'step':name,'bytes':size}
    if saved.get('setup_phase'):
        auxiliary=[]
        if saved['evidence']:
            evidence_size=len(json.dumps(saved['evidence'],sort_keys=True,separators=(',',':'),ensure_ascii=False).encode())
            auxiliary.append((saved['request']['qualification']['path'],evidence_size,2))
        auxiliary += [(path,0,1) for path in saved.get('setup_capacity_directories',[])]
        for path,size,inodes in auxiliary:
            name='projection-'+hashlib.sha256(path.encode()).hexdigest()
            key=add(system.path(path),name,size,inodes,{'setup_path':path,'bytes':size,'inodes':inodes})
            add(system.path(path),'retry-'+name,size,inodes,{'setup_path':path,'original_retry':True})
            projections[path]={'filesystem':key,'step':name}
    staged=saved.get('operation')=='staged_install'
    need(native_bound is None if staged else type(native_bound) is dict and
         native_bound.get('schema')=='climax.activation-publication-capacity/1','capacity_native_footprint_unqualified')
    native=[];root=Path(saved['locator']['layout']['host_root'])
    for row in ([] if continuity_only or staged else native_bound['writes']):
        parent=root/row['parent'];temporary=root/row['temporary_parent']
        destination=system.path(parent/'capacity-record');staging=system.path(temporary/'capacity-record')
        _,dev=_capacity_anchor(system,destination);_,tempdev=_capacity_anchor(system,staging)
        need(dev==tempdev,'capacity_native_cross_filesystem')
        name='native-'+row['label']
        # Root's corrective writer also creates a short-lived staging directory.
        inodes=2 if name in CORRECTIVE_HANDOFF_STEPS else 1
        key=add(destination,name,row['max_bytes'],inodes,row)
        add(destination,'retry-'+name,row['max_bytes'],inodes,dict(row,original_retry=True))
        native.append({'filesystem':key,'step':name,'path':str(destination),'temporary':str(staging)})
    for directory in ([] if continuity_only or staged else native_bound['directories']):
        key=add(system.path(root/directory/'capacity-record'),'directory-'+hashlib.sha256(directory.encode()).hexdigest(),0,1,{'directory':directory})
        native.append({'filesystem':key,'step':'directory-'+hashlib.sha256(directory.encode()).hexdigest(),
                       'path':str(system.path(root/directory/'capacity-record'))})
    plan={'schema':'climax.installer-capacity/1','transaction':saved['transaction'],'binding_sha256':binding,
          'filesystems':[filesystems[key] for key in sorted(filesystems)]}
    entry={'schema':'climax.installer-completion-reserve/1','transaction':saved['transaction'],'binding_sha256':binding,
           'plan':plan,'database':dbkey,'max_pages':maxpages,'derivation':measured,
           'projections':projections,'native':native}
    # The budget record itself is retained in each root version. A shape-
    # identical numeric-max skeleton bounds its encoded size without a guessed
    # metadata ceiling or circular undercount. Numeric fields are engine i63.
    def maximum_numbers(value):
        if type(value) is int:return 2**63-1
        if type(value) is list:return [maximum_numbers(v) for v in value]
        if type(value) is dict:return {k:maximum_numbers(v) for k,v in value.items()}
        return value
    extra=len(json.dumps(maximum_numbers(entry),sort_keys=True,separators=(',',':'),ensure_ascii=False).encode())+len('"storage_completion":,"released":true,')
    if saved.get('corrects') is not None:extra+=len('"admitted":true,')
    if refresh:extra*=2  # active entry plus durable exact replacement intent
    if not _root_extra:
        return admit_completion(system,state,saved,native_bound,continuity_only=continuity_only,_root_extra=extra,prepare_only=prepare_only,refresh=refresh,published_prefix=published_prefix)
    need(extra<=_root_extra,'capacity_plan_shape_changed')
    if prepare_only:return entry
    admit_capacity(plan,system.installer_lease_check,owner_uid=system.journal_uid)
    state['storage_completion']=entry
    state.capacity_context=(system,entry)
    state.capacity_step='admitted'
    return entry


# The immutable selected root keeps the interrupted cohort and its reserve
# together. The active root only needs their exact typed snapshot reference.
def corrective_original_funding(state,corrective):
    need(type(state) is SelectedState,'installer_storage_required')
    link=state.get('corrective_transaction',{});ref=link.get('original',{})
    need(link.get('transaction')==corrective['transaction'] and
         ref.get('transaction')!=corrective['transaction'] and
         type(ref.get('revision')) is int and type(ref.get('snapshot_id')) is int,
         'original_change_funding_changed')
    root=state.store.root_at(ref['revision'])
    need(root['refs'].get('cohort_switch')==ref['snapshot_id'],'original_change_funding_changed')
    snapshot=state.store.snapshot(ref['snapshot_id'])
    need(snapshot.transaction_id=='cohort:'+ref['transaction'] and snapshot.phase=='publishing'
         and snapshot.logical_sha256==ref['sha256'],'original_change_funding_changed')
    entry=root['metadata']['value'].get('storage_completion')
    need(type(entry) is dict and not entry.get('released')
         and entry['transaction']==entry['plan']['transaction']==ref['transaction']
         and entry['binding_sha256']==entry['plan']['binding_sha256'],'original_change_funding_changed')
    return entry


CORRECTIVE_HANDOFF_STEPS=('native-interrupted-intent','native-corrective-fence')


def prepare_corrective_completion(system,state,original,corrective,native_bound,*,old_intent,coupled):
    """Reserve a separate owner's remaining writes, keeping the old bundle intact.

    The generic SQLite checkpoint already funds its own exact write + cold
    recovery before it changes the selected root. Use that for the handoff and
    new plan intent. Only after actual physical admission may the native fence
    move. A retry reopens the durable plan instead of recalculating it on a
    later database revision.
    """
    import install
    import host
    from installer_capacity import admit_capacity
    need(type(state) is SelectedState and state.writable,'installer_storage_required')
    system.installer_lease_check()
    link=state['corrective_transaction'];ref=link['original']
    old=corrective_original_funding(state,corrective)
    need(original['transaction']==ref['transaction'] and logical_identity(original)[0]==ref['sha256']
         and old['binding_sha256']==_completion_binding(original)
         and corrective['request']['transaction_id']==corrective['transaction']==coupled['transaction_id']
         and old_intent['request']['transaction_id']==original['transaction'],
         'original_change_funding_changed')
    # A missing original allocation must never be silently recreated or
    # counted as new headroom. A consumed extent stays a consumed extent.
    admit_capacity(old['plan'],system.installer_lease_check,owner_uid=system.journal_uid,
                   require_existing=True)
    journal=system.path(install.CONFIG/'install-transaction.json')
    saved=state['cohort_switch']
    if saved['transaction']==original['transaction']:
        need(state.store.revision==state.engine_revision==ref['revision']
             and logical_identity(saved)[0]==ref['sha256'] and state.get('storage_completion')==old
             and state.store.transaction('cohort:'+corrective['transaction']) is None,
             'original_change_funding_changed')
        state.capacity_context=None
        state.pop('storage_completion')
        state['cohort_switch']=corrective
        install.checkpoint(journal,state,system)
    else:
        need(saved['transaction']==corrective['transaction'] and saved['request']==corrective['request']
             and state.store.root()['metadata']['value'].get('corrective_transaction')==link,
             'original_change_funding_changed')
        corrective=saved
    entry=state.get('storage_completion')
    if entry is None:
        bound=copy.deepcopy(native_bound)
        fence=host.activation_api().replacement_fence(coupled)
        for name,directory,raw in [('interrupted-intent','lifecycle/pending-intents',install.canonical(old_intent)),
                                   ('corrective-fence','lifecycle',install.canonical(fence))]:
            bound['writes'].append(dict(label=name,parent=directory,temporary_parent=directory,max_bytes=len(raw)))
        entry=admit_completion(system,state,corrective,bound,prepare_only=True,
                               published_prefix=corrective['completed'])
        state['storage_completion']=entry
        install.checkpoint(journal,state,system)
    need(entry['transaction']==entry['plan']['transaction']==corrective['transaction']
         and entry['binding_sha256']==entry['plan']['binding_sha256']==_completion_binding(corrective)
         and entry['plan']!=old['plan'] and not entry.get('released'),'original_change_funding_changed')
    admitted=entry.get('admitted') is True
    admit_capacity(entry['plan'],system.installer_lease_check,owner_uid=system.journal_uid,
                   require_existing=admitted,resumable_markers=not admitted,
                   settled_check=lambda:_completion_settled(state,entry))
    state.capacity_context=(system,entry)
    if not admitted:
        # Once effects are possible, a missing bundle is no longer an
        # interrupted first allocation. Preserve spent extents as spent.
        entry['admitted']=True;state.capacity_step='admitted'
        install.checkpoint(journal,state,system)
    return entry


def consume_corrective_handoff(system,state):
    link=state.get('corrective_transaction',{});entry=state.get('storage_completion')
    need(type(entry) is dict and entry.get('admitted') is True and not entry.get('released')
         and state.capacity_context==(system,entry)
         and entry.get('transaction')==link.get('transaction')
         and set(CORRECTIVE_HANDOFF_STEPS)<={item['step'] for item in entry['native']},
         'original_change_funding_changed')
    consume_native_publication(system,state,corrective_handoff=True)


def publish_corrective_status(system,state,saved):
    """Sync the public setup status before retiring its corrective reservation."""
    import install, setup
    entry=state['storage_completion']
    need(saved['phase']=='complete' and entry['transaction']==saved['transaction']
         and state['completion_lifecycle']['phase']=='complete','original_change_completion_changed')
    if entry.get('released'):return
    admit_completion(system,state,saved,None)
    name=str(install.CONFIG/'setup-status.json');path=system.path(name)
    raw=setup.setup_status_projection(state)
    need(len(raw)<=entry['projections'][name]['bytes'],'capacity_projection_bound_changed')
    actual=install.file_bytes(path,system,mode=0o644) if path.exists() or path.is_symlink() else None
    if actual!=raw:
        consume_projection(system,state,name)
        setup.publish_setup_status(state,system)
    install.sync_verified_file(path,raw,0o644,system)


def finish_corrective_original(system,state,corrective):
    """Retire old physical reservations only on durable linked completion.

    The original publishing snapshot remains immutable. Its failed request
    never receives a success receipt, even if cleanup or its reply is lost.
    """
    from installer_capacity import release_capacity
    old=corrective_original_funding(state,corrective)
    def terminal():
        need(not state.store._db.in_transaction and not state.store._custody.sidefiles(),'storage_recovery_required')
        current=current_state(state.store)
        link=current.get('corrective_transaction');funding=current.get('completion_lifecycle',{})
        saved=current.get('cohort_switch',{});guided=current.get('guided_configuration',{})
        result=guided.get('completed',{}).get('publication',{});reserve=current.get('storage_completion',{})
        need(link==state['corrective_transaction'] and saved.get('transaction')==link['transaction']
             and saved.get('phase')=='complete' and reserve.get('transaction')==link['transaction']
             and reserve.get('released') is True and funding.get('phase')=='complete'
             and funding.get('owner_transaction')==old['transaction'] and guided.get('phase')=='complete'
             and result.get('corrective_transaction')==link['transaction'],'capacity_terminal_changed')
        return dict(transaction=old['transaction'],binding_sha256=old['binding_sha256'],
                    terminal_sha256=logical_identity([link['original'],link['transaction'],saved['activation_digest'],result])[0],
                    reservation_retired=True)
    return release_capacity(old['plan'],system.installer_lease_check,terminal,owner_uid=system.journal_uid)


CONTINUITY_RESERVE='storage_continuity_completion'

def _original_reserve(state,entry):
    saved=state['cohort_switch']
    need(type(entry) is dict and entry.get('transaction')==saved['transaction']
         and not entry.get('released') and saved.get('continuity_phase')=='authority_adopted',
         'capacity_original_required')
    scope={'transaction':saved['transaction'],'request':saved['request'],
        'stop_scope':saved.get('stop_scope_sha256',saved['cohort_sha256']),
        'runtime_capacity':saved.get('runtime_capacity')}
    binding=logical_identity(scope)[0]
    need(entry['binding_sha256']==binding and entry['plan']['binding_sha256']==binding
         and entry['plan']['transaction']==saved['transaction'],'capacity_original_required')
    return saved

def validate_successor_reserve(state,child):
    """Only this completed child or the exact unfinished original may own it."""
    if type(state) is not SelectedState:return
    entry=state.get('storage_completion');parked=state.get(CONTINUITY_RESERVE)
    if parked is not None:
        need(type(parked) is dict and set(parked)=={'schema','phase','entry','replacement'}
             and parked['schema']=='climax.parked-continuity-reserve/1'
             and parked['phase'] in ('parked','replacement_prepared','replacement_bound'), 'capacity_original_required')
        _original_reserve(state,parked['entry'])
        need((parked['phase']=='parked')==(parked['replacement'] is None),'capacity_original_required')
        if parked['replacement'] is not None:_original_reserve(state,parked['replacement'])
    if entry is None:return
    if entry.get('transaction')==child['transaction']:
        scope={'transaction':child['transaction'],'request':child['request'],
            'stop_scope':child.get('stop_scope_sha256',child['cohort_sha256']),
            'runtime_capacity':child.get('runtime_capacity')}
        need(child['phase']=='complete' and entry.get('binding_sha256')==logical_identity(scope)[0]
             and entry['plan']['binding_sha256']==entry['binding_sha256']
             and entry['plan']['transaction']==child['transaction'],'capacity_original_required');return
    _original_reserve(state,entry)
    need(parked is None or parked['phase']=='replacement_bound'
         and parked['replacement']==entry,'capacity_original_required')

def park_original_completion(state,child):
    validate_successor_reserve(state,child)
    entry=state.get('storage_completion')
    if entry is None or entry['transaction']==child['transaction']:return
    need(CONTINUITY_RESERVE not in state,'capacity_refresh_required')
    state[CONTINUITY_RESERVE]={'schema':'climax.parked-continuity-reserve/1',
        'phase':'parked','entry':copy.deepcopy(entry),'replacement':None}
    state.pop('storage_completion');state.capacity_context=None

def refresh_original_completion(system,state,native_bound):
    """Rebudget the same original after child growth; no owner/service effects.

    The exact replacement intent is durable BEFORE new physical allocation.
    Both bundles stay owned until a durable replacement permits old cleanup.
    """
    if type(state) is not SelectedState or CONTINUITY_RESERVE not in state:return
    import install
    from installer_capacity import admit_capacity,replace_capacity
    journal=system.path(install.CONFIG/'install-transaction.json')
    parked=state[CONTINUITY_RESERVE];old=parked['entry'];saved=_original_reserve(state,old)
    child=saved['recovery_code']['cohort']
    validate_successor_reserve(state,child)
    if parked['phase']=='parked':
        active=state.get('storage_completion')
        if active is not None:
            need(active['transaction']==child['transaction'],'capacity_original_required')
            finish_completion(system,state,child)
            need(active.get('released') is True,'capacity_original_required')
            state.pop('storage_completion')
        # Future complete replacement metadata is included twice by the producer
        # (parked intent + active entry); all three local phases are counted.
        replacement=admit_completion(system,state,saved,native_bound,continuity_only=True,
            prepare_only=True,refresh=True)
        need(replacement['plan']!=old['plan'],'capacity_refresh_identity')
        parked['replacement']=replacement;parked['phase']='replacement_prepared'
        state.capacity_context=None
        install.checkpoint(journal,state,system)
    replacement=parked['replacement']
    _original_reserve(state,replacement)
    if parked['phase']=='replacement_prepared':
        def settled():
            need(not state.store._db.in_transaction and not state.store._custody.sidefiles(),'storage_recovery_required')
            current=current_state(state.store)
            need(current.get(CONTINUITY_RESERVE)==parked,'capacity_original_required')
            return {'transaction':replacement['transaction'],'binding_sha256':replacement['binding_sha256'],
                'checkpoint_sha256':logical_identity(state.store.root())[0]}
        admit_capacity(replacement['plan'],system.installer_lease_check,owner_uid=system.journal_uid,settled_check=settled)
        state['storage_completion']=copy.deepcopy(replacement);parked['phase']='replacement_bound'
        state.capacity_context=(system,state['storage_completion']);state.capacity_step='refresh-bound'
        install.checkpoint(journal,state,system)
    need(parked['phase']=='replacement_bound' and state.get('storage_completion')==replacement,'capacity_original_required')
    admit_capacity(replacement['plan'],system.installer_lease_check,owner_uid=system.journal_uid,
        settled_check=lambda:_completion_settled(state,replacement))
    def replaced():
        need(not state.store._db.in_transaction and not state.store._custody.sidefiles(),'storage_recovery_required')
        current=current_state(state.store)
        need(current.get(CONTINUITY_RESERVE)==parked and current.get('storage_completion')==replacement,
             'capacity_original_required')
        return {'transaction':old['transaction'],'binding_sha256':old['binding_sha256'],
            'old_plan_sha256':logical_identity(old['plan'])[0],
            'new_plan_sha256':logical_identity(replacement['plan'])[0],
            'checkpoint_sha256':logical_identity(state.store.root())[0],'replacement_bound':True}
    replace_capacity(old['plan'],replacement['plan'],system.installer_lease_check,replaced,owner_uid=system.journal_uid)
    state.capacity_context=(system,state['storage_completion']);state.capacity_step='refresh-retired'
    state.pop(CONTINUITY_RESERVE)
    install.checkpoint(journal,state,system)


def _completion_subject(state,transaction):
    value=state.get('cohort_switch')
    while type(value) is dict:
        if value.get('transaction')==transaction:return value
        value=value.get('recovery_code',{}).get('cohort')
    raise ValueError('capacity_original_required')


def _completion_phase(state,entry):
    explicit=getattr(state,'capacity_step',None)
    if explicit is not None:return explicit
    saved=_completion_subject(state,entry['transaction'])
    continuity=saved.get('continuity_phase')
    if continuity in ('authority_intent','authority_adopted'):return continuity
    if continuity=='complete':return 'continuity_complete'
    if saved['phase']=='complete':return 'complete'
    if saved.get('activation_digest') is not None:return 'activation'
    if saved['phase']=='publishing':
        if saved['completed']:return 'file-'+hashlib.sha256(saved['completed'][-1].encode()).hexdigest()
        return 'publishing'
    if saved.get('runtime_host') is not None:return 'runtime'
    if saved.get('safe_stop') is not None:return saved['safe_stop']['phase']
    raise ValueError('capacity_checkpoint_phase')


def _completion_settled(state,entry):
    need(not state.store._db.in_transaction and not state.store._custody.sidefiles(),'storage_recovery_required')
    root=state.store.root();current=current_state(state.store)
    subject=_completion_subject(current,entry['transaction'])
    admitted=current.get('storage_completion')
    if admitted is None:
        parked=current.get(CONTINUITY_RESERVE)
        if type(parked) is dict and parked.get('phase')=='replacement_prepared' and parked.get('replacement')==entry:
            _original_reserve(current,parked['entry']);_original_reserve(current,entry)
            admitted=entry  # exact durable pre-allocation intent, not an active owner
    need(type(admitted) is dict and admitted.get('plan')==entry['plan']
         and admitted.get('transaction')==entry['transaction']
         and admitted.get('binding_sha256')==entry['binding_sha256']
         and not admitted.get('released'),'capacity_original_required')
    need(subject['request']==_completion_subject(state,entry['transaction'])['request'],'capacity_original_required')
    return {'transaction':entry['transaction'],'binding_sha256':entry['binding_sha256'],
            'checkpoint_sha256':logical_identity(root)[0]}


def _rearm_step(state,system,entry,key,step):
    from installer_capacity import replenish_capacity
    return replenish_capacity(entry['plan'],key,step,system.installer_lease_check,lambda:_completion_settled(state,entry),owner_uid=system.journal_uid)


def capacity_before_checkpoint(state):
    context=getattr(state,'capacity_context',None)
    if context is None:return None
    system,entry=context
    need(state.store.capacity_observation()['page_count']<=entry['max_pages'],'capacity_database_bound_changed')
    from installer_capacity import consume_capacity
    step='db-'+_completion_phase(state,entry)
    result=consume_capacity(entry['plan'],entry['database'],step,system.installer_lease_check,owner_uid=system.journal_uid)
    if result['already_consumed']:
        result=consume_capacity(entry['plan'],entry['database'],'db-reconcile',system.installer_lease_check,owner_uid=system.journal_uid)
        if result['already_consumed']:
            _rearm_step(state,system,entry,entry['database'],step)
            consume_capacity(entry['plan'],entry['database'],step,system.installer_lease_check,owner_uid=system.journal_uid)
    journal=consume_capacity(entry['plan'],entry['database'],'db-journal',system.installer_lease_check,owner_uid=system.journal_uid)
    if journal['already_consumed']:
        _rearm_step(state,system,entry,entry['database'],'db-journal')
        consume_capacity(entry['plan'],entry['database'],'db-journal',system.installer_lease_check,owner_uid=system.journal_uid)
    return context


def capacity_after_checkpoint(state,context):
    if context is None:return
    system,entry=context
    from installer_capacity import replenish_capacity
    # Store's immutable root read proves the completed local revision; checking
    # sidefiles prevents a generic read path from becoming journal recovery.
    def settled():
        need(not state.store._db.in_transaction and not state.store._custody.sidefiles(),'storage_recovery_required')
        root=state.store.root()
        need(root['revision']==state.engine_revision,'storage_revision_changed')
        return {'transaction':entry['transaction'],'binding_sha256':entry['binding_sha256'],
                'checkpoint_sha256':logical_identity(root)[0]}
    replenish_capacity(entry['plan'],entry['database'],'db-journal',system.installer_lease_check,settled,
                       owner_uid=system.journal_uid)
    state.capacity_step=None


def consume_projection(system,state,path):
    context=getattr(state,'capacity_context',None)
    if context is None:return
    entry=context[1];item=entry['projections'].get(path)
    if item is None:return
    from installer_capacity import consume_capacity
    expected=next(fs['device'] for fs in entry['plan']['filesystems'] if fs['key']==item['filesystem'])
    need(_capacity_anchor(system,system.path(path))[1]==expected,'capacity_filesystem_changed')
    result=consume_capacity(entry['plan'],item['filesystem'],item['step'],system.installer_lease_check,owner_uid=system.journal_uid)
    if result['already_consumed']:
        result=consume_capacity(entry['plan'],item['filesystem'],'retry-'+item['step'],system.installer_lease_check,owner_uid=system.journal_uid)
        if result['already_consumed']:
            _rearm_step(state,system,entry,item['filesystem'],item['step'])
            consume_capacity(entry['plan'],item['filesystem'],item['step'],system.installer_lease_check,owner_uid=system.journal_uid)


def consume_native_publication(system,state,*,corrective_handoff=False):
    context=getattr(state,'capacity_context',None)
    if context is None:return
    from installer_capacity import consume_capacity
    entry=context[1]
    for item in entry['native']:
        if (item['step'] in CORRECTIVE_HANDOFF_STEPS)!=corrective_handoff:continue
        from pathlib import Path
        expected=next(fs['device'] for fs in entry['plan']['filesystems'] if fs['key']==item['filesystem'])
        need(_capacity_anchor(system,Path(item['path']))[1]==expected and
             ('temporary' not in item or _capacity_anchor(system,Path(item['temporary']))[1]==expected),'capacity_filesystem_changed')
        result=consume_capacity(entry['plan'],item['filesystem'],item['step'],system.installer_lease_check,owner_uid=system.journal_uid)
        if result['already_consumed']:
            if item['step'].startswith('native-'):
                result=consume_capacity(entry['plan'],item['filesystem'],'retry-'+item['step'],system.installer_lease_check,owner_uid=system.journal_uid)
            if result['already_consumed']:
                _rearm_step(state,system,entry,item['filesystem'],item['step'])
                consume_capacity(entry['plan'],item['filesystem'],item['step'],system.installer_lease_check,owner_uid=system.journal_uid)


def finish_completion(system,state,saved):
    if type(state) is not SelectedState:return
    entry=state.get('storage_completion')
    if entry is None or entry['transaction']!=saved['transaction']:return
    if saved['phase']!='complete' or ((saved.get('reconfigure') or {}).get('continuity') and saved.get('continuity_phase')!='complete'):return
    from installer_capacity import release_capacity
    if not entry.get('released'):
        state.capacity_context=(system,entry);state.capacity_step='release'
        entry['released']=True
        import install
        install.checkpoint(system.path(install.CONFIG/'install-transaction.json'),state,system)
    def terminal():
        current=current_state(state.store);subject=_completion_subject(current,entry['transaction'])
        retired=current.get('storage_completion')
        need(type(retired) is dict and retired.get('released') is True
             and retired.get('plan')==entry['plan'] and retired.get('transaction')==entry['transaction']
             and retired.get('binding_sha256')==entry['binding_sha256'],'capacity_terminal_changed')
        need(subject['phase']=='complete' and (not (subject.get('reconfigure') or {}).get('continuity')
             or subject.get('continuity_phase')=='complete'),'capacity_terminal_changed')
        return {'transaction':entry['transaction'],'binding_sha256':entry['binding_sha256'],
                'terminal_sha256':logical_identity(subject)[0],'reservation_retired':True}
    release_capacity(entry['plan'],system.installer_lease_check,terminal,owner_uid=system.journal_uid)
    state.capacity_context=None


def _staging_settled(state,entry):
    need(not state.store._db.in_transaction and not state.store._custody.sidefiles(),'storage_recovery_required')
    root=state.store.root();current=current_state(state.store);saved=current.get('storage_staging')
    need(type(saved) is dict and saved.get('plan')==entry['plan']
         and saved.get('binding_sha256')==entry['binding_sha256']
         and saved.get('transaction')==entry['transaction'],'capacity_original_required')
    return {'transaction':entry['transaction'],'binding_sha256':entry['binding_sha256'],
            'checkpoint_sha256':logical_identity(root)[0]}


def staging_footprint(system,package,release,staging,manifest,expected,qualification):
    """Readonly exact remaining immutable tree allocation; no stage creation."""
    import os,stat
    from pathlib import Path
    import install
    need(staging.parent==release.parent,'release_staging_filesystem')
    anchor,device=_capacity_anchor(system,release);block=os.statvfs(anchor).f_frsize
    need(type(block) is int and block>0,'capacity_filesystem_block')
    rows=manifest['files']+[{'path':'manifest.json','mode':0o444,'sha256':expected,'bytes':(package/'manifest.json').stat().st_size}]
    directories={'.'}
    for row in rows:directories.update(str(parent) for parent in Path(row['path']).parents)
    files={row['path']:row for row in rows};size=0;inodes=0;remaining=[]
    present=release.exists() or release.is_symlink()
    if present:
        need(not staging.exists() and not staging.is_symlink(),'release_already_present')
        install.verify_installed_code(release,expected)
    else:
        if staging.exists() or staging.is_symlink():
            with system.directory(staging) as fd:
                info=os.fstat(fd);system.assert_owner(info,0,0)
                need(stat.S_IMODE(info.st_mode) in (0o700,0o755),'release_staging_mode')
                need(info.st_dev==device,'capacity_filesystem_changed')
            for path in staging.rglob('*'):
                relative=str(path.relative_to(staging));info=path.lstat()
                need(not stat.S_ISLNK(info.st_mode) and (relative in directories if stat.S_ISDIR(info.st_mode) else relative in files),'release_staging_foreign_file')
        for name in sorted(directories):
            path=staging if name=='.' else staging/name
            if path.exists() or path.is_symlink():
                with system.directory(path) as fd:
                    info=os.fstat(fd);system.assert_owner(info,0,0)
                    need(info.st_dev==device,'capacity_filesystem_changed')
            else:inodes+=1;size+=block;remaining.append(['directory',name])
        for name,row in files.items():
            target=staging/name;complete=False
            if target.exists() or target.is_symlink():
                with system.directory(target.parent) as parent:
                    fd=os.open(target.name,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK,dir_fd=parent)
                    try:
                        info=os.fstat(fd);system.assert_owner(info,0,0)
                        need(info.st_dev==device,'capacity_filesystem_changed')
                        need(stat.S_ISREG(info.st_mode) and info.st_nlink==1 and stat.S_IMODE(info.st_mode) in (0o600,row['mode']),'release_staging_foreign_file')
                        if info.st_size==row['bytes']:
                            digestor=hashlib.sha256()
                            while True:
                                part=os.read(fd,1024*1024)
                                if not part:break
                                digestor.update(part)
                            after=os.fstat(fd)
                            need(all(getattr(info,k)==getattr(after,k) for k in ('st_dev','st_ino','st_size','st_mtime_ns','st_ctime_ns')),'release_copy_changed')
                            complete=digestor.hexdigest()==row['sha256']
                    finally:os.close(fd)
            if not complete:
                size+=((row['bytes']+block-1)//block)*block;inodes+=1
                remaining.append(['file',name,row['bytes'],row['sha256']])
    if qualification is not None:
        sidecar=release.with_name(expected+'.qualification.json')
        token=staging.name.removeprefix('.cohort-').removeprefix('.staging-')
        publication=anchor/('.climax-publish-'+token)
        publication_present=publication.exists() or publication.is_symlink()
        if publication_present:
            with system.directory(publication) as fd:
                info=os.fstat(fd);system.assert_owner(info,0,0)
                need(stat.S_IMODE(info.st_mode)==0o700 and info.st_dev==device,'installer_publication_custody')
        if sidecar.exists() or sidecar.is_symlink():
            need(install.file_bytes(sidecar,system,uid=system.journal_uid,mode=0o444,limit=len(qualification))==qualification,'file_identity_changed')
        else:
            size+=((len(qualification)+block-1)//block)*block;inodes+=1
            if not publication_present:
                size+=block;inodes+=1;remaining.append(['publication_directory',publication.name])
            remaining.append(['qualification',len(qualification),hashlib.sha256(qualification).hexdigest()])
    return {'device':device,'directory':str(anchor),'bytes':size,'inodes':inodes,
            'remaining_sha256':logical_identity(remaining)[0],'release_present':present}


def _staging_checkpoint(system,state,entry,step):
    from installer_capacity import consume_capacity,replenish_capacity
    import install
    plan=entry['plan'];key=entry['database']
    need(state.store.capacity_observation()['page_count']<=entry['max_pages'],'capacity_database_bound_changed')
    result=consume_capacity(plan,key,step,system.installer_lease_check,owner_uid=system.journal_uid)
    if result['already_consumed']:
        replenish_capacity(plan,key,step,system.installer_lease_check,lambda:_staging_settled(state,entry),owner_uid=system.journal_uid)
        consume_capacity(plan,key,step,system.installer_lease_check,owner_uid=system.journal_uid)
    journal=consume_capacity(plan,key,'stage-journal',system.installer_lease_check,owner_uid=system.journal_uid)
    if journal['already_consumed']:
        replenish_capacity(plan,key,'stage-journal',system.installer_lease_check,lambda:_staging_settled(state,entry),owner_uid=system.journal_uid)
        consume_capacity(plan,key,'stage-journal',system.installer_lease_check,owner_uid=system.journal_uid)
    previous=state.capacity_context;state.capacity_context=None
    try:install.checkpoint(system.path(install.CONFIG/'install-transaction.json'),state,system)
    finally:state.capacity_context=previous
    replenish_capacity(plan,key,'stage-journal',system.installer_lease_check,
                       lambda:_staging_settled(state,entry),owner_uid=system.journal_uid)


def admit_staging(system,state,saved,package,release,manifest,qualification=None,*,initial_plan=None):
    """A distinct original staging reserve, before stage_release's first mkdir."""
    if type(state) is not SelectedState:return
    need(not state.history_updates,'capacity_staging_state_changed')
    current_root=state.store.root();cohort_ref=current_root['refs'].get('cohort_switch')
    if initial_plan is None:
        need(cohort_ref is not None and logical_identity(state['cohort_switch'])[0]==state.store.snapshot(cohort_ref).logical_sha256,
             'capacity_staging_state_changed')
    else:
        need(cohort_ref is None and 'cohort_switch' not in state and state.get('plan')==initial_plan
             and state.get('plan_sha256')==logical_identity(initial_plan)[0] and state.get('phase')=='preparing'
             and state.get('services_activated') is False,'capacity_staging_state_changed')
    resources=state.get('resources')
    need(resources is None or (not resources.added and not resources.deleted and
         all(resources.original[key]==logical_identity(value)[0] for key,value in resources.cache.items())),
         'capacity_staging_state_changed')
    import os
    from installer_capacity import admit_capacity,consume_capacity,replenish_capacity,sqlite_completion_bound
    transaction=saved['transaction'] if initial_plan is None else initial_plan['transaction']
    expected=saved['request']['current'] if initial_plan is None else initial_plan['release_sha256']
    staging=release.with_name(('.cohort-' if initial_plan is None else '.staging-')+transaction)
    if initial_plan is not None:
        need(state.get('pending')=={'operation':'copy_release','path':initial_plan['release'],
             'staging':str(__import__('install').RELEASES/('.staging-'+transaction))},'capacity_staging_state_changed')
    footprint=staging_footprint(system,package,release,staging,manifest,expected,qualification)
    scope={'transaction':transaction,'package':str(package),
           'release':str(release),'staging':str(staging),'manifest':expected,
           'qualification_sha256':None if qualification is None else hashlib.sha256(qualification).hexdigest()}
    if initial_plan is None:scope['request']=saved['request']
    else:scope.update(kind='initial-install',plan_sha256=state['plan_sha256'])
    # The source path may legitimately become the fully verified destination on
    # same-original retry. It is not a new package or a replacement source claim.
    scope.pop('package');binding=logical_identity(scope)[0]
    prior=state.get('storage_staging')
    if prior is not None and prior['transaction']!=transaction:
        need(prior.get('released') is True,'capacity_original_required');finish_staging(system,state,prior)
        state.pop('storage_staging');prior=None
    if prior is not None:
        need(prior['binding_sha256']==binding,'capacity_original_required')
        if prior.get('released'):
            need(footprint['bytes']==0 and footprint['inodes']==0,'capacity_staging_changed')
            finish_staging(system,state,prior);return footprint['device']
        need(footprint['device']==prior['footprint']['device'] and footprint['bytes']<=prior['footprint']['bytes']
             and footprint['inodes']<=prior['footprint']['inodes'],'capacity_staging_changed')
        entry=prior
    else:
        if footprint['bytes']==0 and footprint['inodes']==0:return footprint['device']
        profile=state.store.allocation_profile();filesystems={}
        def add(path,name,size,inodes,why):
            anchor,device=_capacity_anchor(system,path);key='fs-'+str(device)
            fs=filesystems.setdefault(key,{'key':key,'directory':str(anchor),'device':device,'steps':[]})
            block=os.statvfs(anchor).f_frsize
            fs['steps'].append({'name':name,'bytes':((size+block-1)//block)*block+inodes*block,
                               'inodes':inodes,'derivation_sha256':logical_identity(why)[0]})
            return key
        root=copy.deepcopy(state.store.root()['metadata']);root['value']=copy.deepcopy(dict(state))
        for key in ('resources','cohort_switch','storage_staging'):root['value'].pop(key,None)
        root['value']['journal_revision']=state.get('journal_revision',0)+4
        extra=0
        for _ in range(2):
            filesystems={}
            inp={'payload_bytes':0,'payload_count':0,'metadata_bytes':len(json.dumps(root,sort_keys=True,separators=(',',':'),ensure_ascii=False).encode())+extra,
                 'metadata_count':1,'descriptor_bytes':3*(3*64+3*20),'descriptor_rows':2+len(current_root['refs']),
                 'descriptor_operations':{'root_versions':{'insert':1},'root_refs':{'insert':len(current_root['refs'])},'current':{'update':1}},
                 'page_size':profile['page_size'],'current_pages':profile['current_pages'],'sector_size':profile['sector_size']}
            bound=sqlite_completion_bound([inp]*3)
            for name,row in zip(('stage-record','stage-retire','stage-reconcile'),bound['phases']):
                dbkey=add(state.store._custody.path,name,row['database_growth_bytes'],1,dict(inputs=inp,bound=row))
            add(state.store._custody.path,'stage-journal',bound['rollback_bytes'],0,bound)
            packagekey=add(release,'stage-package',footprint['bytes'],footprint['inodes'],footprint)
            plan={'schema':'climax.installer-capacity/1','transaction':transaction,'binding_sha256':binding,
                  'filesystems':[filesystems[k] for k in sorted(filesystems)]}
            entry={'schema':'climax.installer-staging-reserve/1','transaction':transaction,'binding_sha256':binding,
                   'scope':scope,'plan':plan,'database':dbkey,'package_filesystem':packagekey,'footprint':footprint,
                   'max_pages':bound['max_pages']}
            def maximum(value):
                if type(value) is int:return 2**63-1
                if type(value) is list:return [maximum(v) for v in value]
                if type(value) is dict:return {k:maximum(v) for k,v in value.items()}
                return value
            required=len(json.dumps(maximum(entry),sort_keys=True,separators=(',',':'),ensure_ascii=False).encode())+len('"storage_staging":,"released":true,')
            if extra:need(required<=extra,'capacity_plan_shape_changed')
            extra=required
        # The root checkpoint independently funds its write and rollback.
        # Commit the exact owner before creating any staging extent. Otherwise
        # failure here can strand a consumed reserve without a durable binding,
        # and even an error-only revision can change the next plan digest.
        import install
        state['storage_staging']=entry
        previous=state.capacity_context;state.capacity_context=None
        try:install.checkpoint(system.path(install.CONFIG/'install-transaction.json'),state,system)
        finally:state.capacity_context=previous
    _staging_settled(state,entry)
    admit_capacity(entry['plan'],system.installer_lease_check,owner_uid=system.journal_uid,
                   settled_check=lambda:_staging_settled(state,entry),resumable_markers=True)
    need(_capacity_anchor(system,release)[1]==entry['footprint']['device'],'capacity_filesystem_changed')
    if footprint['bytes']==0 and footprint['inodes']==0:return footprint['device']
    result=consume_capacity(entry['plan'],entry['package_filesystem'],'stage-package',system.installer_lease_check,owner_uid=system.journal_uid)
    if result['already_consumed']:
        replenish_capacity(entry['plan'],entry['package_filesystem'],'stage-package',system.installer_lease_check,
                           lambda:_staging_settled(state,entry),owner_uid=system.journal_uid)
        consume_capacity(entry['plan'],entry['package_filesystem'],'stage-package',system.installer_lease_check,owner_uid=system.journal_uid)
    return footprint['device']


def finish_staging(system,state,entry=None):
    if type(state) is not SelectedState:return
    entry=entry or state.get('storage_staging')
    if entry is None:return
    from installer_capacity import release_capacity
    if not entry.get('released'):
        entry['released']=True;_staging_checkpoint(system,state,entry,'stage-retire')
    def terminal():
        _staging_settled(state,entry);current=current_state(state.store)['storage_staging']
        need(current.get('released') is True,'capacity_terminal_changed')
        return {'transaction':entry['transaction'],'binding_sha256':entry['binding_sha256'],
                'terminal_sha256':logical_identity(current['scope'])[0],'reservation_retired':True}
    release_capacity(entry['plan'],system.installer_lease_check,terminal,owner_uid=system.journal_uid)
