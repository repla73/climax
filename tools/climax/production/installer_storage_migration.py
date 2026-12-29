"""Root-only storage cutover primitives; no host activation or authorization API.

Caller holds installer lease and supplies a reviewed lossless importer/verifier.
This module deliberately has no executable host entrypoint. Reader compatibility
and native/service quiescence must be established by the integration controller.
"""
from __future__ import annotations
import hashlib
import json
import os
from pathlib import Path
import re
import stat

MAGIC = b'CLIMAX-INSTALLER-SQLITE/1\n'
SCHEMA = 'climax.installer-storage-selector/1'
STAGED_SCHEMA = 'climax.installer-storage-selector/2'
DATABASE = 'install-state.sqlite3'
ROOT_NAME = 'install-transaction.json'
MAX_LEGACY = 16 * 1024 * 1024
MAX_SELECTOR = 1024
HEX = re.compile(r'[0-9a-f]{64}\Z')
ID = re.compile(r'[0-9a-f]{32}\Z')

class MigrationError(ValueError):
    pass

def need(value, code):
    if not value:
        raise MigrationError(code)

def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(',', ':'), ensure_ascii=False,
                      allow_nan=False).encode('utf-8')

def sha(raw):
    return hashlib.sha256(raw).hexdigest()

def selector_bytes(identity, initial_revision):
    need(type(identity) is dict and set(identity) == {'migration_id', 'legacy_sha256'}, 'migration_identity')
    value = dict(identity, schema=SCHEMA, database=DATABASE, initial_revision=initial_revision)
    raw = MAGIC + canonical(value)
    parse_selector(raw)
    return raw

def parse_selector(raw):
    need(type(raw) is bytes and len(raw) <= MAX_SELECTOR and raw.startswith(MAGIC), 'storage_selector_format')
    try:
        value = json.loads(raw[len(MAGIC):])
        need(type(value) is dict and set(value) == {'schema','database','migration_id','legacy_sha256','initial_revision'}, 'storage_selector_fields')
        need(value['schema'] in (SCHEMA, STAGED_SCHEMA) and value['database'] == DATABASE, 'storage_selector_binding')
        need(type(value['migration_id']) is str and ID.fullmatch(value['migration_id']) and
             type(value['legacy_sha256']) is str and HEX.fullmatch(value['legacy_sha256']), 'storage_selector_identity')
        need(type(value['initial_revision']) is int and value['initial_revision'] >= 0, 'storage_selector_revision')
        need(MAGIC + canonical(value) == raw, 'storage_selector_canonical')
    except (UnicodeError, json.JSONDecodeError, TypeError, OverflowError) as error:
        raise MigrationError('storage_selector_format') from error
    return value

def is_selected(raw):
    # Malformed magic must never fall back to legacy JSON parsing.
    return raw.startswith(b'CLIMAX-INSTALLER-SQLITE/')

class Cutover:
    """Bounded filesystem publisher. Backend interface remains explicit.

    backend.prepare(path, raw, identity, lease_check) -> initial DB revision
    backend.verify(path, identity) -> {legacy_sha256, initial_revision, revision}
    prepare must atomically bind immutable identity and verify lossless import.
    verify must check that binding, not just copy caller identity into its reply.
    Neither callback may perform native/service effects or create a new intent.
    """
    def __init__(self, root, backend, lease_check, *, owner_uid=0, fault=lambda point: None):
        self.root = Path(root)
        need(self.root.name == ROOT_NAME, 'migration_root_only')
        self.backend, self.lease_check = backend, lease_check
        self.owner_uid, self.fault = owner_uid, fault

    def _parent(self):
        self.lease_check()
        fd = os.open('/', os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
        try:
            need(self.root.is_absolute(), 'migration_absolute_path')
            for name in self.root.parent.parts[1:]:
                nextfd = os.open(name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=fd)
                os.close(fd); fd = nextfd
                info = os.fstat(fd)
                need(info.st_uid == self.owner_uid and not stat.S_IMODE(info.st_mode) & 0o022,
                     'migration_parent_custody')
            return fd
        except BaseException:
            os.close(fd)
            raise

    def _read(self, parent, name, limit=MAX_LEGACY):
        fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK, dir_fd=parent)
        try:
            before = os.fstat(fd)
            need(stat.S_ISREG(before.st_mode) and before.st_uid == self.owner_uid and
                 stat.S_IMODE(before.st_mode) == 0o600 and before.st_nlink == 1 and before.st_size <= limit,
                 'migration_file_custody')
            chunks = []; count = 0
            while True:
                part = os.read(fd, min(65536, limit + 1 - count))
                if not part: break
                chunks.append(part); count += len(part)
                need(count <= limit, 'migration_file_limit')
            after = os.fstat(fd); named = os.stat(name, dir_fd=parent, follow_symlinks=False)
            def stamp(s): return (s.st_dev,s.st_ino,s.st_uid,s.st_gid,s.st_mode,s.st_nlink,s.st_size,s.st_mtime_ns,s.st_ctime_ns)
            need(stamp(before) == stamp(after) == stamp(named), 'migration_file_changed')
            return b''.join(chunks)
        finally:
            os.close(fd)

    def _absent(self, parent, name):
        try: os.stat(name, dir_fd=parent, follow_symlinks=False)
        except FileNotFoundError: return True
        return False

    def _new(self, parent, name, raw):
        try: fd = os.open(name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600, dir_fd=parent)
        except FileExistsError:
            need(self._read(parent, name, max(MAX_SELECTOR, len(raw))) == raw, 'migration_existing_conflict')
            return
        try:
            need(os.fstat(fd).st_uid == self.owner_uid, 'migration_file_custody')
            os.fchmod(fd, 0o600)
            with os.fdopen(fd, 'wb', closefd=False) as file:
                file.write(raw); file.flush(); os.fsync(file.fileno())
        finally: os.close(fd)
        os.fsync(parent)

    def _verify(self, identity, initial=None):
        result = self.backend.verify(self.root.with_name(DATABASE), identity)
        need(type(result) is dict and set(result) == {'legacy_sha256','initial_revision','revision'} and
             result['legacy_sha256'] == identity['legacy_sha256'] and
             type(result['initial_revision']) is int and type(result['revision']) is int and
             0 <= result['initial_revision'] <= result['revision'] and
             (initial is None or initial == result['initial_revision']), 'migration_database_binding')
        return result

    def prepare(self, migration_id, expected_sha256):
        identity = {'migration_id': migration_id, 'legacy_sha256': expected_sha256}
        selector_bytes(identity, 0)  # Validate before any write.
        parent = self._parent()
        try:
            need(self._absent(parent, self.root.name + '.pending'), 'migration_checkpoint_pending')
            raw = self._read(parent, self.root.name)
            if is_selected(raw):
                selected = parse_selector(raw)
                need(all(selected[k] == v for k,v in identity.items()), 'migration_selected_conflict')
                self._verify(identity, selected['initial_revision'])
                return selected
            need(sha(raw) == expected_sha256, 'migration_legacy_changed')
            value = json.loads(raw)
            need(type(value) is dict and canonical(value) == raw and
                 type(value.get('journal_revision')) is int, 'migration_legacy_format')
            # Full original encoded evidence retained independently of normalized records.
            self._new(parent, 'install-state.legacy.' + expected_sha256 + '.json', raw)
            self.fault('legacy_backup_durable')
            prepare_name = 'install-state.prepare.json'
            prepare_raw = canonical(dict(schema='climax.installer-storage-prepare/1', database=DATABASE, **identity))
            need(self._absent(parent, DATABASE) or not self._absent(parent, prepare_name),
                 'migration_unowned_database')
            self._new(parent, prepare_name, prepare_raw)
            self.fault('prepare_intent_durable')
            initial = self.backend.prepare(self.root.with_name(DATABASE), raw, identity, self.lease_check)
            self._verify(identity, initial)
            self.fault('database_verified')
            need(self._read(parent, self.root.name) == raw, 'migration_legacy_changed')
            return parse_selector(selector_bytes(identity, initial))
        finally: os.close(parent)

    def stage(self, selected):
        """Allocate the exact successor before any service stop; no selection."""
        identity={k:selected[k] for k in ('migration_id','legacy_sha256')}
        raw=selector_bytes(identity,selected['initial_revision'])
        need(parse_selector(raw)==selected,'migration_plan_changed')
        parent=self._parent()
        try:
            self.lease_check()
            need(self._absent(parent,self.root.name+'.pending'),'migration_checkpoint_pending')
            current=self._read(parent,self.root.name)
            need(not is_selected(current) and sha(current)==identity['legacy_sha256'],'migration_legacy_changed')
            need(self._read(parent,'install-state.prepare.json')==canonical(dict(schema='climax.installer-storage-prepare/1',database=DATABASE,**identity)),'migration_prepare_changed')
            need(self._read(parent,'install-state.legacy.'+identity['legacy_sha256']+'.json')==current,
                 'migration_backup_changed')
            self._verify(identity,selected['initial_revision'])
            name='.install-state-selector.'+identity['migration_id']
            self._new(parent,name,raw)
            # Re-establish the barrier even if a prior call lost its fsync reply.
            fd=os.open(name,os.O_RDONLY|os.O_NOFOLLOW|os.O_CLOEXEC,dir_fd=parent)
            try:os.fsync(fd)
            finally:os.close(fd)
            os.fsync(parent)
            need(self._read(parent,self.root.name)==current,'migration_legacy_changed')
            return {'bytes':len(raw),'successor_preallocated':True}
        finally:os.close(parent)

    def publish(self, selected, gate, *, pre_staged=False):
        """gate() verifies actual held compatibility/quiescence; not a Boolean flag.

        No operational gate implementation is provided here. Blocked original
        recovery needs a trusted controller owning compatible activation after
        switch; a clean already-selected-new-reader gate is NOT that proof.
        """
        raw_selector = selector_bytes({k:selected[k] for k in ('migration_id','legacy_sha256')}, selected['initial_revision'])
        need(parse_selector(raw_selector) == selected, 'migration_plan_changed')
        identity = {k:selected[k] for k in ('migration_id','legacy_sha256')}
        parent = self._parent()
        try:
            need(self._absent(parent, self.root.name + '.pending'), 'migration_checkpoint_pending')
            current = self._read(parent, self.root.name)
            self._verify(identity, selected['initial_revision'])
            if is_selected(current):
                need(current == raw_selector, 'migration_selected_conflict')
                # Repeat durability barrier after a lost post-rename reply.
                fd = os.open(self.root.name, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=parent)
                try: os.fsync(fd)
                finally: os.close(fd)
                os.fsync(parent)
                return {'selected': True, 'already_selected': True}
            need(sha(current) == identity['legacy_sha256'], 'migration_legacy_changed')
            need(self._read(parent, 'install-state.legacy.'+identity['legacy_sha256']+'.json') == current,
                 'migration_backup_changed')
            need(self._read(parent,'install-state.prepare.json')==canonical(dict(schema='climax.installer-storage-prepare/1',database=DATABASE,**identity)),'migration_prepare_changed')
            gate(); self.lease_check()
            temporary = '.install-state-selector.' + identity['migration_id']
            if pre_staged:
                need(self._read(parent,temporary,MAX_SELECTOR)==raw_selector,'migration_staged_changed')
            else:self._new(parent, temporary, raw_selector)
            self.fault('selector_staged')
            gate(); self.lease_check()
            need(self._absent(parent, self.root.name+'.pending') and self._read(parent,self.root.name) == current,
                 'migration_legacy_changed')
            self._verify(identity, selected['initial_revision'])
            need(self._read(parent,'install-state.prepare.json')==canonical(dict(schema='climax.installer-storage-prepare/1',database=DATABASE,**identity)),'migration_prepare_changed')
            os.replace(temporary, self.root.name, src_dir_fd=parent, dst_dir_fd=parent)
            self.fault('selector_replaced')
            os.fsync(parent)
            self.fault('selector_durable')
            return {'selected': True, 'already_selected': False}
        finally: os.close(parent)

class EngineBackend:
    """Real engine/typed adapter bridge, separate from operational activation.

    Root Cutover owns the durable prepare-intent and full source backup. This
    bridge never deletes a failed database, never touches unrelated journals,
    and never grants native/service permission. Imports are one transaction.
    """
    def __init__(self, *, owner_uid=0, decode_completed=None):
        self.owner_uid, self.decode_completed = owner_uid, decode_completed

    def prepare(self, path, raw, identity, lease_check):
        import installer_storage as engine
        import installer_state_adapter as adapter
        if path.exists() or path.is_symlink():
            store = engine.Store.resume_initialization(path, lease_check, identity, owner_uid=self.owner_uid)
        else:
            store = engine.Store.create(path, lease_check, owner_uid=self.owner_uid)
        with store:
            bound = store.database_identity()
            if bound is None:
                store.assert_initial_empty()
                with store.write(0) as writer:
                    writer.bind_database_identity(identity['migration_id'], identity['legacy_sha256'])
                    adapter.import_legacy(writer, json.loads(raw), identity, raw,
                                          decode_completed=self.decode_completed)
            else:
                need(bound['migration_id'] == identity['migration_id'] and
                     bound['legacy_sha256'] == identity['legacy_sha256'], 'migration_database_binding')
            # Preparation never accepts a DB that has advanced before selection.
            need(store.revision == 1, 'migration_import_already_advanced')
            result = adapter.verify_import(store, identity, decode_completed=self.decode_completed)
            need(result['legacy_source_sha256'] == identity['legacy_sha256'], 'migration_import_changed')
        return 1

    def verify(self, path, identity):
        import installer_storage as engine
        import installer_state_adapter as adapter
        with engine.Store.open_readonly(path, owner_uid=self.owner_uid) as store:
            bound = store.database_identity()
            need(bound is not None and bound['migration_id'] == identity['migration_id'] and
                 bound['legacy_sha256'] == identity['legacy_sha256'] and bound['initial_revision'] == 1,
                 'migration_database_binding')
            adapter.verify_import(store, identity, decode_completed=self.decode_completed)
            original = store.root_at(bound['initial_revision'])['metadata']
            need(original.get('migration') == identity and
                 original.get('legacy_source_sha256') == identity['legacy_sha256'] and
                 type(original.get('legacy_source_bytes')) is int and
                 0 < original['legacy_source_bytes'] <= MAX_LEGACY, 'migration_import_changed')
            digest = hashlib.sha256(); total = 0
            for chunk in store.iter_blob(identity['legacy_sha256']):
                total += len(chunk)
                need(total <= original['legacy_source_bytes'], 'migration_import_changed')
                digest.update(chunk)
            need(total == original['legacy_source_bytes'] and digest.hexdigest() == identity['legacy_sha256'],
                 'migration_import_changed')
            return {'legacy_sha256': identity['legacy_sha256'], 'initial_revision': bound['initial_revision'],
                    'revision': store.revision}

FRESH_SCHEMA='climax.installer-storage-fresh/1'
FRESH_PREPARE='install-state.fresh-prepare.json'


def _fresh_description(initial_state,manifest_sha256):
    need(type(initial_state) is dict and set(initial_state)=={'schema','plan','plan_sha256','phase','resources','pending','services_activated'},
         'fresh_initial_state')
    need(initial_state['schema']=='climax.install-transaction/1' and initial_state['phase']=='preparing'
         and initial_state['resources']==[] and initial_state['pending'] is None
         and initial_state['services_activated'] is False and type(initial_state['plan']) is dict,
         'fresh_initial_state')
    need(type(manifest_sha256) is str and HEX.fullmatch(manifest_sha256) is not None
         and initial_state['plan'].get('release_sha256')==manifest_sha256
         and initial_state['plan_sha256']==sha(canonical(initial_state['plan'])),'fresh_plan_binding')
    state=dict(initial_state,journal_revision=1)
    raw=canonical(state);need(len(raw)<=MAX_LEGACY,'fresh_initial_state_limit')
    binding=dict(schema=FRESH_SCHEMA,manifest_sha256=manifest_sha256,plan_sha256=initial_state['plan_sha256'],
                 initial_sha256=sha(raw),initial_bytes=len(raw),database=DATABASE)
    identity=dict(migration_id=sha(canonical(binding))[:32],legacy_sha256=sha(raw))
    return state,raw,identity,dict(binding,**identity)


def fresh_artifacts(initial_state,manifest_sha256):
    """Closed expected names; membership is not proof of artifact ownership."""
    _,_,identity,_=_fresh_description(initial_state,manifest_sha256)
    temporary='.install-state-selector.'+identity['migration_id']
    return frozenset({FRESH_PREPARE,FRESH_PREPARE+'.pending',DATABASE,DATABASE+'-journal',temporary,temporary+'.pending'})


def _fresh_new(cut,parent,name,raw,publish_anonymous,fault,label):
    """Anonymous bytes cannot become a named partial first intent."""
    need(callable(publish_anonymous),'fresh_anonymous_publisher_required')
    pending=name+'.pending'
    if not cut._absent(parent,name):
        need(cut._absent(parent,pending),'fresh_publication_conflict')
        need(cut._read(parent,name,max(MAX_SELECTOR,len(raw)))==raw,'fresh_existing_conflict')
    else:
        if cut._absent(parent,pending):
            fd=os.open('.',os.O_TMPFILE|os.O_RDWR|os.O_CLOEXEC,0o600,dir_fd=parent)
            try:
                info=os.fstat(fd)
                need(info.st_uid==cut.owner_uid and info.st_nlink==0 and stat.S_ISREG(info.st_mode),'fresh_file_custody')
                os.fchmod(fd,0o600);fault(label+'_anonymous_created')
                # Deliberate split exposes the otherwise unobservable partial
                # anonymous-write boundary to process-crash qualification.
                midpoint=len(raw)//2
                for index,part in enumerate((raw[:midpoint],raw[midpoint:])):
                    offset=0
                    while offset<len(part):
                        count=os.write(fd,part[offset:]);need(count>0,'fresh_write_failed');offset+=count
                    fault(label+('_anonymous_partial' if index==0 else '_anonymous_written'))
                os.fsync(fd);fault(label+'_anonymous_fsynced')
                publish_anonymous(fd,parent,pending)
                info=os.fstat(fd);named=os.stat(pending,dir_fd=parent,follow_symlinks=False)
                need((info.st_dev,info.st_ino,info.st_nlink)==(named.st_dev,named.st_ino,1),'fresh_publication_changed')
                fault(label+'_linked')
                os.fsync(fd);os.fsync(parent);fault(label+'_pending_durable')
            finally:os.close(fd)
        need(cut._read(parent,pending,max(MAX_SELECTOR,len(raw)))==raw,'fresh_existing_conflict')
        fd=os.open(pending,os.O_RDONLY|os.O_NOFOLLOW|os.O_CLOEXEC,dir_fd=parent)
        try:os.fsync(fd)
        finally:os.close(fd)
        need(cut._absent(parent,name),'fresh_publication_conflict')
        os.replace(pending,name,src_dir_fd=parent,dst_dir_fd=parent);fault(label+'_named')
    fd=os.open(name,os.O_RDONLY|os.O_NOFOLLOW|os.O_CLOEXEC,dir_fd=parent)
    try:os.fsync(fd)
    finally:os.close(fd)
    os.fsync(parent)


def initialize_fresh(root,initial_state,manifest_sha256,lease_check,*,publish_anonymous,owner_uid=0,fault=lambda point:None):
    """First root checkpoint directly in SQLite, never legacy auto-conversion.

    Caller establishes accounted config/accounts and qualified reader capability.
    This function additionally rejects unowned/foreign state and binds every
    retry to the exact approved initial plan and package manifest. The root
    selector is the sole authority; durable preparation is not selection.
    """
    root=Path(root);state,raw,identity,evidence=_fresh_description(initial_state,manifest_sha256)
    cut=Cutover(root,EngineBackend(owner_uid=owner_uid),lease_check,owner_uid=owner_uid)
    selected=parse_selector(selector_bytes(identity,1));parent=cut._parent()
    try:
        lease_check()
        allowed=set(fresh_artifacts(initial_state,manifest_sha256))|{'accounts.json','account-transaction.json',root.name}
        need(set(os.listdir(parent))<=allowed,'fresh_unknown_artifact')
        need(cut._absent(parent,root.name+'.pending'),'fresh_legacy_pending')
        existing=None if cut._absent(parent,root.name) else cut._read(parent,root.name)
        need(existing is None or existing==selector_bytes(identity,1),'fresh_existing_root')
        intent_raw=canonical(evidence)
        intent_exists=not cut._absent(parent,FRESH_PREPARE)
        need(cut._absent(parent,DATABASE) or intent_exists,'fresh_unowned_database')
        need(cut._absent(parent,DATABASE+'-journal') or intent_exists,'fresh_unowned_database')
        need(all(cut._absent(parent,'.install-state-selector.'+identity['migration_id']+suffix) for suffix in ('','.pending')) or intent_exists,'fresh_unowned_selector')
        if existing is not None:
            need(intent_exists and cut._read(parent,FRESH_PREPARE)==intent_raw,'fresh_prepare_changed')
            cut._verify(identity,1)
            fd=os.open(root.name,os.O_RDONLY|os.O_NOFOLLOW|os.O_CLOEXEC,dir_fd=parent)
            try:os.fsync(fd)
            finally:os.close(fd)
            os.fsync(parent)
            return selected
        _fresh_new(cut,parent,FRESH_PREPARE,intent_raw,publish_anonymous,fault,'fresh_prepare')
        fault('fresh_prepare_durable')
        cut.backend.prepare(root.with_name(DATABASE),raw,identity,lease_check)
        cut._verify(identity,1);fault('fresh_database_durable')
        temporary='.install-state-selector.'+identity['migration_id']
        _fresh_new(cut,parent,temporary,selector_bytes(identity,1),publish_anonymous,fault,'fresh_selector')
        fault('fresh_selector_staged')
        lease_check()
        need(cut._absent(parent,root.name) and cut._absent(parent,root.name+'.pending'),'fresh_existing_root')
        need(cut._read(parent,FRESH_PREPARE)==intent_raw,'fresh_prepare_changed');cut._verify(identity,1)
        os.replace(temporary,root.name,src_dir_fd=parent,dst_dir_fd=parent);fault('fresh_selector_replaced')
        os.fsync(parent);fault('fresh_selector_durable')
        return selected
    finally:os.close(parent)
