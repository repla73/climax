"""Root installer persistence only: no authorization or native effect API.

Existing installer lease belongs to the caller. New format is explicit; neither
readers nor writers silently fall back to a legacy JSON file. Historical records
and raw bytes are immutable; current pointers are small and indexed.
"""
from __future__ import annotations
from contextlib import contextmanager
from dataclasses import dataclass
import hashlib
import errno
import json
import os
from pathlib import Path
import re
import sqlite3
import stat
from urllib.parse import quote

APP_ID = 0x434C4958
FORMAT = 1
MAX_METADATA = 16 * 1024 * 1024
MAX_DESCRIPTORS = 16 * 1024 * 1024
CHUNK = 64 * 1024
# Exact Python SQLite builds covered by installer_capacity.sqlite_growth_bound.
# The separate native broker and supervisor use their own SQLite contracts.
CAPACITY_SQLITE_SOURCES = {
    '3.53.1': '2026-05-05 10:34:17 c88b22011a54b4f6fbd149e9f8e4de77658ce58143a1af0e3785e4e6475127e9',
    '3.55.0': '2026-12-07 14:18:39 c63252be05c68d554991a6c822b67595ea358916c16f2c27d1c611000e56a985',
}
DIGEST = re.compile(r'[0-9a-f]{64}\Z')
IDENTITY = re.compile(r'[A-Za-z0-9_.:-]{1,200}\Z')

class StorageError(ValueError):
    def __init__(self, code, *, committed=False):
        super().__init__(code)
        self.code = code
        self.committed = committed  # None means uncertain; never infer replay safety.

def need(ok, code):
    if not ok: raise StorageError(code)

def capacity_runtime(db=None, *, error='storage_allocation_profile_unsupported'):
    """Check the loaded SQLite engine, plus the actual file policy for writers."""
    connection = db if db is not None else sqlite3.connect(':memory:')
    try:
        runtime = connection.execute('SELECT sqlite_version(),sqlite_source_id()').fetchone()
        need(runtime in CAPACITY_SQLITE_SOURCES.items(), error)
        if db is not None:
            need(db.execute('PRAGMA auto_vacuum').fetchone()[0] == 0, error)
        return runtime
    finally:
        if db is None:
            connection.close()

def canonical(value):
    try:
        raw = json.dumps(value, sort_keys=True, separators=(',', ':'), ensure_ascii=False, allow_nan=False).encode('utf-8')
    except (ValueError, TypeError, UnicodeError, RecursionError):
        raise StorageError('storage_metadata_invalid') from None
    return raw

def digest(raw): return hashlib.sha256(raw).hexdigest()
def identity(value):
    need(type(value) is str and IDENTITY.fullmatch(value), 'storage_identity')
    return value

def sha(value):
    need(type(value) is str and DIGEST.fullmatch(value), 'storage_digest')
    return value

def metadata(value):
    need(type(value) is dict, 'storage_metadata_invalid')
    raw = canonical(value)
    need(len(raw) <= MAX_METADATA, 'storage_metadata_limit')
    return raw.decode('utf-8')

def sql_error(error, *, committed=False):
    code = getattr(error, 'sqlite_errorcode', 0) & 0xff
    label = {sqlite3.SQLITE_BUSY:'storage_busy', sqlite3.SQLITE_LOCKED:'storage_busy',
        sqlite3.SQLITE_FULL:'storage_full', sqlite3.SQLITE_CORRUPT:'storage_corrupt',
        sqlite3.SQLITE_NOTADB:'storage_format', sqlite3.SQLITE_READONLY:'storage_readonly',
        sqlite3.SQLITE_CONSTRAINT:'storage_conflict'}.get(code, 'storage_sqlite_error')
    return StorageError(label, committed=committed)

TABLES = [
'''CREATE TABLE format (id INTEGER PRIMARY KEY CHECK(id=1), version INTEGER NOT NULL, schema_sha256 TEXT NOT NULL) STRICT''',
'''CREATE TABLE database_identity (id INTEGER PRIMARY KEY CHECK(id=1), migration_id TEXT NOT NULL UNIQUE, legacy_sha256 TEXT NOT NULL CHECK(length(legacy_sha256)=64), initial_revision INTEGER NOT NULL CHECK(initial_revision>=1)) STRICT''',
'''CREATE TABLE current (id INTEGER PRIMARY KEY CHECK(id=1), revision INTEGER NOT NULL CHECK(revision>=0), payload_bytes INTEGER NOT NULL CHECK(payload_bytes>=0), payload_count INTEGER NOT NULL CHECK(payload_count>=0), metadata_bytes INTEGER NOT NULL CHECK(metadata_bytes>=0), snapshot_count INTEGER NOT NULL CHECK(snapshot_count>=0), history_count INTEGER NOT NULL CHECK(history_count>=0)) STRICT''',
'''CREATE TABLE metadata_objects (sha256 TEXT PRIMARY KEY CHECK(length(sha256)=64), json TEXT NOT NULL CHECK(length(CAST(json AS BLOB))<=16777216)) STRICT''',
'''CREATE TABLE blobs (id INTEGER PRIMARY KEY, sha256 TEXT NOT NULL UNIQUE CHECK(length(sha256)=64), size INTEGER NOT NULL CHECK(size>=0), bytes BLOB NOT NULL CHECK(length(bytes)=size)) STRICT''',
'''CREATE TABLE transactions (transaction_id TEXT PRIMARY KEY, kind TEXT NOT NULL, parent_transaction TEXT REFERENCES transactions(transaction_id), current_snapshot INTEGER REFERENCES snapshots(snapshot_id)) STRICT''',
'''CREATE TABLE snapshots (snapshot_id INTEGER PRIMARY KEY, transaction_id TEXT NOT NULL REFERENCES transactions(transaction_id), created_revision INTEGER NOT NULL, phase TEXT NOT NULL, metadata_sha256 TEXT NOT NULL REFERENCES metadata_objects(sha256), logical_sha256 TEXT NOT NULL CHECK(length(logical_sha256)=64), storage_sha256 TEXT NOT NULL CHECK(length(storage_sha256)=64)) STRICT''',
'''CREATE TABLE snapshot_files (snapshot_id INTEGER NOT NULL REFERENCES snapshots(snapshot_id), ordinal INTEGER NOT NULL CHECK(ordinal>=0), kind TEXT NOT NULL, path TEXT NOT NULL, mode INTEGER NOT NULL, uid INTEGER NOT NULL, gid INTEGER NOT NULL, before_sha256 TEXT REFERENCES blobs(sha256), after_sha256 TEXT REFERENCES blobs(sha256), PRIMARY KEY(snapshot_id,ordinal), UNIQUE(snapshot_id,path)) STRICT''',
'''CREATE TABLE snapshot_links (snapshot_id INTEGER NOT NULL REFERENCES snapshots(snapshot_id), name TEXT NOT NULL, target_snapshot INTEGER NOT NULL REFERENCES snapshots(snapshot_id), CHECK(target_snapshot<snapshot_id), PRIMARY KEY(snapshot_id,name)) STRICT''',
'''CREATE TABLE history (namespace TEXT NOT NULL, transaction_id TEXT NOT NULL, snapshot_id INTEGER NOT NULL REFERENCES snapshots(snapshot_id), receipt_sha256 TEXT NOT NULL REFERENCES metadata_objects(sha256), logical_sha256 TEXT NOT NULL CHECK(length(logical_sha256)=64), storage_sha256 TEXT NOT NULL CHECK(length(storage_sha256)=64), PRIMARY KEY(namespace,transaction_id)) STRICT''',
'''CREATE TABLE root_versions (revision INTEGER PRIMARY KEY, metadata_sha256 TEXT NOT NULL REFERENCES metadata_objects(sha256), storage_sha256 TEXT NOT NULL CHECK(length(storage_sha256)=64)) STRICT''',
'''CREATE TABLE root_refs (revision INTEGER NOT NULL REFERENCES root_versions(revision), name TEXT NOT NULL, snapshot_id INTEGER NOT NULL REFERENCES snapshots(snapshot_id), PRIMARY KEY(revision,name)) STRICT''',
'''CREATE TABLE resource_order (ordinal INTEGER PRIMARY KEY CHECK(ordinal>=0), kind TEXT NOT NULL, path TEXT NOT NULL) STRICT''',
'''CREATE TABLE resource_versions (kind TEXT NOT NULL, path TEXT NOT NULL, revision INTEGER NOT NULL CHECK(revision>0), ordinal INTEGER NOT NULL REFERENCES resource_order(ordinal), metadata_sha256 TEXT REFERENCES metadata_objects(sha256), storage_sha256 TEXT NOT NULL CHECK(length(storage_sha256)=64), PRIMARY KEY(kind,path,revision)) STRICT''',
'''CREATE TABLE resources_current (kind TEXT NOT NULL, path TEXT NOT NULL, revision INTEGER NOT NULL, ordinal INTEGER NOT NULL, PRIMARY KEY(kind,path), FOREIGN KEY(kind,path,revision) REFERENCES resource_versions(kind,path,revision)) STRICT''',
]
INDEXES = ['CREATE INDEX resources_current_path ON resources_current(path,ordinal)',
    'CREATE INDEX resource_versions_path ON resource_versions(path,kind,revision)',
    'CREATE INDEX resources_current_order ON resources_current(ordinal)',
    'CREATE INDEX resources_current_kind_order ON resources_current(kind,ordinal)',
    'CREATE INDEX resource_versions_order ON resource_versions(ordinal,revision)']
IMMUTABLE = ('resource_order','resource_versions','database_identity','metadata_objects','blobs','snapshots','snapshot_files','snapshot_links','history','root_versions','root_refs','format')
TRIGGERS = [f"CREATE TRIGGER {table}_{action.lower()} BEFORE {action} ON {table} BEGIN SELECT RAISE(ABORT,'immutable'); END"
    for table in IMMUTABLE for action in ('UPDATE','DELETE')]
TRIGGERS += ["CREATE TRIGGER transactions_identity BEFORE UPDATE OF transaction_id,kind,parent_transaction ON transactions BEGIN SELECT RAISE(ABORT,'immutable'); END",
    "CREATE TRIGGER transactions_delete BEFORE DELETE ON transactions BEGIN SELECT RAISE(ABORT,'immutable'); END"]
SCHEMA_SHA = digest(canonical(TABLES + INDEXES + TRIGGERS))

class Custody:
    """Hold ancestry and the DB inode; unprivileged processes cannot replace it.

    SQLite's pathname open is anchored to the held directory. Custody assumes
    the authenticated owner/root is trusted, as existing installer paths do.
    """
    def __init__(self, path, owner_uid, *, create=False):
        self.path = Path(path)
        need(self.path.is_absolute() and '..' not in self.path.parts, 'storage_path')
        need(type(owner_uid) is int and owner_uid >= 0, 'storage_owner')
        self.uid = owner_uid; self.fds = []; self.file_fd = None
        try:
            fd = os.open('/', os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC); self.fds.append(fd)
            for part in self.path.parent.parts[1:]:
                fd = os.open(part, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=fd)
                self.fds.append(fd); info = os.fstat(fd)
                need(info.st_uid in (0,owner_uid) and not info.st_mode & 0o022, 'storage_directory_custody')
            need(os.fstat(fd).st_uid == owner_uid, 'storage_directory_custody')
            self.parent = fd; self.name = self.path.name
            self.file_fd = os.open(self.name, (os.O_RDWR if create else os.O_RDONLY) | os.O_NOFOLLOW | os.O_CLOEXEC |
                (os.O_CREAT | os.O_EXCL if create else 0), 0o600, dir_fd=fd)
            info = os.fstat(self.file_fd)
            need(stat.S_ISREG(info.st_mode) and info.st_uid == owner_uid and stat.S_IMODE(info.st_mode) == 0o600
                 and info.st_nlink == 1, 'storage_file_custody')
            self.original = (info.st_dev,info.st_ino)
            self.check()
        except BaseException as error:
            self.close()
            if isinstance(error,OSError):
                raise StorageError('storage_missing' if error.errno==errno.ENOENT else 'storage_custody_error') from None
            raise
    def sidefiles(self):
        result=[]
        for suffix in ('-journal','-wal','-shm'):
            try: info=os.stat(self.name+suffix, dir_fd=self.parent, follow_symlinks=False)
            except FileNotFoundError: continue
            need(stat.S_ISREG(info.st_mode) and info.st_uid==self.uid and stat.S_IMODE(info.st_mode)==0o600
                and info.st_nlink==1,'storage_sidefile_custody')
            result.append(suffix)
        return result
    def check(self):
        info=os.stat(self.name,dir_fd=self.parent,follow_symlinks=False); held=os.fstat(self.file_fd)
        need((info.st_dev,info.st_ino)==(held.st_dev,held.st_ino)==self.original and info.st_nlink==held.st_nlink==1
            and info.st_uid==held.st_uid==self.uid and stat.S_IMODE(info.st_mode)==stat.S_IMODE(held.st_mode)==0o600,
            'storage_file_changed')
        # All protected ancestors remain held; also require current path still names them.
        for parent,fd in zip([Path('/'),*list(reversed(self.path.parent.parents))[1:],self.path.parent],self.fds):
            current=parent.lstat(); saved=os.fstat(fd)
            need((current.st_dev,current.st_ino)==(saved.st_dev,saved.st_ino),'storage_directory_changed')
    def header(self):
        raw=os.pread(self.file_fd,100,0)
        need(len(raw)==100 and raw[:16]==b'SQLite format 3\0' and raw[18:20]==b'\x01\x01','storage_format')
    def close(self):
        if self.file_fd is not None: os.close(self.file_fd);self.file_fd=None
        for fd in reversed(self.fds):os.close(fd)
        self.fds=[]

@dataclass(frozen=True)
class FileRef:
    kind: str
    path: str
    mode: int
    uid: int
    gid: int
    before_sha256: str | None
    after_sha256: str | None
    def value(self): return dict(kind=self.kind,path=self.path,mode=self.mode,uid=self.uid,gid=self.gid,
        before_sha256=self.before_sha256,after_sha256=self.after_sha256)
    def validate(self):
        identity(self.kind)
        need(type(self.path) is str and self.path.startswith('/') and '\0' not in self.path and len(self.path.encode())<=4096,'storage_file_path')
        need(type(self.mode) is int and 0<=self.mode<=0o7777 and type(self.uid) is int and self.uid>=0
            and type(self.gid) is int and self.gid>=0,'storage_file_metadata')
        for value in (self.before_sha256,self.after_sha256):
            if value is not None:sha(value)

def resource_key(kind,path):
    identity(kind)
    need(type(path) is str and path.startswith('/') and '\0' not in path and len(path.encode('utf-8'))<=4096,'storage_file_path')

@dataclass(frozen=True)
class Snapshot:
    snapshot_id: int
    transaction_id: str
    created_revision: int
    phase: str
    metadata: dict
    files: tuple[FileRef,...]
    links: dict[str,int]
    logical_sha256: str
    storage_sha256: str

def read_access(method):
    def guarded(self,*args,**kwargs):
        self._custody.check()
        try:result=method(self,*args,**kwargs)
        except sqlite3.Error as error:raise sql_error(error) from None
        except OSError:raise StorageError('storage_io_error') from None
        self._custody.check();return result
    return guarded


def read_stream(method):
    def guarded(self,*args,**kwargs):
        self._custody.check()
        try:yield from method(self,*args,**kwargs)
        except sqlite3.Error as error:raise sql_error(error) from None
        except OSError:raise StorageError('storage_io_error') from None
        self._custody.check()
    return guarded

class Store:
    def __init__(self,custody,connection,lease_check,readonly):
        self._custody=custody;self._db=connection;self._lease=lease_check;self.readonly=readonly;self._writing=False;self._active_writer=None
    @classmethod
    def _open(cls,path,*,owner_uid,lease_check=None,create=False,readonly=False,recover=False,prepare_identity=None):
        need(sqlite3.sqlite_version_info >= (3,37,0) and hasattr(sqlite3.Connection,'blobopen'),'storage_runtime_unsupported')
        if not readonly:need(callable(lease_check),'installer_lease_required');lease_check()
        if prepare_identity is not None:
            need(type(prepare_identity) is dict and set(prepare_identity)=={'migration_id','legacy_sha256'},'storage_prepare_identity')
            identity(prepare_identity['migration_id']);sha(prepare_identity['legacy_sha256'])
            need(not readonly and not create and recover,'storage_prepare_identity')
        held=Custody(path,owner_uid,create=create);db=None;initialization_commit=False
        try:
            sides=held.sidefiles()
            need(not any(x in sides for x in ('-wal','-shm')),'storage_format')
            need(not sides or (not readonly and recover and sides==['-journal']),'storage_recovery_required')
            if prepare_identity is not None:
                header=os.pread(held.file_fd,100,0)
                if header:
                    need(len(header)==100 and header[:16]==b'SQLite format 3\0' and header[18:20]==b'\x01\x01'
                        and int.from_bytes(header[68:72],'big') in (0,APP_ID)
                        and int.from_bytes(header[60:64],'big') in (0,FORMAT),'storage_format')
                else:need(os.fstat(held.file_fd).st_size==0,'storage_format')
            elif not create:
                if recover and sides==['-journal']:
                    need(os.pread(held.file_fd,2,18)!=b'\x02\x02','storage_format')
                else:held.header()
            uri='file:'+quote(f'/proc/self/fd/{held.parent}/{held.name}',safe='/')+'?mode='+('ro' if readonly else 'rw')
            db=sqlite3.connect(uri,uri=True,isolation_level=None,timeout=0)
            if create or prepare_identity is not None and os.fstat(held.file_fd).st_size==0:
                # Must precede even schema/journal queries on builds defaulting FULL.
                db.execute('PRAGMA auto_vacuum=NONE')
            db.execute('PRAGMA trusted_schema=OFF');db.execute('PRAGMA foreign_keys=ON');db.execute('PRAGMA busy_timeout=0')
            db.execute('PRAGMA temp_store=MEMORY');db.execute('PRAGMA cache_size=-2048')
            if hasattr(db,'enable_load_extension'):db.enable_load_extension(False)
            if readonly:db.execute('PRAGMA query_only=ON')
            else:db.execute('PRAGMA synchronous=EXTRA')
            need(db.execute('PRAGMA journal_mode').fetchone()[0]=='delete','storage_format')
            need(db.execute('PRAGMA foreign_keys').fetchone()[0]==1
                and db.execute('PRAGMA cache_size').fetchone()[0]==-2048
                and db.execute('PRAGMA temp_store').fetchone()[0]==2
                and db.execute('PRAGMA trusted_schema').fetchone()[0]==0
                and db.execute('PRAGMA busy_timeout').fetchone()[0]==0,'storage_runtime_unsupported')
            if readonly:need(db.execute('PRAGMA query_only').fetchone()[0]==1,'storage_runtime_unsupported')
            if not readonly:need(db.execute('PRAGMA synchronous').fetchone()[0]==3,'storage_runtime_unsupported')
            initializing=create
            if prepare_identity is not None:
                objects=db.execute("SELECT 1 FROM sqlite_schema WHERE name NOT LIKE 'sqlite_%' LIMIT 1").fetchone()
                if objects is None:
                    need(db.execute('PRAGMA application_id').fetchone()[0]==0
                        and db.execute('PRAGMA user_version').fetchone()[0]==0,'storage_format')
                    initializing=True
            if initializing:
                # Explicit new/verified-empty format choice, never change a live DB.
                db.execute('PRAGMA auto_vacuum=NONE')
                need(db.execute('PRAGMA auto_vacuum').fetchone()[0]==0,'storage_runtime_unsupported')
                db.execute('BEGIN IMMEDIATE')
                for statement in TABLES+INDEXES+TRIGGERS:db.execute(statement)
                db.execute(f'PRAGMA application_id={APP_ID}');db.execute(f'PRAGMA user_version={FORMAT}')
                db.execute('INSERT INTO format VALUES(1,?,?)',(FORMAT,SCHEMA_SHA));db.execute('INSERT INTO current VALUES(1,0,0,0,2,0,0)')
                body=dict(metadata={},refs={})
                db.execute('INSERT INTO metadata_objects VALUES(?,?)',(digest(b'{}'),'{}'))
                db.execute('INSERT INTO root_versions VALUES(0,?,?)',(digest(b'{}'),digest(canonical(body))))
                lease_check();held.check();initialization_commit=True;db.execute('COMMIT');os.fsync(held.parent)
            need(db.execute('PRAGMA application_id').fetchone()[0]==APP_ID and db.execute('PRAGMA user_version').fetchone()[0]==FORMAT,'storage_format')
            need(db.execute('SELECT version,schema_sha256 FROM format WHERE id=1').fetchone()==(FORMAT,SCHEMA_SHA),'storage_format')
            actual=[row[0] for row in db.execute("SELECT sql FROM sqlite_schema WHERE type IN ('table','index','trigger') AND name NOT LIKE 'sqlite_%' ORDER BY sql")]
            need(sorted(TABLES+INDEXES+TRIGGERS)==actual,'storage_schema_changed')
            held.check();held.header()
            if readonly:
                need(not held.sidefiles(),'storage_recovery_required')
                db.execute('BEGIN');db.execute('SELECT revision FROM current WHERE id=1').fetchone()
            result=cls(held,db,lease_check,readonly)
            if prepare_identity is not None:
                imported=result.database_identity()
                if imported is None:result.assert_initial_empty()
                else:need(imported==dict(schema='climax.installer-database-identity/1',initial_revision=1,**prepare_identity),'storage_prepare_identity')
            return result
        except BaseException as error:
            if db is not None:db.close()
            held.close()
            if initialization_commit:raise StorageError('storage_initialization_unconfirmed',committed=None) from None
            if isinstance(error,sqlite3.Error):raise sql_error(error) from None
            if isinstance(error,OSError):raise StorageError('storage_io_error') from None
            raise
    @classmethod
    def create(cls,path,lease_check,*,owner_uid=0):return cls._open(path,owner_uid=owner_uid,lease_check=lease_check,create=True)
    @classmethod
    def open_writer(cls,path,lease_check,*,owner_uid=0,recover=False):return cls._open(path,owner_uid=owner_uid,lease_check=lease_check,recover=recover)
    @classmethod
    def open_readonly(cls,path,*,owner_uid=0):return cls._open(path,owner_uid=owner_uid,readonly=True)
    @classmethod
    def resume_initialization(cls,path,lease_check,prepare_identity,*,owner_uid=0):
        # Caller must first verify its durable exact prepare intent. This API
        # never truncates, deletes or treats an unknown schema as an empty DB.
        return cls._open(path,owner_uid=owner_uid,lease_check=lease_check,recover=True,prepare_identity=prepare_identity)
    def close(self):
        if self._db is not None:self._db.close();self._db=None;self._custody.close()
    def __enter__(self):return self
    def __exit__(self,*args):self.close()
    @property
    def revision(self):return self._db.execute('SELECT revision FROM current WHERE id=1').fetchone()[0]
    def _metadata(self,sha256):
        sha(sha256)
        row=self._db.execute('SELECT length(CAST(json AS BLOB)), CASE WHEN length(CAST(json AS BLOB))<=? THEN json ELSE NULL END FROM metadata_objects WHERE sha256=?',
            (MAX_METADATA,sha256)).fetchone()
        need(row is not None and 0<row[0]<=MAX_METADATA and type(row[1]) is str,'storage_metadata_limit')
        raw=row[1];encoded=raw.encode('utf-8')
        need(len(encoded)==row[0] and digest(encoded)==sha256,'storage_corrupt')
        try:value=json.loads(raw)
        except (ValueError,UnicodeError):raise StorageError('storage_corrupt') from None
        need(metadata(value)==raw,'storage_corrupt')
        return value
    def _links(self,table,id_column,value_column,record_id):
        # Names are internal constants, never caller SQL. Count/actual bytes are
        # checked before row fetch, then exact canonical descriptor bytes while streaming.
        need((table,id_column,value_column) in (('root_refs','revision','snapshot_id'),
            ('snapshot_links','snapshot_id','target_snapshot')),'storage_internal_query')
        count,size=self._db.execute(f'SELECT count(*),coalesce(sum(length(CAST(name AS BLOB))),0) FROM {table} WHERE {id_column}=?',(record_id,)).fetchone()
        need(count<=MAX_DESCRIPTORS//4 and size<=MAX_DESCRIPTORS,'storage_descriptor_limit')
        result={};size=2
        for name,target in self._db.execute(f'SELECT name,{value_column} FROM {table} WHERE {id_column}=? ORDER BY name',(record_id,)):
            identity(name);need(type(target) is int and target>0,'storage_corrupt')
            size+=len(canonical(name))+len(canonical(target))+2
            need(size<=MAX_DESCRIPTORS,'storage_descriptor_limit');result[name]=target
        return result
    def root(self):return self.root_at(self.revision)
    @read_access
    def root_at(self,revision):
        need(type(revision) is int and revision>=0,'storage_revision')
        row=self._db.execute('SELECT metadata_sha256,storage_sha256 FROM root_versions WHERE revision=?',(revision,)).fetchone()
        need(row is not None,'storage_corrupt')
        refs=self._links('root_refs','revision','snapshot_id',revision)
        value=self._metadata(row[0]);need(digest(canonical(dict(metadata=value,refs=refs)))==row[1],'storage_corrupt')
        return dict(revision=revision,metadata=value,refs=refs)
    @read_access
    def snapshot(self,snapshot_id):
        need(type(snapshot_id) is int and snapshot_id>0,'storage_identity')
        row=self._db.execute('SELECT transaction_id,created_revision,phase,metadata_sha256,logical_sha256,storage_sha256 FROM snapshots WHERE snapshot_id=?',(snapshot_id,)).fetchone()
        if row is None:return None
        count,size=self._db.execute('SELECT count(*),coalesce(sum(length(CAST(kind AS BLOB))+length(CAST(path AS BLOB))),0) FROM snapshot_files WHERE snapshot_id=?',(snapshot_id,)).fetchone()
        need(count<=MAX_DESCRIPTORS//2 and size<=MAX_DESCRIPTORS,'storage_descriptor_limit')
        files=[];size=2
        for raw in self._db.execute('SELECT kind,path,mode,uid,gid,before_sha256,after_sha256 FROM snapshot_files WHERE snapshot_id=? ORDER BY ordinal',(snapshot_id,)):
            item=FileRef(*raw);item.validate();size+=len(canonical(item.value()))+1
            need(size<=MAX_DESCRIPTORS,'storage_descriptor_limit');files.append(item)
        files=tuple(files);links=self._links('snapshot_links','snapshot_id','target_snapshot',snapshot_id)
        value=self._metadata(row[3])
        encoded=dict(transaction_id=row[0],created_revision=row[1],phase=row[2],metadata=value,files=[f.value() for f in files],links=links,logical_sha256=row[4])
        need(digest(canonical(encoded))==row[5],'storage_corrupt')
        return Snapshot(snapshot_id,row[0],row[1],row[2],value,files,links,row[4],row[5])
    @read_access
    def transaction(self,transaction_id):
        identity(transaction_id)
        row=self._db.execute('SELECT current_snapshot FROM transactions WHERE transaction_id=?',(transaction_id,)).fetchone()
        if row is None:return None
        result=self.snapshot(row[0]);need(result is not None and result.transaction_id==transaction_id,'storage_corrupt')
        return result
    @read_access
    def history(self,namespace,transaction_id):
        identity(namespace);identity(transaction_id)
        row=self._db.execute('SELECT snapshot_id,receipt_sha256,logical_sha256,storage_sha256 FROM history WHERE namespace=? AND transaction_id=?',(namespace,transaction_id)).fetchone()
        if row is None:return None
        receipt=self._metadata(row[1]);value=dict(namespace=namespace,transaction_id=transaction_id,snapshot_id=row[0],receipt=receipt,logical_sha256=row[2])
        need(digest(canonical(value))==row[3],'storage_corrupt')
        return value
    def _resource_value(self,row):
        kind,path,revision,ordinal,key,checksum=row
        resource_key(kind,path)
        value=None if key is None else self._metadata(key)
        need(type(revision) is int and revision>0 and type(ordinal) is int and ordinal>=0
            and (value is None or value.get('kind')==kind and value.get('path')==path),'storage_corrupt')
        need(digest(canonical(dict(kind=kind,path=path,revision=revision,ordinal=ordinal,value=value)))==checksum,'storage_corrupt')
        order=self._db.execute('SELECT kind,path FROM resource_order WHERE ordinal=?',(ordinal,)).fetchone()
        need(order==(kind,path),'storage_corrupt')
        return value
    def _resource_revision(self,revision):
        need(type(revision) is int and 0<=revision<=self.revision,'storage_revision')
    @read_access
    def resource_at(self,kind,path,revision):
        resource_key(kind,path);self._resource_revision(revision)
        row=self._db.execute('SELECT kind,path,revision,ordinal,metadata_sha256,storage_sha256 FROM resource_versions WHERE kind=? AND path=? AND revision<=? ORDER BY revision DESC LIMIT 1',(kind,path,revision)).fetchone()
        return None if row is None else self._resource_value(row)
    @read_access
    def resources_at_path(self,path,revision):
        resource_key('path_lookup',path);self._resource_revision(revision)
        query='SELECT v.kind,v.path,v.revision,v.ordinal,v.metadata_sha256,v.storage_sha256 FROM resource_versions v WHERE v.path=? AND v.revision<=? AND v.revision=(SELECT max(x.revision) FROM resource_versions x WHERE x.kind=v.kind AND x.path=v.path AND x.revision<=?) ORDER BY v.ordinal'
        args=(path,revision,revision)
        if revision==self.revision and not self._writing:
            query='SELECT v.kind,v.path,v.revision,v.ordinal,v.metadata_sha256,v.storage_sha256 FROM resources_current c JOIN resource_versions v ON v.kind=c.kind AND v.path=c.path AND v.revision=c.revision WHERE c.path=? ORDER BY c.ordinal'
            args=(path,)
        result=[];size=2
        for row in self._db.execute(query,args):
            value=self._resource_value(row)
            if value is not None:
                size+=len(canonical(value))+1
                need(size<=MAX_DESCRIPTORS,'storage_descriptor_limit');result.append(value)
        return tuple(result)
    @read_stream
    def iter_resources(self,revision,*,kind=None):
        self._resource_revision(revision)
        if kind is not None:identity(kind)
        if revision==self.revision and not self._writing:
            query='SELECT v.kind,v.path,v.revision,v.ordinal,v.metadata_sha256,v.storage_sha256 FROM resources_current c JOIN resource_versions v ON v.kind=c.kind AND v.path=c.path AND v.revision=c.revision'
            args=() if kind is None else (kind,)
            query+=('' if kind is None else ' WHERE c.kind=?')+' ORDER BY c.ordinal'
        else:
            query='SELECT v.kind,v.path,v.revision,v.ordinal,v.metadata_sha256,v.storage_sha256 FROM resource_versions v WHERE v.revision<=? AND v.revision=(SELECT max(x.revision) FROM resource_versions x WHERE x.kind=v.kind AND x.path=v.path AND x.revision<=?)'
            args=(revision,revision) if kind is None else (revision,revision,kind)
            query+=('' if kind is None else ' AND v.kind=?')+' ORDER BY v.ordinal'
        for row in self._db.execute(query,args):
            value=self._resource_value(row)
            if value is not None:yield value
    @read_access
    def assert_initial_empty(self):
        need(self.revision==0 and self.database_identity() is None
            and self.root()==dict(revision=0,metadata={},refs={}),'storage_not_initial_empty')
        for table in ('transactions','snapshots','snapshot_files','snapshot_links','history','root_refs','blobs','resource_order','resource_versions','resources_current'):
            need(self._db.execute(f'SELECT 1 FROM {table} LIMIT 1').fetchone() is None,'storage_not_initial_empty')
        need(self._db.execute('SELECT sha256,json FROM metadata_objects LIMIT 2').fetchall()==[(digest(b'{}'),'{}')]
            and self._db.execute('SELECT revision FROM root_versions LIMIT 2').fetchall()==[(0,)]
            and self._db.execute('SELECT payload_bytes,payload_count,metadata_bytes,snapshot_count,history_count FROM current WHERE id=1').fetchone()==(0,0,2,0,0),
            'storage_not_initial_empty')
        return True
    @read_access
    def database_identity(self):
        row=self._db.execute('SELECT migration_id,legacy_sha256,initial_revision FROM database_identity WHERE id=1').fetchone()
        if row is None:return None
        identity(row[0]);sha(row[1]);need(type(row[2]) is int and row[2]>=1,'storage_corrupt')
        return dict(schema='climax.installer-database-identity/1',migration_id=row[0],legacy_sha256=row[1],initial_revision=row[2])
    @read_access
    def blob_info(self,sha256):
        sha(sha256)
        row=self._db.execute('SELECT size,length(bytes) FROM blobs WHERE sha256=?',(sha256,)).fetchone()
        need(row is not None,'storage_blob_missing')
        need(type(row[0]) is int and row[0]>=0 and row[0]==row[1],'storage_blob_corrupt')
        return dict(sha256=sha256,bytes=row[0])
    def allocation_profile(self):
        """Pre-effect writer-only rollback probe of the actual VFS journal sector.

        Changes no committed data/revision. Requires original installer lease;
        failure is not admission. No source/native callbacks or history clone.
        """
        scope=getattr(self,'checkpoint_probe',None)
        if scope is not None:
            with scope():return self._allocation_profile()
        return self._allocation_profile()
    def _allocation_profile(self):
        need(not self.readonly and not self._writing and not self._db.in_transaction,'storage_writer_inactive')
        self._lease();self._custody.check()
        runtime=capacity_runtime(self._db)
        try:
            self._db.execute('BEGIN IMMEDIATE')
            self._db.execute('UPDATE current SET revision=revision+1 WHERE id=1')
            fd=os.open(self._custody.name+'-journal',os.O_RDONLY|os.O_NOFOLLOW|os.O_CLOEXEC,dir_fd=self._custody.parent)
            try:
                info=os.fstat(fd)
                need(stat.S_ISREG(info.st_mode) and info.st_uid==self._custody.uid and stat.S_IMODE(info.st_mode)==0o600 and info.st_nlink==1,'storage_sidefile_custody')
                header=os.pread(fd,28,0);need(len(header)==28,'storage_journal_profile')
                sector=int.from_bytes(header[20:24],'big');page=int.from_bytes(header[24:28],'big')
            finally:os.close(fd)
            expected=self._db.execute('PRAGMA page_size').fetchone()[0]
            need(page==expected and 512<=sector<=65536 and sector&(sector-1)==0,'storage_journal_profile')
            value=dict(schema_sha256=SCHEMA_SHA,sqlite_version=runtime[0],sqlite_source_id=runtime[1],auto_vacuum=0,page_size=page,sector_size=sector,
                current_pages=self._db.execute('PRAGMA page_count').fetchone()[0],revision=self.revision-1)
            self._db.execute('ROLLBACK');self._lease();self._custody.check()
            need(not self._custody.sidefiles(),'storage_recovery_required')
            return value
        except BaseException as error:
            if self._db.in_transaction:self._db.execute('ROLLBACK')
            if isinstance(error,sqlite3.Error):raise sql_error(error) from None
            if isinstance(error,OSError):raise StorageError('storage_journal_profile') from None
            raise
    @read_access
    def capacity_observation(self):
        # Counters and SQLite allocation metadata only; no lifetime-table scan.
        row=self._db.execute('SELECT payload_bytes,payload_count,metadata_bytes,snapshot_count,history_count FROM current WHERE id=1').fetchone()
        result=dict(zip(('payload_bytes','payload_count','metadata_bytes','snapshot_count','history_count'),row))
        result.update(page_size=self._db.execute('PRAGMA page_size').fetchone()[0],
            page_count=self._db.execute('PRAGMA page_count').fetchone()[0],
            reusable_pages=self._db.execute('PRAGMA freelist_count').fetchone()[0],
            database_bytes=os.fstat(self._custody.file_fd).st_size)
        # Observation, not a reservation or a promise that external effects fit.
        return result
    @read_access
    def history_page(self,namespace,*,after='',limit=100):
        identity(namespace)
        need(after=='' or type(after) is str and IDENTITY.fullmatch(after),'storage_identity')
        need(type(limit) is int and 1<=limit<=256,'storage_page_limit')
        keys=[row[0] for row in self._db.execute('SELECT transaction_id FROM history WHERE namespace=? AND transaction_id>? ORDER BY transaction_id LIMIT ?',
            (namespace,after,limit))]
        return tuple(self.history(namespace,key) for key in keys)
    def verify_blob(self,sha256):
        for _ in self.iter_blob(sha256):pass
        return sha256
    @read_stream
    def iter_blob(self,sha256,*,chunk_size=CHUNK):
        sha(sha256);need(type(chunk_size) is int and 0<chunk_size<=CHUNK,'storage_chunk_limit')
        row=self._db.execute('SELECT id,size FROM blobs WHERE sha256=?',(sha256,)).fetchone()
        need(row is not None,'storage_blob_missing');hashed=hashlib.sha256();total=0
        with self._db.blobopen('blobs','bytes',row[0],readonly=True) as blob:
            while total<row[1]:
                raw=blob.read(min(chunk_size,row[1]-total));need(bool(raw),'storage_blob_corrupt')
                total+=len(raw);hashed.update(raw);yield raw
        need(total==row[1] and hashed.hexdigest()==sha256,'storage_blob_corrupt')
    @contextmanager
    def write(self,expected_revision):
        need(not self.readonly and not self._writing,'storage_readonly')
        need(type(expected_revision) is int and expected_revision>=0,'storage_revision')
        self._lease();self._custody.check();self._writing=True;committing=False;committed=False
        try:
            self._db.execute('BEGIN IMMEDIATE')
            need(self.revision==expected_revision,'storage_revision_changed')
            writer=Writer(self,expected_revision);self._active_writer=writer;yield writer
            writer._root();self._lease();self._custody.check()
            self._db.execute('UPDATE current SET revision=?,payload_bytes=payload_bytes+?,payload_count=payload_count+?,metadata_bytes=metadata_bytes+?,snapshot_count=snapshot_count+?,history_count=history_count+? WHERE id=1 AND revision=?',
                (expected_revision+1,*writer.accounting,expected_revision))
            committing=True;self._db.execute('COMMIT');committing=False;committed=True
            self._custody.check()
        except BaseException as error:
            if self._db.in_transaction:
                try:self._db.execute('ROLLBACK')
                except sqlite3.Error:raise StorageError('storage_rollback_unconfirmed',committed=None) from None
            if committed:raise StorageError('storage_commit_observation_failed',committed=True) from None
            if committing:raise StorageError('storage_commit_unconfirmed',committed=None) from None
            if isinstance(error,sqlite3.Error):raise sql_error(error) from None
            if isinstance(error,OSError):raise StorageError('storage_io_error') from None
            raise
        finally:
            self._active_writer=None;self._writing=False

def mutation(method):
    def guarded(self,*args,**kwargs):
        need(self.store._active_writer is self and self.store._writing and self.db.in_transaction,'storage_writer_inactive')
        self.store._lease()
        need(not self.failed,'storage_transaction_poisoned')
        try:return method(self,*args,**kwargs)
        except BaseException:
            self.failed=True;raise
    return guarded

class Writer:
    def __init__(self,store,revision):self.store=store;self.db=store._db;self.revision=revision+1;self.root_value=None;self.failed=False;self.accounting=[0,0,0,0,0]
    def _meta(self,value):
        raw=metadata(value);key=digest(raw.encode())
        inserted=self.db.execute('INSERT INTO metadata_objects VALUES(?,?) ON CONFLICT(sha256) DO NOTHING',(key,raw)).rowcount
        if inserted:self.accounting[2]+=len(raw.encode())
        need(canonical(self.store._metadata(key)).decode('utf-8')==raw,'storage_metadata_conflict')
        return key
    @mutation
    def bind_database_identity(self,migration_id,legacy_sha256):
        identity(migration_id);sha(legacy_sha256)
        need(self.revision==1,'storage_identity_already_initialized')
        expected=dict(schema='climax.installer-database-identity/1',migration_id=migration_id,legacy_sha256=legacy_sha256,initial_revision=1)
        previous=self.store.database_identity()
        if previous is not None:need(previous==expected,'storage_identity_changed');return expected
        self.db.execute('INSERT INTO database_identity VALUES(1,?,?,1)',(migration_id,legacy_sha256))
        return expected
    @mutation
    def put_blob(self,stream,size,sha256):
        sha(sha256);need(type(size) is int and 0<=size<=self.db.getlimit(sqlite3.SQLITE_LIMIT_LENGTH)-4096,'storage_blob_limit')
        old=self.db.execute('SELECT id,size FROM blobs WHERE sha256=?',(sha256,)).fetchone()
        if old:
            need(old[1]==size,'storage_blob_conflict')
            # Verify input even on dedup; a claimed digest is not accepted blindly.
            hashed=hashlib.sha256();remaining=size
            while remaining:
                raw=stream.read(min(CHUNK,remaining));need(type(raw) is bytes and 0<len(raw)<=min(CHUNK,remaining),'storage_blob_length')
                hashed.update(raw);remaining-=len(raw)
            need(stream.read(1)==b'' and hashed.hexdigest()==sha256,'storage_blob_digest')
            for _ in self.store.iter_blob(sha256):pass
            return sha256
        row=self.db.execute('INSERT INTO blobs(sha256,size,bytes) VALUES(?,?,zeroblob(?))',(sha256,size,size)).lastrowid
        self.accounting[0]+=size;self.accounting[1]+=1
        hashed=hashlib.sha256();remaining=size
        with self.db.blobopen('blobs','bytes',row) as blob:
            while remaining:
                raw=stream.read(min(CHUNK,remaining));need(type(raw) is bytes and 0<len(raw)<=min(CHUNK,remaining),'storage_blob_length')
                blob.write(raw);hashed.update(raw);remaining-=len(raw)
        need(stream.read(1)==b'' and hashed.hexdigest()==sha256,'storage_blob_digest')
        return sha256
    @mutation
    def put_snapshot(self,transaction_id,kind,phase,metadata_value,files,links,logical_sha256,*,parent=None):
        identity(transaction_id);identity(kind);identity(phase);sha(logical_sha256)
        if parent is not None:identity(parent)
        encoded_meta=self._meta(metadata_value);need(type(files) in (list,tuple) and type(links) is dict,'storage_snapshot_limit')
        size=2
        for item in files:
            need(type(item) is FileRef,'storage_file_metadata');item.validate();size+=len(canonical(item.value()))+1
            need(size<=MAX_DESCRIPTORS,'storage_descriptor_limit')
        for key,value in links.items():identity(key);need(type(value) is int and value>0,'storage_identity')
        need(len(canonical(links))<=MAX_DESCRIPTORS,'storage_descriptor_limit')
        existing=self.db.execute('SELECT kind,parent_transaction FROM transactions WHERE transaction_id=?',(transaction_id,)).fetchone()
        if existing is None:self.db.execute('INSERT INTO transactions VALUES(?,?,?,NULL)',(transaction_id,kind,parent))
        else:need(existing==(kind,parent),'storage_transaction_changed')
        encoded=dict(transaction_id=transaction_id,created_revision=self.revision,phase=phase,metadata=metadata_value,
            files=[item.value() for item in files],links=links,logical_sha256=logical_sha256)
        row=self.db.execute('INSERT INTO snapshots(transaction_id,created_revision,phase,metadata_sha256,logical_sha256,storage_sha256) VALUES(?,?,?,?,?,?)',
            (transaction_id,self.revision,phase,encoded_meta,logical_sha256,digest(canonical(encoded)))).lastrowid
        self.db.executemany('INSERT INTO snapshot_files VALUES(?,?,?,?,?,?,?,?,?)',[(row,n,f.kind,f.path,f.mode,f.uid,f.gid,f.before_sha256,f.after_sha256) for n,f in enumerate(files)])
        self.db.executemany('INSERT INTO snapshot_links VALUES(?,?,?)',[(row,k,v) for k,v in links.items()])
        self.db.execute('UPDATE transactions SET current_snapshot=? WHERE transaction_id=?',(row,transaction_id))
        self.accounting[3]+=1
        return row
    @mutation
    def archive(self,namespace,transaction_id,snapshot_id,receipt,logical_sha256):
        identity(namespace);identity(transaction_id);sha(logical_sha256);raw=self._meta(receipt)
        snapshot=self.store.snapshot(snapshot_id)
        need(snapshot is not None and snapshot.logical_sha256==logical_sha256,'storage_history_snapshot')
        value=dict(namespace=namespace,transaction_id=transaction_id,snapshot_id=snapshot_id,receipt=receipt,logical_sha256=logical_sha256)
        old=self.store.history(namespace,transaction_id)
        if old is not None:need(old==value,'storage_history_conflict');return old
        self.db.execute('INSERT INTO history VALUES(?,?,?,?,?,?)',(namespace,transaction_id,snapshot_id,raw,logical_sha256,digest(canonical(value))))
        self.accounting[4]+=1
        return value
    def _resource_write(self,kind,path,value,ordinal=None):
        resource_key(kind,path)
        previous=self.db.execute('SELECT revision,ordinal FROM resources_current WHERE kind=? AND path=?',(kind,path)).fetchone()
        duplicate=self.db.execute('SELECT kind,path,revision,ordinal,metadata_sha256,storage_sha256 FROM resource_versions WHERE kind=? AND path=? AND revision=?',(kind,path,self.revision)).fetchone()
        if duplicate is not None:
            need(self.store._resource_value(duplicate)==value and (ordinal is None or ordinal==duplicate[3]),'storage_resource_conflict');return
        if value is None:
            need(ordinal is None,'storage_resource_order')
            if previous is None:return
            ordinal=previous[1]
        elif previous is not None:
            need(ordinal is None or ordinal==previous[1],'storage_resource_order');ordinal=previous[1]
        else:
            next_ordinal=self.db.execute('SELECT coalesce(max(ordinal)+1,0) FROM resource_order').fetchone()[0]
            need(ordinal is None or type(ordinal) is int and ordinal==next_ordinal,'storage_resource_order')
            ordinal=next_ordinal
            self.db.execute('INSERT INTO resource_order VALUES(?,?,?)',(ordinal,kind,path))
        key=None if value is None else self._meta(value)
        checksum=digest(canonical(dict(kind=kind,path=path,revision=self.revision,ordinal=ordinal,value=value)))
        self.db.execute('INSERT INTO resource_versions VALUES(?,?,?,?,?,?)',(kind,path,self.revision,ordinal,key,checksum))
        if value is None:self.db.execute('DELETE FROM resources_current WHERE kind=? AND path=?',(kind,path))
        else:self.db.execute('INSERT INTO resources_current VALUES(?,?,?,?) ON CONFLICT(kind,path) DO UPDATE SET revision=excluded.revision,ordinal=excluded.ordinal',(kind,path,self.revision,ordinal))
    @mutation
    def upsert_resource(self,kind,path,value,*,ordinal=None):
        metadata(value)
        need(value.get('kind')==kind and value.get('path')==path,'storage_resource_identity')
        self._resource_write(kind,path,value,ordinal)
    @mutation
    def remove_resource(self,kind,path):self._resource_write(kind,path,None)
    @mutation
    def set_root(self,metadata_value,refs):
        metadata(metadata_value);need(type(refs) is dict,'storage_root_limit')
        for key,value in refs.items():identity(key);need(type(value) is int and value>0,'storage_identity')
        need(len(canonical(refs))<=MAX_DESCRIPTORS,'storage_descriptor_limit')
        self.root_value=dict(metadata=json.loads(metadata(metadata_value)),refs=dict(refs))
    def _root(self):
        need(not self.failed,'storage_transaction_poisoned')
        if self.root_value is None:
            current=self.store.root();self.root_value=dict(metadata=current['metadata'],refs=current['refs'])
        value=self.root_value
        self.db.execute('INSERT INTO root_versions VALUES(?,?,?)',(self.revision,self._meta(value['metadata']),digest(canonical(value))))
        self.db.executemany('INSERT INTO root_refs VALUES(?,?,?)',[(self.revision,k,v) for k,v in value['refs'].items()])
