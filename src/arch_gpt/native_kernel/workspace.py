from __future__ import annotations
import ctypes, errno, hashlib, os, platform, stat, tempfile, threading
from dataclasses import dataclass
from pathlib import Path
from typing import Mapping
from .errors import ErrorCode, KernelError

AT_EMPTY_PATH=0x1000; AT_SYMLINK_NOFOLLOW=0x100; STATX_BASIC_STATS=0x07FF; STATX_MNT_ID=0x1000
RESOLVE_NO_XDEV=0x01; RESOLVE_NO_MAGICLINKS=0x02; RESOLVE_NO_SYMLINKS=0x04; RESOLVE_BENEATH=0x08
STRICT_RESOLVE=RESOLVE_NO_XDEV|RESOLVE_NO_MAGICLINKS|RESOLVE_NO_SYMLINKS|RESOLVE_BENEATH
RENAME_NOREPLACE=1; RENAME_EXCHANGE=2

class _OpenHow(ctypes.Structure): _fields_=[("flags",ctypes.c_uint64),("mode",ctypes.c_uint64),("resolve",ctypes.c_uint64)]
class _StatxTimestamp(ctypes.Structure): _fields_=[("tv_sec",ctypes.c_int64),("tv_nsec",ctypes.c_uint32),("__reserved",ctypes.c_int32)]
class _Statx(ctypes.Structure):
    _fields_=[("stx_mask",ctypes.c_uint32),("stx_blksize",ctypes.c_uint32),("stx_attributes",ctypes.c_uint64),("stx_nlink",ctypes.c_uint32),("stx_uid",ctypes.c_uint32),("stx_gid",ctypes.c_uint32),("stx_mode",ctypes.c_uint16),("__spare0",ctypes.c_uint16),("stx_ino",ctypes.c_uint64),("stx_size",ctypes.c_uint64),("stx_blocks",ctypes.c_uint64),("stx_attributes_mask",ctypes.c_uint64),("stx_atime",_StatxTimestamp),("stx_btime",_StatxTimestamp),("stx_ctime",_StatxTimestamp),("stx_mtime",_StatxTimestamp),("stx_rdev_major",ctypes.c_uint32),("stx_rdev_minor",ctypes.c_uint32),("stx_dev_major",ctypes.c_uint32),("stx_dev_minor",ctypes.c_uint32),("stx_mnt_id",ctypes.c_uint64),("__spare",ctypes.c_uint64*13)]

def _syscall_numbers()->tuple[int,int,int]:
    m=platform.machine().lower()
    if m in {"x86_64","amd64"}: return 437,332,316
    if m in {"aarch64","arm64"}: return 437,291,276
    raise OSError(errno.ENOSYS,f"unsupported syscall table: {m}")
def _syscall(number:int,*args)->int:
    libc=ctypes.CDLL(None,use_errno=True);libc.syscall.restype=ctypes.c_long
    result=libc.syscall(ctypes.c_long(number),*args)
    if result<0:
        err=ctypes.get_errno();raise OSError(err,os.strerror(err))
    return int(result)
def openat2(dir_fd:int,path:str,flags:int,mode:int=0,*,resolve:int=STRICT_RESOLVE)->int:
    if path.startswith("/") or "\x00" in path: raise KernelError(ErrorCode.CONTAINMENT_REJECTED,"absolute/NUL path forbidden")
    nr,_,_=_syscall_numbers();how=_OpenHow(flags=flags,mode=mode,resolve=resolve)
    return _syscall(nr,ctypes.c_int(dir_fd),ctypes.c_char_p(os.fsencode(path)),ctypes.byref(how),ctypes.c_size_t(ctypes.sizeof(how)))
def statx_mount_id(fd:int)->int:
    _,nr,_=_syscall_numbers();buf=_Statx();_syscall(nr,ctypes.c_int(fd),ctypes.c_char_p(b""),ctypes.c_int(AT_EMPTY_PATH|AT_SYMLINK_NOFOLLOW),ctypes.c_uint(STATX_BASIC_STATS|STATX_MNT_ID),ctypes.byref(buf))
    if not (buf.stx_mask&STATX_MNT_ID): raise OSError(errno.EOPNOTSUPP,"statx mount id unavailable")
    return int(buf.stx_mnt_id)
def renameat2(old_dir_fd:int,old:str,new_dir_fd:int,new:str,flags:int)->None:
    *_,nr=_syscall_numbers();_syscall(nr,ctypes.c_int(old_dir_fd),ctypes.c_char_p(os.fsencode(old)),ctypes.c_int(new_dir_fd),ctypes.c_char_p(os.fsencode(new)),ctypes.c_uint(flags))
def probe_filesystem_primitives()->tuple[bool,tuple[str,...]]:
    reasons=[];fd=None
    try:
        root=os.open("/",os.O_PATH|os.O_DIRECTORY|os.O_CLOEXEC)
        try:fd=openat2(root,"tmp",os.O_PATH|os.O_DIRECTORY|os.O_CLOEXEC);statx_mount_id(fd)
        finally:
            if fd is not None:os.close(fd)
            os.close(root)
        with tempfile.TemporaryDirectory() as td:
            d=os.open(td,os.O_RDONLY|os.O_DIRECTORY|os.O_CLOEXEC)
            try:
                a=os.open("a",os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_CLOEXEC,0o600,dir_fd=d);os.close(a)
                b=os.open("b",os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_CLOEXEC,0o600,dir_fd=d);os.close(b)
                renameat2(d,"a",d,"b",RENAME_EXCHANGE);renameat2(d,"a",d,"b",RENAME_EXCHANGE)
            finally:os.close(d)
    except OSError as exc: reasons.append(f"openat2_statx_or_renameat2_unavailable:{exc.errno}")
    return not reasons,tuple(reasons)

@dataclass(frozen=True,slots=True)
class WorkspaceAuthority:
    ref:str;generation:int;root_fd:int;mount_id:int
    @property
    def mount_identity(self)->str:return f"statx-mnt:{self.mount_id}"
class WorkspaceRegistry:
    def __init__(self,managed_roots:Mapping[str,Path])->None:
        self._roots={r:Path(p) for r,p in managed_roots.items()};self._active={};self._leases={};self._lock=threading.RLock()
    @staticmethod
    def _open_managed_root(path:Path)->tuple[int,int]:
        fd=os.open(path,os.O_RDONLY|os.O_DIRECTORY|os.O_CLOEXEC|getattr(os,"O_NOFOLLOW",0))
        try:return fd,statx_mount_id(fd)
        except Exception:os.close(fd);raise
    def open(self,ref:str,generation:int)->WorkspaceAuthority:
        if not ref or generation<1:raise KernelError(ErrorCode.INVALID_REQUEST,"invalid workspace binding")
        configured=self._roots.get(ref)
        if configured is None:raise KernelError(ErrorCode.UNAUTHORIZED_WORKSPACE,"workspace ref is not control-plane managed")
        fd,mnt=self._open_managed_root(configured);authority=WorkspaceAuthority(ref,generation,fd,mnt)
        with self._lock:
            current=self._active.get(ref)
            if current and generation<=current.generation:os.close(fd);raise KernelError(ErrorCode.UNAUTHORIZED_WORKSPACE,"workspace generation must advance")
            if current and self._leases.get((ref,current.generation),0):os.close(fd);raise KernelError(ErrorCode.POLICY_REJECTED,"workspace binding is active")
            if current:os.close(current.root_fd)
            self._active[ref]=authority
        return authority
    def get(self,ref,generation):
        with self._lock:
            cur=self._active.get(ref)
            if cur is None or cur.generation!=generation:raise KernelError(ErrorCode.UNAUTHORIZED_WORKSPACE,"workspace binding missing or stale")
            return cur
    def acquire(self,ref,generation):
        with self._lock:
            a=self.get(ref,generation);k=(ref,generation);self._leases[k]=self._leases.get(k,0)+1;return a
    def release(self,ref,generation):
        with self._lock:
            k=(ref,generation);n=self._leases.get(k,0)
            if n<=0:raise KernelError(ErrorCode.INTERNAL_ERROR,"workspace lease underflow")
            if n==1:self._leases.pop(k)
            else:self._leases[k]=n-1
    def close(self,ref,generation):
        with self._lock:
            cur=self._active.get(ref)
            if cur is None or cur.generation!=generation:raise KernelError(ErrorCode.UNAUTHORIZED_WORKSPACE,"stale workspace close")
            if self._leases.get((ref,generation),0):raise KernelError(ErrorCode.POLICY_REJECTED,"workspace binding is active")
            del self._active[ref]
        os.close(cur.root_fd)

_DIR_FLAGS=os.O_RDONLY|os.O_DIRECTORY|os.O_CLOEXEC|getattr(os,"O_NOFOLLOW",0)
_FILE_FLAGS=os.O_RDONLY|os.O_CLOEXEC|getattr(os,"O_NOFOLLOW",0)
@dataclass(frozen=True,slots=True)
class BaselineEntry:
    kind:str;dev:int;ino:int;mode:int;nlink:int;uid:int;gid:int;size:int;mtime_ns:int;ctime_ns:int;sha256:str=""
class PublishApplyError(RuntimeError):pass

def _copy_regular(src, dst, *, digest=None):
    while chunk := os.read(src, 1024 * 1024):
        view = memoryview(chunk)
        while view:
            count = os.write(dst, view)
            if count == 0:
                raise OSError(errno.EIO, "short workspace write")
            if digest is not None:
                digest.update(view[:count])
            view = view[count:]

def _same_file_at(parent, name, fd):
    try:
        return os.path.samestat(os.fstat(fd), os.stat(name, dir_fd=parent, follow_symlinks=False))
    except FileNotFoundError:
        return False

def _stable_file_snapshot(fd):
    st=os.fstat(fd);return st.st_dev,st.st_ino,st.st_size,st.st_mtime_ns,st.st_ctime_ns
def _sha256_fd(fd):
    h=hashlib.sha256();off=0
    while True:
        c=os.pread(fd,1024*1024,off)
        if not c:break
        h.update(c);off+=len(c)
    return h.hexdigest()
def _baseline_entry(kind,st,sha256=""):
    return BaselineEntry(kind,st.st_dev,st.st_ino,st.st_mode,st.st_nlink,st.st_uid,st.st_gid,st.st_size,st.st_mtime_ns,st.st_ctime_ns,sha256)

def _entry_matches(entry:BaselineEntry,fd:int,expected_mount:int,*,after_rename:bool=False)->bool:
    """Match the exact baseline leaf.

    renameat2 on Linux updates ctime of the renamed inode. For a displaced
    post-rename leaf we therefore compare every baseline field except ctime,
    while retaining dev+ino, mode/ownership/link count, size/mtime and content
    digest. The same leaf is fully checked including ctime immediately before
    the atomic rename, and its descriptor remains open across the syscall.
    """
    try:
        if statx_mount_id(fd)!=expected_mount:return False
        st=os.fstat(fd)
        if entry.kind=="file":
            if not stat.S_ISREG(st.st_mode) or st.st_nlink!=1:return False
            actual=(st.st_dev,st.st_ino,st.st_mode,st.st_nlink,st.st_uid,st.st_gid,st.st_size,st.st_mtime_ns)
            expected=(entry.dev,entry.ino,entry.mode,entry.nlink,entry.uid,entry.gid,entry.size,entry.mtime_ns)
            if actual!=expected:return False
            if not after_rename and st.st_ctime_ns!=entry.ctime_ns:return False
            return _sha256_fd(fd) == entry.sha256 and os.fstat(fd).st_ctime_ns == st.st_ctime_ns
        if not stat.S_ISDIR(st.st_mode):return False
        actual=(st.st_dev,st.st_ino,st.st_mode,st.st_uid,st.st_gid)
        expected=(entry.dev,entry.ino,entry.mode,entry.uid,entry.gid)
        if actual!=expected:return False
        if not after_rename and (st.st_nlink,st.st_mtime_ns,st.st_ctime_ns)!=(entry.nlink,entry.mtime_ns,entry.ctime_ns):return False
        return True
    except OSError:return False

class WorkspaceMaterializer:
    def __init__(self,private_parent:Path)->None:
        self.private_parent=private_parent;self.private_parent.mkdir(parents=True,exist_ok=True,mode=0o700);os.chmod(self.private_parent,0o700)
    @staticmethod
    def _assert_mount(fd,expected):
        if statx_mount_id(fd)!=expected:raise KernelError(ErrorCode.CONTAINMENT_REJECTED,"unidentified mount boundary traversal")
    def allocate_mountpoint(self,operation_id):
        p=Path(tempfile.mkdtemp(prefix=f"climax-{operation_id}-",dir=self.private_parent));os.chmod(p,0o700);return p
    @staticmethod
    def release_mountpoint(p):
        try:p.rmdir();return True
        except OSError:return False
    def _snapshot_tree(self,root_fd,mount_id):
        self._assert_mount(root_fd,mount_id);m={"":_baseline_entry("dir",os.fstat(root_fd))};self._snapshot_dir(root_fd,mount_id,"",m);return m
    def _snapshot_dir(self,dir_fd,mount_id,prefix,manifest):
        for name in sorted(os.listdir(dir_fd)):
            if name in (".","..") or "/" in name or "\x00" in name:raise KernelError(ErrorCode.CONTAINMENT_REJECTED,"invalid workspace entry name")
            rel=f"{prefix}/{name}" if prefix else name;st=os.stat(name,dir_fd=dir_fd,follow_symlinks=False)
            if stat.S_ISDIR(st.st_mode):
                child=openat2(dir_fd,name,_DIR_FLAGS)
                try:self._assert_mount(child,mount_id);manifest[rel]=_baseline_entry("dir",os.fstat(child));self._snapshot_dir(child,mount_id,rel,manifest)
                finally:os.close(child)
            else:
                if not stat.S_ISREG(st.st_mode) or st.st_nlink!=1:raise KernelError(ErrorCode.CONTAINMENT_REJECTED,f"special/hard-linked object rejected: {rel}")
                fd=openat2(dir_fd,name,_FILE_FLAGS)
                try:
                    self._assert_mount(fd,mount_id);opened=os.fstat(fd)
                    if not stat.S_ISREG(opened.st_mode) or opened.st_nlink!=1:raise KernelError(ErrorCode.CONTAINMENT_REJECTED,f"mutable alias rejected: {rel}")
                    manifest[rel]=_baseline_entry("file",opened,_sha256_fd(fd))
                finally:os.close(fd)
    def materialize_into(self,authority,private_root_fd):
        source=os.dup(authority.root_fd)
        try:
            baseline=self._snapshot_tree(source,authority.mount_id);self._copy_dir(source,private_root_fd,authority.mount_id);os.fsync(private_root_fd)
            if self._snapshot_tree(source,authority.mount_id)!=baseline:raise KernelError(ErrorCode.CONTAINMENT_REJECTED,"canonical workspace changed during materialization")
            return baseline
        finally:os.close(source)
    def _private_manifest(self,fd,prefix=""):
        m={}
        for name in sorted(os.listdir(fd)):
            rel=f"{prefix}/{name}" if prefix else name;st=os.stat(name,dir_fd=fd,follow_symlinks=False)
            if stat.S_ISDIR(st.st_mode):
                child=openat2(fd,name,_DIR_FLAGS)
                try:m[rel]="dir";m.update(self._private_manifest(child,rel))
                finally:os.close(child)
            else:
                if not stat.S_ISREG(st.st_mode) or st.st_nlink!=1:raise KernelError(ErrorCode.CONTAINMENT_REJECTED,f"special object cannot be published: {rel}")
                m[rel]="file"
        return m
    @staticmethod
    def _open_parent(root_fd,rel):
        parent,_,leaf=rel.rpartition("/")
        if not leaf:raise KernelError(ErrorCode.INTERNAL_ERROR,"invalid publication path")
        return (os.dup(root_fd) if not parent else openat2(root_fd,parent,_DIR_FLAGS)),leaf
    def _mutation_hook(self,rel:str)->None:
        """Test seam immediately before the atomic leaf mutation."""
        return None
    @staticmethod
    def _tmp_name(operation_id:str,rel:str,kind:str)->str:
        return f".climax-{kind}-{hashlib.sha256((operation_id+'\0'+rel).encode()).hexdigest()[:24]}"
    def _restore_moved(self,parent_fd,tmp,leaf)->bool:
        try:renameat2(parent_fd,tmp,parent_fd,leaf,RENAME_NOREPLACE);os.fsync(parent_fd);return True
        except OSError:return False
    @staticmethod
    def _parent_rel(rel:str)->str:
        return rel.rpartition("/")[0]
    def _verify_refresh_owned_parent(self,parent_fd,parent_rel,baseline,deleted,mount_id,deleted_kind):
        """Refresh only metadata caused by this publisher's committed deletion.

        The parent is exact-matched immediately before mutation. After the
        deletion we prove its identity/mode/owner and expected link-count
        transition, then re-verify the complete immediate child namespace and
        every surviving child inode/content against the operation-local
        expected baseline. Only after those checks do we accept the exact new
        directory timestamps as the next CAS baseline. External namespace or
        inode races therefore remain fail-closed.
        """
        prior=baseline.get(parent_rel)
        if prior is None or prior.kind!="dir":raise KernelError(ErrorCode.STALE_FENCING_GENERATION,f"canonical parent baseline missing: {parent_rel or '/'}")
        self._assert_mount(parent_fd,mount_id);st=os.fstat(parent_fd)
        identity=(st.st_dev,st.st_ino,st.st_mode,st.st_uid,st.st_gid)
        expected_identity=(prior.dev,prior.ino,prior.mode,prior.uid,prior.gid)
        expected_nlink=prior.nlink-(1 if deleted_kind=="dir" else 0)
        if identity!=expected_identity or st.st_nlink!=expected_nlink:
            raise KernelError(ErrorCode.STALE_FENCING_GENERATION,f"canonical parent changed during deletion: {parent_rel or '/'}")
        expected_children={}
        for path,entry in baseline.items():
            if not path or path in deleted:continue
            parent,_,leaf=path.rpartition("/")
            if parent==parent_rel:expected_children[leaf]=(path,entry)
        if set(os.listdir(parent_fd))!=set(expected_children):
            raise KernelError(ErrorCode.STALE_FENCING_GENERATION,f"canonical parent namespace changed during deletion: {parent_rel or '/'}")
        for leaf,(path,entry) in expected_children.items():
            child=openat2(parent_fd,leaf,_FILE_FLAGS if entry.kind=="file" else _DIR_FLAGS)
            try:
                if not _entry_matches(entry,child,mount_id):
                    raise KernelError(ErrorCode.STALE_FENCING_GENERATION,f"canonical sibling changed during deletion: {path}")
            finally:os.close(child)
        baseline[parent_rel]=_baseline_entry("dir",os.fstat(parent_fd))
    def _delete_missing(self,dst_fd,baseline,private,operation_id,mount_id,progress):
        missing=[p for p in baseline if p and p not in private];deleted=set()
        for rel in sorted(missing,key=lambda v:(v.count('/'),len(v)),reverse=True):
            entry=baseline[rel];parent_rel=self._parent_rel(rel);parent_fd,leaf=self._open_parent(dst_fd,rel);tmp=self._tmp_name(operation_id,rel,"del")
            current=None
            try:
                parent_entry=baseline.get(parent_rel)
                if parent_entry is None or parent_entry.kind!="dir" or not _entry_matches(parent_entry,parent_fd,mount_id):
                    raise KernelError(ErrorCode.STALE_FENCING_GENERATION,f"canonical deletion parent changed: {parent_rel or '/'}")
                current=openat2(parent_fd,leaf,_FILE_FLAGS if entry.kind=="file" else _DIR_FLAGS)
                if not _entry_matches(entry,current,mount_id):
                    raise KernelError(ErrorCode.STALE_FENCING_GENERATION,f"canonical deletion identity changed: {rel}")
                self._mutation_hook(rel)
                try:renameat2(parent_fd,leaf,parent_fd,tmp,RENAME_NOREPLACE)
                except OSError as exc:
                    if exc.errno in (errno.ENOENT,errno.EEXIST):raise KernelError(ErrorCode.STALE_FENCING_GENERATION,f"canonical deletion leaf changed: {rel}") from exc
                    raise
                moved=None
                try:
                    moved=openat2(parent_fd,tmp,_FILE_FLAGS if entry.kind=="file" else _DIR_FLAGS)
                    if not _entry_matches(entry,moved,mount_id,after_rename=True) or (os.fstat(moved).st_dev,os.fstat(moved).st_ino)!=(os.fstat(current).st_dev,os.fstat(current).st_ino):
                        os.close(moved);moved=None
                        if not self._restore_moved(parent_fd,tmp,leaf):raise PublishApplyError("failed to restore stale deletion leaf")
                        raise KernelError(ErrorCode.STALE_FENCING_GENERATION,f"canonical deletion identity changed at commit: {rel}")
                finally:
                    if moved is not None:os.close(moved)
                try:
                    if entry.kind=="file":os.unlink(tmp,dir_fd=parent_fd)
                    else:os.rmdir(tmp,dir_fd=parent_fd)
                    os.fsync(parent_fd);progress["committed"]=True;deleted.add(rel)
                    self._verify_refresh_owned_parent(parent_fd,parent_rel,baseline,deleted,mount_id,entry.kind)
                except OSError as exc:
                    if self._restore_moved(parent_fd,tmp,leaf):raise KernelError(ErrorCode.STALE_FENCING_GENERATION,f"canonical deletion subtree changed: {rel}") from exc
                    raise PublishApplyError("canonical deletion became uncertain") from exc
            finally:
                if current is not None:os.close(current)
                os.close(parent_fd)
    def publish_from(self,private_root_fd,authority,operation_id,baseline):
        private=self._private_manifest(private_root_fd)
        for rel,kind in private.items():
            prior=baseline.get(rel)
            if prior is not None and prior.kind!=kind:raise KernelError(ErrorCode.CONTAINMENT_REJECTED,f"effect object type replacement rejected: {rel}")
        dst=os.dup(authority.root_fd)
        try:
            self._assert_mount(dst,authority.mount_id)
            if self._snapshot_tree(dst,authority.mount_id)!=baseline:raise KernelError(ErrorCode.STALE_FENCING_GENERATION,"canonical workspace changed after materialization")
            expected=dict(baseline);progress={"committed":False}
            try:
                self._delete_missing(dst,expected,private,operation_id,authority.mount_id,progress)
                self._publish_dir(private_root_fd,dst,operation_id,authority.mount_id,expected,"",progress)
                os.fsync(dst)
            except KernelError as exc:
                if progress["committed"]:raise PublishApplyError("canonical reconciliation partially applied before stale conflict") from exc
                raise
            except BaseException as exc:raise PublishApplyError("canonical reconciliation became uncertain") from exc
        finally:os.close(dst)
    def _copy_dir(self,src,dst,source_mount):
        for name in sorted(os.listdir(src)):
            if name in (".","..") or "/" in name or "\x00" in name:raise KernelError(ErrorCode.CONTAINMENT_REJECTED,"invalid workspace entry name")
            before=os.stat(name,dir_fd=src,follow_symlinks=False)
            if stat.S_ISDIR(before.st_mode):
                cs=openat2(src,name,_DIR_FLAGS)
                try:
                    self._assert_mount(cs,source_mount)
                    try:os.mkdir(name,mode=stat.S_IMODE(before.st_mode)&0o777,dir_fd=dst)
                    except FileExistsError:pass
                    cd=openat2(dst,name,_DIR_FLAGS)
                    try:self._copy_dir(cs,cd,source_mount);os.fsync(cd)
                    finally:os.close(cd)
                finally:os.close(cs)
            else:
                if not stat.S_ISREG(before.st_mode) or before.st_nlink!=1:raise KernelError(ErrorCode.CONTAINMENT_REJECTED,f"special/hard-linked object rejected: {name}")
                sf=openat2(src,name,_FILE_FLAGS)
                try:
                    self._assert_mount(sf,source_mount);opened=os.fstat(sf)
                    if (opened.st_dev,opened.st_ino)!=(before.st_dev,before.st_ino) or opened.st_nlink!=1:raise KernelError(ErrorCode.CONTAINMENT_REJECTED,f"source changed during open: {name}")
                    snap=_stable_file_snapshot(sf);df=openat2(dst,name,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_CLOEXEC,stat.S_IMODE(opened.st_mode)&0o777)
                    try:_copy_regular(sf,df);os.fsync(df)
                    finally:os.close(df)
                    if _stable_file_snapshot(sf)!=snap:raise KernelError(ErrorCode.CONTAINMENT_REJECTED,f"source mutated during materialization: {name}")
                finally:os.close(sf)
    def _publish_dir(self,src,dst,operation_id,mount_id,baseline,prefix,progress):
        for name in sorted(os.listdir(src)):
            rel=f"{prefix}/{name}" if prefix else name;st=os.stat(name,dir_fd=src,follow_symlinks=False);prior=baseline.get(rel)
            if stat.S_ISDIR(st.st_mode):
                if prior is None:
                    self._mutation_hook(rel)
                    try:
                        os.mkdir(name,mode=stat.S_IMODE(st.st_mode)&0o777,dir_fd=dst)
                        progress["committed"] = True
                    except FileExistsError as exc:raise KernelError(ErrorCode.STALE_FENCING_GENERATION,f"canonical directory concurrently created: {rel}") from exc
                elif prior.kind!="dir":raise KernelError(ErrorCode.STALE_FENCING_GENERATION,f"canonical directory type changed: {rel}")
                cs = openat2(src, name, _DIR_FLAGS)
                cd = None
                try:
                    cd = openat2(dst, name, _DIR_FLAGS)
                    self._assert_mount(cd,mount_id)
                    if prior is not None and not _entry_matches(prior,cd,mount_id):raise KernelError(ErrorCode.STALE_FENCING_GENERATION,f"canonical directory identity changed: {rel}")
                    self._publish_dir(cs,cd,operation_id,mount_id,baseline,rel,progress);os.fsync(cd)
                    if not _same_file_at(dst, name, cd):
                        raise PublishApplyError(f"canonical directory replaced during publication: {rel}")
                finally:
                    os.close(cs)
                    if cd is not None:
                        os.close(cd)
                continue
            if not stat.S_ISREG(st.st_mode) or st.st_nlink!=1:raise KernelError(ErrorCode.CONTAINMENT_REJECTED,f"special object cannot be published: {rel}")
            tmp = self._tmp_name(operation_id, rel, "put")
            sf = openat2(src, name, _FILE_FLAGS)
            staged = prior_fd = prepared = None
            digest = hashlib.sha256()
            try:
                snap = _stable_file_snapshot(sf)
                staged = openat2(dst, tmp, os.O_RDWR | os.O_CREAT | os.O_EXCL | os.O_CLOEXEC, stat.S_IMODE(st.st_mode) & 0o777)
                # The intended bytes come from the private source, never the staging name.
                _copy_regular(sf, staged, digest=digest)
                prepared = _baseline_entry("file", os.fstat(staged), digest.hexdigest())
                os.fsync(staged)
                if _stable_file_snapshot(sf) != snap or not _same_file_at(src, name, sf):
                    raise KernelError(ErrorCode.CONTAINMENT_REJECTED, f"private effect mutated during publish: {rel}")
                if prior is not None:
                    if prior.kind!="file":raise KernelError(ErrorCode.STALE_FENCING_GENERATION,f"canonical leaf type changed: {rel}")
                    prior_fd=openat2(dst,name,_FILE_FLAGS)
                    if not _entry_matches(prior,prior_fd,mount_id):raise KernelError(ErrorCode.STALE_FENCING_GENERATION,f"canonical leaf identity changed before commit: {rel}")
                self._mutation_hook(rel)
                if not _entry_matches(prepared, staged, mount_id) or not _same_file_at(dst, tmp, staged):
                    raise KernelError(ErrorCode.STALE_FENCING_GENERATION, f"staged file changed: {rel}")
                try:
                    renameat2(dst, tmp, dst, name, RENAME_NOREPLACE if prior is None else RENAME_EXCHANGE)
                except OSError as exc:
                    if prior is None and exc.errno != errno.EEXIST:
                        raise
                    raise KernelError(ErrorCode.STALE_FENCING_GENERATION, f"canonical leaf changed: {rel}") from exc
                # The displaced original must stay unchanged while we read the new file.
                displaced = _stable_file_snapshot(prior_fd) if prior is not None else None
                displaced_ok = prior is None or _entry_matches(prior, prior_fd, mount_id, after_rename=True)
                published_ok = _entry_matches(prepared, staged, mount_id, after_rename=True)
                if not _same_file_at(dst, name, staged) or (prior is not None and not _same_file_at(dst, tmp, prior_fd)):
                    raise PublishApplyError(f"workspace name changed during publication: {rel}")
                if prior is not None and _stable_file_snapshot(prior_fd) != displaced:
                    displaced_ok = False
                if not published_ok or not displaced_ok:
                    # Restore the prior namespace but retain any disputed staging bytes.
                    try:
                        if prior is None:
                            renameat2(dst, name, dst, tmp, RENAME_NOREPLACE)
                        else:
                            renameat2(dst, tmp, dst, name, RENAME_EXCHANGE)
                        os.fsync(dst)
                    except OSError as exc:
                        raise PublishApplyError(f"failed to rollback stale canonical leaf: {rel}") from exc
                    raise KernelError(ErrorCode.STALE_FENCING_GENERATION, f"workspace file changed at commit: {rel}")
                if prior is not None:
                    os.unlink(tmp, dir_fd=dst)
                os.fsync(dst)
                progress["committed"] = True
            except BaseException:
                if staged is not None:
                    # For an interrupted copy, only the prefix actually written is ours.
                    owned = prepared or _baseline_entry("file", os.fstat(staged), digest.hexdigest())
                    if _entry_matches(owned, staged, mount_id, after_rename=True) and _same_file_at(dst, tmp, staged):
                        os.unlink(tmp, dir_fd=dst)
                raise
            finally:
                if staged is not None:
                    os.close(staged)
                if prior_fd is not None:
                    os.close(prior_fd)
                os.close(sf)
