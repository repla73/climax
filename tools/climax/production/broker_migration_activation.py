"""Read-only M6 handoff of the existing stopped-cohort migration.

Root records bind the original request and five inherited open descriptions.
Actual SQL, historical equivalence, capacity and quiescence remain native-owner
proofs; this adapter cannot turn an unfinished operation into a terminal one.
"""
from contextlib import ExitStack
import fcntl
import hashlib
import json
import os
from pathlib import Path
import stat

ROOT_GUARD=Path('/etc/climax-broker-migration-in-progress.json')
INSTALLER_LOCK=Path('/etc/climax/broker-migration-writer.lock')
LEASE_ENV=('CLIMAX_INSTALLER_LEASE_FD','CLIMAX_HOST_CUSTODY_FD','CLIMAX_MIGRATION_WRITER_FD',
           'CLIMAX_MIGRATION_SOURCE_FD','CLIMAX_MIGRATION_CANDIDATE_FD')


def need(ok,code):
    if not ok:raise ValueError(code)


def canonical(value):
    return json.dumps(value,sort_keys=True,separators=(',',':'),ensure_ascii=False,allow_nan=False).encode()


def identity(m):
    return dict(dev=m.st_dev,ino=m.st_ino,uid=m.st_uid,gid=m.st_gid,mode=m.st_mode,links=m.st_nlink,bytes=m.st_size)


def stamp(m):
    return (*identity(m).values(),m.st_mtime_ns,m.st_ctime_ns)


def directory_stamp(path):
    m=path.lstat()
    need(stat.S_ISDIR(m.st_mode),'migration_directory')
    return (m.st_dev,m.st_ino,m.st_uid,m.st_gid,m.st_mode)


def absolute(value):
    need(isinstance(value,str) and value.startswith('/') and value==str(Path(value))
         and all(part not in ('.','..') for part in Path(value).parts[1:]),'migration_path')
    return Path(value)


class RootRecord:
    """Same immutable root-path trust anchor as native ProtectedRootRecord."""
    def __init__(self,path,schema,stack):
        self.path=absolute(str(path));self.parents={}
        need(self.path.resolve(strict=True)==self.path,'migration_bridge_path')
        for parent in self.path.parents:
            m=parent.lstat()
            need(stat.S_ISDIR(m.st_mode) and m.st_uid==0
                 and (m.st_mode&0o022==0 or m.st_mode&stat.S_ISVTX),'migration_bridge_custody')
            self.parents[parent]=directory_stamp(parent)
        before=self.path.lstat()
        need(stat.S_ISREG(before.st_mode) and before.st_uid==0 and before.st_nlink==1
             and stat.S_IMODE(before.st_mode) in (0o400,0o444) and 0<before.st_size<=1048576,'migration_bridge_custody')
        self.fd=os.open(self.path,os.O_RDONLY|os.O_NOFOLLOW|os.O_CLOEXEC|os.O_NONBLOCK)
        stack.callback(os.close,self.fd);self.stamp=stamp(before)
        need(stamp(os.fstat(self.fd))==self.stamp,'migration_bridge_changed')
        raw=b''
        while len(raw)<=1048576:
            part=os.read(self.fd,min(65536,1048577-len(raw)))
            if not part:break
            raw+=part
        self.value=json.loads(raw);self.digest=hashlib.sha256(raw).hexdigest()
        need(len(raw)==before.st_size and canonical(self.value)==raw
             and self.value.get('schema')==schema,'migration_bridge_schema')
        self.reference=dict(custody='climax.root-custody-record/1',path=str(self.path),
                            sha256=self.digest,identity={k:v for k,v in identity(before).items() if k!='bytes'})
        self.check()

    def check(self):
        need(all(directory_stamp(p)==v for p,v in self.parents.items())
             and stamp(self.path.lstat())==stamp(os.fstat(self.fd))==self.stamp,'migration_bridge_changed')


class Admission:
    def __init__(self,root,intent_path,request):
        self.stack=ExitStack()
        try:
            need(os.getuid()==os.geteuid()!=0,'migration_native_owner_required')
            self.root=absolute(str(root));self.request=request;self.fds={};self.pins=[]
            self.guard=RootRecord(ROOT_GUARD,'climax.broker-migration-guard/1',self.stack)
            g=self.guard.value
            need(set(g)=={'schema','transaction_id','state','intent','installer_lease'}
                 and g['intent']==str(intent_path) and g['state']==str(root/'state'),'migration_original_intent_required')
            self.intent=RootRecord(intent_path,'climax.broker-migration-intent/1',self.stack);v=self.intent.value
            self.activation=RootRecord(Path(intent_path).with_suffix('.activation.json'),'climax.broker-migration-activation/1',self.stack)
            a=self.activation.value
            need(set(a)=={'schema','intent','bridge','original_fence','request'}
                 and a['intent']==self.intent.reference and a['request']==request
                 and v['guard_sha256']==self.guard.digest and v['installer_lease']==g['installer_lease']
                 and v['state']==g['state'] and v['transaction_id']==g['transaction_id']==request['transaction_id']
                 and request['current']==request['candidate']==v['reader']['release_sha256']
                 and request['fallback'] is None and request['mode'] in ('active','recovery_only'),
                 'migration_activation_original_request')
            self.bridge=RootRecord(a['bridge']['path'],'climax.broker-store-migration-bridge/1',self.stack)
            need(self.bridge.reference==a['bridge'] and self.bridge.value['transaction_id']==v['transaction_id']
                 and self.bridge.value['owner']==v['owner'] and self.bridge.value['reader']==v['reader'],
                 'migration_activation_bridge')
            self.fence=dict(schema='climax.broker-migration-fence/1',transaction_id=v['transaction_id'],
                            intent=str(intent_path),guard_sha256=self.guard.digest)
            need(hashlib.sha256(canonical(self.fence)).hexdigest()==v['lifecycle']['fence_sha256']==a['original_fence']['sha256'],
                 'migration_activation_fence')
            paths=[INSTALLER_LOCK,root/'run/launcher.lock',root/'lifecycle/writer.lock',
                   absolute(v['retained_source'])/'writer.lock',root/'state/broker/writer.lock']
            expected=[v['installer_lease'],None,v['lifecycle']['writer'],
                      v['source']['files']['writer.lock']['identity'],v['candidate']['files']['writer.lock']]
            for name,path,pin in zip(LEASE_ENV,paths,expected):
                raw=os.environ.get(name,'')
                need(raw.isascii() and raw.isdecimal() and int(raw)>=3,'migration_inherited_lease_required')
                fd=os.dup(int(raw));self.stack.callback(os.close,fd);self.fds[name]=fd
                m=os.fstat(fd);observed=identity(m)
                need(stat.S_ISREG(m.st_mode) and m.st_nlink==1 and m.st_size==0 and stat.S_IMODE(m.st_mode)==0o600
                     and m.st_uid==(0 if name==LEASE_ENV[0] else os.geteuid())
                     and (pin is None or observed==pin),'migration_writer_changed')
                mode=fcntl.fcntl(fd,fcntl.F_GETFL)&os.O_ACCMODE
                need(mode in (os.O_RDONLY,os.O_RDWR) if name==LEASE_ENV[1] else mode==os.O_RDONLY,
                     'migration_writer_changed')
                self.pins.append((path,fd,stamp(m)))
                fcntl.flock(fd,fcntl.LOCK_EX|fcntl.LOCK_NB)
            self.parents={p:directory_stamp(p) for p in [root,root/'run',root/'lifecycle',root/'state',
                absolute(v['retained_source']),root/'state/broker']}
            need([list(self.parents[p]) for p in [root,root/'lifecycle']]==v['lifecycle']['parents'],
                 'migration_lifecycle_changed')
            for p,pin in [(absolute(v['retained_source']),v['source']['root']),(root/'state/broker',v['candidate']['root'])]:
                observed=identity(p.lstat())
                need(all(observed[k]==pin[k] for k in ['dev','ino','uid','gid','mode']),'migration_owner_changed')
            self.check()
        except BaseException:
            self.stack.close();raise

    def __enter__(self):return self
    def __exit__(self,*args):self.stack.close()

    def check(self):
        for record in [self.guard,self.intent,self.activation,self.bridge]:record.check()
        need(all(directory_stamp(p)==v for p,v in self.parents.items())
             and all(stamp(path.lstat())==stamp(os.fstat(fd))==pin for path,fd,pin in self.pins),
             'migration_writer_changed')

    def original_fence(self,path):
        self.check()
        try:m=path.lstat()
        except FileNotFoundError:return False
        if identity(m)!=self.activation.value['original_fence']['identity']:return False
        need(stat.S_ISREG(m.st_mode) and m.st_size<=16384,'migration_activation_fence')
        need(path.read_bytes()==canonical(self.fence),'migration_activation_fence')
        self.check();return True

    def inspection(self,root,enrollment,compatibility):
        self.check();need(root==self.root and enrollment==root/'config/enrollment.json','migration_enrollment_path')
        return dict(intent=str(self.intent.path),owner=self.intent.value['owner'],
            bridge={k:self.bridge.reference[k] for k in ['path','sha256']},
            enrollment=str(enrollment),compatibility=compatibility)

    def handoff(self):
        self.check()
        return dict(intent=str(self.intent.path),env={name:str(fd) for name,fd in self.fds.items()},fds=tuple(self.fds.values()))
