"""Read-only isolation and input checks retained for migration fixtures and older package readers."""
import os,sys,json,time,subprocess,fcntl,hashlib,re
from pathlib import Path

_CONTROLLER_BINDINGS=(('/etc','etc'),('/opt/climax','opt-climax'),
 ('/var/lib/climax','var-lib-climax'),('/run','run'),
 ('/usr/local/bin','usr-local-bin'),('/usr/libexec/climax','usr-libexec-climax'))

def _controller_need(condition,code):
 if not condition:raise RuntimeError(code)

def _controller_json(raw):
 def pairs(rows):
  result={}
  for key,value in rows:
   _controller_need(key not in result,'controller_duplicate_key');result[key]=value
  return result
 return json.loads(raw,object_pairs_hook=pairs,
  parse_constant=lambda _:(_ for _ in ()).throw(ValueError('controller_nonfinite')))

def _controller_path(raw):
 path=Path(raw)
 _controller_need(path.is_absolute() and path.resolve(strict=True)==path,'controller_canonical_path')
 return path

def _controller_read(reference,*,root_owned=False,executable=False):
 import stat
 _controller_need(type(reference) is dict and set(reference)=={'path','sha256'}
  and re.fullmatch('[0-9a-f]{64}',reference['sha256']) is not None,'controller_reference')
 path=_controller_path(reference['path'])
 fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_CLOEXEC)
 try:
  before=os.fstat(fd)
  _controller_need(stat.S_ISREG(before.st_mode) and (before.st_nlink==1 or executable and not root_owned)
   and not before.st_mode&0o022 and (not root_owned or before.st_uid==0),
   'controller_file_custody')
  if executable:_controller_need(before.st_mode&0o111,'controller_executable')
  else:_controller_need(before.st_size<=1048576,'controller_record_bound')
  digest=hashlib.sha256();parts=[]
  while True:
   raw=os.read(fd,1048576)
   if not raw:break
   digest.update(raw)
   if not executable:parts.append(raw)
  after=os.fstat(fd)
  _controller_need((before.st_dev,before.st_ino,before.st_size,before.st_mtime_ns,before.st_ctime_ns)==
   (after.st_dev,after.st_ino,after.st_size,after.st_mtime_ns,after.st_ctime_ns)
   and digest.hexdigest()==reference['sha256'],'controller_file_changed')
  return path,None if executable else b''.join(parts)
 finally:os.close(fd)

def _controller_directory_pin(path):
 import stat
 path=Path(path)
 fd=os.open(path,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW|os.O_CLOEXEC)
 try:
  info=os.fstat(fd);named=path.lstat()
  pin=lambda m:dict(dev=m.st_dev,ino=m.st_ino,uid=m.st_uid,gid=m.st_gid,mode=m.st_mode)
  _controller_need(stat.S_ISDIR(info.st_mode) and info.st_uid==info.st_gid==0 and
   stat.S_IMODE(info.st_mode) in (0o700,0o755) and pin(info)==pin(named),
   'controller_observation_boundary_custody')
  return pin(info)
 finally:os.close(fd)

def _controller_runtime_backing(epoch):
 _controller_need(type(epoch) is str and re.fullmatch('[0-9a-f]{32}',epoch) is not None,
  'controller_runtime_epoch')
 return 'run-'+epoch

def _controller_budget_descendants(mounts,root,loop,runtime_mounts):
 # All protected paths are fixed, whitespace-free paths. Decode mountinfo's
 # mandatory escapes before comparisons so escaped descendants cannot evade us.
 def unescape(value):
  return re.sub(r"\\(040|011|012|134)",lambda m:chr(int(m[1],8)),value)
 protected=[Path(root),*(Path(live) for live,_ in _CONTROLLER_BINDINGS)]
 material=[]
 for row in mounts.values():
  point=Path(unescape(row[4]))
  if not any(point!=base and point.is_relative_to(base) for base in protected):continue
  separator=row.index('-')
  # The fixed systemd 259 unit creates these two mounts. Both must sit directly
  # on its authenticated /run and remain read-only. No other /run subtree is admitted.
  if int(row[0]) in runtime_mounts:
   continue
  source=unescape(row[separator+2])
  # material_volume mounts through a held device FD. mountinfo retains the
  # spelling used at mount time; the FD number is not a current pathname.
  _controller_need(str(point)=='/var/lib/climax/materials' and row[2]=='7:'+str(loop)
   and unescape(row[3])=='/' and row[separator+1]=='ext4'
   and (source=='/dev/loop'+str(loop) or re.fullmatch(r'/proc/self/fd/[0-9]+',source) is not None)
   and {'nosuid','nodev','noatime'}<=set(row[5].split(',')),
   'controller_budget_unexpected_descendant_mount')
  material.append(int(row[0]))
 _controller_need(len(material)<=1,'controller_budget_duplicate_material_mount')
 return material

def _controller_mount_table():
 return {int(row[0]):row for row in (line.split() for line in Path('/proc/self/mountinfo').read_text().splitlines())}

def _controller_mount_for_fd(fd,mounts):
 rows=dict(line.split(':',1) for line in Path('/proc/self/fdinfo/'+str(fd)).read_text().splitlines())
 ident=int(rows['mnt_id'].strip())
 _controller_need(ident in mounts,'controller_budget_mount_missing')
 return mounts[ident]

def _controller_mount_at(path,mounts):
 fd=os.open(path,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW|os.O_CLOEXEC)
 try:return _controller_mount_for_fd(fd,mounts)
 finally:os.close(fd)

def _controller_runtime_mounts(mounts,root_mount,runtime_mount,compatibility_mount,root,backing):
 expected_root=str(Path(root_mount[3])/(root/backing).relative_to(Path(root_mount[4])))
 _controller_need(len({row[0] for row in (root_mount,runtime_mount,compatibility_mount)})==3
  and runtime_mount[4]=='/run' and compatibility_mount[4]==str(root/'run')
  and all(row[2]==root_mount[2] and row[3]==expected_root
          for row in (runtime_mount,compatibility_mount)),
  'controller_budget_runtime_mount_changed')
 systemd_mounts={
  '/run/host/.os-release-stage':('/systemd/propagate/.os-release-stage','tmpfs'),
  '/run/credentials/systemd-journald.service':('/','none'),
 }
 admitted=set()
 seen=set()
 for ident,row in mounts.items():
  if row[4] not in systemd_mounts:continue
  mount_root,source=systemd_mounts[row[4]]
  separator=row.index('-')
  # The credential mount is writable at the bind layer on systemd 259 but
  # its tmpfs superblock is read-only.
  _controller_need(row[4] not in seen and row[1]==runtime_mount[0] and row[3]==mount_root
   and row[2]!=runtime_mount[2] and row[separator+1:separator+3]==['tmpfs',source]
   and 'nodev' in row[5].split(',') and 'nosuid' in row[5].split(',')
   and ('ro' in row[5].split(',') or 'ro' in row[separator+3].split(',')),
   'controller_budget_runtime_submount_changed')
  seen.add(row[4])
  admitted.add(ident)
 return admitted|{int(compatibility_mount[0])}

def _controller_observation_budget(request,descriptor,root,isolation):
 # Invoke only after the full existing namespace/device/isolation verifier.
 budget=descriptor.get('observation_budget')
 _controller_need(type(budget) is dict and set(budget)=={'schema','request_sha256','prepared_sha256',
  'minimum_free_bytes','maximum_owned_bytes','fixture_boundary','state_boundary','aliases'} and
  budget['schema']=='climax.controller-observation-budget/2','controller_observation_budget_shape')
 for key in ('request_sha256','prepared_sha256'):
  _controller_need(type(budget[key]) is str and re.fullmatch('[0-9a-f]{64}',budget[key]),'controller_observation_budget_digest')
 _,raw=_controller_read({'path':str(root/'controller/environment.json'),'sha256':budget['request_sha256']},root_owned=True)
 environment=_controller_json(raw)
 _,raw=_controller_read({'path':str(root/'controller/prepared.json'),'sha256':budget['prepared_sha256']},root_owned=True)
 prepared=_controller_json(raw)
 _controller_need(environment['schema']=='climax.controller-environment/4' and
  {k:environment['source'][k] for k in ('head','tree')}==request['subject'] and
  prepared['request_sha256']==budget['request_sha256'],'controller_observation_budget_original')
 limits=environment['limits']
 _controller_need(type(budget['minimum_free_bytes']) is int and type(budget['maximum_owned_bytes']) is int and
  budget['minimum_free_bytes']==limits['minimum_free_bytes']==request['limits']['minimum_free_bytes'] and
  budget['maximum_owned_bytes']==limits['maximum_growth_bytes']==request['limits']['maximum_growth_bytes'] and
  budget['minimum_free_bytes']>=8000000000 and 0<budget['maximum_owned_bytes']<=10000000000,
  'controller_observation_budget_bounds')
 _controller_need(budget['fixture_boundary']==descriptor['observation_boundary'] and
  budget['state_boundary']==descriptor['observation_state_boundary'],'controller_observation_budget_boundaries')
 expected=[{'path':live,'backing':str(root/backing),'identity':_controller_directory_pin(root/backing)}
  for live,backing in _CONTROLLER_BINDINGS if live!='/run']
 _controller_need(budget['aliases']==expected,'controller_observation_budget_aliases')
 _controller_need(isolation['schema']=='climax.root-controller-isolation/2',
  'controller_budget_runtime_isolation_required')
 backing=_controller_runtime_backing(isolation['epoch'])
 runtime={'path':'/run','backing':str(root/backing),'identity':_controller_directory_pin(root/backing)}
 _controller_need(isolation['runtime_alias']==runtime
  and _controller_directory_pin('/run')==_controller_directory_pin(root/'run')==runtime['identity'],
  'controller_budget_runtime_identity_changed')
 mounts=_controller_mount_table()
 root_mount=_controller_mount_at(root,mounts)
 runtime_mount=_controller_mount_at('/run',mounts)
 compatibility_mount=_controller_mount_at(root/'run',mounts)
 _controller_need(_controller_mount_at(root/backing,mounts)==root_mount,
  'controller_budget_runtime_backing_mount_changed')
 runtime_mounts=_controller_runtime_mounts(mounts,root_mount,runtime_mount,compatibility_mount,root,backing)
 material_ids=_controller_budget_descendants(mounts,root,environment['loop'],runtime_mounts)
 if material_ids:
  # Full isolation is required before this call. Independently recheck the
  # selected loop's actual backing inode here, not only its device number.
  import stat,struct
  material_fd=os.open('/var/lib/climax/materials',os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW|os.O_CLOEXEC)
  image=Path('/var/lib/climax/material-volume.ext4')
  image_fd=loop_fd=None
  try:
   material_mount=_controller_mount_for_fd(material_fd,mounts)
   material_root=os.fstat(material_fd)
   _controller_need(material_ids==[int(material_mount[0])]
    and material_root.st_dev==os.makedev(7,environment['loop']) and material_root.st_ino==2,
    'controller_budget_material_mount_changed')
   image_fd=os.open(image,os.O_RDONLY|os.O_NOFOLLOW|os.O_CLOEXEC)
   loop_fd=os.open('/dev/loop'+str(environment['loop']),os.O_RDONLY|os.O_NONBLOCK|os.O_NOFOLLOW|os.O_CLOEXEC)
   before=os.fstat(image_fd);device=os.fstat(loop_fd)
   _controller_need(stat.S_ISREG(before.st_mode) and before.st_uid==0 and before.st_nlink==1
    and stat.S_ISBLK(device.st_mode) and device.st_uid==0
    and (os.major(device.st_rdev),os.minor(device.st_rdev))==(7,environment['loop']),
    'controller_budget_material_custody')
   info=bytearray(232);fcntl.ioctl(loop_fd,0x4c05,info,True)
   named=image.lstat()
   _controller_need(struct.unpack_from('=QQ',info)==(before.st_dev,before.st_ino)
    and (named.st_dev,named.st_ino,named.st_mode,named.st_uid,named.st_nlink)==
     (before.st_dev,before.st_ino,before.st_mode,before.st_uid,before.st_nlink),
    'controller_budget_material_backing_changed')
  finally:
   if loop_fd is not None:os.close(loop_fd)
   if image_fd is not None:os.close(image_fd)
   os.close(material_fd)
 for row in expected:
  _controller_need(_controller_directory_pin(row['path'])==row['identity'],'controller_budget_live_alias_changed')
  backing_mount=_controller_mount_at(row['backing'],mounts)
  live_mount=_controller_mount_at(row['path'],mounts)
  relative=Path(row['backing']).relative_to(Path(root_mount[4]))
  _controller_need(backing_mount==root_mount and live_mount[0]!=root_mount[0] and live_mount[4]==row['path'] and
   live_mount[2]==root_mount[2] and live_mount[3]==str(Path(root_mount[3])/relative),
   'controller_budget_alias_mount_changed')
 return budget

def _controller_program_bytes(bpf,program,ident):
 # UAPI bpf_prog_info has multiple input/output lengths and user pointers.
 # Never pass the first response back: unrequested output lengths could cause
 # the kernel to copy other arrays through null user pointers.
 import ctypes,struct
 info=ctypes.create_string_buffer(256)
 bpf(15,struct.pack('=IIQ',program,256,ctypes.addressof(info)))
 kind,reported=struct.unpack_from('=II',info.raw);size=struct.unpack_from('=I',info.raw,20)[0]
 _controller_need(kind==15 and reported==ident and 0<size<=1048576 and size%8==0,
  'controller_device_policy_identity')
 instructions=ctypes.create_string_buffer(size)
 second=ctypes.create_string_buffer(256)
 struct.pack_into('=I',second,20,size)
 struct.pack_into('=Q',second,32,ctypes.addressof(instructions))
 bpf(15,struct.pack('=IIQ',program,256,ctypes.addressof(second)))
 kind2,reported2=struct.unpack_from('=II',second.raw)
 _controller_need(kind2==kind and reported2==reported
  and struct.unpack_from('=I',second.raw,20)[0]==size
  and struct.unpack_from('=Q',second.raw,32)[0]==ctypes.addressof(instructions)
  and any(instructions.raw[:size]),'controller_device_policy_changed')
 return instructions.raw[:size]

def _controller_verify_bindings(root,pairs,code):
 # Gather every mismatch before refusing. Diagnostics do not replace the exact
 # device/inode comparisons or permit a failed read to count as a match.
 rows=[]
 for live,backing in pairs:
  row={'live':live,'backing':str(root/backing)}
  for key,path in (('live_identity',Path(live)),('backing_identity',root/backing)):
   try:
    info=path.stat();row[key]={'device':info.st_dev,'inode':info.st_ino}
   except OSError as error:
    row[key]={'error':type(error).__name__,'errno':error.errno}
  row['matches']=('device' in row['live_identity'] and row['live_identity']==row['backing_identity'])
  rows.append(row)
 if not all(row['matches'] for row in rows):
  try:
   mounts=[line.split() for line in Path('/proc/self/mountinfo').read_text().splitlines()]
   for row in rows:
    for key,path in (('live_mount',row['live']),('backing_mount',row['backing'])):
     found=[m for m in mounts if len(m)>4 and (path==m[4] or path.startswith(m[4].rstrip('/')+'/'))]
     if found:
      m=max(found,key=lambda item:len(item[4]));row[key]={'id':m[0],'device':m[2],'root':m[3],'mountpoint':m[4]}
  except (OSError,UnicodeError) as error:
   rows.append({'mountinfo_error':type(error).__name__,'errno':getattr(error,'errno',None)})
  context={}
  for name,path in (('cgroup_root','/sys/fs/cgroup'),('cgroup_payload','/sys/fs/cgroup/payload')):
   try:
    info=Path(path).stat();context[name]={'device':info.st_dev,'inode':info.st_ino}
   except OSError as error:
    context[name]={'error':type(error).__name__,'errno':error.errno}
  try:context['self_cgroup']=Path('/proc/self/cgroup').read_text()
  except (OSError,UnicodeError) as error:
   context['self_cgroup_error']={'error':type(error).__name__,'errno':getattr(error,'errno',None)}
  print(json.dumps({'event':code,'bindings':rows,'context':context},sort_keys=True),file=sys.stderr,flush=True)
  raise RuntimeError(code)

def _controller_device_programs(*,target=None):
 # Read the kernel's effective cgroup-v2 device programs, not a policy filename
 # or a systemctl property. Exact program bytes must match the native owner's
 # verified isolation record. No program is loaded or detached.
 import ctypes,struct
 # Historical controller calls retain their exact x86-only default. The
 # completion checker explicitly binds a supported target and its actual host.
 # Linux UAPI: x86_64 asm/unistd_64.h __NR_bpf=321; aarch64 uses the
 # asm-generic/unistd.h __NR_bpf=280. Both use the same 64-bit bpf_attr layout.
 syscall_number=321
 if target is None:
  _controller_need(os.uname().machine=='x86_64','controller_x86_target')
 else:
  import platform_contract
  platform_contract.require_host(target)
  machine=platform_contract.target(target)['machine']
  numbers={'x86_64':321,'aarch64':280}
  _controller_need(machine in numbers,'controller_native_uapi')
  syscall_number=numbers[machine]
 _controller_need(ctypes.sizeof(ctypes.c_void_p)==8,'controller_native_uapi')
 libc=ctypes.CDLL(None,use_errno=True);libc.syscall.restype=ctypes.c_long
 def bpf(command,raw):
  buffer=ctypes.create_string_buffer(raw)
  result=libc.syscall(syscall_number,command,ctypes.byref(buffer),len(raw))
  if result<0:raise OSError(ctypes.get_errno(),'controller_device_policy_query')
  return result,buffer.raw[:len(raw)]
 fd=os.open('/sys/fs/cgroup',os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW|os.O_CLOEXEC)
 try:
  ids=(ctypes.c_uint32*64)()
  # BPF_PROG_QUERY, BPF_CGROUP_DEVICE, BPF_F_QUERY_EFFECTIVE.
  _,raw=bpf(16,struct.pack('=IIIIQII',fd,6,1,0,ctypes.addressof(ids),64,0))
  count=struct.unpack_from('=I',raw,24)[0]
  _controller_need(0<count<=64,'controller_device_policy_required')
  result=[]
  for ident in ids[:count]:
   program,_=bpf(13,struct.pack('=IIII',ident,0,0,0))
   try:
    instructions=_controller_program_bytes(bpf,program,ident)
    result.append(hashlib.sha256(instructions).hexdigest())
   finally:os.close(program)
  return sorted(result)
 finally:os.close(fd)

def _controller_isolation(value,root,programs):
 import stat,struct,errno
 expected={'schema','root','execution_authority','outside_namespaces','manager_sha256',
  'machine_id','boot_id','device_programs','loop_devices','device_review'}
 _controller_need(type(value) is dict,'controller_isolation_shape')
 runtime_bound=value.get('schema')=='climax.root-controller-isolation/2'
 if runtime_bound:expected.update(('epoch','runtime_alias'))
 _controller_need(set(value)==expected
  and (runtime_bound or value['schema']=='climax.root-controller-isolation/1') and value['root']==str(root),
  'controller_isolation_shape')
 if runtime_bound:
  backing=root/_controller_runtime_backing(value['epoch'])
  _controller_need(value['runtime_alias']=={'path':'/run','backing':str(backing),
   'identity':_controller_directory_pin(backing)}
   and _controller_directory_pin('/run')==value['runtime_alias']['identity'],
   'controller_isolation_runtime_alias')
 _controller_need(type(value['device_review']) is str and bool(value['device_review'].strip()),
  'controller_device_review_required')
 _controller_need(type(value['device_programs']) is list and value['device_programs']==programs
  and bool(programs) and all(re.fullmatch('[0-9a-f]{64}',p) for p in programs),'controller_device_policy_changed')
 outside=value['outside_namespaces']
 _controller_need(set(outside)=={'mnt','pid','cgroup','ipc','net'},'controller_namespace_shape')
 for kind,old in outside.items():
  _controller_need(type(old) is list and len(old)==2 and all(type(n) is int and n>=0 for n in old),
   'controller_namespace_identity')
  current=Path('/proc/self/ns/'+kind).stat()
  _controller_need([current.st_dev,current.st_ino]!=old,'controller_private_namespace_required')
 for kind in ('mnt','pid','cgroup'):
  _controller_need(Path('/proc/self/ns/'+kind).stat().st_ino==Path('/proc/1/ns/'+kind).stat().st_ino,
   'controller_private_manager_required')
 _controller_need(Path('/proc/1/comm').read_text().strip()=='systemd'
  and hashlib.sha256(Path('/proc/1/exe').read_bytes()).hexdigest()==value['manager_sha256']
  and stat.S_ISSOCK(Path('/run/systemd/private').stat().st_mode)
  and Path('/run/systemd/system').is_dir(),'controller_private_manager_required')
 _controller_need(Path('/etc/machine-id').read_text().strip()==value['machine_id']
  and Path('/proc/sys/kernel/random/boot_id').read_text().strip()==value['boot_id'],
  'controller_target_changed')
 _controller_verify_bindings(root,(*_CONTROLLER_BINDINGS,('/dev','dev'),('/sys/block','sys-block')),
  'controller_private_binding_required')
 _controller_need(Path('/sys/fs/cgroup/cgroup.controllers').is_file(),'controller_cgroup2_required')
 declared=value['loop_devices']
 _controller_need(type(declared) is list and len(declared)==1 and declared==sorted(set(declared))
  and all(type(n) is int and 0<=n<2**20 for n in declared),'controller_loop_selection')
 visible=sorted(int(p.name[4:]) for p in Path('/sys/block').iterdir() if re.fullmatch('loop[0-9]+',p.name))
 nodes=sorted(int(p.name[4:]) for p in Path('/dev').iterdir() if re.fullmatch('loop[0-9]+',p.name))
 _controller_need(visible==nodes==declared,'controller_foreign_loop_visibility')
 image=Path('/var/lib/climax/material-volume.ext4')
 image_identity=None
 if image.exists():
  m=image.lstat();_controller_need(stat.S_ISREG(m.st_mode) and m.st_uid==0 and m.st_nlink==1,'controller_material_image')
  image_identity=(m.st_dev,m.st_ino)
 control=Path('/dev/loop-control').lstat()
 _controller_need(stat.S_ISCHR(control.st_mode) and control.st_uid==0
  and (os.major(control.st_rdev),os.minor(control.st_rdev))==(10,237),'controller_loop_control')
 for number in declared:
  fd=os.open('/dev/loop'+str(number),os.O_RDONLY|os.O_NONBLOCK|os.O_NOFOLLOW|os.O_CLOEXEC)
  try:
   m=os.fstat(fd)
   _controller_need(stat.S_ISBLK(m.st_mode) and m.st_uid==0
    and (os.major(m.st_rdev),os.minor(m.st_rdev))==(7,number),'controller_loop_identity')
   row=bytearray(232)
   try:fcntl.ioctl(fd,0x4c05,row,True)
   except OSError as error:
    if error.errno!=errno.ENXIO:raise
   else:
    _controller_need(struct.unpack_from('=QQ',row)==image_identity,'controller_foreign_loop_owner')
  finally:os.close(fd)
