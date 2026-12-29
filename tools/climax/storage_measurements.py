"""Development measurement driver and reducer; never production admission.

Run only in an already allocated qualification root, using the exact built test
binary. Raw logs stay in the host evidence directory. The summary distinguishes
sampled physical maxima, proposed limits and packaged qualification still due.
No command here installs a release, enrolls an executable or selects live stores.
"""
import argparse
from collections import defaultdict
import hashlib
import json
import math
import os
from pathlib import Path
import re
import selectors
import signal
import stat
import struct
import subprocess
import sys
import time

TARGETS={'small':256*1024,'half_full':8*1024*1024,'near_limit':15*1024*1024}
PREFIX='sqlite::checkpoint::tests::storage_measurement_'
MAX_LOG=32*1024*1024
SHARED_MAGIC=0x434c4d58504b3031
CLASSES=('database','wal','shm','scratch','other')


def need(ok,code):
    if not ok:raise ValueError(code)


def encode(value):return json.dumps(value,sort_keys=True,separators=(',',':'),allow_nan=False).encode()
def digest(raw):return hashlib.sha256(raw).hexdigest()


def private_directory(path):
    path=Path(path);info=path.lstat()
    need(path.is_absolute() and path.resolve(strict=True)==path and stat.S_ISDIR(info.st_mode)
         and info.st_uid==os.geteuid() and stat.S_IMODE(info.st_mode)==0o700,'private_qualification_directory_required')
    return path


def file_hash(path):
    with open(path,'rb') as stream:
        value=hashlib.file_digest(stream,'sha256').hexdigest()
    return value


def new_json(path,value):
    raw=encode(value)+b'\n'
    fd=os.open(path,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600)
    with os.fdopen(fd,'wb') as out:out.write(raw);out.flush();os.fsync(out.fileno())
    parent=os.open(Path(path).parent,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
    try:os.fsync(parent)
    finally:os.close(parent)


def shared_page(raw,root):
    need(len(raw)==4096,'physical_probe_page_bound')
    words=struct.unpack('=26Q',raw[:208])
    need(words[:3]==(SHARED_MAGIC,root['device'],root['inode']),'physical_probe_root_changed')
    return dict(samples=words[3],errors=words[4],skipped=words[5],processes_started=words[6],
        processes_finished=words[7],tree_allocated_peak_bytes=words[8],directory_allocated_peak_bytes=words[9],
        unlinked_single_file_peak_bytes=words[10],classes={name:dict(logical_peak_bytes=words[11+3*k],
            allocated_peak_bytes=words[12+3*k],individual_allocated_peak_bytes=words[13+3*k]) for k,name in enumerate(CLASSES)},
        scope='shared libc boundary observations, including killed children; not kernel or power-loss evidence')


def finite(value):return type(value) in (float,int) and math.isfinite(value) and value>=0


def quantiles(values):
    need(values and all(finite(v) for v in values),'measurement_values')
    values=sorted(values)
    # Explicit nearest-rank estimates; n is retained, including singleton data.
    return dict(n=len(values),p50=values[math.ceil(len(values)*.5)-1],
                p95=values[math.ceil(len(values)*.95)-1],maximum=values[-1])


def decode(raw):
    def pairs(rows):
        result={}
        for key,value in rows:
            need(key not in result,'duplicate_measurement_field');result[key]=value
        return result
    def invalid(_):raise ValueError('nonfinite_measurement')
    return json.loads(raw,object_pairs_hook=pairs,parse_constant=invalid)


def parse_log(raw):
    need(len(raw)<=MAX_LOG,'measurement_log_bound')
    rows=defaultdict(list)
    for line in raw.splitlines():
        for prefix in ('STORAGE_PROFILE','STORAGE_ALLOCATOR','STORAGE_SYNCS','STORAGE_FILES','STORAGE_FILE_CLASS'):
            marker=(prefix+' ').encode();position=line.find(marker)
            if position<0:continue
            need(len(line)<=1024*1024,'measurement_record_bound')
            row=decode(line[position+len(marker):]);need(type(row) is dict,'measurement_record')
            rows[prefix].append(row);break
    need(len(rows['STORAGE_PROFILE'])==1,'one_retained_state_process_required')
    return rows


def capture(command,repo,environment,stream):
    """Bound log bytes without imposing a false 32 MiB native DB file limit."""
    child=subprocess.Popen(command,cwd=repo,env=environment,stdout=subprocess.PIPE,
                           stderr=subprocess.STDOUT,process_group=0)
    deadline=time.monotonic()+1200;written=0;failure=None
    try:
        with selectors.DefaultSelector() as ready:
            ready.register(child.stdout,selectors.EVENT_READ)
            while True:
                left=deadline-time.monotonic()
                if left<=0:failure=-1;break
                if not ready.select(min(left,1)):continue
                raw=os.read(child.stdout.fileno(),65536)
                if not raw:break
                room=MAX_LOG-written
                stream.write(raw[:room]);written+=min(len(raw),room)
                if len(raw)>room:failure=-2;break
        if failure is None:
            try:return child.wait(timeout=max(.001,deadline-time.monotonic()))
            except subprocess.TimeoutExpired:failure=-1
        return failure
    finally:
        if failure is not None or child.poll() is None:
            try:os.killpg(child.pid,signal.SIGKILL)
            except ProcessLookupError:pass
        child.stdout.close();child.wait(timeout=10)


def summarize_run(binding,raw,physical=None):
    need(binding['schema']=='climax.storage-measurement-run/1' and binding['exit_code']==0
         and digest(raw)==binding['log_sha256'],'measurement_source_binding')
    need(re.fullmatch('[0-9a-f]{40}',binding['source']) and re.fullmatch('[0-9a-f]{40}',binding['tree'])
         and re.fullmatch('[0-9a-f]{64}',binding['binary_sha256']),'measurement_source_binding')
    rows=parse_log(raw);profile=rows['STORAGE_PROFILE'][0]
    need(binding['profile'] in TARGETS and profile['target_bytes']==TARGETS[binding['profile']]
         and 0<profile['encoded_image_bytes']<=profile['target_bytes'],'measurement_profile')
    need(binding['kind'] in ('timing','layout'),'measurement_kind')
    if binding['kind']=='timing':
        # A probe in any process can perturb the measured operation. Reject
        # contaminated retained evidence even if its producer called it timing.
        need(binding.get('probe_sha256') is None and 'physical_page' not in binding
             and not any(rows[key] for key in ('STORAGE_ALLOCATOR','STORAGE_SYNCS',
                                               'STORAGE_FILES','STORAGE_FILE_CLASS')),
             'timing_probe_not_allowed')
    pid=profile['process_id'];samples=defaultdict(lambda:defaultdict(list));trial_samples=[]
    trial_operations={'operation_fixture_pool_preparation','operation_open_t0','operation_open_t1',
                      'operation_close_receipt_and_settlement'}
    need(type(profile['samples']) is list and 1<=len(profile['samples'])<=4096,'measurement_sample_bound')
    for sample in profile['samples']:
        need(type(sample) is dict and set(sample) in ({'operation','wall_ms','process_cpu_ms'},
             {'operation','wall_ms','process_cpu_ms','trial'}) and type(sample['operation']) is str
             and len(sample['operation'])<=64,'measurement_sample')
        if 'trial' in sample:
            need(sample['operation'] in trial_operations and type(sample['trial']) is int
                 and 0<=sample['trial']<5,'measurement_sample')
            trial_samples.append(dict(sample))
        else:
            need(sample['operation'] not in trial_operations,'measurement_sample')
        for name in ('wall_ms','process_cpu_ms'):samples[sample['operation']][name].append(sample[name])
    stats={name:{kind:quantiles(values) for kind,values in data.items()} for name,data in samples.items()}
    result={'source':binding['source'],'tree':binding['tree'],'binary_sha256':binding['binary_sha256'],
        'log_sha256':binding['log_sha256'],'profile':binding['profile'],'kind':binding['kind'],
        'target_bytes':profile['target_bytes'],'encoded_image_bytes':profile['encoded_image_bytes'],
        'process_peak_rss_kib':profile['process_peak_rss_kib'],
        'timings':stats if binding['kind']=='timing' else None,
        'trial_samples':trial_samples,
        'timing_usable':binding['kind']=='timing','quantile_method':'nearest_rank',
        'owner_observation':profile['owner_observation'],
        'post_recovery_files':profile['post_recovery_files'],
        'phase_samples':profile['file_phase_samples'],'inspection_scratch':profile['inspection_scratch'],
        'limits_from_source':profile['source_constants_not_measurements'],
        'native_root_mediation':profile['native_root_mediation'],
        'absolute_kernel_peak_qualified':False,'packaged_endurance_qualified':False}
    for key in ('STORAGE_ALLOCATOR','STORAGE_SYNCS','STORAGE_FILES'):
        matching=[row for row in rows[key] if row.get('pid')==pid]
        need(len(matching)<=1,'duplicate_process_measurement')
        result[key.lower()]=matching[0] if matching else None
    result['storage_file_classes']=[r for r in rows['STORAGE_FILE_CLASS'] if r.get('pid')==pid]
    if binding['kind']=='layout':
        observation=result['storage_files'];need(observation is not None,'layout_probe_not_observed')
        result['physical_sampling_complete']=observation.get('errors')==0 and observation.get('skipped')==0
        # Even a complete libc boundary trace is not a kernel/mmap trace.
        result['physical_sampling_scope']='libc I/O boundaries in the explicit fixture root; excludes bypassing raw syscalls'
        if 'physical_page' in binding:
            need(physical is not None and digest(physical)==binding['physical_page']['sha256'],'physical_probe_page_changed')
            shared=shared_page(physical,binding['physical_page']['root'])
            result['shared_physical']=shared
            result['physical_sampling_complete']=(result['physical_sampling_complete'] and shared['processes_started']>0
                and shared['samples']>0 and shared['errors']==shared['skipped']==0)
    return result


def run(args):
    # Refuse the contradictory mode before opening a fixture or launching work.
    need(args.kind!='timing' or args.allocator is None,'timing_probe_not_allowed')
    root=private_directory(args.fixture_root);evidence=private_directory(args.evidence)
    need(root!=evidence and not root.is_relative_to(evidence) and not evidence.is_relative_to(root),
         'measurement_roots_overlap')
    need(not any(root.iterdir()),'empty_qualification_root_required')
    repo=Path(args.repository).resolve(strict=True)
    def git(*argv):return subprocess.check_output(['git','-C',str(repo),*argv],text=True).strip()
    need(git('rev-parse','HEAD')==args.source and git('rev-parse','HEAD^{tree}')==args.tree
         and not git('status','--porcelain','--untracked-files=no'),'exact_clean_source_required')
    binary=Path(args.test_binary).resolve(strict=True);info=binary.stat()
    need(stat.S_ISREG(info.st_mode) and info.st_mode&0o111 and not info.st_mode&0o022,'measurement_binary')
    binary_hash=file_hash(binary)
    probe=None
    if args.allocator:
        probe=Path(args.allocator).resolve(strict=True);need(probe.is_file(),'measurement_allocator')
    need(args.kind!='layout' or probe is not None,'layout_probe_required')
    environment={k:v for k,v in os.environ.items() if k in ('PATH','LANG','LC_ALL','TZ')}
    environment.update(CLIMAX_TEST_ROOT=str(root),TMPDIR=str(root),RUST_TEST_THREADS='1')
    if probe:
        environment.update(LD_PRELOAD=str(probe),CLIMAX_STORAGE_ALLOCATOR_PROFILE='1')
    if args.kind=='layout':environment['CLIMAX_STORAGE_FILES_ROOT']=str(root)
    summaries=[]
    for name in TARGETS:
        need(file_hash(binary)==binary_hash and not any(root.iterdir()),'measurement_fixture_changed')
        stem=f'{args.source[:12]}-{args.kind}-{name}-{time.time_ns()}'
        log=evidence/(stem+'.log');record=evidence/(stem+'.json')
        physical_path=None;physical_pin=None;root_pin=None
        if args.kind=='layout':
            physical_path=evidence/(stem+'.peaks');root_info=root.stat()
            root_pin=dict(device=root_info.st_dev,inode=root_info.st_ino)
            initial=struct.pack('=3Q',SHARED_MAGIC,root_info.st_dev,root_info.st_ino)+bytes(4096-24)
            fd=os.open(physical_path,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600)
            with os.fdopen(fd,'wb') as out:out.write(initial);out.flush();os.fsync(out.fileno())
            info=physical_path.stat();physical_pin=(info.st_dev,info.st_ino,info.st_uid,info.st_mode,info.st_nlink)
            environment['CLIMAX_STORAGE_FILES_REPORT']=str(physical_path)
        command=[str(binary),'--exact',PREFIX+name,'--ignored','--nocapture','--test-threads=1']
        # Retain every failed/timed-out attempt. Never delete or rewrite logs.
        with log.open('xb') as stream:
            code=capture(command,repo,environment,stream)
            stream.flush();os.fsync(stream.fileno())
        need(log.stat().st_size<=MAX_LOG,'measurement_log_bound')
        binding={'schema':'climax.storage-measurement-run/1','source':args.source,'tree':args.tree,
            'binary_sha256':binary_hash,'probe_sha256':file_hash(probe) if probe else None,
            'profile':name,'kind':args.kind,'exit_code':code,'log':log.name,'log_sha256':file_hash(log),
            'machine':os.uname().machine,'kernel':os.uname().release,'command':command,
            'binary_source_binding':'caller-selected binary hash; retain the separate exact-source build receipt'}
        physical=None
        if physical_path is not None:
            info=physical_path.lstat()
            need((info.st_dev,info.st_ino,info.st_uid,info.st_mode,info.st_nlink)==physical_pin,'physical_probe_page_changed')
            physical=physical_path.read_bytes();shared_page(physical,root_pin)
            binding['physical_page']=dict(file=physical_path.name,sha256=digest(physical),root=root_pin)
        new_json(record,binding)
        need(code==0,'native_measurement_failed_retained')
        need(file_hash(binary)==binary_hash and git('rev-parse','HEAD')==args.source
             and not git('status','--porcelain','--untracked-files=no'),'measurement_source_changed')
        summaries.append(summarize_run(binding,log.read_bytes(),physical))
    return {'schema':'climax.storage-measurements/1','runs':summaries,'qualification':'pending'}


def campaign_plan(campaign):
    need(type(campaign) is str and re.fullmatch(r'[A-Za-z][A-Za-z0-9_-]{0,30}',campaign),'campaign_id')
    # Spread all four sizes through the 48 hours. IDs are never reused within
    # a campaign; this plan is not evidence that any owner was admitted/run.
    pattern=[0]*10+[2048]*7+[16384]*2+[65536]
    owners=[]
    for n in range(500):
        size=pattern[n%20];fragment=(1,31,1024)[n%3]
        owners.append(dict(operation_id=f'{campaign}-{n:04d}',offset_seconds=n*172800//500,
            stdout_bytes=size,stderr_bytes=size,fragment_bytes=fragment,
            exit_code=7 if n%13==0 else 0,cancel_requested=n%37==36))
    return {'schema':'climax.storage-campaign-plan/1','campaign':campaign,'duration_seconds':172800,
        'owner_count':500,'owners':owners,'executed':False,'qualification':'pending',
        'required_observations':['original owner/claim/T0/T1 identity','actual output cursor, EOF and cleanup',
            'every-route capacity admission and physical peaks','idle and pending-cancel semantic counters',
            'same-hardware baseline and changed command/admission p50/p95/max','restart and original-only recovery',
            'actual finite expiry/revocation writes separate from unnecessary commits'],
        'proposed_limits':{'idle_hours':24,'idle_cpu_one_core_percent':1,'command_p95_regression_percent':20,
            'broker_database_bytes':64*1024*1024,'broker_wal_bytes':72*1024*1024}}


# Ordinary installed native-client workload consumer. It does not provision a
# profile, alter policy, restart services or repair an uncertain original.
CAMPAIGN_SCRIPT = """import os,sys,time
out,err,fragment,code,hold=map(int,sys.argv[1:])
for offset in range(0,max(out,err),fragment):
    for fd,size,byte in ((1,out,b'O'),(2,err,b'E')):
        if offset<size:
            data=byte*min(fragment,size-offset)
            while data:data=data[os.write(fd,data):]
if hold:time.sleep(8)
raise SystemExit(code)
"""


def campaign_command(cli,interpreter,profile,row,*,command_form='script/1'):
    need(command_form in ('script/1','profile-shell/1'),'campaign_command_form')
    # Historical packaged CLIs expose the measured profile interpreter through
    # --shell. Keep the current explicit-script command byte-for-byte by default.
    mode=['--shell'] if command_form=='profile-shell/1' else ['--script','--interpreter',str(interpreter)]
    return [str(cli),'run','--profile',profile,'--request-id',row['operation_id'],
        '--json','--timeout-ms','10000',*mode,'--',
        CAMPAIGN_SCRIPT,*[str(row[k]) for k in ('stdout_bytes','stderr_bytes','fragment_bytes','exit_code')],
        str(int(row['cancel_requested']))]


def campaign_client_result(raw,error,code,*,truncated=False):
    """The same bounded response acceptance for live calls and retained replay."""
    valid=not truncated and len(raw)<=4*1024*1024 and len(error)<=65536
    try:value=decode(raw) if valid and type(code) is int and code in (0,2) else None
    except (ValueError,UnicodeError,RecursionError):value=None
    return valid,value


def campaign_reply(value,operation_id):
    need(type(value) is dict and ('ok' in value)!=('error' in value),'campaign_client_response')
    if 'error' in value:
        need(value.get('operation_id',operation_id)==operation_id,'campaign_original_changed')
        return None
    result=value['ok']
    need(type(result) is dict and result.get('operation_id')==operation_id,'campaign_original_changed')
    return result


def campaign_owner(previous,result):
    acknowledgement=result.get('acknowledgement')
    need(acknowledgement is None or type(acknowledgement) is dict,'campaign_native_owner_required')
    for owner in (result.get('owner'),None if acknowledgement is None else acknowledgement.get('owner')):
        if owner is None:continue
        need(type(owner) is dict and set(owner)=={'runtime','broker_ref','broker_generation',
             'store_uuid','store_generation','operation_id'} and owner['runtime']=='climax-target',
             'campaign_native_owner_required')
        need(all(type(v) is str and v for v in owner.values()),'campaign_native_owner_required')
        need(previous is None or previous==owner,'campaign_native_owner_changed')
        previous=owner
    return previous


def campaign_output(row,batches):
    """Reconstruct only durably recorded cursor replies; never advance on a lost reply."""
    cursor=0;streams={name:bytearray() for name in ('stdout','stderr')};eof=False
    for batch in batches:
        need(type(batch) is dict and set(batch)=={'cursor','next_cursor','stdout_hex','stderr_hex','eof'}
             and type(batch['cursor']) is int and batch['cursor']==cursor
             and type(batch['next_cursor']) is int and type(batch['eof']) is bool,'campaign_cursor')
        need(not eof or (batch['eof'] and not batch['stdout_hex'] and not batch['stderr_hex']),
             'campaign_output_after_eof')
        nonempty=False
        for name,byte in [('stdout',b'O'),('stderr',b'E')]:
            raw=batch[name+'_hex']
            need(type(raw) is str and re.fullmatch(r'(?:[0-9a-f]{2})*',raw) is not None,'campaign_output')
            part=bytes.fromhex(raw);nonempty=nonempty or bool(part);streams[name].extend(part)
            need(part==byte*len(part) and len(streams[name])<=row[name+'_bytes'],'campaign_output')
        need(batch['next_cursor']==cursor+int(nonempty),'campaign_cursor')
        cursor=batch['next_cursor'];eof=batch['eof']
    return cursor,streams,eof


def campaign_terminal(row,owner,status,collected,batches):
    need(status.get('owner')==owner and status.get('terminal') is True,'campaign_terminal_required')
    cursor,streams,eof=campaign_output(row,batches)
    need(type(collected) is dict and collected.get('owner')==owner,'campaign_collection_required')
    settlement=collected.get('settlement');receipt=collected.get('receipt')
    need(type(settlement) is dict and settlement.get('schema') in ('climax.t2/1','climax.t2/2')
         and settlement.get('owner')==owner and settlement.get('terminal') is True,'campaign_settlement_required')
    facts=settlement.get('facts')
    need(type(facts) is dict,'campaign_settlement_required')
    prestart=facts.get('start')=='not_started' and receipt is None
    need(eof or prestart,'campaign_eof_required')
    need(facts.get('cleanup')=='proven' and facts.get('residue')=='none' and facts.get('output')=='proven'
         and facts.get('truncated') is False,'campaign_cleanup_unproven')
    if prestart:
        # Native no-T1 cancellation has no physical output batch or receipt.
        # Its authenticated T2 commits the prestart evidence; never invent EOF.
        evidence=settlement.get('prestart_evidence_digest')
        need(row['cancel_requested'] and settlement.get('attempt_id','missing') is None
             and settlement.get('receipt_digest','missing') is None
             and type(evidence) is str and re.fullmatch('[0-9a-f]{64}',evidence)
             and settlement.get('outcome')=='cancelled_not_started' and facts.get('exit')=='not_applicable'
             and collected.get('output') is None and not batches,'campaign_unexpected_prestart')
        cursor=eof=None;output_evidence='native_prestart_absence'
    else:
        version=settlement['schema'].rsplit('/',1)[1]
        need(type(receipt) is dict and receipt.get('schema')=='climax.receipt/'+version
             and receipt.get('owner')==owner and receipt.get('facts')==facts
             and type(receipt.get('attempt_id')) is str and receipt['attempt_id']
             and receipt['attempt_id']==settlement.get('attempt_id'),'campaign_receipt_required')
        need(facts.get('start') in ('started','not_started'),'campaign_workload_incomplete')
        if facts['start']=='not_started':
            # An issued but unconsumed cancellation retains its real attempt,
            # physical receipt and empty EOF batch.
            need(row['cancel_requested'] and settlement.get('outcome')=='cancelled_not_started'
                 and facts.get('exit')=='not_applicable' and not any(streams.values()),
                 'campaign_unexpected_prestart')
        for name in streams:
            need(receipt.get(name)=={'retained_bytes':len(streams[name]),'digest':digest(streams[name])},
                 'campaign_retained_output_changed')
        output_evidence='native_eof'
    if row['cancel_requested']:
        need(status.get('cancel_requested') is True and facts.get('cancel')=='confirmed','campaign_cancel_unproven')
    else:
        need(facts.get('start')=='started' and facts.get('exit')==('zero' if row['exit_code']==0 else 'nonzero')
             and all(len(streams[name])==row[name+'_bytes'] for name in streams),'campaign_workload_incomplete')
    return dict(owner=owner,settlement=settlement,receipt=receipt,cursor=cursor,eof=eof,
        output_evidence=output_evidence,
        streams={name:dict(bytes=len(raw),sha256=digest(raw)) for name,raw in streams.items()},
        plan=collected.get('plan'),cleanup='native facts: proven, residue none',capacity_retirement='not independently observed')


def campaign_read(path):
    info=path.lstat()
    need(stat.S_ISREG(info.st_mode) and info.st_uid==os.geteuid() and info.st_nlink==1
         and stat.S_IMODE(info.st_mode)==0o600 and info.st_size<=MAX_LOG,'campaign_evidence_custody')
    return decode(path.read_bytes())


def campaign_event_reply(event,*,command=None):
    """Validate each record before routing it to an original's replay."""
    need(type(event) is dict,'campaign_event_changed')
    common={'sequence','kind','wall_ns'}
    fields={'observation':{'value'},'result':{'value'},
        'interrupted':{'error','reason','originals','recovery'},
        'call':{'operation_id','action','cursor','command','exit_code','stdout_hex','stderr_hex',
                'truncated','result','wall_ms','client_children_cpu_ms','client_children_maxrss_kib'}}
    kind=event.get('kind')
    need(type(kind) is str and kind in fields and set(event)==common|fields[kind]
         and type(event.get('wall_ns')) is int and event['wall_ns']>=0,'campaign_event_changed')
    if kind!='call':return None
    rid=event.get('operation_id');action=event.get('action');cursor=event.get('cursor')
    need(type(rid) is str and rid and action in ('run','status','collect','cancel')
         and type(cursor) is int and cursor>=0 and (action=='collect' or cursor==0),
         'campaign_call_changed')
    argv=event.get('command')
    need(type(argv) is list and argv and all(type(part) is str for part in argv),'campaign_command_changed')
    query=[argv[0],'operation',action,rid,'--json',*(['--cursor',str(cursor)] if action=='collect' else [])]
    if action=='run':
        need(len(argv)>=8 and argv[1:3]==['run','--profile']
             and argv[4:6]==['--request-id',rid],'campaign_command_changed')
    else:need(argv==query,'campaign_command_changed')
    if command is not None:
        need(argv==command if action=='run' else argv[0]==command[0],'campaign_command_changed')
    code=event.get('exit_code');truncated=event.get('truncated')
    need((code is None or type(code) is int) and type(truncated) is bool,'campaign_response_changed')
    raw=[]
    for name,limit in (('stdout_hex',4*1024*1024),('stderr_hex',65536)):
        value=event.get(name)
        need(type(value) is str and len(value)<=2*limit
             and re.fullmatch(r'(?:[0-9a-f]{2})*',value) is not None,'campaign_response_changed')
        raw.append(bytes.fromhex(value))
    _,parsed=campaign_client_result(*raw,code,truncated=truncated)
    need('result' in event and encode(event['result'])==encode(parsed),'campaign_response_changed')
    reply=campaign_reply(parsed,rid) if parsed is not None else None
    if reply is not None:campaign_owner(None,reply)
    if reply is not None and action=='collect' and reply.get('output') is not None:
        need(type(reply['output']) is dict and type(reply['output'].get('cursor')) is int
             and reply['output']['cursor']==cursor,'campaign_cursor')
    return reply


def campaign_completion_owner(row,completed,events,*,command):
    """Replay existing observations before accepting a public/native association.

    A run event can be absent after an uncertain submit. The original command
    remains fixed; only later queries can establish its unchanged native owner.
    """
    rid=row['operation_id']
    need(type(completed) is dict and completed.get('request_id')==rid,'campaign_terminal_request_changed')
    need(type(events) is list and type(command) is list and command
         and all(type(part) is str for part in command),'campaign_terminal_event_changed')
    owner=None;status=None;collected=None;collected_event=None;batches=[];runs=0;cursor=0
    for sequence,event in enumerate(events):
        need(type(event) is dict and type(event.get('sequence')) is int
             and event['sequence']==sequence and sequence<100000000,'campaign_event_gap')
        # Do not trust an outer request/kind label to exclude contradictory
        # command or response evidence from the original's owner history.
        reply=campaign_event_reply(event)
        if event.get('operation_id')!=rid or event['kind']!='call':continue
        action=event['action']
        need(event['command']==command if action=='run' else event['command'][0]==command[0],
             'campaign_command_changed')
        if action=='run':
            runs+=1;need(runs<=1,'campaign_original_reissued')
        if action=='collect':need(event['cursor']==cursor,'campaign_cursor')
        if reply is None:continue
        owner=campaign_owner(owner,reply)
        if action=='status':status=reply
        elif action=='collect':
            collected=reply;collected_event=event
            if reply.get('output') is not None:
                batches.append(reply['output']);cursor=reply['output'].get('next_cursor')
    need(owner is not None and status is not None and collected_event is not None,
         'campaign_terminal_event_changed')
    expected=campaign_terminal(row,owner,status,collected,batches)
    expected['request_id']=collected['operation_id']
    expected['collection_event']={'path':f"event-{collected_event['sequence']:08d}.json",
        'sha256':digest(encode(collected_event)+b'\n')}
    need(completed.get('collection_event')==expected['collection_event'],'campaign_terminal_event_changed')
    need(encode(completed)==encode(expected),'campaign_terminal_owner_changed')
    return owner


def campaign_observe(paths,pids):
    """Phase samples only. No kernel peak or whole-service CPU claim."""
    stores=[]
    for root in paths:
        logical=allocated=count=0
        for directory,dirs,files in os.walk(root,followlinks=False):
            for name in ['.',*dirs,*files]:
                path=Path(directory)/name;info=path.lstat()
                need(not stat.S_ISLNK(info.st_mode),'campaign_observation_symlink')
                if name!='.' and stat.S_ISDIR(info.st_mode):continue
                count+=1;need(count<=100000,'campaign_observation_bound')
                logical+=info.st_size;allocated+=info.st_blocks*512
        stores.append(dict(path=str(root),files_and_directories=count,logical_bytes=logical,allocated_bytes=allocated))
    processes=[]
    for pid in pids:
        try:
            # comm can contain spaces and parentheses; start_ticks rejects PID reuse.
            fields=(Path('/proc')/str(pid)/'stat').read_text().rsplit(') ',1)[1].split()
            processes.append(dict(pid=pid,start_ticks=int(fields[19]),
                cpu_seconds=(int(fields[11])+int(fields[12]))/os.sysconf('SC_CLK_TCK'),
                rss_bytes=int(fields[21])*os.sysconf('SC_PAGE_SIZE')))
        except FileNotFoundError:processes.append(dict(pid=pid,missing=True))
    return dict(wall_ns=time.time_ns(),stores=stores,processes=processes,scope='phase samples; not absolute peaks')


def campaign_run(args):
    import fcntl
    import resource
    evidence=private_directory(args.evidence);repo=Path(args.repository).resolve(strict=True)
    def git(*argv):
        return subprocess.check_output(['git','-C',str(repo),*argv],text=True).strip()
    def source_check():
        need(git('rev-parse','HEAD')==args.source and git('rev-parse','HEAD^{tree}')==args.tree
             and not git('status','--porcelain','--untracked-files=no'),'campaign_source_changed')
    source_check()
    plan_raw=Path(args.plan).read_bytes();plan=decode(plan_raw)
    need(plan==campaign_plan(plan.get('campaign')),'campaign_plan_changed')
    command_form=getattr(args,'command_form','script/1')
    need(command_form in ('script/1','profile-shell/1'),'campaign_command_form')
    need(1<=args.concurrency<=16 and 0.1<=args.poll_seconds<=30 and 10<=args.owner_timeout<=600,
         'campaign_bounds')
    limit=plan['owner_count'] if args.full_schedule else args.bounded_owners
    need(type(limit) is int and (limit==500 if args.full_schedule else 1<=limit<=100),'campaign_bounds')
    need(args.execution_authority.strip(),'campaign_execution_authority_required')
    # These are explicit exact target inputs, not guessed host paths.
    pinned=[]
    for name in ('cli','interpreter','binding'):
        path=Path(getattr(args,name));info=path.lstat();expected=getattr(args,name+'_sha256')
        need(path.is_absolute() and path.resolve(strict=True)==path and stat.S_ISREG(info.st_mode)
             and not info.st_mode&0o022 and re.fullmatch('[0-9a-f]{64}',expected)
             and file_hash(path)==expected,'campaign_target_changed')
        if name!='binding':need(os.access(path,os.X_OK),'campaign_executable_required')
        pinned.append(dict(kind=name,path=str(path),sha256=expected,device=info.st_dev,inode=info.st_ino))
    def target_check():
        for item in pinned:
            path=Path(item['path']);info=path.lstat()
            need(stat.S_ISREG(info.st_mode) and not info.st_mode&0o022
                 and (info.st_dev,info.st_ino)==(item['device'],item['inode'])
                 and file_hash(path)==item['sha256'],'campaign_target_changed')
    paths=[Path(p).resolve(strict=True) for p in args.observe_store]
    need(all(p.is_dir() for p in paths),'campaign_observation_directory')
    observations=campaign_observe(paths,args.observe_pid)
    need(len(args.source)==len(args.tree)==40 and re.fullmatch('[0-9a-f]{40}',args.source)
         and re.fullmatch('[0-9a-f]{40}',args.tree),'campaign_source_identity')
    binding=dict(schema='climax.storage-campaign-run/1',source=args.source,tree=args.tree,
        plan_sha256=digest(plan_raw),profile=args.profile,targets=pinned,owner_count=limit,
        schedule='original 48h offsets' if args.full_schedule else 'bounded accelerated',
        concurrency=args.concurrency,execution_authority=args.execution_authority,
        client_binding='exact CLI/interpreter/installation hashes; retain separate source-matched native build receipt',
        qualification='pending')
    # Preserve existing default campaign records exactly. The historical form
    # is explicit and immutable on resume; it cannot reinterpret an old run.
    if command_form!='script/1':binding['command_form']=command_form
    lock=os.open(evidence/'campaign.lock',os.O_RDWR|os.O_CREAT|os.O_NOFOLLOW,0o600)
    try:
        info=os.fstat(lock)
        need(stat.S_ISREG(info.st_mode) and info.st_uid==os.geteuid() and info.st_nlink==1
             and stat.S_IMODE(info.st_mode)==0o600,'campaign_evidence_custody')
        fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
        binding_path=evidence/'campaign.json'
        if binding_path.exists():
            saved=campaign_read(binding_path)
            need(saved['binding']==binding,'campaign_original_binding_changed');started=saved['started_ns']
        else:
            need(not any(p.name!='campaign.lock' for p in evidence.iterdir()),'campaign_evidence_not_empty')
            started=time.time_ns();new_json(binding_path,dict(binding=binding,started_ns=started))
        sequence=len(list(evidence.glob('event-*.json')))
        events=[]
        for n in range(sequence):
            event=campaign_read(evidence/f'event-{n:08d}.json')
            need(type(event) is dict and type(event.get('sequence')) is int
                 and event['sequence']==n,'campaign_event_gap')
            campaign_event_reply(event);events.append(event)
        def record(kind,**value):
            nonlocal sequence
            event=dict(sequence=sequence,kind=kind,wall_ns=time.time_ns(),**value)
            new_json(evidence/f'event-{sequence:08d}.json',event);events.append(event);sequence+=1
            return event
        def call(row,action,cursor=0):
            target_check();source_check()
            command=campaign_command(args.cli,args.interpreter,args.profile,row,command_form=command_form) if action=='run' else [
                str(args.cli),'operation',action,row['operation_id'],'--json',
                *(['--cursor',str(cursor)] if action=='collect' else [])]
            before=time.monotonic_ns();cpu=resource.getrusage(resource.RUSAGE_CHILDREN)
            try:
                result=subprocess.run(command,stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,stderr=subprocess.PIPE,
                    env={'PATH':'/usr/bin:/bin','LANG':'C.UTF-8','LC_ALL':'C.UTF-8'},timeout=45,close_fds=True)
                raw,error,code=result.stdout,result.stderr,result.returncode
            except subprocess.TimeoutExpired as failure:
                raw,error,code=failure.stdout or b'',failure.stderr or b'',None
            except OSError as failure:
                raw,error,code=b'',str(failure).encode(),None
            after=resource.getrusage(resource.RUSAGE_CHILDREN)
            # Bound retained data and preserve the unknown outcome. Never repeat a mutation.
            valid,value=campaign_client_result(raw,error,code)
            record('call',operation_id=row['operation_id'],action=action,cursor=cursor,
                command=command,exit_code=code,stdout_hex=raw[:4*1024*1024].hex(),stderr_hex=error[:65536].hex(),
                truncated=not valid,result=value,wall_ms=(time.monotonic_ns()-before)/1e6,
                client_children_cpu_ms=1000*(after.ru_utime+after.ru_stime-cpu.ru_utime-cpu.ru_stime),
                client_children_maxrss_kib=after.ru_maxrss)
            target_check()
            reply=campaign_reply(value,row['operation_id']) if value is not None else None
            if reply is not None:campaign_owner(None,reply)
            return reply
        rows=plan['owners'][:limit];active={};done=[];attempt_deadlines={}
        for row in rows:
            rid=row['operation_id'];path=evidence/(rid+'.original.json');finished=evidence/(rid+'.complete.json')
            original=dict(row=row,command=campaign_command(args.cli,args.interpreter,args.profile,row,command_form=command_form),binding_sha256=digest(encode(binding)))
            if path.exists():
                need(campaign_read(path)==original,'campaign_original_changed')
                if finished.exists():
                    completed=campaign_read(finished)
                    if command_form=='profile-shell/1':
                        need(completed.get('request_id')==rid,'campaign_terminal_request_changed')
                        ref=completed.get('collection_event')
                        need(type(ref) is dict and set(ref)=={'path','sha256'}
                             and type(ref['path']) is str and re.fullmatch(r'event-[0-9]{8}\.json',ref['path']),
                             'campaign_terminal_event_changed')
                        need(file_hash(evidence/ref['path'])==ref['sha256'],'campaign_terminal_event_changed')
                        campaign_completion_owner(row,completed,events,command=original['command'])
                    done.append(completed);continue
                active[rid]=row;attempt_deadlines[rid]=time.monotonic()+args.owner_timeout
        record('observation',value=observations)
        next_observation=time.monotonic()+10
        try:
            while len(done)<limit:
                # Recover every retained original before dispatching any new owner.
                for rid,row in list(active.items()):
                    previous=[e for e in events if e.get('operation_id')==rid and e['kind']=='call']
                    owner=None;batches=[];collected=None;collected_event=None
                    for event in previous:
                        reply=campaign_event_reply(event,command=campaign_command(
                            args.cli,args.interpreter,args.profile,row,command_form=command_form))
                        if reply is None:continue
                        owner=campaign_owner(owner,reply)
                        if event['action']=='collect':
                            collected=reply;collected_event=event
                            if reply.get('output') is not None:batches.append(reply['output'])
                    cursor,streams,eof=campaign_output(row,batches)
                    status=call(row,'status')
                    need(status is not None and not status.get('unresolved'),'campaign_original_unresolved_query_only')
                    owner=campaign_owner(owner,status)
                    need(owner is not None,'campaign_native_owner_required')
                    if row['cancel_requested'] and not status.get('cancel_requested') and not status.get('terminal'):
                        cancel=evidence/(rid+'.cancel.json')
                        if not cancel.exists():
                            new_json(cancel,dict(operation_id=rid,owner=owner,query=status))
                            call(row,'cancel')
                    if not eof or (status.get('terminal') and (collected is None or collected.get('settlement') is None)):
                        collected_now=call(row,'collect',cursor)
                        if collected_now is not None:
                            owner=campaign_owner(owner,collected_now);collected=collected_now;collected_event=events[-1]
                            if collected_now.get('output') is not None:
                                batches.append(collected_now['output'])
                                cursor,streams,eof=campaign_output(row,batches)
                    if status.get('terminal') and (eof or (collected is not None
                            and collected.get('output') is None and collected.get('settlement') is not None)):
                        terminal=campaign_terminal(row,owner,status,collected,batches)
                        if command_form=='profile-shell/1':
                            # Keep the public response identity beside the
                            # unchanged native owner, never in its place.
                            terminal['request_id']=collected['operation_id']
                            terminal['collection_event']={'path':f"event-{collected_event['sequence']:08d}.json",
                                'sha256':digest(encode(collected_event)+b'\n')}
                            campaign_completion_owner(row,terminal,events,command=campaign_command(
                                args.cli,args.interpreter,args.profile,row,command_form=command_form))
                        new_json(evidence/(rid+'.complete.json'),terminal);done.append(terminal);del active[rid]
                    else:
                        need(time.monotonic()<attempt_deadlines[rid],'campaign_original_pending_query_only')
                for row in rows:
                    if len(active)>=args.concurrency:break
                    rid=row['operation_id'];path=evidence/(rid+'.original.json')
                    if path.exists():continue
                    if args.full_schedule and time.time_ns()<started+row['offset_seconds']*10**9:continue
                    new_json(path,dict(row=row,command=campaign_command(args.cli,args.interpreter,args.profile,row,command_form=command_form),
                        binding_sha256=digest(encode(binding))))
                    active[rid]=row;attempt_deadlines[rid]=time.monotonic()+args.owner_timeout
                    call(row,'run')
                if time.monotonic()>=next_observation or len(done)==limit:
                    record('observation',value=campaign_observe(paths,args.observe_pid));next_observation=time.monotonic()+10
                if len(done)<limit:time.sleep(args.poll_seconds)
            if args.full_schedule:
                while time.time_ns()<started+plan['duration_seconds']*10**9:
                    target_check();record('observation',value=campaign_observe(paths,args.observe_pid));time.sleep(10)
            calls=[e for e in events if e['kind']=='call']
            result=dict(binding=binding,executed=True,completed_owners=len(done),elapsed_seconds=(time.time_ns()-started)/1e9,
                timings={action:quantiles([e['wall_ms'] for e in calls if e['action']==action])
                         for action in ('run','status','collect','cancel') if any(e['action']==action for e in calls)},
                native_output_eof_cleanup='native EOF or native prestart absence; cleanup verified per retained original',
                qualification='pending',packaged_endurance_qualified=False,
                elapsed_scope='wall time since original start, including any interruption; observations retain gaps',
                remaining=['independent source review and target authority','same-hardware baseline',
                    '24h idle/pending-cancel semantic counters','all-route physical reservation/reclamation',
                    'external pressure and service restart qualification'])
            record('result',value=result);return result
        except BaseException as error:
            record('interrupted',error=type(error).__name__,reason=str(error),originals=list(active),
                recovery='query these retained original IDs; no automatic run/cancel resubmission')
            raise
    finally:os.close(lock)


def main(arguments=None):
    parser=argparse.ArgumentParser(description=__doc__);sub=parser.add_subparsers(dest='action',required=True)
    measure=sub.add_parser('run')
    for name in ('repository','source','tree','test-binary','fixture-root','evidence'):measure.add_argument('--'+name,required=True)
    measure.add_argument('--allocator');measure.add_argument('--kind',choices=('timing','layout'),default='timing')
    summary=sub.add_parser('summarize');summary.add_argument('record',type=Path)
    plan=sub.add_parser('campaign-plan');plan.add_argument('--campaign',required=True)
    consume=sub.add_parser('campaign-run',help='Consume the existing plan through an explicitly bound installed native CLI.')
    for name in ('repository','source','tree','plan','evidence','cli','cli-sha256','interpreter',
                 'interpreter-sha256','binding','binding-sha256','execution-authority'):
        consume.add_argument('--'+name,required=True)
    consume.add_argument('--profile',required=True)
    consume.add_argument('--command-form',choices=('script/1','profile-shell/1'),default='script/1',
        help='Explicit historical CLI form; profile-shell uses the existing measured profile interpreter. Bound into new campaign records.')
    schedule=consume.add_mutually_exclusive_group()
    schedule.add_argument('--bounded-owners',type=int,default=40)
    schedule.add_argument('--full-schedule',action='store_true',
        help='Original 500-owner/48h schedule; requires the separately authorized acceptance target.')
    consume.add_argument('--concurrency',type=int,default=4)
    consume.add_argument('--poll-seconds',type=float,default=1)
    consume.add_argument('--owner-timeout',type=float,default=120)
    consume.add_argument('--observe-store',action='append',default=[])
    consume.add_argument('--observe-pid',action='append',type=int,default=[])
    args=parser.parse_args(arguments)
    if args.action=='run':value=run(args)
    elif args.action=='campaign-plan':value=campaign_plan(args.campaign)
    elif args.action=='campaign-run':value=campaign_run(args)
    else:
        binding=decode(args.record.read_bytes());name=binding['log']
        need(Path(name).name==name,'measurement_log_path')
        physical=None
        if 'physical_page' in binding:
            page=binding['physical_page']['file'];need(Path(page).name==page,'measurement_log_path')
            physical=(args.record.parent/page).read_bytes()
        value=summarize_run(binding,(args.record.parent/name).read_bytes(),physical)
    print(encode(value).decode());return 0


if __name__=='__main__':raise SystemExit(main())
