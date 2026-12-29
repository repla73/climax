"""Bounded source-process fixture, not installed/native/vendor CPU acceptance.

Each worker uses actual ProviderRuntime conditional reconciliation, actual
ProviderDeployment continuity over measured files, and NativeCarrier.exchange
with a real inherited pipe to a fixed diagnostic-only test responder. Startup
hashing/imports are outside the synchronized measured interval. The responder
is not an Authority substitute and cannot grant admission or execute work.
"""
import argparse
import asyncio
import select
import json
import os
from pathlib import Path
import resource
import subprocess
import sys
import time
from unittest.mock import patch

HERE=Path(__file__).resolve().parent
ROOT=HERE.parents[2]
sys.path[:0]=[str(HERE),str(ROOT/'src')]


def responder():
    import hashlib
    def canonical(value):return json.dumps(value,sort_keys=True,separators=(',',':'),ensure_ascii=False,allow_nan=False).encode()
    initial=json.loads(sys.stdin.readline());p=initial['projection']
    tag='a'*64;row=dict(projection=p,settings_digest=hashlib.sha256(canonical(p)).hexdigest(),revision=1,
        enabled=True,apply_requested=True,applied=True,error=None)
    print('{"ready":true}',flush=True)
    for line in sys.stdin:
        q=json.loads(line)
        if q['method']=='fixture/cpu':
            reply={'cpu':time.process_time()}
        elif q['method']=='configuration/observe':
            result=dict(observation=tag,unchanged=True) if q['params']['if_observation']==tag else dict(observation=tag,unchanged=False,configuration=row)
            reply={'ok':result}
        else:raise ValueError('fixture accepts diagnostic observation only')
        sys.stdout.write(json.dumps(reply,separators=(',',':'))+'\n');sys.stdout.flush()


def bounded_line(stream, seconds=15):
    deadline=time.monotonic()+seconds;raw=bytearray()
    while len(raw)<=16384:
        left=deadline-time.monotonic()
        if left<=0 or not select.select([stream],[],[],left)[0]:raise TimeoutError('fixture pipe deadline')
        byte=os.read(stream.fileno(),1)
        if not byte:raise EOFError('fixture pipe closed')
        raw.extend(byte)
        if byte==b'\n':return bytes(raw)
    raise ValueError('fixture line bound')


def worker(seconds,profile_path=None,strategy='notification'):

    from test_provider_continuity import ProviderContinuityTests
    from test_configuration_observation import projection
    from arch_gpt.personal_chatgpt import NativeCarrier,ConfigurationObservation
    from arch_gpt.provider_ingress import ProviderRuntime
    fixture=ProviderContinuityTests();fixture.setUp();p=projection()
    process=subprocess.Popen([sys.executable,'-I','-B',str(Path(__file__).resolve()),'--responder'],
        stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.PIPE,bufsize=0)
    process.stdin.write(json.dumps({'projection':p}).encode()+b'\n')
    assert json.loads(bounded_line(process.stdout))=={'ready':True}
    bridge=NativeCarrier.__new__(NativeCarrier)
    bridge.process=process;bridge.config=p['settings'];bridge.first=False;bridge.pending=b''
    bridge.diagnostics_enabled=False;bridge.configuration_revision=None;bridge.boundary=None
    bridge.observation=ConfigurationObservation()
    for stream in [process.stdin,process.stdout,process.stderr]:os.set_blocking(stream.fileno(),False)
    runtime=ProviderRuntime(Path('.'),p,bridge=bridge);runtime.deployment=fixture.guard
    try:
        if not runtime.refresh_background_continuity():
            fixture.guard.background_continuity()
            raise RuntimeError('initial observation failed: '+str(runtime.last_error)+' reply='+str(bridge.exchange('configuration/observe',{'if_observation':None})))
        scheduler=loop=None
        if strategy=='notification':
            from arch_gpt.connection_observation import BackgroundObservation
            scheduler=BackgroundObservation(paths=[pin.path for pin in fixture.pins])
            loop=asyncio.new_event_loop()
        print(json.dumps({'ready':True}),flush=True)
        start=json.loads(bounded_line(sys.stdin))['start'];time.sleep(max(0,start-time.monotonic()))
        if scheduler is not None:scheduler.complete(runtime.observation.row)
        counts={'immutable_bytes':0,'mutable_bytes':0,'observations':0,'unchanged':0}
        immutable={pin.fd for pin in [fixture.guard.manifest,*fixture.guard.assets,*fixture.guard.runtime_pins]}
        mutable={fixture.guard.policy.fd,fixture.guard.locator.fd};pread=os.pread
        def read(fd,n,offset):
            raw=pread(fd,n,offset)
            if fd in immutable:counts['immutable_bytes']+=len(raw)
            if fd in mutable:counts['mutable_bytes']+=len(raw)
            return raw
        cpu_before=time.process_time();server_before=bridge.exchange('fixture/cpu',{})['cpu']
        clock=time.monotonic();deadline=clock+seconds;next_poll=clock
        if profile_path is not None:
            import cProfile
            profile=cProfile.Profile();profile.enable()
        with patch.object(os,'pread',side_effect=read):
            def refresh():
                assert runtime.refresh_background_continuity()
                counts['observations']+=1;counts['unchanged']+=int(runtime.observation.tag=='a'*64)
            if strategy=='legacy':
                while next_poll<deadline:
                    time.sleep(max(0,next_poll-time.monotonic()));refresh();next_poll+=.25
            else:
                try:
                    # Imports, watches, event loop and initial fetch are settled.
                    async def measured_wait():
                        finish=asyncio.create_task(asyncio.sleep(max(0,deadline-time.monotonic())))
                        try:
                            while await scheduler.wait(finish):
                                scheduler.begin();refresh();scheduler.complete(runtime.observation.row)
                            await finish
                        finally:
                            if not finish.done():finish.cancel()
                    loop.run_until_complete(measured_wait())
                finally:scheduler.close();loop.close()
        if profile_path is not None:
            profile.disable();profile.dump_stats(profile_path)
        time.sleep(max(0,deadline-time.monotonic()))
        server_cpu=bridge.exchange('fixture/cpu',{})['cpu']-server_before
        elapsed=time.monotonic()-clock;cpu=time.process_time()-cpu_before
        assert counts['immutable_bytes']==0
        print(json.dumps(dict(**counts,elapsed_seconds=elapsed,worker_cpu_seconds=cpu,
            responder_cpu_seconds=server_cpu,one_core_percent=100*(cpu+server_cpu)/elapsed,
            max_rss_kib=resource.getrusage(resource.RUSAGE_SELF).ru_maxrss)),flush=True)
    finally:
        runtime.close();fixture.doCleanups()


def main():
    parser=argparse.ArgumentParser();parser.add_argument('--responder',action='store_true')
    parser.add_argument('--worker',type=float);parser.add_argument('--seconds',type=float,default=8)
    parser.add_argument('--output',type=Path);parser.add_argument('--profile',type=Path)
    parser.add_argument('--strategy',choices=['legacy','notification'],default='notification');args=parser.parse_args()
    if args.responder:return responder()
    if args.worker is not None:return worker(args.worker,args.profile,args.strategy)
    if not 2<=args.seconds<=30:parser.error('seconds must be between2 and30')
    results=[]
    for count in [1,10]:
        children=[subprocess.Popen([sys.executable,'-I','-B',str(Path(__file__).resolve()),'--worker',str(args.seconds),'--strategy',args.strategy],
            stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.PIPE,text=True) for _ in range(count)]
        try:
            for child in children:
                ready=bounded_line(child.stdout,30)
                if not ready or json.loads(ready)!={'ready':True}:
                    try:child.wait(timeout=2)
                    except subprocess.TimeoutExpired:child.kill();child.wait()
                    raise RuntimeError('worker failed startup: '+child.stderr.read(8192))
            start=time.monotonic()+.2
            for child in children:child.stdin.write(json.dumps({'start':start})+'\n');child.stdin.flush()
            rows=[]
            for child in children:
                value=bounded_line(child.stdout,args.seconds+15);code=child.wait(timeout=10)
                if code or not value:raise RuntimeError('worker failed: '+child.stderr.read())
                rows.append(json.loads(value))
            results.append(dict(connections=count,workers=count,pipe_responders=count,
                aggregate_one_core_percent=sum(row['one_core_percent'] for row in rows),rows=rows))
        finally:
            for child in children:
                if child.poll() is None:child.kill();child.wait()
                for stream in [child.stdin,child.stdout,child.stderr]:stream.close()
    result=dict(schema='climax.python-observation-source-cost/1',qualification='controlled fixture only',
        python=sys.version,platform=sys.platform,immutable_bytes_per_worker=1048576+65536+len(b'manifest'),
        mutable_bytes_per_observation=len(b'policy')+len(b'locator'),strategy=args.strategy,
        cadence_hz=4 if args.strategy=='legacy' else .2,notification_state='missing hint; real inotify plus authenticated watchdog',
        excludes=['real Authority/broker','vendor clients','guardian','live installed custody and UID transitions'],results=results)
    raw=json.dumps(result,indent=2)+'\n'
    if args.output:args.output.write_text(raw)
    print(raw)

if __name__=='__main__':main()
