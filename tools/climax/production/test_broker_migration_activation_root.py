"""Invoked only by the bounded private-mount Rust root/native fixture."""
import fcntl
import hashlib
import json
import os
from pathlib import Path
import runpy
import sys
from contextlib import ExitStack


def main():
    root=Path(sys.argv[1]);host=root/'host'
    api=runpy.run_path(str(root/'migration_adapter.py'))
    Admission=api['Admission'];RootRecord=api['RootRecord']
    request=json.loads((root/'intent.activation.json').read_bytes())['request']
    env={name:os.environ[name] for name in api['LEASE_ENV']}
    originals={name:int(fd) for name,fd in env.items()}
    paths=[Path('/etc/climax/broker-migration-writer.lock'),host/'run/launcher.lock',
           host/'lifecycle/writer.lock',host/'state/.broker-retained-original/writer.lock',host/'state/broker/writer.lock']
    before={p:(p.stat().st_dev,p.stat().st_ino,hashlib.sha256(p.read_bytes()).hexdigest())
            for p in [host/'state/broker-floor.json',host/'state/broker/FORMAT',host/'state/broker/broker.sqlite3',
                      host/'state/.broker-retained-original/FORMAT',host/'state/.broker-retained-original/broker.sqlite3']}
    with Admission(host,root/'intent.json',request) as admission:
        assert admission.original_fence(host/'lifecycle/transition.json')
        handoff=admission.handoff()
        assert set(handoff)=={'intent','env','fds'} and len(set(handoff['fds']))==5
        assert all(int(handoff['env'][name])!=originals[name] for name in originals)
        assert admission.inspection(host,host/'config/enrollment.json',{'fixture':'compatibility'})=={
            'intent':str(root/'intent.json'),'owner':admission.intent.value['owner'],
            'bridge':{k:admission.bridge.reference[k] for k in ['path','sha256']},
            'enrollment':str(host/'config/enrollment.json'),'compatibility':{'fixture':'compatibility'}}
        child=host/'lifecycle/fixture-child';child.mkdir(mode=0o700);admission.check()
        child.rmdir();admission.check()
        bad=dict(request,transaction_id='foreign')
        try:
            with Admission(host,root/'intent.json',bad):raise AssertionError('foreign activation admitted')
        except ValueError as error:assert str(error)=='migration_activation_original_request'
        for index,name in enumerate(api['LEASE_ENV']):
            os.environ[name]=env[api['LEASE_ENV'][(index+1)%5]]
            try:
                try:
                    with Admission(host,root/'intent.json',request):raise AssertionError('foreign lease admitted')
                except (ValueError,PermissionError):pass
            finally:os.environ[name]=env[name]
            admission.check()
        forged=host/'forged-intent.json'
        forged.write_bytes((root/'intent.json').read_bytes());forged.chmod(0o444)
        try:
            with ExitStack() as stack:
                try:RootRecord(forged,'climax.broker-migration-intent/1',stack)
                except ValueError as error:assert str(error)=='migration_bridge_custody'
                else:raise AssertionError('native-owned root record admitted')
        finally:forged.unlink()
    for name,path in zip(api['LEASE_ENV'],paths):
        os.fstat(originals[name])
        # Root's persistent installer descriptor is intentionally unreadable by
        # the native UID through its pathname. The inherited descriptor is enough.
        if name==api['LEASE_ENV'][0]:continue
        fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW)
        try:
            try:fcntl.flock(fd,fcntl.LOCK_EX|fcntl.LOCK_NB)
            except BlockingIOError:pass
            else:raise AssertionError('child close released original lease')
        finally:os.close(fd)
    for p,pin in before.items():
        assert (p.stat().st_dev,p.stat().st_ino,hashlib.sha256(p.read_bytes()).hexdigest())==pin
    print('ROOT_M6_PYTHON_ADAPTER actual_root_records=true inherited_original_leases=5 close_only=true foreign_request_refused=true foreign_descriptors_refused=true native_stores_unchanged=true',flush=True)


if __name__=='__main__':main()
