"""Explicit root-operator retrieval from the selected authenticated /1 archive.

The complete bounded image is verified before stdout receives it. Neither a
partial stream nor the archive path itself is an identity or recovery selector.
"""
from contextlib import ExitStack
import argparse
import hashlib
import json
import os
from pathlib import Path
import subprocess
import time

from broker_migration_activation import canonical,need

MAX_IMAGE=16*1024*1024


def receive(read,revision):
    proof=read()
    need(type(proof) is dict and set(proof)=={'schema','bridge','revision','history','image_sha256','image_bytes','encoding'}
        and proof['schema']=='climax.authenticated-history-image/1'
        and proof['encoding']=='broker-canonical-state/1' and proof['revision']==revision
        and type(proof['image_bytes']) is int and 0<proof['image_bytes']<=MAX_IMAGE,'history_response')
    image=bytearray();index=0
    while len(image)<proof['image_bytes']:
        frame=read()
        need(type(frame) is dict and set(frame)=={'index','hex'} and frame['index']==index
            and type(frame['hex']) is str and 0<len(frame['hex'])<=32768,'history_stream')
        part=bytes.fromhex(frame['hex']);need(part.hex()==frame['hex'],'history_stream')
        image.extend(part);index+=1
        need(len(image)<=proof['image_bytes'],'history_image_bound')
    need(hashlib.sha256(image).hexdigest()==proof['image_sha256'],'history_image_digest')
    need(read()=={'complete':True,'image_sha256':proof['image_sha256'],'bridge':proof['bridge']},'history_incomplete')
    # This is the private storage codec's bounded image, not a public M01 value
    # with the smaller wire object-member limit. Preserve every original row.
    value=json.loads(image)
    need(json.dumps(value,sort_keys=True,separators=(',',':'),ensure_ascii=False,allow_nan=False).encode()==image,
        'history_image_encoding')
    return {'proof':proof,'canonical_state':value,'authority':'operator_read_only'}


def main(arguments=None):
    import install as i
    import host
    parser=argparse.ArgumentParser(prog='climax storage history')
    parser.add_argument('--revision',required=True,type=int)
    args=parser.parse_args(arguments)
    need(0<=args.revision<2**63,'history_revision')
    need(os.getuid()==os.geteuid()==0,'history_operator_required')
    system=i.System()
    with ExitStack() as stack:
        locator,binding,release,manifest=stack.enter_context(i.installed_inputs_scope(system))
        code=stack.enter_context(i.installed_code_scope(release,binding['release']))
        from installer_state_adapter import require_storage_command_contract
        require_storage_command_contract(manifest)
        root=Path(locator['layout']['host_root']);uid=locator['accounts']['host']['uid'];gid=locator['native_group']['gid']
        system.allowed_owners=frozenset({0,uid})
        def check():
            need(code.check(release,binding['release'])==manifest,'installed_code_changed')
            need(i.file_bytes(root/'installation.json',system,uid=uid,mode=0o600)==canonical(binding),
                'history_installation_changed')
        request={'state':str(root/'state'),'enrollment':str(root/'config/enrollment.json'),
            'image':next(row['sha256'] for row in manifest['files'] if row['path']=='bin/climax-broker-service'),
            'compatibility':json.loads((release/'compatibility.json').read_text()),'revision':args.revision}
        check();deadline=time.monotonic()+300
        child=subprocess.Popen([str(release/'bin/climax-broker-service'),'--read-migrated-history'],
            stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.PIPE,user=uid,group=gid,extra_groups=[],
            cwd=root,env={'PATH':'/usr/bin:/bin','LANG':'C','LC_ALL':'C'})
        with host.child_diagnostics(child,'broker','history-read') as phase:
            try:
                host.inspection_frame_write(child.stdin,request,deadline=time.monotonic()+20)
                phase.value='read'
                result=receive(lambda:host.frame_read(child.stdout,seconds=max(0,deadline-time.monotonic())),args.revision)
                check()
            finally:
                phase.value='exit';host.finish_child(child,max(0.001,min(10,deadline-time.monotonic())))
        need(child.returncode==0,'history_read_incomplete');check()
        print(json.dumps(result,sort_keys=True,separators=(',',':'),ensure_ascii=False,allow_nan=False));return 0
