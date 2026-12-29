"""Record an explicitly prepared private Python tree for separate digest admission.

This does not install/execute Python or turn measured bytes into trusted vendor
provenance. Prepare it from reviewed official runtime/wheel pins, review this
exact lock, then pass its SHA256 explicitly to the platform build.
"""
import argparse
import hashlib
import json
from pathlib import Path
import re
import stat


# The original build.mjs caller is ARM64. Measurement need not run on that host.
DEFAULT_TARGET = 'linux-aarch64-glibc'


def expected_versions(target):
    here = Path(__file__).resolve()
    registry = json.loads((here.parents[3] / 'schemas/climax/v1/linux-targets.json').read_bytes())
    if target not in registry['targets']:
        raise ValueError('unsupported_platform')
    selected = registry['targets'][target]['runtime_inputs']
    raw = here.with_name(selected['file']).read_bytes()
    if hashlib.sha256(raw).hexdigest() != selected['sha256']:
        raise ValueError('runtime_lock_identity')
    lock = json.loads(raw)
    backend = [row for row in lock['wheels'] if row['purpose'] == 'build']
    if (lock['target'] != target or not re.fullmatch(r'3\.13\.\d+', lock['python']['version'])
            or len(backend) != 1 or backend[0]['name'] != 'setuptools'):
        raise ValueError('python_build_contract')
    return lock['python']['version'], {'name': 'setuptools', 'version': backend[0]['version']}


def record(root, python, *, target=DEFAULT_TARGET):
    version, backend = expected_versions(target)
    root=Path(root);python=Path(python)
    if (not root.is_absolute() or root.resolve()!=root or not python.is_relative_to(root)
            or python.resolve()!=python or not root.is_dir() or root.stat().st_mode&0o022):
        raise ValueError('python_build_root')
    files=[]
    for path in sorted(root.rglob('*')):
        info=path.lstat()
        if path.is_symlink() or info.st_mode&0o022:raise ValueError('python_build_custody')
        if path.is_dir():continue
        if not stat.S_ISREG(info.st_mode) or info.st_nlink!=1:raise ValueError('python_build_nonregular')
        files.append({'path':path.relative_to(root).as_posix(),'sha256':hashlib.sha256(path.read_bytes()).hexdigest()})
    if not python.is_file():
        raise ValueError('python_build_root')
    return {'schema':'climax.python-build-inputs/1','version':version,'backend':backend,
            'root':str(root),'python':python.relative_to(root).as_posix(),'files':files}


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('--root',required=True,type=Path);p.add_argument('--python',required=True,type=Path)
    p.add_argument('--target', default=DEFAULT_TARGET)
    a=p.parse_args();print(json.dumps(record(a.root,a.python,target=a.target),sort_keys=True,separators=(',',':')))
