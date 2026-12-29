"""Native input capture in an ephemeral Ubuntu 24.04 job. No provider secrets."""
import hashlib
import json
import os
from pathlib import Path
import platform
import shutil
import subprocess
import sys
import tarfile
import urllib.request
import zipfile

if not __debug__:
    raise SystemExit('Build verification requires assertions')
head = os.environ['SOURCE']
work = Path('/work')
source = work / 'verified-source'
checkout = Path('/subject')
harness = checkout/'build'
cache = work / 'archives'
arch = platform.machine()
assert os.getuid() and arch in ('aarch64','x86_64') and arch == os.environ['ARCH']
clients=['cloudflare','openai']
def digest(path):
    with path.open('rb') as f:
        return hashlib.file_digest(f, 'sha256').hexdigest()

def run(*args, cwd=work):
    subprocess.run([str(a) for a in args], cwd=cwd, check=True)

def output(*args):
    return subprocess.check_output(args, text=True).strip()


# Verify membership and Git blob identity before importing the selected builder.
def git(*args):
    return subprocess.check_output(['git','-c','safe.directory=/subject','-C','/subject',*args])
assert git('rev-parse','HEAD').decode().strip() == head
assert git('rev-parse','HEAD^{tree}').decode().strip() == os.environ['SOURCE_TREE']
tree = dict((name.decode(),meta.split()) for item in git('ls-tree','-rz',head).split(b'\0')
            if item for meta,name in [item.split(b'\t',1)])
def checked(name):
    mode,kind,oid = tree[name]
    f = checkout/name
    assert kind==b'blob' and mode in (b'100644',b'100755') and not f.is_symlink()
    data = f.read_bytes()
    assert hashlib.sha1(b'blob '+str(len(data)).encode()+b'\0'+data).hexdigest().encode()==oid
    return hashlib.sha256(data).hexdigest()

# No untrusted additions in the ephemeral checkout, including untracked files.
assert not git('status','--porcelain','--untracked-files=all')
for name in tree:
    if name.startswith('tools/climax/'):
        checked(name)
sys.path.insert(0,str(checkout/'tools/climax/production'))
import release_builder as builder
rows=[]
for name in sorted(tree):
    if name not in builder.ROOT_FILES and name not in builder.REQUIRED_TEST_FIXTURES and not name.startswith(builder.PREFIXES):
        continue
    if builder.EXCLUDED.intersection(Path(name).parts) or name.endswith(('.pyc','.tsbuildinfo')):
        continue
    builder.source_file(name)
    rows.append({'path':name,'sha256':checked(name)})
    dest=source/name
    dest.parent.mkdir(parents=True,exist_ok=True)
    shutil.copy2(checkout/name,dest)
    dest.chmod(0o755 if tree[name][0]==b"100755" else 0o644)
snapshot=dict(schema='climax.development-source/1',base_revision=head,files=rows)
assert builder.REQUIRED_SOURCE_FILES <= {r['path'] for r in rows}
assert builder.verify_source(snapshot)
index=work/'source.json'
index.write_bytes(builder.canonical(snapshot))
index_sha=digest(index)
assert index_sha == os.environ.get('SOURCE_INDEX',index_sha)
print('Verified source',head,len(rows),index_sha)
prod=source/"tools/climax/production"
sys.path.insert(0,str(prod))
import runtime_payload
import target_build
cache.mkdir(exist_ok=True)
runtime_path = prod / f'runtime-inputs.linux-{arch}-development.json'
runtime = json.loads(runtime_path.read_bytes())
import platform_contract
target='linux-'+arch+'-glibc'
assert digest(runtime_path)==platform_contract.target(target)['runtime_inputs']['sha256']
sql = json.loads((source / 'tools/climax/sqlite.json').read_bytes())
if arch=="x86_64":
    official = json.loads((harness/"tool-x86_64.json").read_bytes())
else:
    official = [dict(family="rust",url=a["url"],sha256=a["sha256"]) for a in json.loads((source/"tools/climax/toolchains.json").read_bytes())["artifacts"] if a["component"] in ("rustc","cargo","rust-std")]
assert len(official)==3
official.extend([dict(family='node',url=runtime['node']['url'],sha256=runtime['node']['sha256']),
                 dict(family='sqlite',url=sql['url'],sha256=sql['archive_sha256'])])

def acquire(row):
    path = cache / row['sha256']
    if not path.exists():
        with urllib.request.urlopen(row['url'],timeout=90) as response, path.open('xb') as out:
            shutil.copyfileobj(response,out)
    assert digest(path) == row['sha256']
    return path

print('Acquire pinned public runtime and toolchain inputs', flush=True)
runtime_payload.acquire(runtime,cache,clients)
rust = work / 'rust'
node = work / 'node'
sqlite = work / 'sqlite'
for row in official:
    archive = acquire(row)
    if row['family'] == 'sqlite':
        continue
    unpack = work / ('unpack-' + row['sha256'][:12])
    with tarfile.open(archive) as t:
        t.extractall(unpack,filter='data')
    top, = unpack.iterdir()
    if row['family'] == 'node':
        top.rename(node)
    else:
        run('sh',top/'install.sh','--prefix='+str(rust),'--disable-ldconfig')
    shutil.rmtree(unpack)
with tarfile.open(cache/runtime['python']['sha256']) as t:
    t.extractall(work/'python-sdk',filter='data')
python = work / 'python-sdk/python/bin/python3.13'
with zipfile.ZipFile(cache/sql['archive_sha256']) as z:
    for member in z.namelist():
        assert not Path(member).is_absolute() and '..' not in Path(member).parts
    z.extractall(work/'amalgamation')
sqlsrc, = (work/'amalgamation').iterdir()
for name,sha in sql['files'].items():
    assert digest(sqlsrc/name) == sha
(sqlite/'lib').mkdir(parents=True)
(sqlite/'include').mkdir()
run('/usr/bin/gcc',*sql['cflags'],'-c',sqlsrc/'sqlite3.c','-o',work/'sqlite3.o')
run('/usr/bin/ar','rcsD',sqlite/'lib/libsqlite3.a',work/'sqlite3.o')
shutil.copyfile(sqlsrc/'sqlite3.h', sqlite/'include/sqlite3.h')
roots = dict(rust=str(rust),node=str(node),sqlite=str(sqlite))
roots_file = work / 'roots.json'
roots_file.write_text(json.dumps(roots))
os.environ['PATH'] = f'{rust}/bin:{node}/bin:/usr/bin:/bin'
os.environ['CARGO_HOME'] = str(work/'cargo')
run(rust/'bin/cargo','fetch','--locked',cwd=source)
run(node/'bin/node',node/'lib/node_modules/npm/bin/npm-cli.js','ci','--ignore-scripts','--include=dev','--include=optional','--include=peer','--no-audit','--no-fund','--cache',work/'npm',cwd=source)

# Bind the actual clean Ubuntu compiler packages using digests from apt's signed indexes.
packages = (harness/'compiler-packages.txt').read_text().replace('aarch64-linux-gnu',arch.replace('_','-')+'-linux-gnu').split()
selected_packages={}
for name in packages:
    result=subprocess.run(['dpkg-query','-W','-f=${db:Status-Status} ${Version}',name],capture_output=True,text=True)
    if not result.returncode and result.stdout.startswith('installed '):
        selected_packages[name]=result.stdout.split()[1]
# A local dpkg record alone cannot authenticate a compiler. Require a matching
# archive entry from the signed Ubuntu lists for each installed version.
queries=[name+'='+version for name,version in selected_packages.items()]
records={}
for record in output('apt-cache','show',*queries).split('\n\n'):
    fields=dict(line.split(': ',1) for line in record.splitlines() if line[:1]!=' ' and ': ' in line)
    name=fields.get('Package')
    if not fields.get('Filename','').startswith('pool/') or fields.get('Version')!=selected_packages.get(name):
        continue
    base='https://ports.ubuntu.com/ubuntu-ports/' if arch=='aarch64' else 'https://archive.ubuntu.com/ubuntu/'
    row=dict(family='compiler',url=base+fields['Filename'],sha256=fields['SHA256'])
    assert records.setdefault(name,row)==row
assert records.keys()==selected_packages.keys(), selected_packages.keys()-records.keys()
downloads=work/'debs'
downloads.mkdir()
missing = [q for q in queries if not (cache/records[q.split('=')[0]]['sha256']).exists()]
if missing:
    run('apt-get','download',*missing,cwd=downloads)
archives={digest(path):path for path in downloads.glob('*.deb')}
for name in selected_packages:
    row=records[name]
    cached = cache/row['sha256']
    if not cached.exists():
        archives.pop(row['sha256']).replace(cached)
    assert digest(cached) == row['sha256']
    official.append(row)
assert not archives
tools=dict(compiler='/usr/bin/gcc',archiver='/usr/bin/ar',assembler='/usr/bin/as',linker='/usr/bin/ld',readelf='/usr/bin/readelf')
system = target_build.host_measurement(tools,roots)
trees = [str(p) for p in map(Path, ['/usr/include','/usr/local/include','/usr/lib/gcc','/usr/libexec/gcc','/usr/lib/bfd-plugins']) if p.is_dir()]
dirs = set(system['linker_search'])
for line in system['compiler_search'].splitlines():
    dirs.update(line.split(':',1)[1].strip().removeprefix('=').split(':'))
dirs=sorted({str(Path(p).resolve()) for p in dirs if p.startswith('/')})
files = {'/etc/ld.so.cache','/etc/ssl/certs/ca-certificates.crt','/usr/bin/ldd'}
files.update(str(Path(p).resolve()) for p in [*tools.values(),*system['compiler_programs'].values(),*system['compiler_resources'].values(), f'/usr/bin/{arch}-linux-gnu-cpp-13'])
spec=dict(target=target,cargo_jobs=2,tools=tools,trees=trees,search_directories=dirs,system_files=sorted(files),official_archives=official)
print('Measure native compiler closure and build source',flush=True)
lock = target_build.capture(spec,roots,source,runtime_path,cache,work)
lock_path = work/'native-inputs.json'
lock_path.write_bytes(target_build.canonical(lock))
import inputs
selected=platform_contract.target(target)
npm = inputs.verify_npm(source,work/'npm',dict(os='linux',cpu=selected['npm_cpu'],libc='glibc'))
cargo = inputs.verify_cargo(source,work/'cargo')
def version(*command):
    return output(*map(str,command))
versions=dict(python=version(python,'--version'),node=version(node/'bin/node','--version'),
              npm=version(node/'bin/node',node/'lib/node_modules/npm/bin/npm-cli.js','--version'),
              rust=version(rust/'bin/rustc','--version'))
assert versions['python']=='Python '+runtime['python']['version'] and versions['node']=='v'+runtime['node']['version']
record=dict(source=head,tree=os.environ['SOURCE_TREE'],source_manifest_sha256=index_sha,
            source_files=len(rows),controlled_sources=len(builder.SOURCE_PINS),target=target,versions=versions,
            runtime_lock_sha256=digest(runtime_path),build_lock_sha256=digest(lock_path),
            npm_payload=npm['payload_sha256'],npm_files=npm['files'],
            cargo_sha256=hashlib.sha256(builder.canonical(cargo)).hexdigest())
print(record,flush=True)
(work/'observations.json').write_bytes(builder.canonical(record))

# Bind the measured native closure to a separately verified compiler lock.
build_digest = {
    'x86_64': 'c6900cf4b3d2a86bd58ed1bfbf69324f658715c0e23685cab5513b410c6f6a7c',
    'aarch64': '92eda99bb5a68ddfc740cd35db1a4e127446af4e89d9a58ad80f50c7f9faafea',
}[arch]
npm_digest = {
    'aarch64': 'a08be301e4f3e917a83482dcc9449ab52bd7d5db2c3cf3af98346bfac5d2d370',
    'x86_64': 'c7cac6447e6ab6ae99df8e16b675a6a7535d258dadf73839e091180ac1eb0324',
}[arch]
assert (record['build_lock_sha256'], record['npm_payload']) == (build_digest, npm_digest), record
assert record['cargo_sha256']=='c2d8f17ffa006bf7a41fd1ad0306279551a06d994aa491f29b59531661fd9705'

import development_workspace as workspace
from stat import S_IMODE
bound = workspace.checkout_inventory(source)
assert [{k:r[k] for k in ('path','sha256')} for r in bound['files']] == rows
checkout_file = work/'checkout.json'
checkout_file.write_bytes(workspace.canonical(bound))
root = work/'retained'
root.mkdir(mode=0o700)
(work/'staged').mkdir(mode=0o700)
dist = work/'dist'
dist.mkdir()
common = [python, '-E', '-s', '-B', prod/'build-workspace.py',
          '--workspace', root, '--source', source, '--project-root', work,
          '--checkout-manifest', checkout_file, '--checkout-manifest-sha256', digest(checkout_file),
          '--reserve-bytes', str(2**31), '--project-limit-bytes', str(20*2**30),
          '--source-manifest', index, '--source-manifest-sha256', index_sha,
          '--build-lock', lock_path, '--build-lock-sha256', build_digest,
          '--toolchain-roots', roots_file, '--runtime-lock', runtime_path,
          '--runtime-lock-sha256', record['runtime_lock_sha256'], '--archive-cache', cache,
          '--npm-cache', work/'npm', '--cargo-home', work/'cargo',
          '--broker-store-format', 'climax.broker-store/2']


def inspect(variant, requested, observation):
    package = root/'candidate'
    path = package/'manifest.json'
    manifest = json.loads(path.read_bytes())
    mid = digest(path)
    assert manifest['platform'] == target and manifest['tunnel_clients'] == requested
    prov = package/'provenance'
    assert (prov/'source.json').read_bytes() == index.read_bytes()
    assert digest(prov/'native-target-build-lock.json') == build_digest
    proof = json.loads((prov/'build-inputs.json').read_bytes())
    assert proof['source_manifest_sha256'] == index_sha and proof['build_lock'] == lock
    assert all(checked(row['path']) == digest(source/row['path']) == row['sha256'] for row in rows)
    # Independently consume the published byte stream against both inventory and disk.
    pending = {mid+'/'+r['path']: r for r in manifest['files']}
    assert len(pending) == len(manifest['files']) and mid+'/manifest.json' not in pending
    pending[mid+'/manifest.json'] = dict(path='manifest.json', sha256=mid, mode=S_IMODE(path.stat().st_mode), bytes=path.stat().st_size)
    out = dist/variant
    archive, = out.glob('*.tar.gz')
    installer, = out.glob('*.run')
    with tarfile.open(archive, 'r|gz') as tar:
        for member in tar:
            r = pending.pop(member.name)
            assert member.isfile() and (member.uid, member.gid, member.mode, member.size)==(0,0,r['mode'],r['bytes'])
            assert hashlib.file_digest(tar.extractfile(member),'sha256').hexdigest()==r['sha256']==digest(package/r['path'])
    assert not pending
    ah, ih = digest(archive), digest(installer)
    offset = installer.stat().st_size - archive.stat().st_size
    assert 0 < offset < 1024*1024
    with installer.open('rb') as stream:
        header = stream.read(offset)
        assert mid.encode() in header and ah.encode() in header
        assert hashlib.file_digest(stream, 'sha256').hexdigest()==ah
    assert (out/'SHA256SUMS').read_text()==f'{ah}  {archive.name}\n{ih}  {installer.name}\n'
    verified = dict(source_commit=head, source_manifest_sha256=index_sha, variant=variant, platform=target,
                    manifest_sha256=mid, archive_sha256=ah, installer_sha256=ih,
                    broker_format='climax.broker-store/2', purpose='production', publication='not_published')
    assert all(observation[k]==v for k,v in verified.items())
    shutil.copyfile(path, out/'manifest.json')
    verified.update(tree=os.environ['SOURCE_TREE'], files=len(manifest['files']), archive=archive.name,
                    installer=installer.name, archive_offset=offset, build_lock_sha256=digest(lock_path),
                    runtime_lock_sha256=digest(runtime_path), qualification_sha256=observation['qualification_sha256'])
    (out/'identity.json').write_bytes(builder.canonical(verified))
    print('Verified',verified)
    return verified


receipts = []
for variant, requested in [('local',[]),('openai',['openai']),('cloudflare',['cloudflare']),('combined',clients)]:
    print('Assemble',target,variant,shutil.disk_usage(work))
    try:
        run(*common, *(v for client in requested for v in ('--tunnel-client',client)))
    except subprocess.CalledProcessError:
        for log in sorted((root/'evidence').rglob('*.stderr'), key=lambda p:p.stat().st_mtime)[-2:]:
            print(log.name,log.read_bytes()[-1500:].decode('utf-8',errors='replace'))
        raise
    result = output(python, '-E','-s','-B',prod/'package_distribution.py',
                    '--package', root/'candidate', '--out',dist/variant)
    receipts.append(inspect(variant, requested, json.loads(result)))
    (root/'candidate').rename(work/'staged'/variant)
assert len({r['manifest_sha256'] for r in receipts}) == 4
(dist/'family.json').write_bytes(builder.canonical(receipts))
print('Family evidence',digest(dist/'family.json'))
