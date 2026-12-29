"""Offline, relocatable private runtime assembly from exact public artifact pins.

Acquisition is a separate explicit build action. Assembly never contacts a
registry or installs system packages. It retains separate Node payloads where
existing Pi/wheel image and owner checks prohibit unsafe hardlink sharing.
"""
import argparse
import csv
import hashlib
import io
import json
import os
import platform
from pathlib import Path
import re
import shutil
import stat
import ssl
import sys
import subprocess
import tarfile
import tempfile
import urllib.parse
import urllib.request
import zipfile

from release_closure import canonical, digest, file_digest, relative_path
from release_compatibility import DIGEST, need
import platform_contract


def validate_lock(value):
    need(isinstance(value, dict) and set(value) == {'schema', 'target', 'qualification', 'runtime_layout', 'python', 'node', 'cloudflared', 'openai', 'notices', 'wheels', 'requirements_sha256'}, 'runtime_lock_fields')
    need(value['schema'] == 'climax.portable-runtime-inputs/1' and value['runtime_layout'] == 'climax.private-runtime/1', 'runtime_lock_schema')
    need(value['target'] in platform_contract.REGISTRY['targets'] and value['qualification'] == 'development_only', 'runtime_target_unqualified')
    need(isinstance(value['requirements_sha256'], str) and DIGEST.fullmatch(value['requirements_sha256']), 'requirements_pin')
    need(isinstance(value['notices'], list) and value['notices'], 'runtime_notices')
    for row in value['notices']:
        need(set(row) == {'filename', 'url', 'sha256'}, 'runtime_notice_fields')
        check_artifact(row)
    openai = value['openai']
    need(set(openai) == {'version', 'archive', 'sbom', 'licenses', 'checksums', 'provenance'}, 'openai_runtime_fields')
    need(isinstance(openai['version'], str) and re.fullmatch(r'[0-9]+\.[0-9]+\.[0-9]+', openai['version']), 'openai_runtime_version')
    for key in ['archive', 'sbom', 'licenses', 'checksums', 'provenance']:
        need(set(openai[key]) == {'filename', 'url', 'sha256'}, 'openai_artifact_fields')
        check_artifact(openai[key])
    names = set()
    for key in ['python', 'node', 'cloudflared']:
        row = value[key]
        need(isinstance(row, dict) and set(row) == {'version', 'filename', 'url', 'sha256', 'license_url'}, 'runtime_artifact_fields')
        need(isinstance(row['version'], str) and re.fullmatch(r'[0-9]+\.[0-9]+\.[0-9]+', row['version']), 'runtime_artifact_version')
        check_artifact(row)
    # A reviewed target lock already binds the exact runtime archive digest.
    # Reject a mislabeled archive rather than imposing one universal Node patch.
    node = value['node']; version = node['version']
    cpu = platform_contract.target(value['target'])['npm_cpu']
    need(cpu in ('arm64', 'x64'), 'runtime_node_archive_arch')
    filename = f'node-v{version}-linux-{cpu}.tar.xz'
    need(node['filename'] == filename
         and node['url'] == f'https://nodejs.org/dist/v{version}/{filename}'
         and node['license_url'] == f'https://github.com/nodejs/node/blob/v{version}/LICENSE',
         'runtime_node_archive_version')
    need(tuple(map(int, value['python']['version'].split('.')))[:2] == (3, 13), 'common_python_version')
    python = value['python']
    machine = platform_contract.target(value['target'])['machine']
    prefix = 'cpython-' + python['version'] + '+'
    need(python['filename'].startswith(prefix)
         and re.fullmatch(r'[0-9]{8}-' + machine + r'-unknown-linux-gnu-install_only(_stripped)?\.tar\.gz',
                          python['filename'][len(prefix):]), 'runtime_python_archive_version')
    release = python['filename'][len(prefix):][:8]
    need(python['url'] == 'https://github.com/astral-sh/python-build-standalone/releases/download/'
         + release + '/' + urllib.parse.quote(python['filename'])
         and python['license_url'] == 'https://github.com/python/cpython/blob/v' + python['version'] + '/LICENSE',
         'runtime_python_archive_version')
    need(isinstance(value['wheels'], list) and value['wheels'], 'runtime_wheels')
    for row in value['wheels']:
        need(isinstance(row, dict) and set(row) == {'name', 'version', 'filename', 'url', 'sha256', 'purpose'}, 'wheel_fields')
        check_artifact(row)
        name = normalized_name(row['name'])
        need(name not in names and row['purpose'] in ['runtime', 'build'], 'wheel_duplicate_or_purpose')
        names.add(name)
    return value


def check_artifact(row):
    need(isinstance(row['filename'], str) and Path(relative_path(row['filename'])).name == row['filename'], 'artifact_filename')
    need(isinstance(row['sha256'], str) and DIGEST.fullmatch(row['sha256']), 'artifact_digest')
    url = urllib.parse.urlparse(row['url'])
    need(url.scheme == 'https' and url.hostname in ['github.com', 'raw.githubusercontent.com', 'nodejs.org', 'files.pythonhosted.org'] and url.netloc == url.hostname and not url.query and not url.fragment, 'artifact_origin')


def normalized_name(name):
    need(isinstance(name, str) and re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9._-]*', name), 'distribution_name')
    return re.sub(r'[-_.]+', '-', name).lower()


def artifacts(lock, clients=('cloudflare','openai')):
    rows=[lock['python'], lock['node'], *lock['notices'], *lock['wheels']]
    if 'cloudflare' in clients:rows.append(lock['cloudflared'])
    if 'openai' in clients:rows.extend(lock['openai'][name] for name in ('archive','sbom','licenses','checksums','provenance'))
    return rows


def verified_archive(cache, row):
    file = Path(cache) / row['sha256']
    need(file.is_file() and not file.is_symlink() and file.stat().st_nlink == 1, 'runtime_archive_missing:' + row['filename'])
    need(file_digest(file) == row['sha256'], 'runtime_archive_digest:' + row['filename'])
    return file


def selected_lock(raw):
    lock = validate_lock(json.loads(raw))
    binding = platform_contract.target(lock['target'])['runtime_inputs']
    need(digest(raw) == binding['sha256'], 'runtime_lock_identity')
    return lock


class ArtifactRedirect(urllib.request.HTTPRedirectHandler):
    max_redirections = 5

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        source = urllib.parse.urlsplit(req.full_url)
        dest = urllib.parse.urlsplit(newurl)
        allowed = {source.hostname}
        if source.hostname == 'github.com':
            allowed.add('release-assets.githubusercontent.com')
        need(dest.scheme == 'https' and dest.netloc in allowed and not dest.fragment,
             'artifact_redirect_origin')
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def acquisition_context():
    # Load the actual CA bundle as a single snapshot, including an explicit
    # administrator override. No lazy directory lookup outside that inventory.
    cafile = ssl.get_default_verify_paths().cafile
    need(cafile is not None, 'runtime_acquisition_ca_bundle')
    bundle = Path(cafile).read_bytes()
    context = ssl.create_default_context(cadata=bundle.decode('ascii'))
    need(context.check_hostname and context.verify_mode == ssl.CERT_REQUIRED
         and context.cert_store_stats()['x509_ca'], 'runtime_acquisition_trust')
    return context, {'python': platform.python_version(), 'openssl': ssl.OPENSSL_VERSION,
                     'interpreter_sha256': file_digest(Path(sys.executable)),
                     'ca_bundle_sha256': digest(bundle)}


def acquire(lock, cache, clients=('cloudflare','openai')):
    """Developer-invoked acquisition, never an installation or runtime fallback."""
    validate_lock(lock)
    cache = Path(cache)
    cache.mkdir(parents=True, exist_ok=True, mode=0o700)
    opener = None
    trust = None
    for row in artifacts(lock, clients):
        target = cache / row['sha256']
        if target.exists():
            verified_archive(cache, row)
            continue
        if opener is None:
            context, trust = acquisition_context()
            opener = urllib.request.build_opener(ArtifactRedirect(), urllib.request.HTTPSHandler(context=context))
        with opener.open(row['url'], timeout=120) as response:
            raw = response.read(256 * 1024 * 1024 + 1)
        need(len(raw) <= 256 * 1024 * 1024 and digest(raw) == row['sha256'], 'runtime_archive_digest:' + row['filename'])
        with target.open('xb') as file:
            file.write(raw)
        os.chmod(target, 0o600)
    return trust


def extract_runtime(archive, destination, prefix):
    """Resolve vendor-internal symlinks into independent regular release assets."""
    with tempfile.TemporaryDirectory(dir=destination.parent) as temporary:
        root = Path(temporary)
        with tarfile.open(archive, 'r:*') as tar:
            members = tar.getmembers()
            need(len(members) <= 100000 and sum(member.size for member in members) <= 1024 * 1024 * 1024, 'runtime_archive_limit')
            seen = set()
            for member in members:
                name = member.name.rstrip('/')
                relative_path(name)
                need(name not in seen and (name == prefix or name.startswith(prefix + '/')), 'runtime_archive_layout')
                seen.add(name)
                need(member.isfile() or member.isdir() or member.issym(), 'runtime_archive_type')
                if member.issym():
                    target = root / name
                    resolved = (target.parent / member.linkname).resolve()
                    need(not Path(member.linkname).is_absolute() and resolved.is_relative_to(root / prefix), 'runtime_archive_link')
            tar.extractall(root, filter='data')
        for path in (root / prefix).rglob('*'):
            need(path.resolve().is_relative_to(root / prefix), 'runtime_archive_link')
        shutil.copytree(root / prefix, destination, symlinks=False)
    for path in destination.rglob('*'):
        if path.is_dir():
            os.chmod(path, 0o700)
        else:
            need(path.is_file() and path.stat().st_nlink == 1, 'runtime_payload_nonregular')
            # Preserve only whether upstream marked an entry executable.
            os.chmod(path, 0o700 if path.stat().st_mode & 0o111 else 0o600)


def extract_openai(spec, cache, out):
    """Validate ZIP payload against its release-specific SPDX and sidecars."""
    paths = {name: verified_archive(cache, spec[name]) for name in ['archive', 'sbom', 'licenses', 'checksums', 'provenance']}
    checksums = {}
    for line in paths['checksums'].read_text().splitlines():
        parts = line.split()
        need(len(parts) == 2 and DIGEST.fullmatch(parts[0]), 'openai_checksum_format')
        name = parts[1].lstrip('*')
        need(name not in checksums, 'openai_checksum_duplicate')
        checksums[name] = parts[0]
    for name in ['archive', 'sbom', 'licenses']:
        need(checksums.get(spec[name]['filename']) == spec[name]['sha256'], 'openai_release_checksum')
    sbom = json.loads(paths['sbom'].read_bytes())
    need(sbom.get('spdxVersion') == 'SPDX-2.3', 'openai_spdx_version')
    expected = {}
    for row in sbom['files']:
        name = relative_path(row['fileName'])
        hashes = [item['checksumValue'] for item in row['checksums'] if item['algorithm'] == 'SHA256']
        need(len(hashes) == 1 and DIGEST.fullmatch(hashes[0]) and name not in expected, 'openai_spdx_inventory')
        expected[name] = hashes[0]
    for name in ['sbom', 'licenses']:
        expected[spec[name]['filename']] = spec[name]['sha256']
    need('tunnel-client-runtime' in expected, 'openai_runtime_binary')
    out.mkdir(mode=0o700)
    with zipfile.ZipFile(paths['archive']) as archive:
        seen = set()
        need(len(archive.infolist()) == len(expected), 'openai_archive_inventory')
        for info in archive.infolist():
            name = relative_path(info.filename)
            need(name in expected and name not in seen and not info.is_dir() and stat.S_IFMT(info.external_attr >> 16) in [0, stat.S_IFREG] and info.file_size <= 128 * 1024 * 1024, 'openai_archive_entry')
            seen.add(name)
            raw = archive.read(info)
            need(digest(raw) == expected[name], 'openai_archive_payload')
            target = out/name
            target.parent.mkdir(parents=True,exist_ok=True,mode=0o700)
            target.write_bytes(raw)
            target.chmod(0o700 if name == 'tunnel-client-runtime' else 0o600)
        need(seen == set(expected), 'openai_archive_inventory')
    for name in ['checksums', 'provenance']:
        shutil.copyfile(paths[name],out/spec[name]['filename'])
    return {'version':spec['version'], 'path':'runtime/openai/tunnel-client-runtime', 'sha256':expected['tunnel-client-runtime'], 'spdx_verified':True, 'provenance_signature_verified':False}


def install_wheel(archive, python_root, *, expected_name=None, expected_version=None):
    """Install wheel data with no generated scripts, pyc, caches or downloads.

    Console entry points are provided by the product facade. Wheel RECORD is
    rewritten for the installed locations, keeping deterministic bytes.
    """
    from email.parser import BytesParser
    site = python_root / 'lib/python3.13/site-packages'
    site.mkdir(parents=True, exist_ok=True)
    root = python_root.resolve(strict=True)
    installed = []
    with zipfile.ZipFile(archive) as wheel:
        infos = wheel.infolist()
        need(len(infos) <= 100000 and sum(info.file_size for info in infos) <= 1024 * 1024 * 1024, 'wheel_limit')
        metadata_names = [item.filename for item in infos if item.filename.endswith('.dist-info/METADATA') and len(Path(item.filename).parts) == 2]
        need(len(metadata_names) == 1, 'wheel_metadata')
        metadata = BytesParser().parsebytes(wheel.read(metadata_names[0]))
        if expected_name is not None:
            need(normalized_name(metadata['Name']) == normalized_name(expected_name) and metadata['Version'] == expected_version, 'wheel_version')
        seen = set()
        for info in infos:
            if info.is_dir():
                continue
            name = relative_path(info.filename)
            need(name not in seen and stat.S_IFMT(info.external_attr >> 16) in [0, stat.S_IFREG], 'wheel_duplicate_or_link')
            seen.add(name)
            parts = Path(name).parts
            if parts[0].endswith('.data'):
                need(len(parts) >= 3 and parts[1] in ['purelib', 'platlib', 'data', 'headers'], 'wheel_unsupported_install_scheme')
                base = site if parts[1] in ['purelib', 'platlib'] else python_root if parts[1] == 'data' else python_root / 'include/python3.13'
                path = base.joinpath(*parts[2:])
            else:
                path = site / name
            need(path.resolve().is_relative_to(root) and not path.exists(), 'wheel_file_collision')
            path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
            with wheel.open(info) as source, path.open('xb') as file:
                shutil.copyfileobj(source, file, length=1024 * 1024)
                need(file.tell() == info.file_size, 'wheel_file_size')
            os.chmod(path, 0o700 if (info.external_attr >> 16) & 0o111 else 0o600)
            installed.append(path)
    # Correct RECORD relative to site-packages, including .data payload files.
    record = site / Path(metadata_names[0]).parent / 'RECORD'
    need(record in installed, 'wheel_record_missing')
    import base64
    output = io.StringIO(newline='')
    writer = csv.writer(output, lineterminator='\n')
    for path in sorted(installed):
        if path == record:
            writer.writerow([os.path.relpath(path, site), '', ''])
        else:
            with path.open('rb') as file:
                checksum = hashlib.file_digest(file, 'sha256').digest()
                size = os.fstat(file.fileno()).st_size
            encoded = base64.urlsafe_b64encode(checksum).decode().rstrip('=')
            writer.writerow([os.path.relpath(path, site), 'sha256=' + encoded, str(size)])
    record.write_text(output.getvalue())
    return {'name': metadata['Name'], 'version': metadata['Version'], 'files': len(installed)}


def exact_requirements(path):
    result = {}
    for line in path.read_text().splitlines():
        if not line.strip() or line.lstrip().startswith('#'):
            continue
        need(re.fullmatch(r'[A-Za-z0-9._-]+==[A-Za-z0-9._+-]+', line), 'requirements_exact_version')
        name, version = line.split('==')
        key = normalized_name(name)
        need(key not in result, 'requirements_duplicate')
        result[key] = version
    return result


def minimize_python_runtime(python_root):
    """Select the private headless runtime from the authenticated vendor tree.

    No retained bytes are changed. Omit the complete unused GUI component,
    including its Python consumers, alongside the existing tools/SDK omission.
    Record the exact flattened vendor-file bytes removed by this selection.
    """
    from runtime_contract import python_runtime_component,PYTHON_SELECTION,PYTHON_OMITTED_COMPONENTS
    python_root=Path(python_root);paths=sorted(python_root.rglob('*'));removed=[];directories=[]
    for path in paths:
        name=path.relative_to(python_root).as_posix();component=python_runtime_component(name)
        if component is None:continue
        need(not path.is_symlink(),'runtime_selection_nonregular')
        if path.is_dir():directories.append(path);continue
        need(path.is_file() and path.stat().st_nlink==1,'runtime_selection_nonregular')
        raw=path.read_bytes();removed.append({'path':name,'bytes':len(raw),'sha256':digest(raw),'component':component})
    removed.sort(key=lambda row:row['path'])
    # Validate and measure the complete selection before deleting any member.
    for row in removed:(python_root/row['path']).unlink()
    for path in sorted(directories,key=lambda path:len(path.parts),reverse=True):path.rmdir()
    return {'schema':PYTHON_SELECTION,'profile':'headless-cli','omitted_components':PYTHON_OMITTED_COMPONENTS.copy(),'removed':removed}


def require_execution_target(lock):
    try:
        platform_contract.require_host(lock['target'])
    except ValueError as exc:
        raise ValueError('runtime_execution_target_mismatch') from exc


def verify_wheel_tags(archive, row, target):
    """Bind official wheel filename, metadata tags, ABI and selected architecture."""
    from email.parser import BytesParser
    from itertools import product
    need(file_digest(Path(archive))==row['sha256'],'runtime_wheel_digest')
    need(target in platform_contract.REGISTRY['targets'],'runtime_wheel_target')
    filename=row['filename'];need(filename.endswith('.whl'),'runtime_wheel_filename')
    parts=filename[:-4].split('-');need(len(parts)>=5,'runtime_wheel_filename')
    expected={'-'.join(tag) for tag in product(*(field.split('.') for field in parts[-3:]))}
    with zipfile.ZipFile(archive) as wheel:
        names=[name for name in wheel.namelist() if name.endswith('.dist-info/WHEEL') and len(Path(name).parts)==2]
        need(len(names)==1 and wheel.getinfo(names[0]).file_size<=65536,'runtime_wheel_metadata')
        headers=BytesParser().parsebytes(wheel.read(names[0]));tags=headers.get_all('Tag',[])
        metadata_name=str(Path(names[0]).with_name('METADATA'))
        need(wheel.getinfo(metadata_name).file_size<=262144,'runtime_wheel_metadata')
        metadata=BytesParser().parsebytes(wheel.read(metadata_name))
        need(normalized_name(metadata['Name'])==normalized_name(row['name']) and metadata['Version']==row['version'],'runtime_wheel_identity')
    need(len(tags)==len(set(tags)) and set(tags)==expected,'runtime_wheel_tags')
    arch=platform_contract.target(target)['machine'];compatible=False
    for tag in tags:
        py,abi,plat=tag.split('-')
        need(plat=='any' or plat=='linux_'+arch or re.fullmatch(r'manylinux(?:_[0-9]+_[0-9]+|1|2010|2014)_'+arch,plat),'runtime_wheel_platform')
        if py=='py3' and abi=='none':compatible=True
        if py=='cp313' and abi=='cp313':compatible=True
        match=re.fullmatch(r'cp3([0-9]+)',py)
        if match and 2<=int(match[1])<=13 and abi=='abi3':compatible=True
    need(compatible,'runtime_wheel_python_abi')
    return {'name':row['name'],'version':row['version'],'filename':filename,'sha256':row['sha256'],'tags':sorted(tags)}


def assemble(lock, cache, out, requirements, app_wheel=None, *, clients=('cloudflare','openai')):
    validate_lock(lock)
    require_execution_target(lock)
    out = Path(out).absolute()
    need(not out.exists(), 'runtime_output_exists')
    need(digest(requirements.read_bytes()) == lock['requirements_sha256'], 'runtime_requirements_changed')
    required = exact_requirements(requirements)
    actual = {normalized_name(row['name']): row['version'] for row in lock['wheels'] if row['purpose'] == 'runtime'}
    need(actual == required, 'runtime_requirement_closure')
    # All archives are authenticated before any third-party code is executed.
    verified = {row['sha256']: verified_archive(cache, row) for row in artifacts(lock,clients)}
    wheel_tags=[verify_wheel_tags(verified[row['sha256']],row,lock['target']) for row in lock['wheels']]
    out.mkdir(mode=0o700)
    python_root, node_root = out / 'python', out / 'node'
    extract_runtime(verified[lock['python']['sha256']], python_root, 'python')
    extract_runtime(verified[lock['node']['sha256']], node_root, 'node-v' + lock['node']['version'] + ('-linux-' + platform_contract.target(lock['target'])['npm_cpu']))
    need(file_digest(node_root/'bin/node') == platform_contract.target(lock['target'])['node_image_sha256'],
         'runtime_node_image')
    python_selection=minimize_python_runtime(python_root)
    python_selection['source_archive_sha256']=lock['python']['sha256']
    for path in list(node_root.iterdir()):
        if path.name not in ['bin','LICENSE']:
            shutil.rmtree(path) if path.is_dir() else path.unlink()
    for path in list((node_root/'bin').iterdir()):
        if path.name != 'node':
            path.unlink()
    binary = out / 'cloudflared'
    if 'cloudflare' in clients:
        shutil.copyfile(verified[lock['cloudflared']['sha256']], binary)
        os.chmod(binary, 0o700)
    if 'openai' in clients:openai = extract_openai(lock['openai'], cache, out/'openai')
    notices = out/'licenses'; notices.mkdir(mode=0o700)
    for row in lock['notices']:
        shutil.copyfile(verified[row['sha256']], notices/row['filename'])
    installed = []
    for row in lock['wheels']:
        installed.append(install_wheel(verified[row['sha256']], python_root, expected_name=row['name'], expected_version=row['version']))
    if app_wheel is not None:
        installed.append(install_wheel(app_wheel, python_root))
    python = python_root / 'bin/python3.13'
    env = {'PATH': '/usr/bin:/bin', 'LANG': 'C', 'LC_ALL': 'C', 'PYTHONDONTWRITEBYTECODE': '1', 'PYTHONNOUSERSITE': '1'}
    version = subprocess.check_output([str(python), '-I', '-B', '-c', 'import platform; print(platform.python_version())'], env=env, text=True).strip()
    need(version == lock['python']['version'], 'runtime_python_version')
    subprocess.run([str(python), '-I', '-B', '-m', 'pip', 'check'], check=True, env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    node_version = subprocess.check_output([str(node_root / 'bin/node'), '--version'], env=env, text=True).strip()
    need(node_version == 'v' + lock['node']['version'], 'runtime_node_version')
    # This source-only artifact records provenance, not production admission.
    proof = {'schema': 'climax.portable-runtime-proof/1', 'qualification': 'development_only', 'target': lock['target'], 'runtime_layout':lock['runtime_layout'], 'inputs': lock,
             'installed': installed, 'wheel_tags':wheel_tags, 'python_selection':python_selection,
             'python': {'path': 'runtime/python/bin/python3.13', 'sha256': file_digest(python)},
             'node': {'path': 'runtime/node/bin/node', 'sha256': file_digest(node_root / 'bin/node')},
             'checks': ['exact-public-archive-digests', 'complete-locked-wheel-versions', 'private-python-pip-check', 'private-runtime-versions']}
    if 'cloudflare' in clients:
        version=subprocess.check_output([str(binary),'--version'],env=env,text=True)
        need('cloudflared version '+lock['cloudflared']['version'] in version,'runtime_cloudflared_version')
        proof['cloudflared']={'path':'runtime/cloudflared','sha256':file_digest(binary)}
    if 'openai' in clients:
        version=subprocess.check_output([str(out/'openai/tunnel-client-runtime'),'--version'],env=env,text=True)
        need(lock['openai']['version'] in version,'runtime_openai_version')
        proof['openai']=openai
    (out / 'provenance.json').write_bytes(canonical(proof))
    return proof


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('action', choices=['acquire', 'assemble'])
    p.add_argument('--lock', required=True, type=Path)
    p.add_argument('--cache', required=True, type=Path)
    p.add_argument('--out', type=Path)
    p.add_argument('--requirements', type=Path)
    p.add_argument('--app-wheel', type=Path)
    args = p.parse_args()
    lock = selected_lock(args.lock.read_bytes())
    if args.action == 'acquire':
        trust = acquire(lock, args.cache)
        print(json.dumps({'verified_artifacts': len(artifacts(lock)), 'downloader': trust}))
    else:
        need(args.out is not None and args.requirements is not None, 'assemble_arguments')
        print(json.dumps(assemble(lock, args.cache, args.out, args.requirements, args.app_wheel)))


if __name__ == '__main__':
    main()
