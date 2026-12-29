"""Acquire an existing published release; preserve its manifest and qualification.

This is transport and strict archive verification, not a release selector for an
in-progress transaction. The lifecycle caller freezes the returned artifact in
its existing intent. Resume must never call acquisition again.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import stat
import sys
import tarfile
import tempfile
import urllib.error
import urllib.parse
import urllib.request

sys.path.insert(0, str(Path(__file__).absolute().parent))
import platform_contract
from runtime_contract import TUNNEL_IMAGES, tunnel_clients
from release_closure import canonical, digest, package_directories, relative_path, verify_release, require_runtime_closure
from release_compatibility import need

REPOSITORY = 'repla73/climax'
API = 'https://api.github.com/repos/' + REPOSITORY
CACHE = Path('/var/cache/climax/packages')
MAX_METADATA = 2 * 1024 * 1024
MAX_ARCHIVE = 2 * 1024 * 1024 * 1024
MAX_EXPANDED = 4 * 1024 * 1024 * 1024
MAX_FILES = 100000
FREE_RESERVE = 64 * 1024 * 1024
SHA = re.compile('[0-9a-f]{64}')


def archive_name(platform, broker_format='climax.broker-store/2', *, clients=None):
    platform_contract.target(platform)
    need(broker_format in ('climax.broker-store/1', 'climax.broker-store/2'), 'release_storage_format')
    clients=sorted(TUNNEL_IMAGES) if clients is None else tunnel_clients({'tunnel_clients':clients})
    suffix='' if clients==sorted(TUNNEL_IMAGES) else '-'+('-'.join(clients) or 'local')
    return 'climax-' + platform + suffix + ('-legacy' if broker_format == 'climax.broker-store/1' else '') + '.tar.gz'


def _json(raw):
    def pairs(rows):
        result = {}
        for name, value in rows:
            need(name not in result, 'release_duplicate_json_key')
            result[name] = value
        return result
    return json.loads(raw, object_pairs_hook=pairs,
                      parse_constant=lambda _: need(False, 'release_nonfinite_json'))


def _url(url, *, initial=False):
    value = urllib.parse.urlsplit(url)
    allowed = {'api.github.com', 'github.com'} if initial else {
        'api.github.com', 'github.com', 'release-assets.githubusercontent.com',
        'objects.githubusercontent.com'}
    need(value.scheme == 'https' and value.hostname in allowed and value.port in (None, 443)
         and value.username is None and value.password is None and not value.fragment,
         'release_download_origin')
    if initial:
        prefixes = ('/repos/' + REPOSITORY + '/releases/',) if value.hostname == 'api.github.com' else (
            '/' + REPOSITORY + '/releases/download/',)
        need(any(value.path.startswith(prefix) for prefix in prefixes), 'release_download_origin')
    return url


class _Redirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, request, response, code, message, headers, url):
        _url(url)
        result = super().redirect_request(request, response, code, message, headers, url)
        # Repository credentials are never forwarded to release-asset storage.
        if result is not None and urllib.parse.urlsplit(url).hostname != 'api.github.com':
            result.remove_header('Authorization')
        return result


def download(url, destination=None, *, maximum, expected_size=None, expected_sha256=None):
    """TLS GitHub transport with bounded reads and native asset SHA-256 binding.

    Private previews may use an explicitly supplied environment token. It is
    neither persisted nor put in URLs, argv, exceptions or log output.
    """
    _url(url, initial=True)
    headers = {'Accept': 'application/vnd.github+json', 'User-Agent': 'CLImax-release-acquisition'}
    token = os.environ.get('CLIMAX_RELEASE_TOKEN')
    need(not token or re.fullmatch('[A-Za-z0-9_]+', token), 'release_token_format')
    if token and urllib.parse.urlsplit(url).hostname == 'api.github.com':
        headers['Authorization'] = 'Bearer ' + token
    if '/releases/assets/' in url:
        headers['Accept'] = 'application/octet-stream'
    request = urllib.request.Request(url, headers=headers)
    output = None
    try:
        with urllib.request.build_opener(_Redirect()).open(request, timeout=30) as response:
            _url(response.geturl())
            length = response.headers.get('Content-Length')
            if length is not None:
                need(length.isdecimal() and int(length) <= maximum, 'release_download_size')
                need(expected_size is None or int(length) == expected_size, 'release_download_size')
            if destination is not None:
                fd = os.open(destination, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
                output = os.fdopen(fd, 'wb')
            chunks = []
            checksum = hashlib.sha256()
            total = 0
            while True:
                chunk = response.read(min(1024 * 1024, maximum - total + 1))
                if not chunk:
                    break
                total += len(chunk)
                need(total <= maximum, 'release_download_size')
                checksum.update(chunk)
                if output is None:
                    chunks.append(chunk)
                else:
                    output.write(chunk)
            need(expected_size is None or total == expected_size, 'release_download_size')
            need(expected_sha256 is None or checksum.hexdigest() == expected_sha256,
                 'release_download_identity')
            if output is not None:
                output.flush()
                os.fsync(output.fileno())
                return {'bytes': total, 'sha256': checksum.hexdigest()}
            return b''.join(chunks)
    except (urllib.error.URLError, TimeoutError) as exc:
        code = 'release_not_available' if getattr(exc, 'code', None) == 404 else 'release_download_unavailable'
        raise ValueError(code) from None
    finally:
        if output is not None:
            output.close()


def select_asset(release, platform, *, purpose='production', broker_format='climax.broker-store/2', clients=None):
    """Published repository truth selects transport, never manufactures acceptance."""
    need(purpose in ('production', 'qualification'), 'installation_purpose')
    need(isinstance(release, dict) and release.get('draft') is False
         and isinstance(release.get('tag_name'), str) and bool(release['tag_name'])
         and isinstance(release.get('published_at'), str), 'release_not_published')
    need(release.get('prerelease') is False or purpose == 'qualification', 'release_not_production')
    rows = [row for row in release.get('assets', []) if isinstance(row, dict)
            and row.get('name') == archive_name(platform, broker_format,clients=clients)]
    need(len(rows) == 1, 'published_release_platform_unavailable')
    row = rows[0]
    need(row.get('state') == 'uploaded' and type(row.get('id')) is int and row['id'] > 0,
         'release_asset_not_available')
    need(type(row.get('size')) is int and 0 < row['size'] <= MAX_ARCHIVE, 'release_download_size')
    checksum = row.get('digest')
    need(isinstance(checksum, str) and checksum.startswith('sha256:')
         and SHA.fullmatch(checksum[7:]) is not None, 'release_asset_digest_required')
    return {'url': API + '/releases/assets/' + str(row['id']), 'sha256': checksum[7:],
            'bytes': row['size'], 'release_tag': release['tag_name']}


def inspect_archive(archive, *, platform, purpose='production', broker_format=None, clients=None):
    """Reject links, traversal, duplicates and unbounded content before extraction."""
    platform_contract.target(platform)
    members = {}
    file_digests = {}
    metadata = {}
    identity = None
    total = 0
    with tarfile.open(archive, 'r:gz') as stream:
        for member in stream:
            name = member.name.rstrip('/') if member.isdir() else member.name
            relative_path(name)
            need('\\' not in name and '\n' not in name and '\r' not in name,
                 'release_archive_path')
            need(name not in members and len(members) < MAX_FILES, 'release_archive_duplicate_or_limit')
            need(member.isfile() or member.isdir(), 'release_archive_type')
            need(member.uid == member.gid == 0 and member.mode in (0o400, 0o444, 0o500, 0o555, 0o700, 0o755)
                 and not member.mode & 0o022, 'release_archive_mode')
            need(0 <= member.size <= MAX_EXPANDED and (not member.isdir() or member.size == 0),
                 'release_archive_size')
            total += member.size
            need(total <= MAX_EXPANDED, 'release_archive_size')
            if identity is None:
                identity = name[:64]
                need(SHA.fullmatch(identity), 'release_archive_manifest')
                manifest_name = identity + '/manifest.json'
                policy_name = identity + '/compatibility.json'
                sidecar = identity + '.qualification.json'
                limits = {manifest_name: (16 * 1024 * 1024, 'release_archive_manifest'),
                          policy_name: (1024 * 1024, 'release_storage_format'),
                          sidecar: (1024 * 1024, 'qualification_file')}
            need(name == identity or name == sidecar or name.startswith(identity + '/'),
                 'release_archive_inventory')
            members[name] = member
            if member.isfile():
                with stream.extractfile(member) as content:
                    # Keep only the three bounded records. Reopening an earlier
                    # member of a gzip stream would decompress the payload again.
                    if name in limits:
                        maximum, error = limits[name]
                        need(member.size <= maximum, error)
                        metadata[name] = content.read()
                        file_digests[name] = digest(metadata[name])
                    else:
                        file_digests[name] = hashlib.file_digest(content, 'sha256').hexdigest()
        need(identity is not None and manifest_name in metadata, 'release_archive_manifest')
        raw = metadata[manifest_name]
        manifest = _json(raw)
        need(canonical(manifest) == raw and file_digests[manifest_name] == identity, 'manifest_identity')
        need(manifest.get('platform') == platform and isinstance(manifest.get('files'), list),
             'release_host_target_mismatch')
        if clients is not None:need(tunnel_clients(manifest)==clients,'release_tunnel_client_mismatch')
        expected = {manifest_name}
        for row in manifest['files']:
            need(isinstance(row, dict) and set(row) == {'path', 'mode', 'bytes', 'sha256'},
                 'inventory_fields')
            name = identity + '/' + relative_path(row['path'])
            need(name not in expected and name in members and members[name].isfile(), 'release_archive_inventory')
            need(type(row['bytes']) is int and row['bytes'] == members[name].size
                 and type(row['mode']) is int and row['mode'] == members[name].mode
                 and isinstance(row['sha256'], str) and SHA.fullmatch(row['sha256']),
                 'release_archive_inventory')
            need(file_digests[name] == row['sha256'], 'package_file_identity:' + row['path'])
            expected.add(name)
        # The release's immutable policy, not its filename, selects the storage
        # contract. Existing stores must never receive the fresh /2 artifact as
        # an implicit migration from /1.
        need(policy_name in expected and policy_name in metadata, 'release_storage_format')
        from release_compatibility import validate_policy
        policy = validate_policy(_json(metadata[policy_name]))
        actual_format = policy['domains']['broker']['store_format']
        need(actual_format in ('climax.broker-store/1', 'climax.broker-store/2')
             and (broker_format is None or actual_format == broker_format), 'release_storage_format')
        qualification = None
        if sidecar in members:
            need(sidecar in metadata, 'qualification_file')
            raw = metadata[sidecar]
            qualification = _json(raw)
            need(canonical(qualification) == raw, 'qualification_canonical')
            platform_contract.require_qualification_artifact(qualification, manifest, identity)
            expected.add(sidecar)
        need({name for name, row in members.items() if row.isfile()} == expected,
             'release_archive_inventory')
        directories = {str(Path(name).parent) for name in expected if '/' in name}
        directories |= {str(parent) for name in tuple(directories) for parent in Path(name).parents
                        if str(parent) != '.'}
        need(all(name in directories for name, row in members.items() if row.isdir()),
             'release_archive_inventory')
        need(not (expected & directories), 'release_archive_path')
        platform_contract.require_artifact(manifest, identity, purpose=purpose, host=False,
                                           qualification=qualification)
    return {'manifest_sha256': identity, 'platform': platform, 'manifest': manifest,
            'qualified': qualification is not None, 'qualification_sha256': file_digests.get(sidecar),
            'bytes': total, 'members': members}


def verify_package(package, identity, *, platform, purpose='production', archive_info=None):
    manifest = verify_release(package, identity)
    need(manifest['platform'] == platform, 'release_host_target_mismatch')
    evidence = platform_contract.read_qualification(package, identity)
    if archive_info is not None:
        need((evidence['sha256'] if evidence else None) == archive_info['qualification_sha256'],
             'release_archive_evidence_changed')
    platform_contract.require_artifact(manifest, identity, purpose=purpose, host=False,
                                       qualification=evidence['record'] if evidence else None)
    platform_contract.require_target_provenance(package, manifest)
    require_runtime_closure(package, manifest, probe=False)
    from install import require_guided_update_reader
    require_guided_update_reader(manifest, 'climax.guided-update/7')
    if purpose == 'production':
        from completion_storage import load_release_profile
        load_release_profile(package, manifest)
    return manifest


def unpack(archive, destination, *, platform, purpose='production', broker_format=None, clients=None):
    """Destination is an exclusive disposable leaf; nothing is executed here."""
    info = inspect_archive(archive, platform=platform, purpose=purpose,
                           broker_format=broker_format, clients=clients)
    destination = Path(destination)
    need(destination.is_dir() and not any(destination.iterdir()) and not destination.is_symlink(),
         'release_extraction_destination')
    need(shutil.disk_usage(destination).free >= info['bytes'] + FREE_RESERVE, 'release_acquisition_space')
    with tarfile.open(archive, 'r:gz') as stream:
        for name, member in info['members'].items():
            if member.isdir():
                continue
            target = destination / name
            target.parent.mkdir(parents=True, exist_ok=True, mode=0o755)
            with os.fdopen(os.open(target, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW,
                                   0o600), 'wb') as output:
                with stream.extractfile(member) as source:
                    shutil.copyfileobj(source, output, length=1024 * 1024)
                os.fchmod(output.fileno(), member.mode)
                output.flush()
                os.fsync(output.fileno())
    package = destination / info['manifest_sha256']
    verify_package(package, info['manifest_sha256'], platform=platform, purpose=purpose, archive_info=info)
    for directory in package_directories(destination):
        fd = os.open(directory, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        try:
            os.fsync(fd)
        finally:
            os.close(fd)
    return {key: info[key] for key in ('manifest_sha256', 'platform', 'qualified', 'qualification_sha256')}


def _cache_directory(path):
    path = Path(path).absolute()
    # Root has explicitly selected this installation cache. Reject symlink or
    # writable ancestry before mkdir; do not repair/adopt foreign directories.
    for part in reversed((path, *path.parents)):
        if not part.exists() and not part.is_symlink():
            part.mkdir(mode=0o755)
        info = part.lstat()
        need(stat.S_ISDIR(info.st_mode) and info.st_uid == 0 and not info.st_mode & 0o022,
             'release_cache_custody')
    return path


def _require_root():
    need(os.getuid() == os.geteuid() == 0, 'release_acquisition_requires_root')


def _cache_tree(path):
    for item in Path(path).rglob('*'):
        info = item.lstat()
        need(info.st_uid == 0 and not info.st_mode & 0o022
             and (stat.S_ISDIR(info.st_mode) or stat.S_ISREG(info.st_mode) and info.st_nlink == 1),
             'release_cache_custody')


def acquire(cache_root=CACHE, *, platform=None, release='latest', purpose='production', expected_sha256=None,
            broker_format='climax.broker-store/2', clients=None):
    _require_root()
    # A release response can select transport, but cannot approve its own bytes.
    need(isinstance(expected_sha256, str) and SHA.fullmatch(expected_sha256),
         'release_independent_digest_required')
    platform = platform_contract.require_host(platform)
    need(purpose in ('production', 'qualification'), 'installation_purpose')
    need(isinstance(release, str) and (release == 'latest' or
         re.fullmatch('[A-Za-z0-9][A-Za-z0-9._-]{0,127}', release)), 'release_tag')
    need(purpose == 'production' or release != 'latest', 'qualification_requires_explicit_release')
    url = API + ('/releases/latest' if release == 'latest' else '/releases/tags/' + release)
    metadata = _json(download(url, maximum=MAX_METADATA))
    if clients is None:clients=sorted(TUNNEL_IMAGES)
    selected = select_asset(metadata, platform, purpose=purpose, broker_format=broker_format,clients=clients)
    need(release == 'latest' or selected['release_tag'] == release, 'release_tag_mismatch')
    need(selected['sha256'] == expected_sha256, 'release_approval_mismatch')
    cache = _cache_directory(cache_root)
    final = cache / selected['sha256']
    if final.exists() or final.is_symlink():
        _cache_directory(final)
        _cache_tree(final)
        archive = final / 'package.tar.gz'
        need(archive.is_file() and archive.stat().st_size == selected['bytes'], 'release_cache_incomplete')
        with archive.open('rb') as stream:
            checksum = hashlib.file_digest(stream, 'sha256').hexdigest()
        need(checksum == selected['sha256'], 'release_download_identity')
        inspected = inspect_archive(archive, platform=platform, purpose=purpose, broker_format=broker_format,clients=clients)
        package = final / inspected['manifest_sha256']
        verify_package(package, package.name, platform=platform, purpose=purpose, archive_info=inspected)
        return {'artifact': str(package), 'manifest_sha256': package.name, 'platform': platform,
                'release_tag': selected['release_tag'], 'qualified': inspected['qualified'],
                'qualification_sha256': inspected['qualification_sha256']}
    need(shutil.disk_usage(cache).free >= selected['bytes'] + FREE_RESERVE, 'release_acquisition_space')
    # Only owned disposable construction is removed. Published/cache bundles
    # remain available to the original install/update intent after interruption.
    stage = Path(tempfile.mkdtemp(prefix='.download-', dir=cache))
    try:
        archive = stage / 'package.tar.gz'
        download(selected['url'], archive, maximum=MAX_ARCHIVE,
                 expected_size=selected['bytes'], expected_sha256=selected['sha256'])
        expanded = stage / 'expanded'
        expanded.mkdir(mode=0o755)
        result = unpack(archive, expanded, platform=platform, purpose=purpose,
                        broker_format=broker_format, clients=clients)
        archive.rename(expanded / 'package.tar.gz')
        os.chmod(expanded / 'package.tar.gz', 0o444)
        directory = os.open(expanded, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        try:
            os.fsync(directory)
        finally:
            os.close(directory)
        # Reuse the installer's native no-replace rename, not an overwrite or
        # a second durable transaction. Concurrent acquisition cannot replace
        # another process's bundle; the next call verifies the visible cache.
        from install import rename_new
        source = os.open(stage, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        target = os.open(cache, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        try:
            rename_new(source, 'expanded', target, selected['sha256'])
            os.fsync(target)
        finally:
            os.close(source)
            os.close(target)
        result.update(artifact=str(final / result['manifest_sha256']),
                      release_tag=selected['release_tag'])
        return result
    finally:
        shutil.rmtree(stage)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('action', choices=['verify'])
    parser.add_argument('--artifact', type=Path, required=True)
    parser.add_argument('--manifest-sha256', required=True)
    parser.add_argument('--purpose', choices=['production', 'qualification'], default='production')
    args = parser.parse_args()
    platform = platform_contract.require_host()
    verify_package(args.artifact, args.manifest_sha256, platform=platform, purpose=args.purpose)
    print('Verified ' + platform + ' package; purpose: ' + args.purpose + '.')


if __name__ == '__main__':
    main()
