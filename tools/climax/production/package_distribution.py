"""Package an already-built native release for ordinary Linux installation.

No compilation, installation, release upload or qualification is performed.
The tar archive retains the original manifest and accepted adjacent evidence;
the executable envelope only verifies/extracts it and starts the existing CLI.
"""
import argparse
import gzip
import io
import json
import os
from pathlib import Path
import re
import stat
import sys
import tarfile

sys.path.insert(0, str(Path(__file__).absolute().parent))
import platform_contract
from release_closure import canonical, digest, verify_release
from release_compatibility import need
from release_delivery import archive_name, inspect_archive, verify_package, MAX_ARCHIVE
from runtime_contract import tunnel_clients


INSTALLER = r'''#!/bin/sh
# Self-contained CLImax package. No download, compiler or system Python.
set -eu
target='@TARGET@'
manifest='@MANIFEST@'
archive_sha='@ARCHIVE_SHA@'
archive_bytes='@ARCHIVE_BYTES@'
expanded_bytes='@EXPANDED_BYTES@'
case "${1-}" in
  --help|-h)
    printf 'CLImax for %s\n\n' "$target"
    printf '  sudo ./%s    Review and install\n' "${0##*/}"
    printf '%s\n' \
      '  --skip-setup            Configure execution later' \
      '  --import FILE           Review settings from another installation' \
      '    --encrypted           Ask privately for the backup passphrase' \
      '    --key-file FILE       Read it from a protected file instead' \
      '    --defer-connections   Review provider connections later' \
      '  resume                  Continue the original installation' \
      '  --repair                Recover an interrupted change' \
      '' 'Verify the installer SHA-256 before running it with sudo.'
    exit 0 ;;
esac
purpose=production
action=setup
while [ "$#" -gt 0 ]; do
  case "$1" in
    --qualification) purpose=qualification; shift ;;
    --repair) action=repair; shift ;;
    resume)
      [ "$action" = setup ] || { printf '%s\n' 'Choose repair or resume.' >&2; exit 2; }
      action=resume; shift; break ;;
    *) break ;;
  esac
done
for option in "$@"; do
  case "$option" in
    --artifact|--artifact=*|--purpose|--purpose=*|--plan-file|--plan-file=*|--manifest-sha256|--manifest-sha256=*|--qualification-sha256|--qualification-sha256=*)
      printf '%s\n' 'The installer supplies the verified package selection.' >&2; exit 2 ;;
  esac
done
[ "$(id -u)" = 0 ] || { printf '%s\n' 'Run this package with sudo.' >&2; exit 2; }
[ "$(uname -s)" = Linux ] && [ "$(uname -m)" = '@MACHINE@' ] || {
  printf 'This package requires %s.\n' "$target" >&2; exit 2;
}
for tool in tar sha256sum stat mktemp mv tail wc df awk find; do
  command -v "$tool" >/dev/null 2>&1 || { printf 'Required system tool unavailable: %s\n' "$tool" >&2; exit 2; }
done
umask 022
cache=/var/cache/climax/packages
for directory in / /var /var/cache /var/cache/climax "$cache"; do
  [ ! -L "$directory" ] || { printf '%s\n' 'Package cache has a symbolic-link ancestor.' >&2; exit 2; }
  if [ ! -e "$directory" ]; then mkdir -m 0755 "$directory"; fi
  [ -d "$directory" ] && [ "$(stat -c %u "$directory")" = 0 ] || {
    printf '%s\n' 'Package cache is not a protected root-owned directory.' >&2; exit 2;
  }
  mode=$(stat -c %a "$directory")
  [ "$((0$mode & 022))" = 0 ] || { printf '%s\n' 'Package cache is writable by another account.' >&2; exit 2; }
done
available=$(df -Pk "$cache" | awk 'END {print $4}')
required=$(((archive_bytes + expanded_bytes + 67108864 + 1023) / 1024))
[ "$available" -ge "$required" ] || { printf '%s\n' 'Insufficient free space to prepare this package.' >&2; exit 2; }
stage=$(mktemp -d "$cache/.installer-XXXXXXXXXX")
cleanup() {
  if [ -n "$stage" ]; then
    case "$stage" in "$cache"/.installer-*) rm -rf -- "$stage" ;; esac
  fi
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM HUP
tail -c +@OFFSET@ "$0" > "$stage/package.tar.gz"
[ "$(wc -c < "$stage/package.tar.gz")" -eq "$archive_bytes" ] || {
  printf '%s\n' 'The package download is incomplete.' >&2; exit 2;
}
actual=$(sha256sum "$stage/package.tar.gz")
[ "${actual%% *}" = "$archive_sha" ] || { printf '%s\n' 'Package checksum verification failed.' >&2; exit 2; }
# The archive was built only from verified regular manifest members. Verify its
# exact compressed bytes before invoking tar or any packaged executable.
tar -xzf "$stage/package.tar.gz" -C "$stage" --no-same-owner
chmod 0755 "$stage"
chmod 0444 "$stage/package.tar.gz"
"$stage/$manifest/runtime/python/bin/python3.13" -I -B "$stage/$manifest/release_delivery.py" verify \
  --artifact "$stage/$manifest" --manifest-sha256 "$manifest" --purpose "$purpose"
final="$cache/$archive_sha"
if [ -e "$final" ] || [ -L "$final" ]; then
  [ ! -L "$final" ] && [ -d "$final" ] || { printf '%s\n' 'Existing package cache does not match.' >&2; exit 2; }
else
  # -nT never replaces an independently published directory. A concurrent winner
  # is checked below with the same exact manifest and archive identities.
  mv -nT -- "$stage" "$final"
  if [ ! -e "$stage" ]; then stage=''; fi
fi
foreign=$(find "$final" \( -type l -o ! -user root -o -perm /022 \) -print -quit)
[ -z "$foreign" ] || { printf '%s\n' 'Existing package cache has unsafe ownership or modes.' >&2; exit 2; }
[ -f "$final/package.tar.gz" ] && [ "$(wc -c < "$final/package.tar.gz")" -eq "$archive_bytes" ] || {
  printf '%s\n' 'Existing package cache is incomplete.' >&2; exit 2;
}
actual=$(sha256sum "$final/package.tar.gz")
[ "${actual%% *}" = "$archive_sha" ] || { printf '%s\n' 'Existing package cache identity differs.' >&2; exit 2; }
verifier="$final/$manifest"
if [ -n "$stage" ]; then
  verifier="$stage/$manifest"
  # Historical evidence is adjacent to the manifest. Bind its presence and
  # exact bytes to this extraction before reusing a concurrently won cache.
  evidence="$manifest.qualification.json"
  if [ -f "$stage/$evidence" ]; then
    [ -f "$final/$evidence" ] || exit 2
    expected=$(sha256sum "$stage/$evidence")
    actual=$(sha256sum "$final/$evidence")
    [ "${actual%% *}" = "${expected%% *}" ] || { printf '%s\n' 'Cached evidence differs.' >&2; exit 2; }
  elif [ -e "$final/$evidence" ]; then
    printf '%s\n' 'Unexpected cached evidence.' >&2; exit 2
  fi
fi
"$verifier/runtime/python/bin/python3.13" -I -B "$verifier/release_delivery.py" verify \
  --artifact "$final/$manifest" --manifest-sha256 "$manifest" --purpose "$purpose"
cleanup
stage=''
trap - EXIT INT TERM HUP
if [ "$action" = repair ]; then
  exec "$final/$manifest/bin/climax" repair --artifact "$final/$manifest" "$@"
fi
if [ "$action" = resume ]; then
  # The saved intent owns its original artifact, purpose and approvals.
  exec "$final/$manifest/bin/climax" setup resume "$@"
fi
# A downloaded installer owns its setup arguments. An earlier PATH launcher
# may speak a different CLI. The setup owner still checks existing state.
evidence_sha='@EVIDENCE_SHA@'
if [ -n "$evidence_sha" ]; then set -- --qualification-sha256 "$evidence_sha" "$@"; fi
exec "$final/$manifest/runtime/python/bin/python3.13" -I -B "$final/$manifest/setup.py" --artifact "$final/$manifest" --manifest-sha256 "$manifest" --purpose "$purpose" "$@"
exit 126
'''


def installer_header(platform, identity, archive_sha, archive_bytes, expanded_bytes, *, evidence_sha=None):
    values = {'TARGET': platform, 'MANIFEST': identity, 'ARCHIVE_SHA': archive_sha,
              'EVIDENCE_SHA': evidence_sha or '',
              'ARCHIVE_BYTES': str(archive_bytes), 'EXPANDED_BYTES': str(expanded_bytes),
              'MACHINE': platform_contract.target(platform)['machine']}
    header = INSTALLER
    for name, value in values.items():
        header = header.replace('@' + name + '@', value)
    offset = 0
    while True:
        raw = header.replace('@OFFSET@', str(offset)).encode()
        actual = len(raw) + 1
        if actual == offset:
            return raw
        offset = actual


def build(package, output, *, purpose='production'):
    package, output = Path(package).absolute(), Path(output).absolute()
    # Reject symbolic-link components before normalizing a caller's ../ path.
    need(not any(path.is_symlink() for path in (package, *package.parents)), 'package_symlink')
    package = package.resolve(strict=True)
    need(not output.exists() and not output.is_symlink(), 'distribution_output_exists')
    raw = (package / 'manifest.json').read_bytes()
    identity = digest(raw)
    platform = json.loads(raw)['platform']
    manifest = verify_package(package, identity, platform=platform, purpose=purpose)
    from release_compatibility import validate_policy
    broker_format = validate_policy(json.loads((package / 'compatibility.json').read_bytes()))['domains']['broker']['store_format']
    need(manifest.get('code_layout') == 'root-owned-readable/1', 'distribution_readable_code_required')
    evidence = platform_contract.read_qualification(package, identity)
    sidecar = canonical(evidence['record']) if evidence else None
    output.mkdir(mode=0o755)
    archive = output / archive_name(platform, broker_format, clients=manifest.get('tunnel_clients'))
    total = len(raw) + sum(row['bytes'] for row in manifest['files']) + (len(sidecar) if sidecar else 0)
    with archive.open('xb') as destination:
        with gzip.GzipFile(filename='', fileobj=destination, mode='wb', mtime=0) as compressed:
            with tarfile.open(fileobj=compressed, mode='w', format=tarfile.PAX_FORMAT) as stream:
                def add(name, content, mode):
                    entry = tarfile.TarInfo(name)
                    entry.size, entry.mode, entry.uid, entry.gid, entry.mtime = len(content), mode, 0, 0, 0
                    stream.addfile(entry, io.BytesIO(content))
                add(identity + '/manifest.json', raw, stat.S_IMODE((package / 'manifest.json').stat().st_mode))
                for row in sorted(manifest['files'], key=lambda row: row['path']):
                    content = (package / row['path']).read_bytes()
                    need(len(content) == row['bytes'] and digest(content) == row['sha256'], 'package_file_changed')
                    add(identity + '/' + row['path'], content, row['mode'])
                    del content
                if sidecar:
                    add(identity + '.qualification.json', sidecar, 0o444)
        destination.flush()
        os.fsync(destination.fileno())
    need(archive.stat().st_size <= MAX_ARCHIVE, 'release_download_size')
    with archive.open('rb') as source:
        import hashlib
        archive_sha = hashlib.file_digest(source, 'sha256').hexdigest()
    inspected = inspect_archive(archive, platform=platform, purpose=purpose, broker_format=broker_format)
    need(inspected['manifest_sha256'] == identity and
         inspected['qualification_sha256'] == (digest(sidecar) if sidecar else None),
         'distribution_identity_changed')
    verify_release(package, identity)
    source = (package / 'provenance/source.json').read_bytes()
    source_sha = digest(source)
    need(any(row['path'] == 'provenance/source.json' and row['sha256'] == source_sha
             for row in manifest['files']), 'distribution_source_changed')
    revision = json.loads(source).get('base_revision')
    need(isinstance(revision, str) and re.fullmatch('[0-9a-f]{40}', revision), 'distribution_source_revision')
    clients = tunnel_clients(manifest)
    launcher = output / (archive.name.removesuffix('.tar.gz') + '.run')
    header = installer_header(platform, identity, archive_sha, archive.stat().st_size, total,
                              evidence_sha=inspected['qualification_sha256'])
    with launcher.open('xb') as destination:
        destination.write(header)
        with archive.open('rb') as source:
            import shutil
            shutil.copyfileobj(source, destination, length=1024 * 1024)
        destination.flush()
        os.fchmod(destination.fileno(), 0o755)
        os.fsync(destination.fileno())
    installer_digest = hashlib.sha256(header)
    with archive.open('rb') as original, launcher.open('rb') as installed:
        need(installed.read(len(header)) == header, 'distribution_header_changed')
        payload = hashlib.sha256()
        while chunk := original.read(1024 * 1024):
            need(installed.read(len(chunk)) == chunk, 'distribution_payload_changed')
            payload.update(chunk)
            installer_digest.update(chunk)
        need(not installed.read(1) and payload.hexdigest() == archive_sha, 'distribution_payload_changed')
    installer_sha = installer_digest.hexdigest()
    (output / 'SHA256SUMS').write_text(f'{archive_sha}  {archive.name}\n{installer_sha}  {launcher.name}\n')
    # Observations for the independent approver. The builder cannot grant approval.
    return {'platform': platform, 'manifest_sha256': identity, 'broker_format': broker_format,
            'source_commit': revision, 'source_manifest_sha256': source_sha,
            'variant': 'combined' if len(clients) == 2 else next(iter(clients), 'local'),
            'archive_sha256': archive_sha, 'installer_sha256': installer_sha,
            'qualification_sha256': inspected['qualification_sha256'],
            'archive': str(archive), 'installer': str(launcher), 'qualified': sidecar is not None,
            'purpose': purpose, 'publication': 'not_published'}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--package', type=Path, required=True)
    parser.add_argument('--out', type=Path, required=True)
    parser.add_argument('--purpose', choices=['production', 'qualification'], default='production')
    args = parser.parse_args()
    print(json.dumps(build(args.package, args.out, purpose=args.purpose), sort_keys=True))


if __name__ == '__main__':
    main()
