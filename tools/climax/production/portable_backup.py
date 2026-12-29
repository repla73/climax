"""Read bounded configuration records in memory. Never unpack a recovery tree."""
from __future__ import annotations

import gzip
import io
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import tarfile
import tempfile

from arch_gpt.configuration import decode
from portable import MAX_DOCUMENT, digest, project, require, validate, fields

MAX_ARCHIVE = 128 * 1024**2
MAX_EXPANDED = 512 * 1024**2
BACKUP = 'climax.configuration-backup/1'
LEGACY = ('etc/climax/account-transaction.json', 'etc/climax/setup-status.json',
          'etc/climax/installation.json', 'var/lib/climax/authority-owner/desired-connections.json',
          'var/lib/climax/authority-owner/setup/bootstrap-choices.json')
CREDENTIAL = re.compile(r'var/lib/climax/connections/[a-z0-9_-]+/credentials/(?:metadata|tunnel)-[0-9a-f]{32}')


def private_read(path, maximum, *, uid=None):
    path = Path(path).absolute()
    require(path.resolve(strict=True) == path, 'unsafe_input_path')
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, 'rb') as stream:
        info = os.fstat(fd)
        require(stat.S_ISREG(info.st_mode) and info.st_size <= maximum, 'invalid_input_file')
        if uid is not None:
            require(info.st_nlink == 1 and info.st_uid == uid and not info.st_mode & 0o077,
                    'unprotected_private_file')
        raw = stream.read(maximum + 1)
        after = os.fstat(fd)
        require(0 < len(raw) == info.st_size and after.st_ctime_ns == info.st_ctime_ns,
                'input_changed')
        return raw


def gpg(data, password, *, encrypt):
    """Use the host OpenPGP implementation without persistent key or passphrase state."""
    require(isinstance(password, bytes) and 12 <= len(password) <= 1024 and
            not any(c in password for c in (b'\r', b'\n', b'\0')), 'invalid_backup_passphrase')
    require(Path('/usr/bin/gpg').is_file(), 'gpg_required')
    args = ['/usr/bin/gpg', '--no-options', '--batch', '--no-autostart', '--no-keyring',
            '--no-auto-check-trustdb', '--no-symkey-cache', '--pinentry-mode', 'loopback',
            '--passphrase-fd', '0', '--output', '-']
    # Use GnuPG's maximum iterated count. Its automatic calibration asks a
    # running agent, which a fresh installation need not have.
    args += (['--symmetric', '--cipher-algo', 'AES256', '--compress-algo', 'none',
              '--s2k-count', '65011712'] if encrypt
             else ['--status-fd', '2', '--max-output', str(MAX_ARCHIVE), '--decrypt'])
    # An anonymous file allows independent inputs and a bounded subprocess deadline.
    with tempfile.TemporaryDirectory(prefix='climax-gpg-') as home, \
            os.fdopen(os.memfd_create('climax-input'), 'w+b') as source:
        source.write(data)
        source.seek(0)
        child = subprocess.run([*args, '/proc/self/fd/' + str(source.fileno())],
            input=password + b'\n', stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            pass_fds=(source.fileno(),), timeout=90,
            env={'PATH': '/usr/bin:/bin', 'LC_ALL': 'C', 'GNUPGHOME': home})
    require(child.returncode == 0 and 0 < len(child.stdout) <= MAX_ARCHIVE,
            'backup_encryption_failed' if encrypt else 'backup_authentication_failed')
    if not encrypt:
        status = child.stderr.splitlines()
        require(b'[GNUPG:] DECRYPTION_OKAY' in status and b'[GNUPG:] GOODMDC' in status,
                'backup_authentication_failed')
    return child.stdout


def credential_paths(desired):
    for name, row in desired['connections'].items():
        for op, ref in row['instance']['secret_refs'].items():
            path = ref['path']
            require(path.startswith('/var/lib/climax/connections/' + name + '/credentials/' + op + '-')
                    and CREDENTIAL.fullmatch(path[1:]), 'invalid_credential_reference')
            yield name, op, path


def check_material(document, material):
    require(type(material) is dict and set(material) == set(document['connections']),
            'missing_archived_credential')
    for name, values in material.items():
        row = document['connections'][name]
        if row['provider'] == 'openai_tunnel':
            fields(values, ('metadata', 'tunnel'))
            require(values['metadata'] == values['tunnel'], 'distinct_credentials_require_review')
            fields(values['tunnel'], ('api_key',))
            key = values['tunnel']['api_key']
            require(isinstance(key, str) and 0 < len(key) <= 4096 and all('!' <= c <= '~' for c in key))
        else:
            fields(values, ('tunnel',))
            fields(values['tunnel'], ('AccountTag', 'TunnelSecret', 'TunnelID'))
            from provider_enrollment import cloudflare_credential_document
            account = values['tunnel']['AccountTag']
            require(isinstance(account, str) and re.fullmatch('[a-f0-9]{32}', account),
                    'credential_identity_mismatch')
            cloudflare_credential_document(row['binding']['tunnel_id'], account, values['tunnel'])
    return material


def legacy(raw):
    records = {}
    prefix = None
    # Stream past the old databases without materializing the expanded archive.
    with gzip.GzipFile(fileobj=io.BytesIO(raw)) as stream, \
            tarfile.open(fileobj=stream, mode='r|') as archive:
        for index, member in enumerate(archive):
            require(index < 65536 and member.offset_data + member.size <= MAX_EXPANDED, 'archive_too_large')
            name = member.name.removeprefix('./')
            root = 'guest/' if name.startswith('guest/') else ''
            name = name.removeprefix(root)
            if name not in LEGACY and not CREDENTIAL.fullmatch(name):
                continue
            require(prefix in (None, root) and name not in records, 'ambiguous_archive')
            prefix = root
            require(member.type in (tarfile.REGTYPE, tarfile.AREGTYPE) and not member.sparse and
                    0 < member.size <= MAX_DOCUMENT and len(records) < 70, 'invalid_archive_member')
            records[name] = archive.extractfile(member).read()
        # Finish the gzip integrity check even after the tar end marker.
        while stream.read(65536):
            require(stream.tell() <= MAX_EXPANDED, 'archive_too_large')
    require(set(LEGACY) <= records.keys(), 'missing_archive_record')
    account, status, locator, desired, bootstrap = (decode(records[path]) for path in LEGACY)
    intent = account['setup_intent']
    require(account['schema'] == 'climax.account-transaction/1'
            and digest(intent) == account['setup_approval']
            and status['schema'] == 'climax.setup-status/1'
            and locator['schema'] == 'climax.installation-locator/1'
            and bootstrap['schema'] == 'climax.bootstrap-input/2', 'archive_record_mismatch')
    target = desired['profiles']['default']['target']
    require(bootstrap['host'] == {'ref': target['host_ref'], 'generation': target['host_generation']},
            'archive_identity_mismatch')
    document = project(intent, desired, status, locator['release_sha256'])
    material = {}
    for name, op, path in credential_paths(desired):
        require(path[1:] in records, 'missing_archived_credential')
        material.setdefault(name, {})[op] = decode(records[path[1:]])
    return document, check_material(document, material)


def pack(document, material, password):
    payload = dict(schema=BACKUP, configuration=validate(document),
                   credentials=check_material(document, material))
    encoded = json.dumps(payload, sort_keys=True, allow_nan=False, separators=(',', ':')).encode()
    require(len(encoded) <= MAX_DOCUMENT, 'backup_too_large')
    return gpg(encoded, password, encrypt=True)


def read(path, password=None):
    raw = private_read(path, MAX_DOCUMENT if password is None else MAX_ARCHIVE)
    if password is None:
        return validate(decode(raw)), {}
    data = gpg(raw, password, encrypt=False)
    if data.startswith(b'\x1f\x8b'):
        return legacy(data)
    backup = decode(data)
    fields(backup, ('schema', 'configuration', 'credentials'))
    require(backup['schema'] == BACKUP, 'unsupported_backup')
    document = validate(backup['configuration'])
    return document, check_material(document, backup['credentials'])
