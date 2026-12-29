"""Explicit certificate provisioning for an app-owned private tailnet listener.

No tailscale up/serve/funnel, ACL, shared daemon or account operation is inferred.
Certificate issuance publishes the configured DNS name to certificate-transparency
logs. Callers must disclose that and request this specific action first.
"""
from pathlib import Path
import os
import ssl
import subprocess
import tempfile
from urllib.parse import urlsplit
from arch_gpt.connection_runtime import pinned_executable


def certificate_plan(projection, client, digest):
    settings, instance = projection['settings'], projection['instance']
    c = settings['connection']
    hostname = urlsplit(c['endpoint']).hostname
    if c['provider'] != 'tailscale' or instance['exposure'] != 'private_tailnet' or not hostname or not hostname.endswith('.ts.net'):
        raise ValueError('invalid_certificate_target')
    destinations = {}
    for operation in ('tls_cert','tls_key'):
        ref = instance['secret_refs'][operation]
        if ref['provider'] != 'tailscale' or ref['instance'] != c['instance'] or ref['operation'] != operation:
            raise ValueError('credential_scope_mismatch')
        path = Path(ref['path'])
        if not path.is_absolute() or path.parent.resolve(strict=True) != path.parent or path.exists():
            raise ValueError('certificate_destination_exists_or_unsafe')
        for parent in path.parents:
            m=parent.lstat()
            if m.st_uid not in {0,os.getuid()} or m.st_mode & 0o022:
                raise ValueError('certificate_destination_unsafe')
        if path.parent.stat().st_uid != os.getuid() or path.parent.stat().st_mode & 0o077:
            raise ValueError('certificate_destination_not_private')
        destinations[operation]=str(path)
    fd=pinned_executable(client,digest);os.close(fd)
    return {'schema':'climax.tailnet-certificate-plan/1','connection':c['instance'],'hostname':hostname,
            'client':str(client),'client_sha256':digest,'local_api':settings['authentication']['local_api']['socket_path'],
            'destinations':destinations,'certificate_transparency_publication':True,
            'changes_shared_daemon_configuration':False,'changes_public_exposure':False}


def provision_certificate(projection, client, digest, *, confirmed_hostname):
    plan=certificate_plan(projection,client,digest)
    if confirmed_hostname != plan['hostname']:
        raise ValueError('certificate_confirmation_required')
    cert,key=map(Path,(plan['destinations']['tls_cert'],plan['destinations']['tls_key']))
    if cert.parent != key.parent:
        raise ValueError('certificate_directory_mismatch')
    fd=pinned_executable(client,digest)
    try:
        with tempfile.TemporaryDirectory(prefix='.certificate-',dir=cert.parent) as directory:
            staged_cert,staged_key=Path(directory)/'cert.pem',Path(directory)/'key.pem'
            result=subprocess.run([f'/proc/self/fd/{fd}','--socket='+plan['local_api'],'cert',
                '--cert-file='+str(staged_cert),'--key-file='+str(staged_key),plan['hostname']],
                pass_fds=(fd,),stdin=subprocess.DEVNULL,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,
                env={'PATH':'/usr/bin:/bin','LANG':'C.UTF-8'},timeout=60,check=False)
            if result.returncode:
                raise ValueError('certificate_issuance_failed')
            context=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER);context.load_cert_chain(staged_cert,staged_key)
            # Exclusive versioned destinations. Rotation uses new references and
            # native CAS, never overwrites a working key/cert pair in place.
            for source,target in ((staged_key,key),(staged_cert,cert)):
                source.chmod(0o600)
                output=os.open(target,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600)
                with os.fdopen(output,'wb') as stream:
                    stream.write(source.read_bytes());stream.flush();os.fsync(stream.fileno())
            directory_fd=os.open(cert.parent,os.O_RDONLY|os.O_DIRECTORY)
            try:os.fsync(directory_fd)
            finally:os.close(directory_fd)
    finally:os.close(fd)
    return {'connection':plan['connection'],'hostname':plan['hostname'],'certificate_staged':True,'native_apply_required':True}
