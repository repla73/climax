"""Bounded, read-only vendor discovery and private credential import.

This is an adapter, not an enrollment authority. It never creates a vendor
resource, launches a browser/daemon, changes a tailnet or submits vendor writes.
Unavailable prerequisites return a concrete vendor handoff. Only selected,
authenticated readbacks enter the existing guided connection transaction.
"""
from __future__ import annotations

import base64
from copy import deepcopy
from datetime import datetime, timezone
import getpass
import http.client
import ipaddress
import json
import os
from pathlib import Path
import re
import ssl
import stat
import time
from urllib.parse import urlencode, urlsplit

MAXIMUM = 262144
TRUST_MS = 30 * 86400000
CEILING = ['identity.self', 'inventory.read', 'execution.submit', 'operation.read', 'operation.output.read', 'operation.cancel']
URLS = {
    'openai_tunnel': 'https://platform.openai.com/settings/organization/tunnels',
    'cloudflare_tunnel': 'https://developers.cloudflare.com/tunnel/features/locally-managed-tunnels/',
    'tailscale': 'https://tailscale.com/kb/1153/enabling-https',
}
CODE = re.compile('[a-z][a-z0-9_]{0,79}\\Z')
IDENTITY = re.compile('[A-Za-z0-9][A-Za-z0-9._:/+-]{0,127}\\Z')
UUID = re.compile('[0-9a-fA-F]{8}-(?:[0-9a-fA-F]{4}-){3}[0-9a-fA-F]{12}\\Z')
HTTP_ERROR_LIMIT = 8192
CLOUDFLARE_READS = frozenset(('accounts', 'cfd_tunnel', 'apps', 'zones', 'dns_records',
    'organizations', 'users', 'last_seen_identity', 'certs'))
VENDOR_CODES = frozenset(('invalid_api_key', 'insufficient_permissions', 'rate_limit_exceeded',
    'tunnel_active_organization_required', 'tunnel_use_forbidden', 'tunnel_not_found'))
REQUEST_ID = re.compile(r'(?:req_[0-9a-f]{32}|[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12})\Z')


def _diagnostic(value):
    """Only bounded typed diagnostics, never provider messages or request URLs."""
    if not isinstance(value, dict):
        return {}
    result = {}
    status = value.get('http_status')
    if type(status) is int and 100 <= status <= 599:
        result['http_status'] = status
    read = value.get('cloudflare_read')
    if isinstance(read, str) and read in CLOUDFLARE_READS:
        result['cloudflare_read'] = read
    code = value.get('vendor_code')
    if isinstance(code, str) and code in VENDOR_CODES:
        result['vendor_code'] = code
    request_id = value.get('request_id')
    if isinstance(request_id, str) and REQUEST_ID.fullmatch(request_id):
        result['request_id'] = request_id
    return result


class EnrollmentError(ValueError):
    def __init__(self, code, *, diagnostic=None):
        self.code = code if isinstance(code, str) and CODE.fullmatch(code) else 'provider_discovery_unavailable'
        self.diagnostic = _diagnostic(diagnostic)
        super().__init__(self.code)


def enrollment_diagnostic(error):
    """Revalidate even an altered exception before any journal or public output."""
    return _diagnostic(error.diagnostic) if isinstance(error, EnrollmentError) else {}


def _http_error(reply, key):
    code = 'provider_read_denied' if reply.status in (401, 403) else 'provider_read_unavailable'
    details = {'http_status': reply.status}
    try:
        request_id = reply.getheader('x-request-id')
        if request_id != key:
            details['request_id'] = request_id
        # Redirect bodies cannot authorize a new destination and are not read.
        if type(reply.status) is int and 400 <= reply.status <= 599:
            raw = reply.read(HTTP_ERROR_LIMIT + 1)
            if len(raw) <= HTTP_ERROR_LIMIT:
                value = decode(raw)
                error = value.get('error') if isinstance(value, dict) else None
                vendor_code = error.get('code') if isinstance(error, dict) else None
                if vendor_code != key:
                    details['vendor_code'] = vendor_code
    except Exception:
        # Body/header/JSON failures do not erase the numeric HTTP diagnostic.
        pass
    return EnrollmentError(code, diagnostic=details)


class PendingAction(EnrollmentError):
    def __init__(self, provider, code, guidance):
        super().__init__(code)
        self.action = {'kind': 'vendor_handoff', 'provider': provider, 'reason': self.code,
                       'url': URLS[provider], 'guidance': guidance, 'external_resource_created': False}


def need(value, code):
    if not value:
        raise EnrollmentError(code)


def text(value):
    import unicodedata
    need(isinstance(value, str) and 0 < len(value) <= 256 and value == value.strip()
         and not any(unicodedata.category(c) in ('Cc', 'Cf', 'Cs') for c in value), 'provider_response_invalid')
    return value


def identity(value):
    need(isinstance(value, str) and IDENTITY.fullmatch(value), 'provider_response_invalid')
    return value


def organization_selector(value):
    """A bounded optional header selector, never an inferred association."""
    need(value is None or isinstance(value, str)
         and re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9_-]{0,127}', value), 'invalid_tunnel_organization')
    return value


def decode(raw):
    def unique(pairs):
        value = {}
        for key, item in pairs:
            need(key not in value, 'provider_response_invalid'); value[key] = item
        return value
    try:
        need(len(raw) <= MAXIMUM, 'provider_response_limit')
        return json.loads(raw, object_pairs_hook=unique, parse_constant=lambda _: (_ for _ in ()).throw(EnrollmentError('provider_response_invalid')))
    except (UnicodeError, json.JSONDecodeError):
        raise EnrollmentError('provider_response_invalid') from None


def canonical(value):
    return (json.dumps(value, sort_keys=True, separators=(',', ':'), allow_nan=False) + '\n').encode()


def context_rules(provider):
    return {'schema': 'climax.provider-context/1', 'adapter': 'tailscale-whois/1' if provider == 'tailscale' else 'cloudflare-access-human/1',
            'client_claim': None, 'required_claims': {}, 'action_scopes': {}}


def profile(provider, application, issuer, audience, client, keys, now_ms, *, maximum_ms=86400000):
    from arch_gpt.configuration import native_digest
    return {'schema': 'climax.provider-profile/1', 'id': 'provider-' + application.removeprefix('connection-'),
        'generation': '1', 'mechanism': 'access', 'token_type': context_rules(provider)['adapter'],
        'issuer': identity(issuer), 'audiences': [identity(audience)], 'resources': [audience], 'clients': [identity(client)],
        'frontend_ids': [identity(application)], 'required_context_digest': native_digest(context_rules(provider)),
        'public_keys': keys, 'credential_ceiling': CEILING.copy(), 'max_lifetime_ms': maximum_ms,
        'verification_expires_ms': now_ms + TRUST_MS, 'provenance': 'policy_mutation'}


def public_keys(jwks):
    """Import RSA public JWKS into the unchanged native SPKI representation."""
    from cryptography.hazmat.primitives.asymmetric import rsa
    from cryptography.hazmat.primitives import serialization
    result = []; seen = set()
    need(isinstance(jwks, dict) and isinstance(jwks.get('keys'), list) and 1 <= len(jwks['keys']) <= 16, 'provider_keys_invalid')
    try:
        for row in jwks['keys']:
            if row.get('kty') != 'RSA' or row.get('use', 'sig') != 'sig' or row.get('alg', 'RS256') != 'RS256':
                continue
            kid = identity(row['kid']); need(kid not in seen, 'provider_keys_invalid'); seen.add(kid)
            def number(value):
                need(isinstance(value, str) and len(value) <= 2048 and re.fullmatch('[A-Za-z0-9_-]+', value), 'provider_keys_invalid')
                return int.from_bytes(base64.urlsafe_b64decode(value + '=' * (-len(value) % 4)), 'big')
            key = rsa.RSAPublicNumbers(number(row['e']), number(row['n'])).public_key()
            need(2048 <= key.key_size <= 8192, 'provider_keys_invalid')
            der = key.public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
            result.append({'id': kid, 'algorithm': 'RS256', 'encoding': 'spki-der', 'key_hex': der.hex()})
    except (KeyError, TypeError, ValueError):
        raise EnrollmentError('provider_keys_invalid') from None
    need(result, 'provider_keys_invalid')
    return sorted(result, key=lambda r: r['id'])


class PreparedEnrollment:
    """Secret-bearing in-memory handle. Never serialize, log, or checkpoint it."""
    __slots__ = ('public', '_materials', '_closed', '_operation_id')
    def __init__(self, public, materials, *, operation_id):
        need(isinstance(operation_id, str) and re.fullmatch('[0-9a-f]{32}', operation_id), 'provider_import_identity')
        self._operation_id = operation_id
        self.public = deepcopy(public)
        self._materials = {key: bytearray(value) for key, value in materials.items()}
        self._closed = False
    def __repr__(self):
        return '<PreparedEnrollment: private material omitted>'
    def close(self):
        for value in self._materials.values():
            value[:] = b'\0' * len(value)
        self._materials.clear(); self._closed = True
    def import_into(self, system, slot, operation_id):
        """Explicitly approved fixed-slot write, using existing no-replace owner."""
        import install
        need(not self._closed and operation_id == self._operation_id, 'provider_import_identity')
        need(slot['connection'] == self.public['name'] and slot['provider'] == self.public['provider'], 'provider_import_identity')
        backend = slot['backend']
        system.allowed_owners = frozenset(set(system.allowed_owners) | {backend['uid']})
        root = Path(slot['credential_root'])
        need(str(root) == '/var/lib/climax/connections/' + self.public['name'] + '/credentials', 'provider_import_scope')
        references = {}
        for operation, material in sorted(self._materials.items()):
            need(operation in {'metadata', 'tunnel', 'tls_cert', 'tls_key'}, 'provider_import_scope')
            path = root / (operation + '-' + operation_id)
            install.atomic_new_file(system.path(path), bytes(material), 0o600, system,
                uid=backend['uid'], gid=backend['gid'], token='provider-' + operation_id + '-' + operation)
            references[operation] = str(path)
        return references


def cloudflare_credential_document(tunnel_id, account_id, value):
    need(UUID.fullmatch(tunnel_id), 'provider_response_invalid')
    need(isinstance(value, dict) and set(value) <= {'AccountTag', 'TunnelSecret', 'TunnelID', 'TunnelName', 'Endpoint'}
        and value.get('Endpoint', '') == ''
        and value.get('TunnelID') == tunnel_id and value.get('AccountTag') == account_id
        and isinstance(value.get('TunnelSecret'), str), 'provider_credential_identity')
    try:
        secret = base64.b64decode(value['TunnelSecret'], validate=True)
    except ValueError:
        raise EnrollmentError('provider_credential_identity') from None
    need(len(secret) == 32, 'provider_credential_identity')
    return canonical({k: value[k] for k in ('AccountTag', 'TunnelSecret', 'TunnelID')})


class VendorIO:
    """Only GETs to fixed official hosts and protected local files/LocalAPI."""
    def __init__(self, operator_home, operator_uid):
        self.home, self.uid = Path(operator_home), operator_uid
    def get(self, host, path, key=None, *, organization_id=None):
        need(host in ('api.openai.com', 'api.cloudflare.com') or bool(re.fullmatch('[a-z0-9][a-z0-9-]{0,62}\\.cloudflareaccess\\.com', host)), 'provider_destination')
        need(isinstance(path, str) and path.startswith('/') and not any(c in path for c in '\r\n#'), 'provider_destination')
        headers = {'Accept': 'application/json', 'Cache-Control': 'no-cache'}
        organization_selector(organization_id)
        if organization_id is not None:
            need(host == 'api.openai.com', 'provider_destination')
            headers['OpenAI-Organization'] = organization_id
        if key is not None:
            need(host in ('api.openai.com', 'api.cloudflare.com'), 'provider_destination')
            headers['Authorization'] = 'Bearer ' + key
        call = http.client.HTTPSConnection(host, timeout=10, context=ssl.create_default_context())
        try:
            call.request('GET', path, headers=headers)
            reply = call.getresponse()
            if reply.status != 200:
                error = _http_error(reply, key)
                # Identify the local discovery step without retaining URLs or account identifiers.
                if host == 'api.cloudflare.com' or (host.endswith('.cloudflareaccess.com')
                        and path == '/cdn-cgi/access/certs'):
                    read = urlsplit(path).path.rsplit('/', 1)[-1]
                    if read in CLOUDFLARE_READS and read != key:
                        error.diagnostic['cloudflare_read'] = read
                raise error
            need(reply.getheader('Age', '0') == '0', 'provider_response_stale')
            return decode(reply.read(MAXIMUM + 1))
        except EnrollmentError:
            raise
        except Exception:
            raise EnrollmentError('provider_read_unavailable') from None
        finally:
            call.close()
    def private_file(self, path, uid=None, *, certificate=False):
        """Descriptor-pinned bounded input; untrusted home files cannot reach logs."""
        path = Path(path); owner = self.uid if uid is None else uid
        need(path.is_absolute() and path.resolve(strict=True) == path, 'provider_file_custody')
        for parent in path.parents:
            m = parent.lstat()
            need(stat.S_ISDIR(m.st_mode) and m.st_uid in {0, owner} and not m.st_mode & 0o022, 'provider_file_custody')
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
        try:
            before = os.fstat(fd)
            need(stat.S_ISREG(before.st_mode) and before.st_uid == owner and before.st_nlink == 1
                and not before.st_mode & (0o022 if certificate else 0o077) and before.st_size <= 65536, 'provider_file_custody')
            data = os.read(fd, 65537); after = os.fstat(fd)
            fields = ('st_dev', 'st_ino', 'st_uid', 'st_gid', 'st_mode', 'st_nlink', 'st_size', 'st_mtime_ns', 'st_ctime_ns')
            need(len(data) == before.st_size and all(getattr(before, k) == getattr(after, k) for k in fields), 'provider_file_changed')
            return data
        finally:
            os.close(fd)
    def cloudflare_credentials(self, tunnel_id, account_id, archived=None):
        need(UUID.fullmatch(tunnel_id), 'provider_response_invalid')
        path = self.home / '.cloudflared' / (tunnel_id + '.json')
        try:
            raw = canonical(archived['tunnel']) if archived is not None else self.private_file(path)
        except FileNotFoundError:
            raise PendingAction('cloudflare_tunnel', 'cloudflare_local_credentials_missing',
                'Use cloudflared login and cloudflared tunnel create in the selected operator account to create a locally managed named tunnel, or restore that tunnel’s vendor-generated credential file to its normal .cloudflared directory. Return here to select it. Remotely managed tunnel tokens are not compatible with this installed carrier.') from None
        return cloudflare_credential_document(tunnel_id, account_id, decode(raw))
    def local_status(self):
        from arch_gpt.provider_ingress import LocalAPIConnection
        path = Path('/run/tailscale/tailscaled.sock')
        try:
            owner = path.lstat().st_uid
            config = {'socket_path': str(path), 'owner_uid': owner}
            call = LocalAPIConnection(config)
            try:
                call.request('GET', '/localapi/v0/status', headers={'Accept': 'application/json'})
                reply = call.getresponse(); need(reply.status == 200, 'tailscale_localapi_unavailable')
                return config, decode(reply.read(MAXIMUM + 1))
            finally:
                call.close()
        except (OSError, ValueError):
            raise PendingAction('tailscale', 'tailscale_localapi_unavailable',
                'Install and sign in with the normal Tailscale app on this host. This flow uses the existing protected tailscaled socket; it does not change your daemon, account, routes, or tailnet.') from None
    def whois(self, local, address):
        from arch_gpt.provider_ingress import whois
        return whois(local, address)
    def certificates(self, domain):
        need(re.fullmatch('[a-z0-9.-]+\\.ts\\.net', domain) and '..' not in domain, 'tailscale_domain_invalid')
        try:
            return self.private_file(self.home / (domain + '.crt'), certificate=True), self.private_file(self.home / (domain + '.key'))
        except FileNotFoundError:
            raise PendingAction('tailscale', 'tailscale_certificate_missing',
                'Enable HTTPS certificates in Tailscale, then run “cd ~ && tailscale cert ' + domain + '” as the selected operator. Return here to import the vendor-generated certificate and key from that account’s home folder. Certificate issuance and its public certificate-transparency entry require your separate vendor approval.') from None


def select(rows, label, input_fn, output_fn, *, many=False):
    """Numbered verified records, including collision-safe ordinal selection."""
    from guided_connections import _answer
    need(isinstance(rows, list) and 1 <= len(rows) <= 128, 'provider_selection_empty')
    for index, row in enumerate(rows, 1):
        output_fn(str(index) + '. ' + text(row['label']))
    while True:
        raw = _answer(input_fn, label + (' (numbers separated by commas)' if many else ' (number)') + ': ')
        try:
            indexes = [int(value) - 1 for value in raw.split(',')] if many else [int(raw) - 1]
            need(indexes and len(indexes) == len(set(indexes)) and all(0 <= n < len(rows) for n in indexes), 'provider_selection_invalid')
            return [rows[n] for n in indexes] if many else rows[indexes[0]]
        except (ValueError, TypeError):
            output_fn('Choose one of the listed numbers.')


def secret(secret_fn, prompt):
    try:
        import warnings
        with warnings.catch_warnings():
            warnings.simplefilter('error', getpass.GetPassWarning)
            value = secret_fn(prompt + ' (hidden; blank to pause): ')
    except getpass.GetPassWarning:
        raise EnrollmentError('secure_terminal_required') from None
    except (EOFError, KeyboardInterrupt):
        from setup_questions import SetupCancelled
        raise SetupCancelled('Provider sign-in paused.') from None
    if value == '':
        from setup_questions import SetupCancelled
        raise SetupCancelled('Provider sign-in paused.')
    need(isinstance(value, str) and 0 < len(value) <= 4096 and value.isascii() and not any(c.isspace() for c in value), 'provider_credential_required')
    return value


def _cf(io, key, path):
    value = io.get('api.cloudflare.com', '/client/v4' + path, key)
    need(isinstance(value, dict) and value.get('success') is True and 'result' in value, 'provider_response_invalid')
    return value


def _cf_pages(io, key, path):
    # Account and zone lists accept at most 50 rows. Use the same size
    # for the last-page check when the response omits total_pages.
    page_size = 50
    rows = []
    for page in range(1, 33):
        separator = '&' if '?' in path else '?'
        value = _cf(io, key, path + separator + urlencode({'page': page, 'per_page': page_size}))
        need(isinstance(value['result'], list), 'provider_response_invalid'); rows.extend(value['result'])
        need(len(rows) <= 128, 'provider_response_limit')
        pages = value.get('result_info', {}).get('total_pages')
        if pages is not None:
            need(type(pages) is int and 0 <= pages <= 32, 'provider_response_invalid')
            if page >= pages:
                return rows
        elif len(value['result']) < page_size:
            return rows
    raise EnrollmentError('provider_response_limit')


def _endpoint(domain):
    need(isinstance(domain, str) and not any(c in domain for c in '*?@#\\'), 'provider_route_unavailable')
    parsed = urlsplit('https://' + domain)
    need(parsed.hostname and parsed.hostname.isascii() and parsed.port in (None, 443)
         and re.fullmatch('[a-z0-9][a-z0-9.-]*[a-z0-9]', parsed.hostname)
         and '..' not in parsed.hostname and not parsed.username, 'provider_route_unavailable')
    return 'https://' + parsed.hostname + (parsed.path if parsed.path not in ('', '/') else '/mcp')


def _certificates(io, domain, now_ms):
    from cryptography import x509
    from cryptography.hazmat.primitives import serialization
    certificate, key = io.certificates(domain)
    try:
        leaf = x509.load_pem_x509_certificate(certificate)
        private = serialization.load_pem_private_key(key, password=None)
        now = datetime.fromtimestamp(now_ms / 1000, timezone.utc)
        need(leaf.not_valid_before_utc <= now < leaf.not_valid_after_utc, 'provider_certificate_expired')
        names = leaf.extensions.get_extension_for_class(x509.SubjectAlternativeName).value.get_values_for_type(x509.DNSName)
        need(domain in names and leaf.public_key().public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
             == private.public_key().public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo), 'provider_certificate_identity')
    except EnrollmentError:
        raise
    except Exception:
        raise EnrollmentError('provider_certificate_invalid') from None
    return certificate, key


def _discover(choices, slot, operation_id, io, *, input_fn=input, output_fn=print, secret_fn=getpass.getpass, now_ms=None,
              known_tunnel_id=None, organization_id=None, legacy_associations=None, selection_label=None, archived=None):
    """Read vendors; select labels; return ephemeral material and nonsecret facts.

    No native/provider mutation or filesystem write occurs. Caller must review
    the exact public result before private import, trust publication or grants.
    """
    from arch_gpt.tunnel_associations import association_context, tunnel_identity_context
    now_ms = int(time.time() * 1000) if now_ms is None else now_ms
    need(type(now_ms) is int and 0 < now_ms < 9007199254740991 - TRUST_MS, 'provider_clock_invalid')
    provider = choices['provider']; name = choices['name']; application = slot['native']['application']
    need(isinstance(operation_id, str) and re.fullmatch('[0-9a-f]{32}', operation_id), 'provider_import_identity')
    need(provider == 'openai_tunnel' or all(value is None for value in
        (known_tunnel_id, organization_id, legacy_associations, selection_label)), 'provider_enrollment_options')
    need(slot['connection'] == name and slot['provider'] == provider, 'provider_import_identity')
    public = {'provider': provider, 'name': name, 'provider_profile': None, 'options': {'session_ms': choices['session_ms']},
              'selection': {}, 'observed_at_ms': now_ms, 'verification_basis': '', 'authenticated': False}
    options = public['options']; materials = {}
    if provider == 'openai_tunnel':
        organization_selector(organization_id)
        if selection_label is not None:
            text(selection_label)
        if legacy_associations is not None:
            expected = association_context(legacy_associations)
            need(set(legacy_associations) == {'id', 'organization_ids', 'workspace_ids', 'tenant_ids'}
                 and organization_id is None and known_tunnel_id in (None, expected['id']), 'provider_resource_changed')
            known_tunnel_id = expected['id']
        if known_tunnel_id is not None:
            tunnel = tunnel_identity_context({'id': known_tunnel_id, 'organization_id': organization_id})
        else:
            method = select([{'label': 'Use an existing tunnel ID', 'mode': 'existing'},
                             {'label': 'Discover a tunnel with an admin key', 'mode': 'discover'}],
                            'OpenAI tunnel selection', input_fn, output_fn)['mode']
            if method == 'existing':
                from guided_connections import _answer
                known_tunnel_id = _answer(input_fn, 'Existing OpenAI tunnel ID: ')
                tunnel = tunnel_identity_context({'id': known_tunnel_id, 'organization_id': organization_id})
            else:
                output_fn('The discovery admin key is used only for listing and is never saved. A separate runtime key is requested after selection.')
                admin = secret(secret_fn, 'OpenAI admin API key for listing your tunnels')
                try:
                    listing = io.get('api.openai.com', '/v1/tunnels', admin,
                        **({'organization_id': organization_id} if organization_id is not None else {}))
                    need(isinstance(listing, dict) and isinstance(listing.get('tunnels'), list)
                         and len(listing['tunnels']) <= 128, 'provider_response_invalid')
                    rows = []
                    for row in listing['tunnels']:
                        need(isinstance(row, dict), 'provider_response_invalid')
                        context = tunnel_identity_context({'id': row.get('id'), 'organization_id': organization_id})
                        label = text(row.get('name') or context['id'])
                        need(admin not in label, 'provider_response_invalid')
                        rows.append({'label': label, 'tunnel': context})
                finally:
                    admin = None
                if not rows:
                    raise PendingAction(provider, 'openai_tunnel_missing', 'Create or associate a tunnel in OpenAI Platform tunnel settings, then return with its ID or discover it. Discovery needs listing permissions; the runtime needs Read + Use. CLImax has not created a tunnel.')
                selected = select(rows, 'Tunnel', input_fn, output_fn)
                tunnel = selected['tunnel']
        output_fn('The runtime key is used to read this exact tunnel and is saved only after the import review. Read success does not prove tunnel Use, connectivity or execution.')
        runtime = (archived['tunnel']['api_key'] if archived else
                   secret(secret_fn, 'OpenAI runtime API key for the selected tunnel'))
        try:
            raw = io.get('api.openai.com', '/v1/tunnels/' + tunnel['id'], runtime,
                **({'organization_id': organization_id} if organization_id is not None else {}))
            need(isinstance(raw, dict), 'provider_response_invalid')
            actual_identity = tunnel_identity_context({'id': raw.get('id'), 'organization_id': organization_id})
            need(actual_identity == tunnel, 'provider_resource_changed')
            label = selection_label if selection_label is not None else text(raw.get('name') or tunnel['id'])
            need(runtime not in label, 'provider_response_invalid')
            if legacy_associations is not None:
                if not all(key in raw for key in ('organization_ids', 'workspace_ids', 'tenant_ids')):
                    from arch_gpt.tunnel_associations import TunnelVerificationError
                    raise TunnelVerificationError('tunnel_associations_unavailable')
                actual = association_context(raw)
                need(actual == expected, 'provider_resource_changed')
                options['associations'] = deepcopy(actual)
                public.update(selection={'label': label, 'associations': deepcopy(actual)}, verification_basis='authenticated_tunnel_metadata')
            else:
                options.update(trust_mode='provider_tunnel_id', tunnel=deepcopy(tunnel))
                public.update(selection={'label': label, 'trust_mode': 'provider_tunnel_id', 'tunnel': deepcopy(tunnel)},
                              verification_basis='authenticated_tunnel_identity')
            material = canonical({'api_key': runtime})
            materials = {'metadata': material, 'tunnel': material}
        finally:
            runtime = None
    elif provider == 'cloudflare_tunnel':
        output_fn('Supported Cloudflare route: an existing locally managed named tunnel with its vendor-generated credential file in the selected operator’s .cloudflared directory. Dashboard-managed runtime tokens are not supported by this carrier.')
        output_fn('Cloudflare: use a user API token with Cloudflare Tunnel, Access Apps, Access Organizations and Access Users read permissions on the selected account, plus Zone Read and DNS Read on the selected zone. It is used for discovery only and is never saved.')
        api = secret(secret_fn, 'Cloudflare discovery API token')
        try:
            accounts = _cf_pages(io, api, '/accounts')
            account = select([{'label': text(r['name']), 'id': identity(r['id'])} for r in accounts], 'Account', input_fn, output_fn)
            need(re.fullmatch('[0-9a-f]{32}', account['id']), 'provider_response_invalid'); base = '/accounts/' + account['id']
            tunnels = _cf_pages(io, api, base + '/cfd_tunnel?is_deleted=false')
            local = [r for r in tunnels if (r.get('config_src') == 'local' and r.get('remote_config') is not True
                or 'config_src' not in r and r.get('remote_config') is False) and not r.get('deleted_at')
                and r.get('account_tag', account['id']) == account['id']]
            if not local:
                raise PendingAction(provider, 'cloudflare_local_tunnel_missing', 'This installed carrier uses locally managed named tunnels. Create one with cloudflared under the selected operator account, or use an existing one; dashboard-managed runtime tokens are not imported or reinterpreted. Existing resources are untouched.')
            tunnel = select([{'label': text(r['name']), 'id': identity(r['id'])} for r in local], 'Locally managed tunnel', input_fn, output_fn)
            need(UUID.fullmatch(tunnel['id']), 'provider_response_invalid')
            credential = io.cloudflare_credentials(tunnel['id'], account['id'], **(
                {'archived': archived} if archived else {}))
            apps = _cf_pages(io, api, base + '/access/apps')
            apps = [r for r in apps if r.get('type') == 'self_hosted' and r.get('domain') and r.get('aud')]
            if not apps:
                raise PendingAction(provider, 'cloudflare_access_app_missing', 'Create a self-hosted Cloudflare Access application and its sign-in policy for the selected tunnel hostname, then return. Its hostname must already route to this locally managed tunnel. These vendor account and DNS changes require your separate approval.')
            app = select([{'label': text(r.get('name') or r['domain']) + ' (' + text(r['domain']) + ')', 'row': r} for r in apps], 'Access application', input_fn, output_fn)['row']
            endpoint = _endpoint(app['domain']); host = urlsplit(endpoint).hostname
            zones = _cf_pages(io, api, '/zones?' + urlencode({'account.id': account['id']}))
            matches = [r for r in zones if host == r['name'] or host.endswith('.' + r['name'])]
            need(matches, 'provider_route_unavailable'); zone = max(matches, key=lambda r: len(r['name']))
            need(re.fullmatch('[0-9a-f]{32}', zone['id']), 'provider_response_invalid')
            dns = _cf_pages(io, api, '/zones/' + zone['id'] + '/dns_records?' + urlencode({'name': host, 'type': 'CNAME'}))
            need(any(r.get('name') == host and r.get('type') == 'CNAME' and r.get('content', '').rstrip('.') == tunnel['id'] + '.cfargotunnel.com' and r.get('proxied') is True for r in dns), 'provider_route_mismatch')
            org = _cf(io, api, base + '/access/organizations')['result']; issuer_host = org.get('auth_domain')
            need(isinstance(issuer_host, str) and re.fullmatch('[a-z0-9][a-z0-9-]{0,62}\\.cloudflareaccess\\.com', issuer_host), 'provider_issuer_invalid')
            keys = public_keys(io.get(issuer_host, '/cdn-cgi/access/certs'))
            users = _cf_pages(io, api, base + '/access/users')
            rows = [{'label': text(r.get('name') or r.get('email') or r['id']) + (' (' + text(r['email']) + ')' if r.get('email') else ''), 'id': identity(r['id'])} for r in users if r.get('access_seat') is True and isinstance(r.get('id'), str) and UUID.fullmatch(r['id'])]
            selected = select(rows, 'People allowed through this connection', input_fn, output_fn, many=True)
            subjects = []
            for person in selected:
                actual = _cf(io, api, base + '/access/users/' + person['id'] + '/last_seen_identity')['result']
                subject = actual.get('user_uuid')
                need(actual.get('account_id') == account['id'] and isinstance(subject, str) and UUID.fullmatch(subject), 'provider_subject_unverified')
                subjects.append(subject)
            need(len(subjects) == len(set(subjects)), 'provider_subject_unverified')
            audience = identity(app['aud'])
            public['provider_profile'] = profile(provider, application, 'https://' + issuer_host, audience, audience, keys, now_ms, maximum_ms=access_duration(app.get('session_duration', '24h')))
            options.update(endpoint=endpoint, listen_host='127.0.0.1', listen_port=choices['listen_port'], subjects=sorted(subjects), tunnel_id=tunnel['id'])
            public.update(selection={'account': account, 'tunnel': tunnel, 'application': {'id': identity(app['id']), 'label': text(app.get('name') or app['domain']), 'endpoint': endpoint}, 'people': [r['label'] for r in selected]}, verification_basis='authenticated_account_route_and_access_directory')
            materials = {'tunnel': credential}
        finally:
            api = None
    elif provider == 'tailscale':
        local, status = io.local_status()
        if status.get('BackendState') != 'Running':
            raise PendingAction(provider, 'tailscale_signin_required', 'Sign in and approve this host using the normal Tailscale app, then return. CLImax does not start, switch, enroll or reconfigure tailscaled.')
        tailnet, self_node = status.get('CurrentTailnet'), status.get('Self')
        need(isinstance(tailnet, dict) and isinstance(self_node, dict), 'tailscale_status_invalid')
        issuer = identity(tailnet.get('StableID') or tailnet.get('MagicDNSSuffix'))
        client = identity(self_node['ID']); domain = text(self_node['DNSName'].rstrip('.'))
        if domain not in status.get('CertDomains', []):
            raise PendingAction(provider, 'tailscale_https_not_enabled', 'Enable HTTPS certificates for this host in Tailscale before returning. Certificate issuance publishes its hostname in public certificate-transparency logs; CLImax has not enabled HTTPS or changed the tailnet.')
        address = next((ip for ip in self_node.get('TailscaleIPs', []) if ':' not in ip), None)
        need(address is not None and ipaddress.ip_address(address) in ipaddress.ip_network('100.64.0.0/10'), 'tailscale_address_invalid')
        users = status.get('User', {}); peers = status.get('Peer', {})
        need(isinstance(users, dict) and isinstance(peers, dict) and len(peers) <= 128, 'tailscale_status_invalid')
        rows = []
        for peer in [self_node, *peers.values()]:
            uid = peer.get('UserID')
            if type(uid) is not int or not 0 < uid < (1 << 63) or peer.get('Tags') or not peer.get('TailscaleIPs'):
                continue
            user = users.get(str(uid))
            if not user:
                continue
            rows.append({'label': text(user.get('DisplayName') or user['LoginName']) + ' on ' + text(peer.get('HostName') or peer['DNSName']), 'peer': peer})
        selected = select(rows, 'People and devices allowed through this route', input_fn, output_fn, many=True)
        subjects, nodes = set(), set()
        for row in selected:
            peer = row['peer']; proof, subject = io.whois(local, peer['TailscaleIPs'][0])
            need(proof['node'] == peer['ID'] and subject == 'user:' + str(peer['UserID']), 'provider_subject_unverified')
            subjects.add(identity(subject)); nodes.add(identity(proof['node']))
        certificate, key = _certificates(io, domain, now_ms)
        public['provider_profile'] = profile(provider, application, issuer, issuer, client, [], now_ms, maximum_ms=min(choices['session_ms'], 300000))
        options.update(endpoint='https://' + domain + ':' + str(choices['listen_port']) + '/mcp', listen_host=address,
            listen_port=choices['listen_port'], subjects=sorted(subjects), nodes=sorted(nodes), local_api=local['socket_path'], daemon_uid=local['owner_uid'])
        public.update(selection={'tailnet': text(tailnet['Name']), 'host': text(self_node.get('HostName') or domain), 'people': [r['label'] for r in selected]}, verification_basis='protected_localapi_status_and_whois')
        output_fn('This is another named route on the host’s current tailnet. It does not enroll a separate tailnet.')
        materials = {'tls_cert': certificate, 'tls_key': key}
    else:
        raise EnrollmentError('unsupported_transport')
    if public['provider_profile'] is not None:
        public['provider_profile']['id'] = 'provider-' + operation_id
    # This observes prerequisite records, not an authenticated request reaching
    # the installed CLImax endpoint, and never native execution permission.
    return PreparedEnrollment(public, materials, operation_id=operation_id)


def validate_profile(value):
    """Reject secret/arbitrary payload fields before review or owner dispatch."""
    fields = {'schema', 'id', 'generation', 'mechanism', 'token_type', 'issuer', 'audiences', 'resources', 'clients',
              'frontend_ids', 'required_context_digest', 'public_keys', 'credential_ceiling', 'max_lifetime_ms', 'verification_expires_ms', 'provenance'}
    need(isinstance(value, dict) and set(value) == fields and value['schema'] == 'climax.provider-profile/1'
         and value['generation'] == '1' and value['mechanism'] == 'access' and value['provenance'] == 'policy_mutation'
         and value['token_type'] in ('tailscale-whois/1', 'cloudflare-access-human/1'), 'provider_profile_invalid')
    for key in ('id', 'issuer'):
        identity(value[key])
    for key in ('audiences', 'resources', 'clients', 'frontend_ids'):
        need(isinstance(value[key], list) and len(value[key]) == 1, 'provider_profile_invalid'); identity(value[key][0])
    from arch_gpt.configuration import native_digest
    provider = 'tailscale' if value['token_type'] == 'tailscale-whois/1' else 'cloudflare_tunnel'
    need(value['required_context_digest'] == native_digest(context_rules(provider)) and value['credential_ceiling'] == CEILING
         and type(value['max_lifetime_ms']) is int and 1000 <= value['max_lifetime_ms'] <= (300000 if provider == 'tailscale' else TRUST_MS)
         and type(value['verification_expires_ms']) is int and 0 < value['verification_expires_ms'] <= 9007199254740991, 'provider_profile_invalid')
    need(isinstance(value['public_keys'], list) and len(value['public_keys']) <= 16, 'provider_profile_invalid')
    seen = set()
    for key in value['public_keys']:
        need(isinstance(key, dict) and set(key) == {'id', 'algorithm', 'encoding', 'key_hex'}
             and key['algorithm'] == 'RS256' and key['encoding'] == 'spki-der', 'provider_profile_invalid')
        identity(key['id']); need(key['id'] not in seen, 'provider_profile_invalid'); seen.add(key['id'])
        need(isinstance(key['key_hex'], str) and re.fullmatch('[0-9a-f]{512,4096}', key['key_hex']), 'provider_profile_invalid')
    need((bool(value['public_keys']) if provider == 'cloudflare_tunnel' else not value['public_keys']), 'provider_profile_invalid')
    return deepcopy(value)


def access_duration(value):
    """Cloudflare's documented Go-duration setting, not a guessed JWT TTL."""
    from fractions import Fraction
    need(isinstance(value, str) and 0 < len(value) <= 64, 'provider_session_duration')
    parts = re.findall(r'([0-9]+(?:\.[0-9]+)?)(ns|us|µs|ms|s|m|h)', value)
    need(parts and ''.join(number + unit for number, unit in parts) == value, 'provider_session_duration')
    units = {'ns': Fraction(1, 1000000), 'us': Fraction(1, 1000), 'µs': Fraction(1, 1000), 'ms': 1, 's': 1000, 'm': 60000, 'h': 3600000}
    result = sum(Fraction(number) * units[unit] for number, unit in parts)
    need(result.denominator == 1 and 1000 <= result <= TRUST_MS, 'provider_session_duration')
    return int(result)


def discover(choices, slot, operation_id, io, **kwargs):
    """Public safe-error boundary: vendor bodies/exceptions never reach logs."""
    from setup_questions import SetupCancelled
    from arch_gpt.tunnel_associations import TunnelVerificationError
    try:
        return _discover(choices, slot, operation_id, io, **kwargs)
    except (EnrollmentError, SetupCancelled):
        raise
    except TunnelVerificationError as exc:
        if str(exc) != 'tunnel_associations_unavailable':
            raise EnrollmentError('provider_response_invalid') from None
        raise PendingAction('openai_tunnel', 'openai_associations_unavailable', 'OpenAI did not return the complete verified tunnel association metadata required by the installed native boundary. Check the tunnel’s organization/workspace associations and runtime Read + Use access in Platform. If that endpoint supplies only minimal startup metadata, a vendor-supported full association readback is still required; entering claimed IDs or JSON cannot complete this trust step.') from None
    except Exception:
        raise EnrollmentError('provider_response_invalid') from None
