"""Read-only OpenAI tunnel observations for explicit versioned trust modes.

Legacy observers verify associations; whole-tunnel-ID observers verify only the
exact tunnel identity. Neither proves per-request app identity or Tunnels Use.
Callers must not promote these observations to a stronger admission guarantee.
"""
from __future__ import annotations

import hashlib
import http.client
import json
import re
import ssl
import stat
import time
from pathlib import Path

from arch_gpt.chatgpt_carrier import _json_file

_FIELDS = ('organization_ids', 'workspace_ids', 'tenant_ids')
_TUNNEL = re.compile(r'tunnel_(?:[a-z0-9]{4}_)?[a-z0-9]{32}\Z')
_ID = re.compile(r'[a-zA-Z0-9][a-zA-Z0-9_.:-]{0,127}\Z')
_ORGANIZATION = re.compile(r'[A-Za-z0-9][A-Za-z0-9_-]{0,127}\Z')


class TunnelVerificationError(ValueError):
    """A fixed public reason; never retain a credential or provider response."""


class TunnelVerificationUnavailable(TunnelVerificationError):
    """No current trustworthy observation; a later fresh check may recover."""
    REASONS = frozenset({
        'invalid_tunnel_identity', 'invalid_tunnel_associations',
        'tunnel_associations_unavailable', 'invalid_tunnel_metadata',
        'unprotected_metadata_credential', 'invalid_metadata_credential',
        'tunnel_metadata_unavailable', 'stale_tunnel_metadata',
        'tunnel_metadata_limit', 'tunnel_verification_unavailable',
    })

    def __init__(self, reason='tunnel_verification_unavailable'):
        self.reason = reason if isinstance(reason,str) and reason in self.REASONS else 'tunnel_verification_unavailable'
        super().__init__('tunnel_verification_unavailable')


class TunnelAssociationChanged(TunnelVerificationError):
    """A valid current observation differs from the approved association set."""
    def __init__(self):
        super().__init__('tunnel_associations_changed')


class TunnelIdentityChanged(TunnelVerificationError):
    """A valid current response identifies a different dedicated tunnel."""
    def __init__(self):
        super().__init__('tunnel_identity_changed')


class TunnelTrustInvalidated(TunnelVerificationError):
    """The approval is fenced; observation alone cannot authorize it again."""
    def __init__(self):
        super().__init__('tunnel_trust_invalidated')


def association_context(value: dict) -> dict:
    if not isinstance(value, dict) or not isinstance(value.get('id'), str) or not _TUNNEL.fullmatch(value['id']):
        raise TunnelVerificationError('invalid_tunnel_identity')
    context = {'id': value['id']}
    for key in _FIELDS:
        items = value.get(key, [])
        if (not isinstance(items, list) or len(items) > 128
                or any(not isinstance(x, str) or not _ID.fullmatch(x) for x in items)
                or len(set(items)) != len(items)):
            raise TunnelVerificationError('invalid_tunnel_associations')
        context[key] = sorted(items)
    # Minimal startup metadata is deliberately insufficient: no inferred scope.
    if not any(context[key] for key in _FIELDS):
        raise TunnelVerificationError('tunnel_associations_unavailable')
    return context


def tunnel_identity_context(value: dict) -> dict:
    """Explicit whole-tunnel trust, never an inferred association set.

    Organization is a reviewed request selector, not caller identity or scope
    evidence. An absent selector has one canonical representation: null.
    """
    if (not isinstance(value, dict) or set(value) != {'id', 'organization_id'}
            or not isinstance(value['id'], str) or not _TUNNEL.fullmatch(value['id'])):
        raise TunnelVerificationError('invalid_tunnel_identity')
    organization = value['organization_id']
    if organization is not None and (not isinstance(organization, str)
            or not _ORGANIZATION.fullmatch(organization)):
        raise TunnelVerificationError('invalid_tunnel_organization')
    return {'id': value['id'], 'organization_id': organization}


def context_digest(context: dict) -> str:
    return hashlib.sha256(json.dumps(association_context(context), sort_keys=True,
        separators=(',', ':')).encode()).hexdigest()


def _unique(items):
    value = {}
    for key, item in items:
        if key in value:
            raise TunnelVerificationError('invalid_tunnel_metadata')
        value[key] = item
    return value


class TunnelAssociations:
    """Direct authenticated HTTPS; no redirect, proxy, cached success or retries.

    Independent instances own independent expected contexts. Only a confirmed
    change fences an observer; unavailable or inconclusive observations never
    count as success and never consume its approval. Persistence and native
    admission belong to the calling protected runtime.
    """
    def __init__(self, expected: dict, credential_path: Path):
        if set(expected) != {'id', *_FIELDS}:
            raise TunnelVerificationError('invalid_expected_associations')
        self.expected = association_context(expected)
        self.credential_path = credential_path
        self.invalidated = False
        self.organization_id = None

    def _read(self) -> dict:
        # Existing protected config reader validates canonical ancestry, file
        # ownership, duplicate JSON keys and read identity. Credentials add 0600.
        if stat.S_IMODE(self.credential_path.stat().st_mode) & 0o077:
            raise TunnelVerificationError('unprotected_metadata_credential')
        material = _json_file(self.credential_path, 16384)
        key = material.get('api_key')
        if (set(material) != {'api_key'} or not isinstance(key, str) or not key
                or len(key) > 8192 or not key.isascii() or any(c.isspace() for c in key)):
            raise TunnelVerificationError('invalid_metadata_credential')
        connection = http.client.HTTPSConnection('api.openai.com', timeout=3,
            context=ssl.create_default_context())
        try:
            headers = {
                'Authorization': 'Bearer ' + key, 'Accept': 'application/json',
                'Cache-Control': 'no-cache', 'X-Tunnel-Client-Name': 'climax-association-check'}
            if self.organization_id is not None:
                headers['OpenAI-Organization'] = self.organization_id
            connection.request('GET', '/v1/tunnels/' + self.expected['id'], headers=headers)
            response = connection.getresponse()
            if response.status != 200:
                raise TunnelVerificationError('tunnel_metadata_unavailable')
            # This endpoint must deliver current metadata, never a cache replay.
            if response.getheader('Age', '0') != '0':
                raise TunnelVerificationError('stale_tunnel_metadata')
            data = response.read(65537)
            if len(data) > 65536:
                raise TunnelVerificationError('tunnel_metadata_limit')
            return json.loads(data, object_pairs_hook=_unique)
        finally:
            connection.close()
            material.clear()

    def check(self) -> dict:
        if self.invalidated:
            raise TunnelTrustInvalidated()
        try:
            started = time.monotonic()
            raw = self._read()
            # Omitted provider scope is inconclusive. Keep the canonicalizer's
            # configured-context semantics, but never infer a removal from a
            # missing metadata field or promote that guess to a durable fence.
            if isinstance(raw,dict) and not all(key in raw for key in _FIELDS):
                raise TunnelVerificationError('tunnel_associations_unavailable')
            observed = association_context(raw)
            if time.monotonic() - started > 3:
                raise TunnelVerificationError('stale_tunnel_metadata')
            if observed != self.expected:
                self.invalidated = True
                raise TunnelAssociationChanged()
            return observed
        except TunnelAssociationChanged:
            raise
        except Exception as exc:
            # Never put HTTP errors, raw metadata or credentials into public logs.
            reason = str(exc) if isinstance(exc, TunnelVerificationError) else 'tunnel_verification_unavailable'
            raise TunnelVerificationUnavailable(reason) from None


class TunnelIdentity(TunnelAssociations):
    """Exact-ID metadata read for an explicitly approved whole-tunnel mode.

    Reuses only the bounded protected HTTPS transport. This does not attest to
    associations, individual callers, Tunnels Use, or authenticated execution.
    OpenAI controls present and future permitted callers for the whole tunnel.
    """
    def __init__(self, expected: dict, credential_path: Path):
        self.expected = tunnel_identity_context(expected)
        self.credential_path = credential_path
        self.organization_id = self.expected['organization_id']
        self.invalidated = False

    def check(self) -> dict:
        if self.invalidated:
            raise TunnelTrustInvalidated()
        try:
            started = time.monotonic()
            raw = self._read()
            if (not isinstance(raw, dict) or not isinstance(raw.get('id'), str)
                    or not _TUNNEL.fullmatch(raw['id'])):
                raise TunnelVerificationError('invalid_tunnel_identity')
            if time.monotonic() - started > 3:
                raise TunnelVerificationError('stale_tunnel_metadata')
            if raw['id'] != self.expected['id']:
                self.invalidated = True
                raise TunnelIdentityChanged()
            # Do not return arbitrary provider fields as authenticated scope.
            return dict(self.expected)
        except TunnelIdentityChanged:
            raise
        except Exception as exc:
            reason = str(exc) if isinstance(exc, TunnelVerificationError) else 'tunnel_verification_unavailable'
            raise TunnelVerificationUnavailable(reason) from None
