"""OAuth 2.1 resource-server controls for CLImax MCP endpoints."""
from __future__ import annotations

import hashlib
from collections.abc import Mapping
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import Callable, Protocol
from urllib.parse import urlparse

READ_SCOPE = "arch-gpt.read"
EXECUTE_SCOPE = "arch-gpt.execute"
CLIENT_BINDING_CLAIMS = frozenset({"client_id", "azp"})


class TokenValidationError(ValueError):
    """Raised when a token is cryptographically validatable but unacceptable."""


class TokenVerifierUnavailable(RuntimeError):
    """Raised when the external cryptographic token verifier is unavailable."""


@dataclass(frozen=True, slots=True)
class VerifiedAccessToken:
    """Claims returned only after external cryptographic token verification."""

    issuer: str
    subject: str
    audiences: frozenset[str]
    scopes: frozenset[str]
    expires_at: datetime
    not_before: datetime | None = None
    token_id: str | None = None
    client_id: str | None = None
    authorized_party: str | None = None


class AccessTokenVerifier(Protocol):
    def verify(self, token: str) -> VerifiedAccessToken: ...


@dataclass(frozen=True, slots=True)
class ResourceServerConfig:
    """Explicit runtime-only OAuth resource-server configuration."""

    resource_uri: str
    authorization_servers: tuple[str, ...]
    required_scopes: frozenset[str] = frozenset({READ_SCOPE})
    clock_skew_seconds: int = 30
    resource_documentation: str | None = None
    resource_name: str | None = "CLImax Read-only Evidence"
    client_binding_claim: str | None = None
    ingress_id: str | None = None

    def __post_init__(self) -> None:
        _require_https_uri(self.resource_uri, "resource_uri", allow_path=True)
        if not self.authorization_servers:
            raise ValueError("at least one authorization server is required")
        if len(set(self.authorization_servers)) != len(self.authorization_servers):
            raise ValueError("authorization servers must be unique")
        for value in self.authorization_servers:
            _require_https_uri(value, "authorization_server", allow_path=True)
        if not self.required_scopes or any(not scope or " " in scope for scope in self.required_scopes):
            raise ValueError("required scopes must be non-empty space-free values")
        if not 0 <= self.clock_skew_seconds <= 300:
            raise ValueError("clock skew must be between 0 and 300 seconds")
        if self.resource_documentation is not None:
            _require_https_uri(self.resource_documentation, "resource_documentation", allow_path=True)
        if self.resource_name is not None and (not isinstance(self.resource_name, str) or not 1 <= len(self.resource_name) <= 256):
            raise ValueError("resource_name must be null or a bounded non-empty string")
        if self.client_binding_claim is not None:
            if self.client_binding_claim not in CLIENT_BINDING_CLAIMS:
                raise ValueError("client_binding_claim must be client_id or azp")
            if not isinstance(self.ingress_id, str) or not 1 <= len(self.ingress_id) <= 128:
                raise ValueError("client-bound resource servers require a bounded ingress_id")
        elif self.ingress_id is not None:
            raise ValueError("ingress_id requires an explicit signed client binding claim")

    @property
    def protected_resource_metadata_paths(self) -> tuple[str, ...]:
        path = urlparse(self.resource_uri).path.rstrip("/")
        scoped = f"/.well-known/oauth-protected-resource{path}" if path else "/.well-known/oauth-protected-resource"
        root = "/.well-known/oauth-protected-resource"
        return (scoped,) if scoped == root else (scoped, root)

    def metadata(self) -> dict[str, object]:
        metadata: dict[str, object] = {
            "resource": self.resource_uri,
            "authorization_servers": list(self.authorization_servers),
            "scopes_supported": sorted(self.required_scopes),
            "bearer_methods_supported": ["header"],
        }
        if self.resource_documentation is not None:
            metadata["resource_documentation"] = self.resource_documentation
        if self.resource_name is not None:
            metadata["resource_name"] = self.resource_name
        return metadata

    def challenge(self, *, error: str | None = None, description: str | None = None) -> str:
        metadata_url = _metadata_url(self.resource_uri, self.protected_resource_metadata_paths[0])
        parts = [f'Bearer resource_metadata="{metadata_url}"', f'scope="{" ".join(sorted(self.required_scopes))}"']
        if error is not None:
            parts.append(f'error="{error}"')
        if description is not None:
            safe = description.replace('"', "'")
            parts.append(f'error_description="{safe}"')
        return ", ".join(parts)


@dataclass(frozen=True, slots=True)
class AuthorizationDecision:
    allowed: bool
    http_status: int
    reason: str
    principal_id: str | None = None
    granted_scopes: frozenset[str] = frozenset()
    challenge: str | None = None
    issuer: str | None = None
    subject: str | None = None
    resource_audience: str | None = None
    token_id: str | None = None
    client_binding_kind: str | None = None
    client_binding_value: str | None = None
    ingress_id: str | None = None


class OAuthResourceAuthorizer:
    """Validate one Bearer token for one MCP resource without token passthrough."""

    def __init__(
        self,
        config: ResourceServerConfig,
        verifier: AccessTokenVerifier,
        *,
        clock: Callable[[], datetime] | None = None,
    ) -> None:
        self.config = config
        self._verifier = verifier
        self._clock = clock or (lambda: datetime.now(timezone.utc))

    def authorize(self, headers: Mapping[str, str]) -> AuthorizationDecision:
        raw = headers.get("authorization")
        if raw is None:
            return self._unauthorized("missing_bearer_token")
        token = _parse_bearer(raw)
        if token is None:
            return self._unauthorized("malformed_bearer_token")
        try:
            claims = self._verifier.verify(token)
        except TokenVerifierUnavailable:
            return AuthorizationDecision(False, 503, "token_verifier_unavailable")
        except Exception:
            return self._unauthorized("invalid_access_token")
        if not isinstance(claims, VerifiedAccessToken):
            return self._unauthorized("invalid_access_token")
        try:
            now = _as_utc(self._clock())
            skew = timedelta(seconds=self.config.clock_skew_seconds)
            if not isinstance(claims.issuer, str) or not isinstance(claims.subject, str):
                raise TokenValidationError("invalid issuer or subject")
            if not isinstance(claims.audiences, frozenset) or any(not isinstance(item, str) for item in claims.audiences):
                raise TokenValidationError("invalid audiences")
            if not isinstance(claims.scopes, frozenset) or any(not isinstance(item, str) for item in claims.scopes):
                raise TokenValidationError("invalid scopes")
            for value in (claims.client_id, claims.authorized_party):
                if value is not None and (not isinstance(value, str) or not value or len(value) > 2_048):
                    raise TokenValidationError("invalid client binding claim")
            expires_at = _as_utc(claims.expires_at)
            not_before = _as_utc(claims.not_before) if claims.not_before is not None else None
        except (TokenValidationError, TypeError, AttributeError):
            return self._unauthorized("invalid_access_token")
        if claims.issuer not in self.config.authorization_servers:
            return self._unauthorized("untrusted_token_issuer")
        if self.config.resource_uri not in claims.audiences:
            return self._unauthorized("token_audience_mismatch")
        if expires_at <= now - skew:
            return self._unauthorized("expired_access_token")
        if not_before is not None and not_before > now + skew:
            return self._unauthorized("access_token_not_yet_valid")
        if not claims.subject:
            return self._unauthorized("missing_token_subject")
        client_kind: str | None = None
        client_value: str | None = None
        if self.config.client_binding_claim is not None:
            if claims.client_id is not None and claims.authorized_party is not None and claims.client_id != claims.authorized_party:
                return self._unauthorized("ambiguous_client_binding")
            client_kind = self.config.client_binding_claim
            client_value = claims.client_id if client_kind == "client_id" else claims.authorized_party
            if not client_value:
                return self._unauthorized("missing_client_binding")
        missing = self.config.required_scopes - claims.scopes
        principal_id = _principal_id(claims.issuer, claims.subject)
        if missing:
            return AuthorizationDecision(
                False,
                403,
                "insufficient_scope",
                principal_id=principal_id,
                granted_scopes=claims.scopes,
                challenge=self.config.challenge(error="insufficient_scope", description="Required scope is missing"),
                issuer=claims.issuer,
                subject=claims.subject,
                resource_audience=self.config.resource_uri,
                token_id=claims.token_id,
                client_binding_kind=client_kind,
                client_binding_value=client_value,
                ingress_id=self.config.ingress_id,
            )
        return AuthorizationDecision(
            True,
            200,
            "authorized",
            principal_id=principal_id,
            granted_scopes=claims.scopes,
            issuer=claims.issuer,
            subject=claims.subject,
            resource_audience=self.config.resource_uri,
            token_id=claims.token_id,
            client_binding_kind=client_kind,
            client_binding_value=client_value,
            ingress_id=self.config.ingress_id,
        )

    def _unauthorized(self, reason: str) -> AuthorizationDecision:
        return AuthorizationDecision(
            False,
            401,
            reason,
            challenge=self.config.challenge(error="invalid_token", description="A valid audience-bound access token is required"),
        )


def _parse_bearer(value: str) -> str | None:
    scheme, separator, token = value.partition(" ")
    if separator != " " or scheme.lower() != "bearer" or not token or token.strip() != token or any(char.isspace() for char in token):
        return None
    return token


def _principal_id(issuer: str, subject: str) -> str:
    digest = hashlib.sha256(f"{issuer}\0{subject}".encode("utf-8")).hexdigest()
    return f"principal:{digest}"


def _as_utc(value: datetime) -> datetime:
    if value.tzinfo is None:
        raise TokenValidationError("token timestamps must be timezone-aware")
    return value.astimezone(timezone.utc)


def _require_https_uri(value: str, field: str, *, allow_path: bool) -> None:
    try:
        value.encode("ascii")
    except UnicodeEncodeError as exc:
        raise ValueError(f"{field} must be ASCII") from exc
    parsed = urlparse(value)
    if parsed.scheme.lower() != "https" or not parsed.hostname or parsed.username or parsed.password or parsed.fragment or parsed.query:
        raise ValueError(f"{field} must be an absolute HTTPS URI without credentials, query or fragment")
    if not allow_path and parsed.path not in {"", "/"}:
        raise ValueError(f"{field} must not include a path")


def _metadata_url(resource_uri: str, metadata_path: str) -> str:
    parsed = urlparse(resource_uri)
    host = parsed.hostname or ""
    if ":" in host:
        host = f"[{host}]"
    port = f":{parsed.port}" if parsed.port is not None else ""
    return f"https://{host}{port}{metadata_path}"


__all__ = [
    "AccessTokenVerifier",
    "AuthorizationDecision",
    "CLIENT_BINDING_CLAIMS",
    "EXECUTE_SCOPE",
    "OAuthResourceAuthorizer",
    "READ_SCOPE",
    "ResourceServerConfig",
    "TokenValidationError",
    "TokenVerifierUnavailable",
    "VerifiedAccessToken",
]
