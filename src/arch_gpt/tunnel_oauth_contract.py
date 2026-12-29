"""Strict Secure MCP Tunnel backend OAuth identity and publication contract."""
from __future__ import annotations

import re
from collections.abc import Mapping
from dataclasses import dataclass, replace
from urllib.parse import urlparse

from arch_gpt.security import AuthorizationDecision, OAuthResourceAuthorizer
from arch_gpt.tunnel import RESOURCE_DOCUMENTATION as LEGACY_RESOURCE_DOCUMENTATION

BACKEND_BIND = "127.0.0.1"
BACKEND_PORT = 8894
BACKEND_RESOURCE_PATH = "/mcp"
LOCAL_METADATA_ALIAS = "/.well-known/oauth-protected-resource/mcp"
ROOT_METADATA_PATH = "/.well-known/oauth-protected-resource"
OPENAI_TUNNEL_ORIGIN = "https://gateway.example.invalid"
REQUIRED_SCOPE = "arch-gpt.read"
_TUNNEL_ID = re.compile(r"tunnel_[0-9a-f]{32}\Z")
_OPENAI_TUNNEL_NETLOC = urlparse(OPENAI_TUNNEL_ORIGIN).netloc


class TunnelOAuthContractError(ValueError):
    """Raised when backend discovery or tunnel publication identity drifts."""


@dataclass(frozen=True, slots=True)
class BackendResourceServerConfig:
    """RFC 9728 metadata identity for the private loopback MCP backend."""

    resource_uri: str
    authorization_servers: tuple[str, ...]
    required_scopes: frozenset[str]
    resource_documentation: str | None = None
    resource_name: str | None = None
    backend_bind: str = BACKEND_BIND
    backend_port: int = BACKEND_PORT
    supported_scopes: frozenset[str] | None = None

    def __post_init__(self) -> None:
        if self.resource_uri != backend_resource_uri(self.backend_bind, self.backend_port):
            raise TunnelOAuthContractError("backend resource URI is not the exact loopback MCP endpoint")
        if not self.authorization_servers or len(set(self.authorization_servers)) != len(
            self.authorization_servers
        ):
            raise TunnelOAuthContractError("authorization server set is empty or ambiguous")
        for issuer in self.authorization_servers:
            parsed = urlparse(issuer)
            if (
                parsed.scheme != "https"
                or not parsed.hostname
                or parsed.username
                or parsed.password
                or parsed.query
                or parsed.fragment
            ):
                raise TunnelOAuthContractError("authorization server must be an absolute HTTPS URI")
        if self.required_scopes not in (frozenset({REQUIRED_SCOPE}), frozenset({"climax:read"})):
            raise TunnelOAuthContractError("backend required scope drifted")
        if self.supported_scopes is not None and (
            self.required_scopes != frozenset({"climax:read"})
            or self.supported_scopes != frozenset({"climax:read", "climax:execute", "climax:control"})
        ):
            raise TunnelOAuthContractError("ChatGPT supported scopes drifted")
        if self.resource_documentation is not None:
            parsed = urlparse(self.resource_documentation)
            if (
                parsed.scheme != "https"
                or not parsed.hostname
                or parsed.username
                or parsed.password
                or parsed.query
                or parsed.fragment
            ):
                raise TunnelOAuthContractError("resource documentation must be an absolute HTTPS URI")
        if self.resource_name is not None and not 1 <= len(self.resource_name) <= 256:
            raise TunnelOAuthContractError("resource name is outside the reviewed bound")

    @property
    def protected_resource_metadata_paths(self) -> tuple[str, str]:
        return (LOCAL_METADATA_ALIAS, ROOT_METADATA_PATH)

    def metadata(self) -> dict[str, object]:
        result: dict[str, object] = {
            "resource": self.resource_uri,
            "authorization_servers": list(self.authorization_servers),
            "scopes_supported": sorted(self.supported_scopes or self.required_scopes),
            "bearer_methods_supported": ["header"],
        }
        if self.resource_documentation is not None:
            result["resource_documentation"] = self.resource_documentation
        if self.resource_name is not None:
            result["resource_name"] = self.resource_name
        return result

    def challenge(self, *, error: str | None = None, description: str | None = None) -> str:
        parts = [
            f'Bearer resource_metadata="{backend_metadata_url(self.backend_bind, self.backend_port)}"',
            f'scope="{" ".join(sorted(self.required_scopes))}"',
        ]
        if error is not None:
            parts.append(f'error="{error}"')
        if description is not None:
            parts.append(f'error_description="{description.replace(chr(34), chr(39))}"')
        return ", ".join(parts)


@dataclass(frozen=True, slots=True)
class TunnelOAuthPublication:
    backend_metadata_url: str
    backend_resource_uri: str
    public_metadata_url: str
    public_resource_uri: str
    authorization_server: str
    required_scope: str
    supported_scopes: frozenset[str] | None = None

    @classmethod
    def build(
        cls,
        *,
        public_resource_uri: str,
        authorization_server: str,
        required_scope: str,
        backend_bind: str = BACKEND_BIND,
        backend_port: int = BACKEND_PORT,
        supported_scopes: frozenset[str] | None = None,
    ) -> "TunnelOAuthPublication":
        tunnel_id = tunnel_id_from_public_resource(public_resource_uri)
        if required_scope not in (REQUIRED_SCOPE, "climax:read"):
            raise TunnelOAuthContractError("required scope drifted")
        return cls(
            backend_metadata_url=backend_metadata_url(backend_bind, backend_port),
            backend_resource_uri=backend_resource_uri(backend_bind, backend_port),
            public_metadata_url=(
                f"{OPENAI_TUNNEL_ORIGIN}/.well-known/oauth-protected-resource/"
                f"v1/mcp/{tunnel_id}"
            ),
            public_resource_uri=public_resource_uri,
            authorization_server=authorization_server,
            required_scope=required_scope,
            supported_scopes=supported_scopes,
        )

    def validate_backend_discovery(
        self,
        metadata_url: str,
        metadata: Mapping[str, object],
    ) -> None:
        if metadata_url != self.backend_metadata_url:
            raise TunnelOAuthContractError("discovery metadata URL is not the exact backend alias")
        expected = BackendResourceServerConfig(
            resource_uri=self.backend_resource_uri,
            authorization_servers=(self.authorization_server,),
            required_scopes=frozenset({self.required_scope}),
            supported_scopes=self.supported_scopes,
            resource_documentation=LEGACY_RESOURCE_DOCUMENTATION if self.required_scope == REQUIRED_SCOPE else None,
            resource_name=None,
            backend_bind=urlparse(self.backend_resource_uri).hostname or "",
            backend_port=urlparse(self.backend_resource_uri).port or 0,
        ).metadata()
        if dict(metadata) != expected:
            raise TunnelOAuthContractError("protected-resource metadata is not exact")

    def expected_control_plane_publication(
        self,
        metadata_url: str,
        metadata: Mapping[str, object],
    ) -> tuple[str, dict[str, object]]:
        """Model the documented service-owned rewrite without performing it locally."""
        self.validate_backend_discovery(metadata_url, metadata)
        rewritten = dict(metadata)
        rewritten["resource"] = self.public_resource_uri
        return self.public_metadata_url, rewritten


class SplitAudienceOAuthAuthorizer:
    """Expose backend metadata while retaining the public tunnel JWT audience."""

    def __init__(
        self,
        delegate: OAuthResourceAuthorizer,
        backend_config: BackendResourceServerConfig,
        publication: TunnelOAuthPublication,
    ) -> None:
        if delegate.config.resource_uri != publication.public_resource_uri:
            raise TunnelOAuthContractError("delegate token audience is not the public tunnel resource")
        if tuple(delegate.config.authorization_servers) != backend_config.authorization_servers:
            raise TunnelOAuthContractError("authorization server differs across backend and audience configs")
        if delegate.config.required_scopes != backend_config.required_scopes:
            raise TunnelOAuthContractError("required scope differs across backend and audience configs")
        publication.validate_backend_discovery(
            publication.backend_metadata_url, backend_config.metadata()
        )
        self._delegate = delegate
        self.config = backend_config
        self.publication = publication

    def authorize(self, headers: Mapping[str, str]) -> AuthorizationDecision:
        decision = self._delegate.authorize(headers)
        if decision.challenge is None:
            return decision
        if decision.http_status == 403 and decision.reason == "insufficient_scope":
            challenge = self.config.challenge(
                error="insufficient_scope",
                description="Required transport scope is missing",
            )
        elif decision.http_status == 401:
            challenge = self.config.challenge(
                error="invalid_token",
                description="A valid audience-bound access token is required",
            )
        else:
            raise TunnelOAuthContractError("unexpected challenged authorization decision")
        return replace(decision, challenge=challenge)


def backend_resource_uri(bind: str = BACKEND_BIND, port: int = BACKEND_PORT) -> str:
    return f"http://{bind}:{port}{BACKEND_RESOURCE_PATH}"


def backend_metadata_url(bind: str = BACKEND_BIND, port: int = BACKEND_PORT) -> str:
    return f"http://{bind}:{port}{LOCAL_METADATA_ALIAS}"


def tunnel_id_from_public_resource(value: str) -> str:
    parsed = urlparse(value)
    prefix = "/v1/mcp/"
    if (
        parsed.scheme != "https"
        or parsed.netloc != _OPENAI_TUNNEL_NETLOC
        or not parsed.path.startswith(prefix)
        or parsed.username
        or parsed.password
        or parsed.params
        or parsed.query
        or parsed.fragment
        or parsed.path.count("/") != 3
    ):
        raise TunnelOAuthContractError(
            "public resource is not the exact rollout-specific OpenAI tunnel URI"
        )
    tunnel_id = parsed.path[len(prefix) :]
    if _TUNNEL_ID.fullmatch(tunnel_id) is None:
        raise TunnelOAuthContractError("public resource contains an invalid tunnel ID")
    canonical = f"{OPENAI_TUNNEL_ORIGIN}{prefix}{tunnel_id}"
    if value != canonical:
        raise TunnelOAuthContractError(
            "public resource is not the exact rollout-specific OpenAI tunnel URI"
        )
    return tunnel_id


__all__ = [
    "BACKEND_BIND",
    "BACKEND_PORT",
    "BACKEND_RESOURCE_PATH",
    "BackendResourceServerConfig",
    "LOCAL_METADATA_ALIAS",
    "ROOT_METADATA_PATH",
    "SplitAudienceOAuthAuthorizer",
    "TunnelOAuthContractError",
    "TunnelOAuthPublication",
    "backend_metadata_url",
    "backend_resource_uri",
    "tunnel_id_from_public_resource",
]
