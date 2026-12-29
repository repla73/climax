"""Single-worker loopback resource server for the transient Descope tunnel retest."""
from __future__ import annotations

import argparse
import hashlib
import hmac
import json
import os
import re
from collections.abc import Awaitable, Callable, Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

import uvicorn

from arch_gpt.activation.jwt_verifier import StaticJwksJwtVerifier
from arch_gpt.github import ContractValidator, GitHubContentsTransport, GitHubEvidenceReader, RepositoryPolicy
from arch_gpt.mcp import McpHttpApplication, ReadOnlyToolCatalog, ReadToolRouter, SemanticMcpProtocol
from arch_gpt.mcp.catalog import PROTOCOL_VERSION
from arch_gpt.mcp.protocol import TUNNEL_COMPAT_PROTOCOL_VERSION
from arch_gpt.runtime_root import resolve_runtime_root
from arch_gpt.security import (
    ExpiringSessionStore,
    FixedWindowRateLimiter,
    HashChainAuditLog,
    InternalAuthorizationBridge,
    OAuthResourceAuthorizer,
    ProtectedMcpHttpApplication,
    ResourceServerConfig,
    SecurityProfile,
)
from arch_gpt.security.auth import AuthorizationDecision
from arch_gpt.tunnel import RESOURCE_DOCUMENTATION, TunnelProfile, TunnelSecrets
from arch_gpt.tunnel_security import TunnelSecurityProfile

PROBE_SECRET_ENV = "ARCH_GPT_TUNNEL_PROBE_SECRET"
PROBE_HEADER = "x-arch-gpt-tunnel-probe"
INTERNAL_PROBE_HEADER = "x-arch-gpt-internal-tunnel-initialize"
LOCAL_METADATA_ALIAS = "/.well-known/oauth-protected-resource/mcp"
ROOT_METADATA_PATH = "/.well-known/oauth-protected-resource"
_PROBE_SECRET_PATTERN = re.compile(r"[A-Za-z0-9_-]{64,128}")
_RESOURCE_METADATA_PATTERN = re.compile(
    rb'(?i)(resource_metadata\s*=\s*)(?:"[^"]*"|[^,\s]+)'
)

AsgiReceive = Callable[[], Awaitable[dict[str, Any]]]
AsgiSend = Callable[[dict[str, Any]], Awaitable[None]]


class TunnelProbeAuthorizer:
    """Authorize only an internally marked, pre-validated startup handshake."""

    def __init__(self, delegate: OAuthResourceAuthorizer, secret: str) -> None:
        if _PROBE_SECRET_PATTERN.fullmatch(secret) is None:
            raise ValueError("tunnel probe secret is malformed")
        self._delegate = delegate
        self._secret = secret
        self.config = delegate.config
        self._principal = "principal:" + hashlib.sha256(secret.encode("ascii")).hexdigest()

    def authorize(self, headers: Mapping[str, str]) -> AuthorizationDecision:
        if "authorization" in headers:
            return self._delegate.authorize(headers)
        candidate = headers.get(INTERNAL_PROBE_HEADER)
        if candidate is None:
            return self._delegate.authorize(headers)
        if not hmac.compare_digest(candidate, self._secret):
            return AuthorizationDecision(
                False,
                401,
                "invalid_tunnel_probe",
                challenge=self.config.challenge(
                    error="invalid_token",
                    description="Tunnel startup probe credential is invalid",
                ),
            )
        return AuthorizationDecision(
            True,
            200,
            "authorized_tunnel_probe_handshake",
            principal_id=self._principal,
            granted_scopes=self.config.required_scopes,
        )


class TunnelMetadataAliasApplication:
    """Serve the local metadata alias and narrowly promote startup initialize."""

    def __init__(
        self,
        downstream: ProtectedMcpHttpApplication,
        *,
        probe_secret: str | None = None,
        maximum_request_bytes: int = 64 * 1024,
        local_metadata_url: str | None = None,
    ) -> None:
        if probe_secret is not None and _PROBE_SECRET_PATTERN.fullmatch(probe_secret) is None:
            raise ValueError("tunnel probe secret is malformed")
        if not 1 <= maximum_request_bytes <= 16 * 1024 * 1024:
            raise ValueError("maximum request bytes is outside the reviewed bound")
        if local_metadata_url is not None:
            _validate_local_metadata_url(local_metadata_url)
        self._downstream = downstream
        self._probe_secret = probe_secret
        self._maximum_request_bytes = maximum_request_bytes
        self._local_metadata_url = local_metadata_url

    async def __call__(self, scope: dict[str, Any], receive: AsgiReceive, send: AsgiSend) -> None:
        if scope.get("type") != "http":
            await self._downstream(scope, receive, send)
            return

        rewritten = dict(scope)
        if scope.get("path") == LOCAL_METADATA_ALIAS:
            rewritten["path"] = ROOT_METADATA_PATH
            if "raw_path" in rewritten:
                rewritten["raw_path"] = ROOT_METADATA_PATH.encode("ascii")

        header_result = _sanitize_probe_headers(scope.get("headers"))
        if header_result is None:
            await self._downstream(rewritten, receive, send)
            return
        cleaned_headers, probe_values, has_authorization = header_result
        rewritten["headers"] = cleaned_headers

        method = str(scope.get("method", "")).upper()
        marked_discovery = (
            self._probe_secret is not None
            and not has_authorization
            and len(probe_values) == 1
            and hmac.compare_digest(
                probe_values[0],
                self._probe_secret.encode("ascii"),
            )
            and scope.get("path") == "/mcp"
            and method in {"GET", "POST"}
        )
        if not marked_discovery:
            await self._downstream(rewritten, receive, send)
            return

        downstream_send = _local_discovery_send(send, self._local_metadata_url)
        if method == "GET":
            await self._downstream(rewritten, receive, downstream_send)
            return

        body, inspectable = await _read_probe_body(receive, self._maximum_request_bytes)

        if inspectable and (
            _is_exact_initialize_request(body)
            or _is_exact_initialized_notification(body, cleaned_headers)
        ):
            rewritten["headers"] = [
                *cleaned_headers,
                (INTERNAL_PROBE_HEADER.encode("ascii"), self._probe_secret.encode("ascii")),
            ]
            downstream_send = send

        delivered = False

        async def replay_receive() -> dict[str, Any]:
            nonlocal delivered
            if delivered:
                return {"type": "http.disconnect"}
            delivered = True
            return {"type": "http.request", "body": body, "more_body": False}

        await self._downstream(rewritten, replay_receive, downstream_send)


def _validate_local_metadata_url(value: str) -> None:
    parsed = urlparse(value)
    if (
        parsed.scheme != "http"
        or parsed.hostname != "127.0.0.1"
        or parsed.port is None
        or parsed.username is not None
        or parsed.password is not None
        or parsed.query
        or parsed.fragment
        or parsed.path != LOCAL_METADATA_ALIAS
    ):
        raise ValueError("local metadata URL is not exact loopback discovery")


def _local_discovery_send(send: AsgiSend, local_metadata_url: str | None) -> AsgiSend:
    if local_metadata_url is None:
        return send

    async def wrapped(event: dict[str, Any]) -> None:
        if event.get("type") != "http.response.start" or event.get("status") != 401:
            await send(event)
            return
        rewritten = dict(event)
        headers: list[tuple[bytes, bytes]] = []
        for raw_name, raw_value in event.get("headers", []):
            if raw_name.lower() == b"www-authenticate":
                replacement = rb'\1"' + local_metadata_url.encode("ascii") + b'"'
                raw_value = _RESOURCE_METADATA_PATTERN.sub(replacement, raw_value, count=1)
            headers.append((raw_name, raw_value))
        rewritten["headers"] = headers
        await send(rewritten)

    return wrapped


def _sanitize_probe_headers(
    raw_headers: object,
) -> tuple[list[tuple[bytes, bytes]], list[bytes], bool] | None:
    if not isinstance(raw_headers, list):
        return None
    cleaned: list[tuple[bytes, bytes]] = []
    probe_values: list[bytes] = []
    has_authorization = False
    for item in raw_headers:
        if not isinstance(item, (tuple, list)) or len(item) != 2:
            return None
        raw_name, raw_value = item
        if not isinstance(raw_name, bytes) or not isinstance(raw_value, bytes):
            return None
        name = raw_name.lower()
        if name == PROBE_HEADER.encode("ascii"):
            probe_values.append(raw_value.strip())
            continue
        if name == INTERNAL_PROBE_HEADER.encode("ascii"):
            continue
        if name == b"authorization":
            has_authorization = True
        cleaned.append((raw_name, raw_value))
    return cleaned, probe_values, has_authorization


def _is_exact_initialized_notification(
    body: bytes,
    headers: list[tuple[bytes, bytes]],
) -> bool:
    try:
        message = json.loads(body.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError):
        return False
    if (
        not isinstance(message, dict)
        or set(message) != {"jsonrpc", "method", "params"}
        or message["jsonrpc"] != "2.0"
        or message["method"] != "notifications/initialized"
        or message["params"] != {}
    ):
        return False
    session_values = [
        value.strip()
        for name, value in headers
        if name.lower() == b"mcp-session-id"
    ]
    return (
        len(session_values) == 1
        and 1 <= len(session_values[0]) <= 256
        and all(33 <= byte <= 126 for byte in session_values[0])
    )


async def _read_probe_body(receive: AsgiReceive, maximum: int) -> tuple[bytes, bool]:
    body = bytearray()
    while True:
        event = await receive()
        if event.get("type") != "http.request":
            return bytes(body), False
        chunk = event.get("body", b"")
        if not isinstance(chunk, bytes):
            return bytes(body), False
        body.extend(chunk)
        if len(body) > maximum:
            return bytes(body), False
        if not event.get("more_body", False):
            return bytes(body), True


def _is_exact_initialize_request(body: bytes) -> bool:
    try:
        message = json.loads(body.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError):
        return False
    if not isinstance(message, dict) or set(message) != {"jsonrpc", "id", "method", "params"}:
        return False
    request_id = message["id"]
    if isinstance(request_id, bool) or not isinstance(request_id, (int, str)):
        return False
    if message["jsonrpc"] != "2.0" or message["method"] != "initialize":
        return False
    params = message["params"]
    if not isinstance(params, dict):
        return False
    protocol_version = params.get("protocolVersion")
    capabilities = params.get("capabilities")
    client_info = params.get("clientInfo")
    return (
        isinstance(protocol_version, str)
        and bool(protocol_version)
        and isinstance(capabilities, dict)
        and isinstance(client_info, dict)
        and isinstance(client_info.get("name"), str)
        and bool(client_info["name"])
        and isinstance(client_info.get("version"), str)
        and bool(client_info["version"])
    )


@dataclass(slots=True)
class TunnelRuntime:
    application: TunnelMetadataAliasApplication
    profile: TunnelProfile
    security: TunnelSecurityProfile
    secrets: TunnelSecrets
    audit_log: HashChainAuditLog

    def close(self) -> None:
        self.audit_log.close()


def build_runtime(root: Path | None = None, *, environ: Mapping[str, str] | None = None) -> TunnelRuntime:
    """Compose the transient tunnel resource server without opening a listener."""
    runtime_root = resolve_runtime_root(root)
    profile = TunnelProfile.load(runtime_root)
    tunnel_security = TunnelSecurityProfile.load(runtime_root)
    base_security = SecurityProfile.load(runtime_root)
    _validate_security_overlay(profile, tunnel_security, base_security)
    secrets = profile.resolve_environment(environ)
    probe_secret = _resolve_probe_secret(environ)

    transport = GitHubContentsTransport(token=secrets.github_token)
    policy = RepositoryPolicy(project_repositories={profile.repository: profile.project_id})
    reader = GitHubEvidenceReader(transport=transport, policy=policy, contracts=ContractValidator(runtime_root))
    catalog = ReadOnlyToolCatalog(runtime_root)
    protocol = SemanticMcpProtocol(
        catalog,
        ReadToolRouter.from_reader(catalog, reader),
        supported_protocol_versions=frozenset({PROTOCOL_VERSION, TUNNEL_COMPAT_PROTOCOL_VERSION}),
    )
    internal_authorization = InternalAuthorizationBridge()
    sessions = ExpiringSessionStore(
        tunnel_security.maximum_sessions,
        tunnel_security.session_idle_ttl_seconds,
    )
    inner = McpHttpApplication(
        protocol,
        authorizer=internal_authorization.authorize,
        allowed_origins=frozenset(tunnel_security.allowed_origins),
        endpoint_path="/mcp",
        maximum_request_bytes=tunnel_security.maximum_request_bytes,
        sessions=sessions,
    )
    verifier = StaticJwksJwtVerifier(secrets.jwks_path)
    oauth_authorizer = OAuthResourceAuthorizer(
        ResourceServerConfig(
            resource_uri=secrets.resource_uri,
            authorization_servers=(secrets.authorization_server,),
            required_scopes=frozenset({profile.required_scope}),
            resource_documentation=RESOURCE_DOCUMENTATION,
            resource_name=None,
        ),
        verifier,
    )
    authorizer = TunnelProbeAuthorizer(oauth_authorizer, probe_secret)
    audit = HashChainAuditLog.from_jsonl(
        secrets.audit_path,
        maximum_event_bytes=tunnel_security.maximum_event_bytes,
    )
    try:
        protected = ProtectedMcpHttpApplication(
            inner,
            authorizer=authorizer,
            rate_limiter=FixedWindowRateLimiter(
                tunnel_security.requests_per_window,
                tunnel_security.window_seconds,
            ),
            audit_log=audit,
            profile=base_security,
            internal_authorization=internal_authorization,
            session_store=sessions,
        )
        application = TunnelMetadataAliasApplication(
            protected,
            probe_secret=probe_secret,
            maximum_request_bytes=tunnel_security.maximum_request_bytes,
            local_metadata_url=(
                f"http://{profile.backend_bind}:{profile.service_port}{LOCAL_METADATA_ALIAS}"
            ),
        )
    except Exception:
        audit.close()
        raise
    if authorizer.config.metadata() != profile.protected_resource_metadata(secrets):
        audit.close()
        raise ValueError("served protected-resource metadata drifted from the tunnel profile")
    return TunnelRuntime(application, profile, tunnel_security, secrets, audit)


def _resolve_probe_secret(environ: Mapping[str, str] | None) -> str:
    source = os.environ if environ is None else environ
    value = source.get(PROBE_SECRET_ENV)
    if not isinstance(value, str) or _PROBE_SECRET_PATTERN.fullmatch(value) is None:
        raise ValueError("required tunnel probe secret is missing or malformed")
    return value


def _validate_security_overlay(
    profile: TunnelProfile,
    tunnel: TunnelSecurityProfile,
    base: SecurityProfile,
) -> None:
    if (
        profile.backend_bind,
        profile.service_port,
        profile.tunnel_health_bind,
        profile.tunnel_health_port,
        profile.runtime_workers,
    ) != (
        tunnel.backend_bind,
        tunnel.service_port,
        tunnel.tunnel_health_bind,
        tunnel.tunnel_health_port,
        tunnel.runtime_workers,
    ):
        raise ValueError("tunnel activation and security profile bindings differ")
    if profile.activation_state != tunnel.activation_state:
        raise ValueError("tunnel activation and security states differ")
    if profile.required_scope != base.required_scope:
        raise ValueError("tunnel scope differs from the base security profile")
    tunnel_limits = (
        tunnel.maximum_request_bytes,
        tunnel.maximum_response_bytes,
        tunnel.requests_per_window,
        tunnel.window_seconds,
        tunnel.maximum_sessions,
        tunnel.session_idle_ttl_seconds,
        tunnel.runtime_workers,
        tunnel.maximum_event_bytes,
        tunnel.metadata_retention_days,
        tunnel.security_retention_days,
        tunnel.audit_fail_closed,
    )
    base_limits = (
        base.maximum_request_bytes,
        base.maximum_response_bytes,
        base.requests_per_window,
        base.window_seconds,
        base.maximum_sessions,
        base.session_idle_ttl_seconds,
        base.maximum_runtime_workers,
        base.maximum_event_bytes,
        base.metadata_retention_days,
        base.security_retention_days,
        base.audit_fail_closed,
    )
    if tunnel_limits != base_limits:
        raise ValueError("tunnel security overlay changes the base security limits")
    if (
        tunnel.provider != "openai_secure_mcp_tunnel"
        or not tunnel.outbound_only
        or tunnel.persistent_units
        or tunnel.public_ingress
        or tunnel.nginx_changes
        or tunnel.deployed
    ):
        raise ValueError("tunnel connectivity overlay is not transient and exact")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--root", type=Path)
    args = parser.parse_args(argv)
    runtime = build_runtime(args.root)
    config = uvicorn.Config(
        runtime.application,
        host=runtime.profile.backend_bind,
        port=runtime.profile.service_port,
        workers=1,
        loop="asyncio",
        http="h11",
        lifespan="off",
        access_log=False,
        log_level="info",
        proxy_headers=False,
        server_header=False,
        date_header=False,
        timeout_keep_alive=5,
        limit_concurrency=128,
    )
    server = uvicorn.Server(config)
    try:
        result = server.run()
        return 0 if result is None and server.started else 1
    finally:
        runtime.close()


if __name__ == "__main__":
    raise SystemExit(main())
