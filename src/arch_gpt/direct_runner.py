"""Single-worker loopback runtime for the inactive Descope direct profile."""
from __future__ import annotations

import argparse
from dataclasses import dataclass
from pathlib import Path
from typing import Mapping

import uvicorn

from arch_gpt.activation.jwt_verifier import StaticJwksJwtVerifier
from arch_gpt.direct import DirectProfile, DirectSecrets
from arch_gpt.direct_security import DirectSecurityProfile
from arch_gpt.github import ContractValidator, GitHubContentsTransport, GitHubEvidenceReader, RepositoryPolicy
from arch_gpt.mcp import McpHttpApplication, ReadOnlyToolCatalog, ReadToolRouter, SemanticMcpProtocol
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


@dataclass(slots=True)
class DirectRuntime:
    application: ProtectedMcpHttpApplication
    profile: DirectProfile
    security: DirectSecurityProfile
    secrets: DirectSecrets
    audit_log: HashChainAuditLog

    def close(self) -> None:
        self.audit_log.close()


def build_runtime(root: Path | None = None, *, environ: Mapping[str, str] | None = None) -> DirectRuntime:
    """Compose the direct resource server without opening a listener."""
    runtime_root = resolve_runtime_root(root)
    profile = DirectProfile.load(runtime_root)
    direct_security = DirectSecurityProfile.load(runtime_root)
    base_security = SecurityProfile.load(runtime_root)
    _validate_security_overlay(profile, direct_security, base_security)
    secrets = profile.resolve_environment(environ)

    transport = GitHubContentsTransport(token=secrets.github_token)
    policy = RepositoryPolicy(project_repositories={profile.repository: profile.project_id})
    reader = GitHubEvidenceReader(transport=transport, policy=policy, contracts=ContractValidator(runtime_root))
    catalog = ReadOnlyToolCatalog(runtime_root)
    protocol = SemanticMcpProtocol(catalog, ReadToolRouter.from_reader(catalog, reader))
    internal_authorization = InternalAuthorizationBridge()
    sessions = ExpiringSessionStore(direct_security.maximum_sessions, direct_security.session_idle_ttl_seconds)
    inner = McpHttpApplication(
        protocol,
        authorizer=internal_authorization.authorize,
        allowed_origins=frozenset(direct_security.allowed_origins),
        endpoint_path="/mcp",
        maximum_request_bytes=direct_security.maximum_request_bytes,
        sessions=sessions,
    )
    verifier = StaticJwksJwtVerifier(secrets.jwks_path)
    authorizer = OAuthResourceAuthorizer(
        ResourceServerConfig(
            resource_uri=profile.resource_uri,
            authorization_servers=(profile.authorization_server,),
            required_scopes=frozenset({profile.required_scope}),
            resource_documentation=profile.resource_documentation,
            resource_name=None,
        ),
        verifier,
    )
    audit = HashChainAuditLog.from_jsonl(secrets.audit_path, maximum_event_bytes=direct_security.maximum_event_bytes)
    try:
        outer = ProtectedMcpHttpApplication(
            inner,
            authorizer=authorizer,
            rate_limiter=FixedWindowRateLimiter(direct_security.requests_per_window, direct_security.window_seconds),
            audit_log=audit,
            profile=base_security,
            internal_authorization=internal_authorization,
            session_store=sessions,
        )
    except Exception:
        audit.close()
        raise
    if authorizer.config.metadata() != profile.protected_resource_metadata():
        audit.close()
        raise ValueError("served protected-resource metadata drifted from the direct profile")
    return DirectRuntime(outer, profile, direct_security, secrets, audit)


def _validate_security_overlay(
    profile: DirectProfile,
    direct: DirectSecurityProfile,
    base: SecurityProfile,
) -> None:
    """Require the direct connectivity overlay to preserve all P1-05 limits."""
    if (profile.backend_bind, profile.service_port, profile.runtime_workers) != (
        direct.backend_bind,
        direct.service_port,
        direct.runtime_workers,
    ):
        raise ValueError("direct activation and security profile bindings differ")
    if profile.activation_state != direct.activation_state:
        raise ValueError("direct activation and security states differ")
    if profile.required_scope != base.required_scope:
        raise ValueError("direct scope differs from the base security profile")
    direct_limits = (
        direct.maximum_request_bytes,
        direct.maximum_response_bytes,
        direct.requests_per_window,
        direct.window_seconds,
        direct.maximum_sessions,
        direct.session_idle_ttl_seconds,
        direct.runtime_workers,
        direct.maximum_event_bytes,
        direct.metadata_retention_days,
        direct.security_retention_days,
        direct.audit_fail_closed,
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
    if direct_limits != base_limits:
        raise ValueError("direct security overlay changes the base security limits")
    if direct.provider != "dedicated_nginx_https" or direct.public_ingress or direct.nginx_changes or direct.deployed:
        raise ValueError("direct connectivity overlay is not inactive and exact")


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
