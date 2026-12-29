"""Compose the Climax read foundation independently of external agent runtimes."""
from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
from typing import Mapping

from arch_gpt.github import ContractValidator, GitHubContentsTransport, GitHubEvidenceReader, RepositoryPolicy
from arch_gpt.mcp import McpHttpApplication, ReadOnlyToolCatalog, ReadToolRouter, SemanticMcpProtocol
from arch_gpt.security import ExpiringSessionStore, FixedWindowRateLimiter, HashChainAuditLog, InternalAuthorizationBridge, OAuthResourceAuthorizer, ProtectedMcpHttpApplication, ResourceServerConfig, SecurityProfile

from .config import ActivationSecrets, LiveActivationProfile
from .jwt_verifier import StaticJwksJwtVerifier


@dataclass(slots=True)
class ActivationRuntime:
    """One owned single-process canary runtime and its durable audit writer."""

    application: ProtectedMcpHttpApplication
    profile: LiveActivationProfile
    secrets: ActivationSecrets
    audit_log: HashChainAuditLog

    def close(self) -> None:
        self.audit_log.close()


def _compose_protocol(
    primary_catalog: ReadOnlyToolCatalog,
    primary_router: ReadToolRouter,
) -> SemanticMcpProtocol:
    return SemanticMcpProtocol(primary_catalog, primary_router)


def build_runtime(root: Path, *, environ: Mapping[str, str] | None = None) -> ActivationRuntime:
    """Build the loopback-only runtime without opening a listener."""
    root = root.resolve(strict=True)
    activation = LiveActivationProfile.load(root)
    secrets = activation.resolve_environment(environ)
    security = SecurityProfile.load(root)
    security.validate_runtime_binding(
        backend_bind=activation.backend_bind,
        service_port=activation.service_port,
        provider="openai_secure_mcp_tunnel",
        public_ingress=False,
        funnel_enabled=False,
        nginx_changes=False,
        runtime_workers=activation.runtime_workers,
    )
    transport = GitHubContentsTransport(token=secrets.github_token)
    policy = RepositoryPolicy(project_repositories={activation.repository: activation.project_id})
    contracts = ContractValidator(root)
    reader = GitHubEvidenceReader(transport=transport, policy=policy, contracts=contracts)
    primary_catalog = ReadOnlyToolCatalog(root)
    primary_router = ReadToolRouter.from_reader(primary_catalog, reader)

    protocol = _compose_protocol(primary_catalog, primary_router)
    internal_authorization = InternalAuthorizationBridge()
    sessions = ExpiringSessionStore(security.maximum_sessions, security.session_idle_ttl_seconds)
    inner = McpHttpApplication(
        protocol,
        authorizer=internal_authorization.authorize,
        allowed_origins=frozenset(activation.allowed_origins),
        endpoint_path="/mcp",
        maximum_request_bytes=security.maximum_request_bytes,
        sessions=sessions,
    )
    token_verifier = StaticJwksJwtVerifier(secrets.jwks_path)
    resource_config = ResourceServerConfig(
        resource_uri=secrets.resource_uri,
        authorization_servers=(secrets.authorization_server,),
        required_scopes=frozenset({activation.required_scope}),
    )
    authorizer = OAuthResourceAuthorizer(resource_config, token_verifier)
    limiter = FixedWindowRateLimiter(security.requests_per_window, security.window_seconds)
    audit = HashChainAuditLog.from_jsonl(
        secrets.audit_path,
        maximum_event_bytes=security.maximum_event_bytes,
    )
    try:
        outer = ProtectedMcpHttpApplication(
            inner,
            authorizer=authorizer,
            rate_limiter=limiter,
            audit_log=audit,
            profile=security,
            internal_authorization=internal_authorization,
            session_store=sessions,
        )
    except Exception:
        audit.close()
        raise
    return ActivationRuntime(outer, activation, secrets, audit)


__all__ = ["ActivationRuntime", "build_runtime"]
