"""Single-worker loopback MCP backend for the unified production supervisor."""
from __future__ import annotations

import argparse
import os
from dataclasses import dataclass
from pathlib import Path
from typing import Mapping

import uvicorn

from arch_gpt.activation.jwt_verifier import StaticJwksJwtVerifier
from arch_gpt.chatgpt_carrier import (
    CONFIG_ENV, CHATGPT_READ_SCOPE, CHATGPT_SCOPES, ChatGptAuthorizationContext,
    ChatGptClientBindingAuthorizer, ChatGptM08Carrier, ChatGptMcpProtocol,
)
from arch_gpt.github import (
    ContractValidator,
    GitHubContentsTransport,
    GitHubEvidenceReader,
    MultiProjectEvidenceReader,
    RepositoryPolicy,
    SECONDARY_PROJECT_ID,
    SECONDARY_REPOSITORY,
)
from arch_gpt.mcp import McpHttpApplication, ReadOnlyToolCatalog, ReadToolRouter, SemanticMcpProtocol
from arch_gpt.mcp.catalog import PROTOCOL_VERSION
from arch_gpt.mcp.protocol import TUNNEL_COMPAT_PROTOCOL_VERSION
from arch_gpt.production_profile import ProductionTunnelProfile
from arch_gpt.production_security import ProductionSecurityProfile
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
from arch_gpt.tunnel import TunnelSecrets
from arch_gpt.tunnel_oauth_contract import (
    BackendResourceServerConfig,
    SplitAudienceOAuthAuthorizer,
    TunnelOAuthPublication,
    backend_metadata_url,
    backend_resource_uri,
)
from arch_gpt.tunnel_routes import selected_route
from arch_gpt.tunnel_runner import (
    PROBE_SECRET_ENV,
    TunnelMetadataAliasApplication,
    TunnelProbeAuthorizer,
)


@dataclass(slots=True)
class ProductionRuntime:
    application: TunnelMetadataAliasApplication
    profile: ProductionTunnelProfile
    security: ProductionSecurityProfile
    secrets: TunnelSecrets
    audit_log: HashChainAuditLog
    oauth_publication: TunnelOAuthPublication
    carrier: ChatGptM08Carrier

    def close(self) -> None:
        self.audit_log.close()


def _compose_protocol(
    primary_catalog: ReadOnlyToolCatalog,
    primary_router: ReadToolRouter,
    carrier: ChatGptM08Carrier | None = None,
) -> SemanticMcpProtocol:
    versions = frozenset({PROTOCOL_VERSION, TUNNEL_COMPAT_PROTOCOL_VERSION})
    if carrier is None:  # Legacy read composition consumer; production always supplies M08.
        return SemanticMcpProtocol(primary_catalog, primary_router, supported_protocol_versions=versions)
    return ChatGptMcpProtocol(primary_catalog, primary_router, carrier, supported_protocol_versions=versions)


def _validate_overlay(
    profile: ProductionTunnelProfile,
    production: ProductionSecurityProfile,
    base: SecurityProfile,
) -> None:
    if profile.route_id != production.route_id:
        raise ValueError("production route identities differ")
    if (
        profile.backend_bind,
        profile.service_port,
        profile.tunnel_health_bind,
        profile.tunnel_health_port,
        profile.runtime_workers,
        profile.allowed_origins,
    ) != (
        production.backend_bind,
        production.service_port,
        production.tunnel_health_bind,
        production.tunnel_health_port,
        production.runtime_workers,
        production.allowed_origins,
    ):
        raise ValueError("production activation and security profile bindings differ")
    if (
        profile.activation_state != "inactive_operator_install_required"
        or production.activation_state != "inactive_operator_install_required"
    ):
        raise ValueError("production activation states differ")
    if profile.required_scope != CHATGPT_READ_SCOPE:
        raise ValueError("production scope differs from the required ChatGPT read scope")
    production_limits = (
        production.maximum_request_bytes,
        production.maximum_response_bytes,
        production.requests_per_window,
        production.window_seconds,
        production.maximum_sessions,
        production.session_idle_ttl_seconds,
        production.runtime_workers,
        production.maximum_event_bytes,
        production.metadata_retention_days,
        production.security_retention_days,
        production.audit_fail_closed,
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
    if production_limits != base_limits:
        raise ValueError("production security overlay changes the base security limits")
    if (
        production.provider != "openai_secure_mcp_tunnel"
        or not production.outbound_only
        or not production.persistent_units
        or production.public_ingress
        or production.nginx_changes
        or production.deployed
        or not profile.outbound_only
        or not profile.persistent_units
        or profile.public_ingress
        or profile.nginx_changes
    ):
        raise ValueError("production connectivity boundary is not exact and inactive")


def _oauth_authorizer(
    profile: ProductionTunnelProfile,
    secrets: TunnelSecrets,
    verifier: StaticJwksJwtVerifier,
    client_profile: Mapping[str, object],
) -> ChatGptClientBindingAuthorizer:
    if profile.backend_bind != "127.0.0.1":
        raise ValueError("production OAuth backend binding drifted")
    publication = TunnelOAuthPublication.build(
        public_resource_uri=secrets.resource_uri,
        authorization_server=secrets.authorization_server,
        required_scope=profile.required_scope,
        backend_bind=profile.backend_bind,
        backend_port=profile.service_port,
        supported_scopes=frozenset(CHATGPT_SCOPES),
    )
    public_delegate = OAuthResourceAuthorizer(
        ResourceServerConfig(
            resource_uri=secrets.resource_uri,
            authorization_servers=(secrets.authorization_server,),
            required_scopes=frozenset({profile.required_scope}),
            client_binding_claim=str(client_profile["clientBindingClaim"]),
            ingress_id="chatgpt",
            resource_documentation=None,
            resource_name=None,
        ),
        verifier,
    )
    backend_config = BackendResourceServerConfig(
        # Primary compatibility marker: resource_uri=backend_resource_uri()
        resource_uri=backend_resource_uri(profile.backend_bind, profile.service_port),
        authorization_servers=(secrets.authorization_server,),
        required_scopes=frozenset({profile.required_scope}),
        supported_scopes=frozenset(CHATGPT_SCOPES),
        resource_documentation=None,
        resource_name=None,
        backend_bind=profile.backend_bind,
        backend_port=profile.service_port,
    )
    split = SplitAudienceOAuthAuthorizer(public_delegate, backend_config, publication)
    return ChatGptClientBindingAuthorizer(split, str(client_profile["clientId"]))


def build_runtime(
    root: Path | None = None,
    *,
    environ: Mapping[str, str] | None = None,
) -> ProductionRuntime:
    source = os.environ if environ is None else environ
    from arch_gpt.provider_ingress import provider_projection, build_provider
    provider = provider_projection(None, source)
    if provider is not None:
        runtime_root = resolve_runtime_root(root, environ=source, mode="provider")
        return build_provider(runtime_root, provider)
    from arch_gpt.personal_chatgpt import selection, build_personal
    if CONFIG_ENV in source:
        runtime_root = None
        def personal_root():
            nonlocal runtime_root
            runtime_root = resolve_runtime_root(root, environ=source, mode="selection")
            return runtime_root
        personal = selection(personal_root, source)
        if personal is not None:
            runtime_root = resolve_runtime_root(runtime_root, environ=source, mode="personal")
            return build_personal(runtime_root, personal)
    runtime_root = resolve_runtime_root(root, environ=source)
    route = selected_route(source)
    profile = ProductionTunnelProfile.load(runtime_root, route.production_profile_path)
    production_security = ProductionSecurityProfile.load(
        runtime_root, route.production_security_profile_path
    )
    base_security = SecurityProfile.load(runtime_root)
    _validate_overlay(profile, production_security, base_security)
    secrets = profile.resolve_environment(source)
    probe_secret = source.get(PROBE_SECRET_ENV)
    if not isinstance(probe_secret, str):
        raise ValueError("production tunnel probe secret is missing")

    transport = GitHubContentsTransport(token=secrets.github_token)
    contracts = ContractValidator(runtime_root)
    base_reader = GitHubEvidenceReader(
        transport=transport,
        policy=RepositoryPolicy(
            project_repositories={profile.repository: profile.project_id}
        ),
        contracts=contracts,
    )
    secondary_reader = GitHubEvidenceReader(
        transport=transport,
        policy=RepositoryPolicy(
            project_repositories={SECONDARY_REPOSITORY: SECONDARY_PROJECT_ID}
        ),
        contracts=contracts,
    )
    reader = MultiProjectEvidenceReader(base_reader, secondary_reader)
    primary_catalog = ReadOnlyToolCatalog(runtime_root)
    primary_router = ReadToolRouter.from_reader(primary_catalog, reader)

    # Fail closed rather than silently reverting to the obsolete read-only carrier.
    # M08 alone forwards arbitrary M01 bytes to the existing protected broker.
    carrier = ChatGptM08Carrier.from_environment(runtime_root, source, secrets)

    audit: HashChainAuditLog | None = None
    try:
        protocol = _compose_protocol(primary_catalog, primary_router, carrier)
        internal_authorization = InternalAuthorizationBridge()
        sessions = ExpiringSessionStore(
            production_security.maximum_sessions,
            production_security.session_idle_ttl_seconds,
        )
        inner = McpHttpApplication(
            protocol,
            authorizer=internal_authorization.authorize,
            allowed_origins=frozenset(production_security.allowed_origins),
            endpoint_path="/mcp",
            maximum_request_bytes=production_security.maximum_request_bytes,
            sessions=sessions,
        )
        verifier = StaticJwksJwtVerifier(secrets.jwks_path)
        oauth_authorizer = _oauth_authorizer(profile, secrets, verifier, carrier.config["profile"])
        authorizer = TunnelProbeAuthorizer(oauth_authorizer, probe_secret)
        audit = HashChainAuditLog.from_jsonl(
            secrets.audit_path,
            maximum_event_bytes=production_security.maximum_event_bytes,
        )
        protected = ProtectedMcpHttpApplication(
            inner,
            authorizer=authorizer,
            rate_limiter=FixedWindowRateLimiter(
                production_security.requests_per_window,
                production_security.window_seconds,
            ),
            audit_log=audit,
            profile=base_security,
            internal_authorization=internal_authorization,
            session_store=sessions,
            required_scopes=frozenset({CHATGPT_READ_SCOPE}),
        )
        application = TunnelMetadataAliasApplication(
            ChatGptAuthorizationContext(protected),
            probe_secret=probe_secret,
            maximum_request_bytes=production_security.maximum_request_bytes,
            local_metadata_url=backend_metadata_url(profile.backend_bind, profile.service_port),
        )
        if authorizer.config.metadata() != profile.protected_resource_metadata(secrets):
            raise ValueError("served production protected-resource metadata drifted")
        if (
            oauth_authorizer.publication.backend_resource_uri
            != backend_resource_uri(profile.backend_bind, profile.service_port)
            or oauth_authorizer.publication.backend_metadata_url
            != backend_metadata_url(profile.backend_bind, profile.service_port)
            or oauth_authorizer.publication.public_resource_uri != secrets.resource_uri
        ):
            raise ValueError("production tunnel OAuth publication contract drifted")
    except Exception:
        if audit is not None:
            audit.close()
        raise
    assert audit is not None
    return ProductionRuntime(
        application,
        profile,
        production_security,
        secrets,
        audit,
        oauth_authorizer.publication,
        carrier,
    )


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--root", type=Path)
    args = parser.parse_args(argv)
    runtime = build_runtime(args.root)
    from arch_gpt.personal_chatgpt import PersonalRuntime, serve_stdio
    if isinstance(runtime, PersonalRuntime):
        import asyncio
        try:
            asyncio.run(serve_stdio(runtime))
            return 0
        finally:
            runtime.close()
    from arch_gpt.provider_ingress import ProviderRuntime, tls_files
    if isinstance(runtime, ProviderRuntime):
        import asyncio
        from arch_gpt.provider_server import serve_provider
        try:
            return asyncio.run(serve_provider(runtime, tls_files(runtime.projection)))
        finally:
            runtime.close()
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
