"""Cloudflare read-only probe for one CLImax host."""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import socket
from collections.abc import Awaitable, Callable, Mapping
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

import uvicorn

from arch_gpt.activation.jwt_verifier import StaticJwksJwtVerifier
from arch_gpt.control_read import LocalRuntimeSource, NativeControlRead, NativeReadError
from arch_gpt.security.auth import TokenVerifierUnavailable, VerifiedAccessToken

PROBE_SCHEMA = "climax.cloudflare-probe/1"
PROBE_BIND = "127.0.0.1"
PROBE_PORT = 8896
EXPECTED_HOST = "climax-fixture"
MAX_RESPONSE_BYTES = 65_536
CLOCK_SKEW_SECONDS = 30

ENABLED_ENV = "ARCH_GPT_CLOUDFLARE_PROBE_ENABLED"
ACCESS_ISSUER_ENV = "ARCH_GPT_CLOUDFLARE_ACCESS_ISSUER"
ACCESS_AUDIENCE_ENV = "ARCH_GPT_CLOUDFLARE_ACCESS_AUDIENCE"
ACCESS_JWKS_PATH_ENV = "ARCH_GPT_CLOUDFLARE_ACCESS_JWKS_PATH"
ALLOWED_PRINCIPALS_ENV = "ARCH_GPT_CLOUDFLARE_ALLOWED_PRINCIPALS"
ACCESS_JWT_HEADER = b"x-climax-access-jwt"

_TRUE = frozenset({"1", "true", "yes", "on"})
_PRINCIPAL_RE = re.compile(r"principal:[0-9a-f]{64}")
_AUDIENCE_RE = re.compile(r"[A-Za-z0-9_-]{16,256}")

AsgiReceive = Callable[[], Awaitable[dict[str, Any]]]
AsgiSend = Callable[[dict[str, Any]], Awaitable[None]]


class CloudflareProbeError(ValueError):
    """Fail-closed probe admission or projection error."""

    def __init__(self, code: str, status: int) -> None:
        super().__init__(code)
        self.code = code
        self.status = status


@dataclass(frozen=True, slots=True)
class CloudflareProbeConfig:
    issuer: str
    audience: str
    jwks_path: Path
    allowed_principals: frozenset[str]

    @classmethod
    def from_environment(cls, source: Mapping[str, str]) -> "CloudflareProbeConfig":
        if source.get(ENABLED_ENV, "").strip().lower() not in _TRUE:
            raise ValueError("Cloudflare probe is disabled")
        issuer = _required(source, ACCESS_ISSUER_ENV)
        parsed = urlparse(issuer)
        if (
            parsed.scheme != "https"
            or not parsed.hostname
            or parsed.username is not None
            or parsed.password is not None
            or parsed.query
            or parsed.fragment
            or parsed.path not in {"", "/"}
            or not parsed.hostname.endswith(".cloudflareaccess.com")
        ):
            raise ValueError("Cloudflare Access issuer is not an exact team-domain HTTPS origin")
        issuer = f"https://{parsed.hostname}"
        audience = _required(source, ACCESS_AUDIENCE_ENV)
        if _AUDIENCE_RE.fullmatch(audience) is None:
            raise ValueError("Cloudflare Access audience is malformed")
        jwks_path = Path(_required(source, ACCESS_JWKS_PATH_ENV))
        if not jwks_path.is_absolute():
            raise ValueError("Cloudflare Access JWKS path must be absolute")
        parts = [item.strip() for item in _required(source, ALLOWED_PRINCIPALS_ENV).split(",")]
        if (
            not 1 <= len(parts) <= 16
            or any(_PRINCIPAL_RE.fullmatch(item) is None for item in parts)
            or len(set(parts)) != len(parts)
        ):
            raise ValueError("Cloudflare principal allowlist is malformed")
        return cls(issuer, audience, jwks_path, frozenset(parts))


class CloudflareAccessAuthorizer:
    """Verify one Access application JWT and resolve it to a local read principal."""

    def __init__(
        self,
        config: CloudflareProbeConfig,
        verifier: StaticJwksJwtVerifier,
        *,
        clock: Callable[[], datetime] | None = None,
    ) -> None:
        self._config = config
        self._verifier = verifier
        self._clock = clock or (lambda: datetime.now(timezone.utc))

    def authorize(self, token: str) -> str:
        try:
            claims = self._verifier.verify(token)
        except TokenVerifierUnavailable as exc:
            raise CloudflareProbeError("access_verifier_unavailable", 503) from exc
        except Exception as exc:
            raise CloudflareProbeError("invalid_access_token", 401) from exc
        if not isinstance(claims, VerifiedAccessToken):
            raise CloudflareProbeError("invalid_access_token", 401)
        try:
            now = self._clock().astimezone(timezone.utc)
            expires_at = claims.expires_at.astimezone(timezone.utc)
            not_before = claims.not_before.astimezone(timezone.utc) if claims.not_before else None
        except (AttributeError, TypeError, ValueError) as exc:
            raise CloudflareProbeError("invalid_access_token", 401) from exc
        skew = timedelta(seconds=CLOCK_SKEW_SECONDS)
        if claims.issuer != self._config.issuer:
            raise CloudflareProbeError("access_issuer_mismatch", 401)
        if self._config.audience not in claims.audiences:
            raise CloudflareProbeError("access_audience_mismatch", 401)
        if expires_at <= now - skew:
            raise CloudflareProbeError("access_token_expired", 401)
        if not_before is not None and not_before > now + skew:
            raise CloudflareProbeError("access_token_not_yet_valid", 401)
        if not claims.subject:
            raise CloudflareProbeError("access_subject_missing", 401)
        principal = _principal_id(claims.issuer, claims.subject)
        if principal not in self._config.allowed_principals:
            raise CloudflareProbeError("principal_not_admitted", 403)
        return principal


class CloudflareProbeApplication:
    """Authenticate and read from the selected CLImax host."""

    _PATHS = {
        "/v1/health": "health",
        "/v1/inventory": "inventory",
        "/v1/state": "state",
    }

    def __init__(
        self,
        reads: NativeControlRead,
        authorizer: CloudflareAccessAuthorizer,
        *,
        hostname_provider: Callable[[], str] = socket.gethostname,
    ) -> None:
        self._reads = reads
        self._authorizer = authorizer
        self._hostname_provider = hostname_provider

    async def __call__(self, scope: dict[str, Any], receive: AsgiReceive, send: AsgiSend) -> None:
        if scope.get("type") != "http":
            await _json_response(send, 404, {"error": "not_found"})
            return
        if str(scope.get("method", "")).upper() != "GET":
            await _json_response(send, 405, {"error": "method_not_allowed"})
            return
        path = scope.get("path")
        target = self._PATHS.get(path) if isinstance(path, str) else None
        if target is None:
            await _json_response(send, 404, {"error": "not_found"})
            return
        try:
            if self._hostname_provider() != EXPECTED_HOST:
                raise CloudflareProbeError("target_identity_mismatch", 503)
            token = _single_header(scope.get("headers"), ACCESS_JWT_HEADER)
            principal = self._authorizer.authorize(token)
            result = self._reads.read(target)
        except CloudflareProbeError as exc:
            await _json_response(send, exc.status, {"error": exc.code})
            return
        except NativeReadError as exc:
            await _json_response(send, 503, {"error": exc.code})
            return
        except Exception:
            await _json_response(send, 503, {"error": "native_source_unavailable"})
            return
        await _json_response(
            send,
            200,
            {
                "schema": PROBE_SCHEMA,
                "authority": "read_projection_only",
                "project_id": result["identity"]["project_id"],
                "host_id": EXPECTED_HOST,
                "principal_id": principal,
                "capability": "climax_" + target,
                "result": result,
            },
        )


def _required(source: Mapping[str, str], name: str) -> str:
    value = source.get(name)
    if not isinstance(value, str) or not value.strip():
        raise ValueError(f"required environment value is missing: {name}")
    return value.strip()


def _principal_id(issuer: str, subject: str) -> str:
    return "principal:" + hashlib.sha256(f"{issuer}\0{subject}".encode("utf-8")).hexdigest()


def _single_header(raw_headers: object, expected: bytes) -> str:
    if not isinstance(raw_headers, list):
        raise CloudflareProbeError("access_token_missing", 401)
    values: list[bytes] = []
    for item in raw_headers:
        if not isinstance(item, (tuple, list)) or len(item) != 2:
            raise CloudflareProbeError("malformed_headers", 400)
        name, value = item
        if not isinstance(name, bytes) or not isinstance(value, bytes):
            raise CloudflareProbeError("malformed_headers", 400)
        if name.lower() == expected:
            values.append(value.strip())
    if len(values) != 1 or not values[0]:
        raise CloudflareProbeError("access_token_missing", 401)
    try:
        token = values[0].decode("ascii")
    except UnicodeDecodeError as exc:
        raise CloudflareProbeError("invalid_access_token", 401) from exc
    if any(char.isspace() for char in token):
        raise CloudflareProbeError("invalid_access_token", 401)
    return token


async def _json_response(send: AsgiSend, status: int, payload: Mapping[str, Any]) -> None:
    body = json.dumps(payload, separators=(",", ":"), sort_keys=True).encode("utf-8")
    if len(body) > MAX_RESPONSE_BYTES:
        status = 502
        body = b'{"error":"response_too_large"}'
    await send(
        {
            "type": "http.response.start",
            "status": status,
            "headers": [
                (b"content-type", b"application/json; charset=utf-8"),
                (b"cache-control", b"no-store"),
                (b"x-content-type-options", b"nosniff"),
                (b"content-length", str(len(body)).encode("ascii")),
            ],
        }
    )
    await send({"type": "http.response.body", "body": body})


@dataclass(slots=True)
class CloudflareProbeRuntime:
    application: CloudflareProbeApplication

    def close(self) -> None:
        pass


def build_runtime(
    *,
    environ: Mapping[str, str] | None = None,
    hostname_provider: Callable[[], str] = socket.gethostname,
) -> CloudflareProbeRuntime:
    if hostname_provider() != EXPECTED_HOST:
        raise CloudflareProbeError("target_identity_mismatch", 503)
    source: Mapping[str, str] = os.environ if environ is None else environ
    config = CloudflareProbeConfig.from_environment(source)
    verifier = StaticJwksJwtVerifier(config.jwks_path)
    reads = NativeControlRead(
        LocalRuntimeSource(hostname_provider=hostname_provider),
        expected_host=EXPECTED_HOST,
    )
    application = CloudflareProbeApplication(
        reads,
        CloudflareAccessAuthorizer(config, verifier),
        hostname_provider=hostname_provider,
    )
    return CloudflareProbeRuntime(application)


def main(argv: list[str] | None = None) -> int:
    argparse.ArgumentParser().parse_args(argv)
    runtime = build_runtime()
    config = uvicorn.Config(
        runtime.application,
        host=PROBE_BIND,
        port=PROBE_PORT,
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
        limit_concurrency=32,
    )
    server = uvicorn.Server(config)
    try:
        result = server.run()
        return 0 if result is None and server.started else 1
    finally:
        runtime.close()


if __name__ == "__main__":
    raise SystemExit(main())
