"""Portable read-only Climax carrier bound directly to a Tailscale node address.

Tailscale is treated as a private network transport. Existing tailnet policy
decides which peers can reach this listener. The carrier does not mint or store
Climax authority and does not require Tailscale Serve, Funnel, grants, tags, or
application capabilities.
"""
from __future__ import annotations

import argparse
import ipaddress
import json
import os
import re
import socket
from collections.abc import Awaitable, Callable, Mapping
from dataclasses import dataclass
from typing import Any

import uvicorn

from arch_gpt.control_read import (
    LocalRuntimeSource,
    NativeControlRead,
    NativeReadError,
)

PROBE_SCHEMA = "climax.tailscale-probe/2"
MAX_RESPONSE_BYTES = 65_536
MAX_HEADER_BYTES = 16_384

EXPECTED_HOST_ENV = "CLIMAX_TAILSCALE_EXPECTED_HOST"
BIND_HOST_ENV = "CLIMAX_TAILSCALE_BIND_HOST"
BIND_PORT_ENV = "CLIMAX_TAILSCALE_BIND_PORT"

_LABEL = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,127}")
_TAILSCALE_V4 = ipaddress.ip_network("100.64.0.0/10")
_TAILSCALE_V6 = ipaddress.ip_network("fd7a:115c:a1e0::/48")

AsgiReceive = Callable[[], Awaitable[dict[str, Any]]]
AsgiSend = Callable[[dict[str, Any]], Awaitable[None]]


class TailscaleProbeError(ValueError):
    def __init__(self, code: str, status: int) -> None:
        super().__init__(code)
        self.code = code
        self.status = status


@dataclass(frozen=True, slots=True)
class TailscaleProbeConfig:
    expected_host: str
    bind_host: str
    bind_port: int

    def __post_init__(self) -> None:
        if not isinstance(self.expected_host, str) or _LABEL.fullmatch(self.expected_host) is None:
            raise ValueError("Tailscale expected host is malformed")
        object.__setattr__(self, "bind_host", _normalize_tailscale_ip(self.bind_host))
        if type(self.bind_port) is not int or not 1024 <= self.bind_port <= 65535:
            raise ValueError("Tailscale bind port is malformed")

    @classmethod
    def from_environment(cls, source: Mapping[str, str]) -> "TailscaleProbeConfig":
        expected_host = _required(source, EXPECTED_HOST_ENV)
        bind_host = _required(source, BIND_HOST_ENV)
        try:
            bind_port = int(_required(source, BIND_PORT_ENV), 10)
        except (TypeError, ValueError) as exc:
            raise ValueError("Tailscale bind port is malformed") from exc
        return cls(expected_host, bind_host, bind_port)


class TailscaleProbeApplication:
    _PATHS = {
        "/v1/health": "health",
        "/v1/inventory": "inventory",
        "/v1/state": "state",
    }

    def __init__(
        self,
        reads: NativeControlRead,
        config: TailscaleProbeConfig,
        *,
        hostname_provider: Callable[[], str] = socket.gethostname,
    ) -> None:
        self._reads = reads
        self._config = config
        self._hostname = hostname_provider

    async def __call__(
        self,
        scope: dict[str, Any],
        receive: AsgiReceive,
        send: AsgiSend,
    ) -> None:
        if scope.get("type") != "http":
            await _json_response(send, 404, {"error": "not_found"})
            return
        if scope.get("method") != "GET":
            await _json_response(send, 405, {"error": "method_not_allowed"})
            return

        path = scope.get("path")
        view = self._PATHS.get(path) if isinstance(path, str) else None
        if view is None:
            await _json_response(send, 404, {"error": "not_found"})
            return

        try:
            if self._hostname() != self._config.expected_host:
                raise TailscaleProbeError("target_identity_mismatch", 503)
            _headers(scope.get("headers"))
            if scope.get("query_string", b""):
                raise TailscaleProbeError("query_not_supported", 400)
            result = self._reads.read(view)
            payload = {
                "schema": PROBE_SCHEMA,
                "authority": "read_projection_only",
                "host_id": self._config.expected_host,
                "transport": {
                    "provider": "tailscale",
                    "basis": "existing_tailnet_network_policy",
                },
                "capability": "climax_" + view,
                "result": result,
            }
        except TailscaleProbeError as exc:
            await _json_response(send, exc.status, {"error": exc.code})
            return
        except NativeReadError as exc:
            await _json_response(send, 503, {"error": exc.code})
            return
        except Exception:
            await _json_response(send, 503, {"error": "native_source_unavailable"})
            return

        await _json_response(send, 200, payload)


async def _json_response(
    send: AsgiSend,
    status: int,
    payload: Mapping[str, Any],
) -> None:
    try:
        body = json.dumps(
            payload,
            separators=(",", ":"),
            sort_keys=True,
            allow_nan=False,
        ).encode("utf-8")
    except (TypeError, ValueError):
        status = 503
        body = b'{"error":"native_source_unavailable"}'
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
class TailscaleProbeRuntime:
    application: TailscaleProbeApplication
    config: TailscaleProbeConfig

    def close(self) -> None:
        pass


def build_runtime(
    *,
    environ: Mapping[str, str] | None = None,
    hostname_provider: Callable[[], str] = socket.gethostname,
) -> TailscaleProbeRuntime:
    source = os.environ if environ is None else environ
    config = TailscaleProbeConfig.from_environment(source)
    if hostname_provider() != config.expected_host:
        raise TailscaleProbeError("target_identity_mismatch", 503)

    reads = NativeControlRead(
        LocalRuntimeSource(hostname_provider=hostname_provider),
        expected_host=config.expected_host,
    )
    app = TailscaleProbeApplication(reads, config, hostname_provider=hostname_provider)
    return TailscaleProbeRuntime(app, config)


def main(argv: list[str] | None = None) -> int:
    argparse.ArgumentParser().parse_args(argv)
    runtime = build_runtime()
    try:
        server = uvicorn.Server(
            uvicorn.Config(
                runtime.application,
                host=runtime.config.bind_host,
                port=runtime.config.bind_port,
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
        )
        server.run()
        return 0 if server.started else 1
    finally:
        runtime.close()


def _required(source: Mapping[str, str], name: str) -> str:
    value = source.get(name)
    if not isinstance(value, str) or not value.strip():
        raise ValueError(f"required environment value is missing: {name}")
    return value.strip()


def _normalize_tailscale_ip(value: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise ValueError("Tailscale bind address is malformed")
    try:
        address = ipaddress.ip_address(value.strip())
    except ValueError as exc:
        raise ValueError("Tailscale bind address is malformed") from exc
    if address.version == 4:
        if address not in _TAILSCALE_V4:
            raise ValueError("Tailscale bind address is outside the Tailscale IPv4 range")
    elif address not in _TAILSCALE_V6:
        raise ValueError("Tailscale bind address is outside the Tailscale IPv6 range")
    return str(address)


def _headers(raw: object) -> dict[bytes, list[bytes]]:
    if not isinstance(raw, list) or len(raw) > 64:
        raise TailscaleProbeError("malformed_headers", 400)
    result: dict[bytes, list[bytes]] = {}
    size = 0
    for pair in raw:
        if not isinstance(pair, (tuple, list)) or len(pair) != 2:
            raise TailscaleProbeError("malformed_headers", 400)
        name, value = pair
        if not isinstance(name, bytes) or not isinstance(value, bytes):
            raise TailscaleProbeError("malformed_headers", 400)
        size += len(name) + len(value)
        if size > MAX_HEADER_BYTES:
            raise TailscaleProbeError("malformed_headers", 400)
        result.setdefault(name.lower(), []).append(value)
    return result


if __name__ == "__main__":
    raise SystemExit(main())
