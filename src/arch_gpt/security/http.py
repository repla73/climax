"""Undeployed OAuth, rate-limit and audit wrapper for the P1-04 MCP ASGI app."""
from __future__ import annotations

import hashlib
import json
import re
import secrets
from collections.abc import Awaitable, Callable, Mapping
from datetime import datetime, timezone
from time import monotonic
from typing import Any, Protocol

from .audit import AuditEvent, HashChainAuditLog, redact_identifier, utc_timestamp
from .auth import AuthorizationDecision, OAuthResourceAuthorizer
from .internal_auth import INTERNAL_AUTHORIZATION_HEADER, InternalAuthorizationBridge
from .profile import SecurityProfile
from .rate_limit import FixedWindowRateLimiter
from .session import ExpiringSessionStore

AsgiReceive = Callable[[], Awaitable[dict[str, Any]]]
AsgiSend = Callable[[dict[str, Any]], Awaitable[None]]


class SessionBoundAsgiApplication(Protocol):
    @property
    def session_store(self) -> object: ...

    async def __call__(self, scope: dict[str, Any], receive: AsgiReceive, send: AsgiSend) -> None: ...


class ProtectedMcpHttpApplication:
    """Fail-closed security boundary around an undeployed P1-04 MCP application."""

    def __init__(
        self,
        downstream: SessionBoundAsgiApplication,
        *,
        authorizer: OAuthResourceAuthorizer,
        rate_limiter: FixedWindowRateLimiter,
        audit_log: HashChainAuditLog,
        profile: SecurityProfile,
        internal_authorization: InternalAuthorizationBridge,
        session_store: ExpiringSessionStore,
        event_id_factory: Callable[[], str] | None = None,
        wall_clock: Callable[[], datetime] | None = None,
        monotonic_clock: Callable[[], float] | None = None,
        required_scopes: frozenset[str] | None = None,
    ) -> None:
        profile.validate()
        if profile.activation_state != "repository_only_unconfigured":
            raise ValueError("repository security profile must remain unconfigured")
        if profile.resource_uri is not None or profile.authorization_servers:
            raise ValueError("live OAuth endpoints must not come from the repository profile")
        # The only production specialization is M08's read transport floor.
        # Per-tool execute/control scopes are independently enforced by M08.
        if required_scopes not in (None, frozenset({"climax:read"})):
            raise ValueError("unsupported production transport scope specialization")
        if authorizer.config.required_scopes != (required_scopes or frozenset({profile.required_scope})):
            raise ValueError("authorizer scope does not match the reviewed security profile")
        if rate_limiter.requests_per_window != profile.requests_per_window or rate_limiter.window_seconds != profile.window_seconds:
            raise ValueError("rate limiter does not match the reviewed security profile")
        if audit_log.maximum_event_bytes != profile.maximum_event_bytes:
            raise ValueError("audit log does not match the reviewed security profile")
        if session_store.maximum_sessions != profile.maximum_sessions or session_store.idle_ttl_seconds != profile.session_idle_ttl_seconds:
            raise ValueError("session store does not match the reviewed security profile")
        if getattr(downstream, "session_store", None) is not session_store:
            raise ValueError("MCP and authorization must use the same session store")
        self._downstream = downstream
        self._internal_authorization = internal_authorization
        self._session_store = session_store
        self._authorizer = authorizer
        self._native_tools = required_scopes is not None
        self._rate_limiter = rate_limiter
        self._audit_log = audit_log
        self._profile = profile
        self._event_id_factory = event_id_factory or (lambda: secrets.token_hex(16))
        self._wall_clock = wall_clock or (lambda: datetime.now(timezone.utc))
        self._monotonic_clock = monotonic_clock or monotonic

    async def __call__(self, scope: dict[str, Any], receive: AsgiReceive, send: AsgiSend) -> None:
        if scope.get("type") != "http":
            await _respond(send, 404, b"")
            return
        method = str(scope.get("method", "")).upper()
        path = str(scope.get("path", ""))
        started = self._monotonic_clock()
        try:
            headers = _headers(scope)
        except ValueError:
            await self._finish_failure(
                send,
                method=method,
                path=path,
                status=400,
                category="authentication",
                error_code="ambiguous_headers",
                latency_ms=_elapsed_ms(started, self._monotonic_clock()),
            )
            return

        if path in self._authorizer.config.protected_resource_metadata_paths:
            if method != "GET":
                await self._release_audited(
                    send,
                    method=method,
                    path=path,
                    status=405,
                    category="metadata",
                    outcome="denied",
                    error_code="method_not_allowed",
                    latency_ms=_elapsed_ms(started, self._monotonic_clock()),
                    extra_headers=[(b"allow", b"GET")],
                )
                return
            body = _json_bytes(self._authorizer.config.metadata())
            await self._release_audited(
                send,
                method=method,
                path=path,
                status=200,
                category="metadata",
                outcome="completed",
                body=body,
                response_bytes=len(body),
                latency_ms=_elapsed_ms(started, self._monotonic_clock()),
                extra_headers=[(b"content-type", b"application/json")],
            )
            return

        if path != "/mcp":
            await self._release_audited(
                send,
                method=method,
                path=path,
                status=404,
                category="mcp_request",
                outcome="denied",
                error_code="not_found",
                latency_ms=_elapsed_ms(started, self._monotonic_clock()),
            )
            return

        if INTERNAL_AUTHORIZATION_HEADER in headers:
            await self._finish_failure(
                send,
                method=method,
                path=path,
                status=400,
                category="authentication",
                error_code="reserved_internal_header",
                latency_ms=_elapsed_ms(started, self._monotonic_clock()),
            )
            return

        decision = self._authorizer.authorize(headers)
        if not decision.allowed:
            await self._authorization_failure(send, method, path, decision, started)
            return
        assert decision.principal_id is not None

        rate = self._rate_limiter.consume(decision.principal_id)
        if not rate.allowed:
            await self._finish_failure(
                send,
                method=method,
                path=path,
                status=429,
                category="rate_limit",
                principal_id=decision.principal_id,
                error_code="rate_limited",
                latency_ms=_elapsed_ms(started, self._monotonic_clock()),
                extra_headers=[
                    (b"retry-after", str(rate.retry_after_seconds).encode("ascii")),
                    (b"x-ratelimit-remaining", b"0"),
                ],
            )
            return

        try:
            request_body = await _read_body(receive, self._profile.maximum_request_bytes)
        except OverflowError:
            await self._finish_failure(
                send,
                method=method,
                path=path,
                status=413,
                category="mcp_request",
                principal_id=decision.principal_id,
                error_code="request_too_large",
                latency_ms=_elapsed_ms(started, self._monotonic_clock()),
            )
            return
        except ValueError:
            await self._finish_failure(
                send,
                method=method,
                path=path,
                status=400,
                category="mcp_request",
                principal_id=decision.principal_id,
                error_code="invalid_asgi_request",
                latency_ms=_elapsed_ms(started, self._monotonic_clock()),
            )
            return

        # Keep the same strict decoder as the MCP transport. An alternate
        # interpretation here must never classify a send as a recovery read.
        from arch_gpt.mcp.http import HttpMessageError, McpHttpApplication
        try:
            message = McpHttpApplication._json_object(request_body)
        except HttpMessageError:
            message = {}
        mcp_method = _mcp_method(message)
        native_call = (
            self._native_tools and method == "POST" and mcp_method == "tools/call"
            and type(message.get("id")) in (str, int)
        )
        correlation = _correlation_id(headers.get("x-request-id"))
        reserved = None
        if native_call:
            try:
                reserved = _unconfirmed(message)
                if len(reserved) > self._profile.maximum_response_bytes:
                    raise OverflowError
            except (OverflowError, ValueError):
                await self._finish_failure(
                    send, method=method, path=path, status=413, category="mcp_request",
                    principal_id=decision.principal_id, error_code="response_reservation_failed",
                    request_bytes=len(request_body),
                )
                return
            # Each intent commits to the exact request body. A caller's ID
            # is only a diagnostic and never grants rights over an original.
            intent = hashlib.sha256(request_body).hexdigest()
            correlation = correlation or redact_identifier(self._event_id_factory())
        downstream_events: list[dict[str, Any]] = []
        possible_send = False
        captured = 0

        async def replay_receive() -> dict[str, Any]:
            return {"type": "http.request", "body": request_body, "more_body": False}

        async def capture_send(event: dict[str, Any]) -> None:
            nonlocal captured
            captured += len(event.get("body", b""))
            if captured > self._profile.maximum_response_bytes:
                raise OverflowError("downstream response exceeds size bound")
            downstream_events.append(event)

        try:
            downstream_scope = self._internal_authorization.downstream_scope(scope)
            with self._session_store.principal_scope(decision.principal_id):
                with self._session_store.transaction() as session_transaction:
                    if native_call and not _original_control(message):
                        try:
                            self._audit_log.append(AuditEvent(
                                event_id=secrets.token_hex(16) + "." + intent,
                                occurred_at=utc_timestamp(self._wall_clock), category="mcp_request",
                                outcome="allowed", principal_id=decision.principal_id, http_method=method,
                                path="/mcp", status_code=100, mcp_method=mcp_method,
                                correlation_id=correlation, request_bytes=len(request_body),
                                latency_ms=_elapsed_ms(started, self._monotonic_clock()),
                            ))
                        except Exception:
                            session_transaction.rollback()
                            body = _tool_error(message, "Audit unavailable. This request was not forwarded.",
                                               {"stage": "before_dispatch", "code": "audit_unavailable"})
                            await _respond(send, 503, body, [(b"content-type", b"application/json")])
                            return
                    possible_send = native_call
                    await self._downstream(downstream_scope, replay_receive, capture_send)
                    status, response_bytes = _validate_response(downstream_events, self._profile.maximum_response_bytes)
                    if possible_send and (status >= 500 or not response_bytes):
                        raise ValueError("missing native response")
                    if possible_send and status == 200:
                        reply = McpHttpApplication._json_object(
                            b"".join(part["body"] for part in downstream_events[1:])
                        )
                        if (reply.get("jsonrpc") != "2.0" or type(reply.get("id")) is not type(message["id"])
                                or reply.get("id") != message["id"]
                                or (("result" in reply) == ("error" in reply))
                                or reply.get("error", {}).get("code") == -32603):
                            raise ValueError("unconfirmed native response")
                    event = AuditEvent(
                        event_id=self._event_id_factory(),
                        occurred_at=utc_timestamp(self._wall_clock),
                        category="mcp_request",
                        outcome="completed" if status < 500 else "error",
                        principal_id=decision.principal_id,
                        http_method=_audit_method(method),
                        path="/mcp",
                        status_code=status,
                        mcp_method=mcp_method,
                        correlation_id=correlation,
                        request_bytes=len(request_body),
                        response_bytes=response_bytes,
                        latency_ms=_elapsed_ms(started, self._monotonic_clock()),
                    )
                    try:
                        self._audit_log.append(event)
                    except Exception:
                        if not possible_send:
                            session_transaction.rollback()
                            await _respond(send, 503, b"")
                            return
                        # Session rollback cannot undo native admission. The
                        # native reply includes its own authorization decision.
                        session_transaction.rollback()
                    else:
                        session_transaction.commit()
        except Exception:
            if possible_send and reserved is not None:
                try:
                    self._audit_log.append(AuditEvent(
                        event_id=self._event_id_factory(), occurred_at=utc_timestamp(self._wall_clock),
                        category="mcp_request", outcome="error", principal_id=decision.principal_id,
                        http_method=method, path="/mcp", status_code=200, mcp_method=mcp_method,
                        correlation_id=correlation, error_code="response_unconfirmed",
                        request_bytes=len(request_body), response_bytes=len(reserved),
                        latency_ms=_elapsed_ms(started, self._monotonic_clock()),
                    ))
                except Exception:
                    pass  # The writer stays fenced. This is not a second dispatch.
                await _respond(send, 200, reserved, [(b"content-type", b"application/json")])
                return
            await self._finish_failure(
                send,
                method=method,
                path=path,
                status=503,
                category="mcp_request",
                principal_id=decision.principal_id,
                error_code="downstream_unavailable",
                request_bytes=len(request_body),
                latency_ms=_elapsed_ms(started, self._monotonic_clock()),
            )
            return

        for event_message in downstream_events:
            await send(event_message)

    async def _authorization_failure(
        self,
        send: AsgiSend,
        method: str,
        path: str,
        decision: AuthorizationDecision,
        started: float,
    ) -> None:
        headers: list[tuple[bytes, bytes]] = []
        if decision.challenge is not None:
            headers.append((b"www-authenticate", decision.challenge.encode("latin-1")))
        await self._finish_failure(
            send,
            method=method,
            path=path,
            status=decision.http_status,
            category="authorization" if decision.http_status == 403 else "authentication",
            principal_id=decision.principal_id,
            error_code=decision.reason,
            latency_ms=_elapsed_ms(started, self._monotonic_clock()),
            extra_headers=headers,
        )

    async def _finish_failure(
        self,
        send: AsgiSend,
        *,
        method: str,
        path: str,
        status: int,
        category: str,
        principal_id: str | None = None,
        error_code: str,
        request_bytes: int = 0,
        latency_ms: int = 0,
        extra_headers: list[tuple[bytes, bytes]] | None = None,
    ) -> None:
        await self._release_audited(
            send,
            method=method,
            path=path,
            status=status,
            category=category,
            outcome="denied" if status < 500 else "error",
            principal_id=principal_id,
            error_code=error_code,
            request_bytes=request_bytes,
            latency_ms=latency_ms,
            extra_headers=extra_headers,
        )

    async def _release_audited(
        self,
        send: AsgiSend,
        *,
        method: str,
        path: str,
        status: int,
        category: str,
        outcome: str,
        body: bytes = b"",
        principal_id: str | None = None,
        mcp_method: str | None = None,
        correlation_id: str | None = None,
        error_code: str | None = None,
        request_bytes: int = 0,
        response_bytes: int = 0,
        latency_ms: int = 0,
        extra_headers: list[tuple[bytes, bytes]] | None = None,
    ) -> None:
        event = AuditEvent(
            event_id=self._event_id_factory(),
            occurred_at=utc_timestamp(self._wall_clock),
            category=category,
            outcome=outcome,
            principal_id=principal_id,
            http_method=_audit_method(method),
            path=_audit_path(path),
            status_code=status,
            mcp_method=mcp_method,
            correlation_id=correlation_id,
            error_code=error_code,
            request_bytes=request_bytes,
            response_bytes=response_bytes,
            latency_ms=latency_ms,
        )
        try:
            self._audit_log.append(event)
        except Exception:
            await _respond(send, 503, b"")
            return
        await _respond(send, status, body, extra_headers)


def _headers(scope: Mapping[str, Any]) -> dict[str, str]:
    raw_headers = scope.get("headers", [])
    if not isinstance(raw_headers, list) or len(raw_headers) > 64:
        raise ValueError("invalid HTTP header collection")
    result: dict[str, str] = {}
    total = 0
    for raw_key, raw_value in raw_headers:
        if not isinstance(raw_key, bytes) or not isinstance(raw_value, bytes):
            raise ValueError("HTTP headers must be byte pairs")
        total += len(raw_key) + len(raw_value)
        if total > 32_768 or not 1 <= len(raw_key) <= 128 or len(raw_value) > 8_192:
            raise ValueError("HTTP headers exceed the security bound")
        key = raw_key.decode("latin-1").lower()
        if key in result:
            raise ValueError("duplicate HTTP header")
        result[key] = raw_value.decode("latin-1")
    return result


async def _read_body(receive: AsgiReceive, maximum_bytes: int) -> bytes:
    chunks: list[bytes] = []
    total = 0
    while True:
        event = await receive()
        if event.get("type") != "http.request":
            raise ValueError("unexpected ASGI event")
        chunk = event.get("body", b"")
        if not isinstance(chunk, bytes):
            raise ValueError("ASGI body must be bytes")
        total += len(chunk)
        if total > maximum_bytes:
            raise OverflowError
        chunks.append(chunk)
        if not event.get("more_body", False):
            return b"".join(chunks)


def _validate_response(events: list[dict[str, Any]], maximum_bytes: int) -> tuple[int, int]:
    if len(events) < 2 or events[0].get("type") != "http.response.start":
        raise ValueError("downstream did not start a response")
    status = events[0].get("status")
    if not isinstance(status, int) or not 100 <= status <= 599:
        raise ValueError("invalid downstream status")
    total = 0
    for index, event in enumerate(events[1:], start=1):
        if event.get("type") != "http.response.body":
            raise ValueError("unsupported downstream response event")
        if event.get("more_body", False) is not (index < len(events) - 1):
            raise ValueError("incomplete downstream response")
        body = event.get("body", b"")
        if not isinstance(body, bytes):
            raise ValueError("downstream body must be bytes")
        total += len(body)
        if total > maximum_bytes:
            raise OverflowError("downstream response exceeds size bound")
    return status, total


def _mcp_method(value: Mapping[str, Any]) -> str | None:
    method = value.get("method")
    if isinstance(method, str) and method in {
        "initialize", "notifications/initialized", "ping", "tools/list", "tools/call",
        "resources/read", "resources/list", "notifications/cancelled", "server/discover",
    }:
        return method
    return None


def _original_control(message: Mapping[str, Any]) -> bool:
    # Native owner, current rights and durable control evidence are still
    # mandatory. An ACK can retire retained output and needs a new intent.
    params = message.get("params")
    if not isinstance(params, dict) or not isinstance(params.get("arguments"), dict):
        return False
    name = params.get("name")
    return name in ("climax_execution_status", "climax_execution_recover", "climax_execution_cancel") or (
        name == "climax_execution_collect" and "delivery_ack" not in params["arguments"]
    )


def _unconfirmed(message: Mapping[str, Any]) -> bytes:
    """Reserve a protocol error before dispatch. Never promote hints to owners."""
    params = message.get("params")
    params = params if isinstance(params, dict) else {}
    args = params.get("arguments")
    args = args if isinstance(args, dict) else {}
    name = params.get("name")
    data = {"state": "unconfirmed"}
    guidance = "Use the retained original request or owner on the same route."
    if name == "climax_execution_submit" and isinstance(args.get("command"), dict):
        original = args["command"].get("request_id")
        if isinstance(original, str) and re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._:-]{0,127}", original):
            data["submitted_request_id"] = original
            guidance = ("Use climax_execution_recover with the retained query or command ID "
                        + original + " on its original route.")
    elif name == "climax_authority_control" and isinstance(args.get("request"), dict):
        original = args["request"].get("request_id")
        if isinstance(original, str) and re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._:/+-]{0,127}", original):
            data["management_request_id"] = original
            guidance = "Inspect the original management request " + original + "."
    elif isinstance(args.get("owner"), dict):
        original = args["owner"].get("operation_id")
        if isinstance(original, str) and re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._:/+-]{0,127}", original):
            data["requested_operation_id"] = original
            guidance = "Inspect operation " + original + " using the full original owner."
    return _tool_error(message, "Response unconfirmed. " + guidance + " Do not automatically resubmit.", data)


def _tool_error(message: Mapping[str, Any], description: str, data: Mapping[str, Any]) -> bytes:
    from arch_gpt.openai_mcp import modern_request
    return _json_bytes({"jsonrpc": "2.0", "id": message["id"], "error": {
        "code": 1013 if modern_request(message) else -32003, "message": description, "data": data,
    }})


def _correlation_id(value: str | None) -> str | None:
    return redact_identifier(value) if value else None


def _audit_method(value: str) -> str:
    return value if value in {"GET", "POST", "DELETE", "OPTIONS"} else "POST"


def _audit_path(value: str) -> str:
    return value if value in {"/mcp", "/.well-known/oauth-protected-resource/mcp",
                             "/.well-known/oauth-protected-resource"} else "/"


def _elapsed_ms(started: float, ended: float) -> int:
    return max(0, min(2_147_483_647, int((ended - started) * 1000)))


def _json_bytes(value: Mapping[str, object]) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


async def _respond(
    send: AsgiSend,
    status: int,
    body: bytes,
    extra_headers: list[tuple[bytes, bytes]] | None = None,
) -> None:
    headers = [(b"content-length", str(len(body)).encode("ascii"))]
    if extra_headers:
        headers.extend(extra_headers)
    await send({"type": "http.response.start", "status": status, "headers": headers})
    await send({"type": "http.response.body", "body": body})


__all__ = ["ProtectedMcpHttpApplication", "SessionBoundAsgiApplication"]
