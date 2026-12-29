"""Undeployed Streamable HTTP ASGI transport for the semantic MCP protocol."""
from __future__ import annotations

import json
import math
import secrets
from collections.abc import Awaitable, Callable, Mapping, MutableMapping
from typing import Any, Protocol

from .protocol import ProtocolError, SemanticMcpProtocol

Headers = Mapping[str, str]


class RequestAuthorizer(Protocol):
    def __call__(self, headers: Headers) -> bool: ...


class HttpMessageError(ValueError):
    def __init__(self, code: int, message: str) -> None:
        super().__init__(message)
        self.code = code
        self.message = message


class McpHttpApplication:
    """Single-endpoint Streamable HTTP app with mandatory external auth/origins."""

    def __init__(
        self,
        protocol: SemanticMcpProtocol,
        *,
        authorizer: RequestAuthorizer,
        allowed_origins: frozenset[str],
        endpoint_path: str = "/mcp",
        maximum_request_bytes: int = 1_048_576,
        session_id_factory: Callable[[], str] | None = None,
        sessions: MutableMapping[str, Any] | None = None,
    ) -> None:
        if not allowed_origins or "*" in allowed_origins or any(not origin for origin in allowed_origins):
            raise ValueError("an explicit non-wildcard Origin allowlist is required")
        if endpoint_path != "/mcp":
            raise ValueError("MCP endpoint path must be /mcp")
        if maximum_request_bytes != 1_048_576:
            raise ValueError("MCP request limit must be 1048576 bytes")
        self.protocol = protocol
        self.authorizer = authorizer
        self.allowed_origins = allowed_origins
        self.endpoint_path = endpoint_path
        self.maximum_request_bytes = maximum_request_bytes
        self.session_id_factory = session_id_factory or (lambda: secrets.token_urlsafe(24))
        self._sessions = sessions if sessions is not None else {}

    @property
    def session_store(self) -> MutableMapping[str, Any]:
        """Return the exact session mapping used by this transport."""
        return self._sessions

    async def __call__(self, scope: dict[str, Any], receive: Callable[[], Awaitable[dict[str, Any]]], send: Callable[[dict[str, Any]], Awaitable[None]]) -> None:
        if scope.get("type") != "http" or scope.get("path") != self.endpoint_path:
            await self._respond(send, 404, b"")
            return
        try:
            headers = self._headers(scope)
        except ValueError:
            await self._respond_json(send, 400, self.protocol.error_response(None, -32600, "Ambiguous HTTP headers"))
            return
        origin = headers.get("origin")
        if origin is not None and origin not in self.allowed_origins:
            await self._respond_json(send, 403, self.protocol.error_response(None, -32000, "Forbidden Origin"))
            return
        try:
            authorized = self.authorizer(headers)
        except Exception:
            await self._respond_json(send, 503, self.protocol.error_response(None, -32003, "Authorization service unavailable"))
            return
        if not authorized:
            await self._respond_json(send, 401, self.protocol.error_response(None, -32001, "Unauthorized"))
            return
        method = str(scope.get("method", "")).upper()
        accept_types = self._media_types(headers.get("accept", ""))
        if method == "GET":
            if "text/event-stream" not in accept_types:
                await self._respond(send, 406, b"")
            else:
                await self._respond(send, 405, b"", extra_headers=[(b"allow", b"POST, GET, DELETE")])
            return
        if method == "DELETE":
            session_id = headers.get("mcp-session-id")
            if not session_id:
                await self._respond_json(send, 400, self.protocol.error_response(None, -32600, "MCP-Session-Id required"))
                return
            try:
                session = self._sessions.get(session_id)
            except Exception:
                await self._respond_json(send, 503, self.protocol.error_response(None, -32004, "Session store unavailable"))
                return
            if session is None:
                await self._respond_json(send, 404, self.protocol.error_response(None, -32001, "Unknown MCP session"))
                return
            if headers.get("mcp-protocol-version") != getattr(session, "negotiated_version", None):
                await self._respond_json(send, 400, self.protocol.error_response(None, -32602, "Unsupported or missing MCP-Protocol-Version"))
                return
            try:
                del self._sessions[session_id]
            except KeyError:
                await self._respond_json(send, 404, self.protocol.error_response(None, -32001, "Unknown MCP session"))
            except Exception:
                await self._respond_json(send, 503, self.protocol.error_response(None, -32004, "Session store unavailable"))
            else:
                await self._respond(send, 204, b"")
            return
        if method != "POST":
            await self._respond(send, 405, b"", extra_headers=[(b"allow", b"POST, GET, DELETE")])
            return
        if not {"application/json", "text/event-stream"}.issubset(accept_types):
            await self._respond(send, 406, b"")
            return
        if self._content_type(headers.get("content-type", "")) != "application/json":
            await self._respond(send, 415, b"")
            return
        try:
            body = await self._body(receive)
            message = self._json_object(body)
        except OverflowError:
            await self._respond(send, 413, b"")
            return
        except HttpMessageError as exc:
            await self._respond_json(send, 400, self.protocol.error_response(None, exc.code, exc.message))
            return

        await self._dispatch(headers, message, send)

    async def _dispatch(self, headers: Headers, message: Mapping[str, Any], send) -> None:
        """Dispatch a validated, authorized POST; adapters may select a wire era."""
        is_initialize = message.get("method") == "initialize"
        if is_initialize:
            if "mcp-session-id" in headers:
                await self._respond_json(send, 400, self.protocol.error_response(message.get("id"), -32600, "Initialize must start a new session"))
                return
            session_id = self.session_id_factory()
            try:
                duplicate = session_id in self._sessions
            except Exception:
                await self._respond_json(send, 503, self.protocol.error_response(message.get("id"), -32004, "Session store unavailable"))
                return
            if duplicate:
                await self._respond_json(send, 500, self.protocol.error_response(message.get("id"), -32603, "Internal error"))
                return
            try:
                session = self.protocol.new_session(session_id)
                response = self.protocol.handle(session, message)
            except (ValueError, ProtocolError) as exc:
                code = exc.code if isinstance(exc, ProtocolError) else -32603
                message_text = exc.message if isinstance(exc, ProtocolError) else "Internal error"
                await self._respond_json(send, 400 if isinstance(exc, ProtocolError) else 500, self.protocol.error_response(message.get("id"), code, message_text))
                return
            if response is not None and "error" not in response:
                try:
                    self._sessions[session_id] = session
                except Exception:
                    await self._respond_json(send, 503, self.protocol.error_response(message.get("id"), -32004, "Session store unavailable"))
                    return
                await self._respond_json(send, 200, response, extra_headers=[(b"mcp-session-id", session_id.encode("ascii"))])
            else:
                await self._respond_json(send, 200, response or {})
            return

        session_id = headers.get("mcp-session-id")
        if not session_id:
            await self._respond_json(send, 400, self.protocol.error_response(message.get("id"), -32600, "MCP-Session-Id required"))
            return
        try:
            session = self._sessions.get(session_id)
        except Exception:
            await self._respond_json(send, 503, self.protocol.error_response(message.get("id"), -32004, "Session store unavailable"))
            return
        if session is None:
            await self._respond_json(send, 404, self.protocol.error_response(message.get("id"), -32001, "Unknown MCP session"))
            return
        if headers.get("mcp-protocol-version") != getattr(session, "negotiated_version", None):
            await self._respond_json(send, 400, self.protocol.error_response(message.get("id"), -32602, "Unsupported or missing MCP-Protocol-Version"))
            return
        try:
            response = self.protocol.handle(session, message)
        except ProtocolError:
            if "id" not in message:
                await self._respond(send, 400, b"")
            else:
                await self._respond_json(send, 400, self.protocol.error_response(message.get("id"), -32600, "Invalid Request"))
            return
        if "id" not in message:
            await self._respond(send, 202, b"")
        else:
            await self._respond_json(send, 200, response or {})

    @staticmethod
    def _headers(scope: Mapping[str, Any]) -> dict[str, str]:
        result: dict[str, str] = {}
        for raw_key, raw_value in scope.get("headers", []):
            key = raw_key.decode("latin-1").lower()
            if key in result:
                raise ValueError("duplicate HTTP header")
            result[key] = raw_value.decode("latin-1")
        return result

    @staticmethod
    def _media_types(value: str) -> frozenset[str]:
        return frozenset(
            item.split(";", 1)[0].strip().lower()
            for item in value.split(",")
            if item.strip()
        )

    @staticmethod
    def _content_type(value: str) -> str:
        return value.split(";", 1)[0].strip().lower()

    async def _body(self, receive: Callable[[], Awaitable[dict[str, Any]]]) -> bytes:
        chunks: list[bytes] = []
        total = 0
        while True:
            event = await receive()
            if event.get("type") != "http.request":
                raise HttpMessageError(-32600, "Invalid Request")
            chunk = event.get("body", b"")
            total += len(chunk)
            if total > self.maximum_request_bytes:
                raise OverflowError
            chunks.append(chunk)
            if not event.get("more_body", False):
                return b"".join(chunks)

    @staticmethod
    def _json_object(body: bytes) -> dict[str, Any]:
        def finite(text: str) -> float:
            number = float(text)
            if not math.isfinite(number):
                raise HttpMessageError(-32700, "Parse error")
            return number

        def pairs(items: list[tuple[str, Any]]) -> dict[str, Any]:
            result: dict[str, Any] = {}
            for key, value in items:
                if key in result:
                    raise HttpMessageError(-32700, "Parse error")
                result[key] = value
            return result
        try:
            value = json.loads(body.decode("utf-8"), object_pairs_hook=pairs,
                               parse_constant=finite, parse_float=finite)
        except HttpMessageError:
            raise
        except Exception as exc:
            raise HttpMessageError(-32700, "Parse error") from exc
        if not isinstance(value, dict):
            raise HttpMessageError(-32600, "Invalid Request")
        return value

    @staticmethod
    async def _respond(send: Callable[[dict[str, Any]], Awaitable[None]], status: int, body: bytes, *, extra_headers: list[tuple[bytes, bytes]] | None = None) -> None:
        headers = [(b"content-length", str(len(body)).encode("ascii"))]
        if extra_headers:
            headers.extend(extra_headers)
        await send({"type": "http.response.start", "status": status, "headers": headers})
        await send({"type": "http.response.body", "body": body})

    @classmethod
    async def _respond_json(cls, send: Callable[[dict[str, Any]], Awaitable[None]], status: int, payload: Mapping[str, Any], *, extra_headers: list[tuple[bytes, bytes]] | None = None) -> None:
        body = json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
        headers = [(b"content-type", b"application/json")]
        if extra_headers:
            headers.extend(extra_headers)
        await cls._respond(send, status, body, extra_headers=headers)


__all__ = ["HttpMessageError", "McpHttpApplication", "RequestAuthorizer"]
