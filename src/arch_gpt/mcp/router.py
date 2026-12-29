"""Typed fail-closed routing for the semantic MCP tool surface."""
from __future__ import annotations

from datetime import datetime, timezone
from types import MappingProxyType
from typing import Any, Callable, Mapping, Protocol

from .catalog import CatalogError, IMPLEMENTED_BACKENDS, ReadOnlyToolCatalog, TOOL_NAMES

ToolHandler = Callable[[Mapping[str, Any]], Mapping[str, Any]]


class EvidenceReader(Protocol):
    def handle(self, operation: str, request: Mapping[str, Any]) -> dict[str, Any]: ...


class ReadToolRouter:
    """Validate every request/result and keep unavailable sources explicit."""

    def __init__(
        self,
        catalog: ReadOnlyToolCatalog,
        handlers: Mapping[str, ToolHandler],
        *,
        clock: Callable[[], datetime] | None = None,
    ) -> None:
        if set(handlers) != IMPLEMENTED_BACKENDS:
            raise CatalogError(
                "MCP router requires the exact set of supported evidence handlers"
            )
        self.catalog = catalog
        self._handlers: Mapping[str, ToolHandler] = MappingProxyType(dict(handlers))
        self.clock = clock or (lambda: datetime.now(timezone.utc))

    @property
    def handler_names(self) -> frozenset[str]:
        return frozenset(self._handlers)

    @classmethod
    def from_reader(
        cls,
        catalog: ReadOnlyToolCatalog,
        reader: EvidenceReader,
        *,
        clock: Callable[[], datetime] | None = None,
    ) -> "ReadToolRouter":
        handlers: dict[str, ToolHandler] = {
            name: (lambda payload, operation=name: reader.handle(operation, payload))
            for name in IMPLEMENTED_BACKENDS
        }
        return cls(catalog, handlers, clock=clock)

    def call(self, name: str, arguments: Mapping[str, Any]) -> dict[str, Any]:
        if name not in TOOL_NAMES:
            return self._error(arguments, "unsupported_operation", "tool is not approved", False)
        try:
            self.catalog.validate_request(name, arguments)
        except CatalogError:
            return self._error(arguments, "invalid_request", "tool arguments failed contract validation", False)
        handler = self._handlers.get(name)
        if handler is None:
            result = self._error(arguments, "backend_unavailable", "no data source is configured for this read tool", False)
        else:
            try:
                candidate = handler(dict(arguments))
                if not isinstance(candidate, Mapping):
                    raise TypeError("tool handler returned a non-object")
                result = dict(candidate)
            except Exception:
                result = self._error(arguments, "internal_error", "tool handler failed without exposing internal details", False)
        expected_request_id = arguments.get("request_id")
        if result.get("request_id") != expected_request_id:
            result = self._error(arguments, "authority_unverified", "tool result request identity did not match", False)
        try:
            self.catalog.validate_result(name, result)
        except CatalogError:
            result = self._error(arguments, "internal_error", "tool result failed its committed output contract", False)
            self.catalog.validate_result(name, result)
        return result

    def _error(self, arguments: Mapping[str, Any], code: str, message: str, retryable: bool) -> dict[str, Any]:
        request_id = arguments.get("request_id")
        if not isinstance(request_id, str) or not request_id:
            request_id = "unbound-request"
        return {
            "schema_version": "1.0",
            "request_id": request_id,
            "observed_at": self.clock().astimezone(timezone.utc).isoformat().replace("+00:00", "Z"),
            "error": {"code": code, "message": message, "retryable": retryable, "correlation_id": request_id},
        }


__all__ = ["EvidenceReader", "ReadToolRouter", "ToolHandler"]
