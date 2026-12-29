from __future__ import annotations

import json
import stat
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Mapping

from jsonschema import Draft202012Validator, FormatChecker

from arch_gpt.mcp.protocol import (
    AVAILABLE_PROTOCOL_VERSIONS,
    JSONRPC,
    McpSession,
    ProtocolError,
)

from .model import TrustedExecutionContext
from .service import DeterministicExecutionService, ExecutionServiceError

EXECUTION_TOOL_NAMES = (
    "climax_workspaces_list",
    "climax_execution_capabilities",
    "climax_execution_submit",
    "climax_execution_get",
    "climax_execution_cancel",
)
PROFILE_PATH = "profiles/mcp/deterministic-execution-inactive.json"
ERROR_SCHEMA_PATH = "schemas/v1/error-response.schema.json"
MAX_FILE_BYTES = 262_144


class ExecutionCatalogError(RuntimeError):
    pass


class ExecutionToolCatalog:
    """Closed execution-only catalog, structurally separate from the O1 read catalog."""

    def __init__(self, root: Path) -> None:
        self.root = root.resolve(strict=True)
        self.profile = _load_json(self.root, PROFILE_PATH)
        expected_names = list(EXECUTION_TOOL_NAMES)
        if self.profile.get("tool_names") != expected_names:
            raise ExecutionCatalogError("execution tool identity/order drifted")
        if self.profile.get("required_scope") != "arch-gpt.execute":
            raise ExecutionCatalogError("execution profile scope drifted")
        if self.profile.get("read_scope_grants_execution") is not False:
            raise ExecutionCatalogError("read scope must never grant execution")
        if self.profile.get("deployed") is not False or self.profile.get("enabled_by_default") is not False:
            raise ExecutionCatalogError("execution profile must remain inactive")
        if any(self.profile.get(key) is not False for key in ("generic_shell", "arbitrary_argv", "arbitrary_host_paths")):
            raise ExecutionCatalogError("execution profile broadens the public process boundary")
        self._schemas: dict[str, dict[str, Any]] = {}
        self._checker = FormatChecker()
        paths = [ERROR_SCHEMA_PATH]
        for name in EXECUTION_TOOL_NAMES:
            paths.extend(
                (
                    f"schemas/v1/tools/{name}.request.schema.json",
                    f"schemas/v1/tools/{name}.result.schema.json",
                )
            )
        for relative in paths:
            schema = _load_json(self.root, relative)
            Draft202012Validator.check_schema(schema)
            self._schemas[relative] = schema

    def list_tools(self) -> tuple[dict[str, Any], ...]:
        result = []
        for name in EXECUTION_TOOL_NAMES:
            request = self._schemas[f"schemas/v1/tools/{name}.request.schema.json"]
            success = self._schemas[f"schemas/v1/tools/{name}.result.schema.json"]
            error = self._schemas[ERROR_SCHEMA_PATH]
            read_only = name in {
                "climax_workspaces_list",
                "climax_execution_capabilities",
                "climax_execution_get",
            }
            result.append(
                {
                    "name": name,
                    "title": _title(name),
                    "description": _description(name),
                    "inputSchema": _public_schema(request),
                    "outputSchema": {
                        "$schema": "https://json-schema.org/draft/2020-12/schema",
                        "oneOf": [_public_schema(success), _public_schema(error)],
                    },
                    "annotations": {
                        "readOnlyHint": read_only,
                        "destructiveHint": name == "climax_execution_cancel",
                        "idempotentHint": True,
                        "openWorldHint": False,
                    },
                    "execution": {"taskSupport": "forbidden"},
                }
            )
        return tuple(result)

    def validate_request(self, name: str, payload: Mapping[str, Any]) -> None:
        self._validate(f"schemas/v1/tools/{name}.request.schema.json", payload)

    def validate_result(self, name: str, payload: Mapping[str, Any]) -> None:
        path = ERROR_SCHEMA_PATH if "error" in payload else f"schemas/v1/tools/{name}.result.schema.json"
        self._validate(path, payload)

    def _validate(self, path: str, payload: Mapping[str, Any]) -> None:
        try:
            schema = self._schemas[path]
        except KeyError as exc:
            raise ExecutionCatalogError("unknown execution tool") from exc
        errors = sorted(
            Draft202012Validator(schema, format_checker=self._checker).iter_errors(payload),
            key=lambda error: list(error.absolute_path),
        )
        if errors:
            raise ExecutionCatalogError(f"{path}: {errors[0].message}")


class ExecutionToolRouter:
    def __init__(self, catalog: ExecutionToolCatalog, service: DeterministicExecutionService) -> None:
        self.catalog = catalog
        self.service = service

    def call(
        self,
        name: str,
        arguments: Mapping[str, Any],
        *,
        context: TrustedExecutionContext,
    ) -> dict[str, Any]:
        if name not in EXECUTION_TOOL_NAMES:
            return self._validated_error(name, arguments, "unsupported_operation", "tool is not approved", False)
        try:
            self.catalog.validate_request(name, arguments)
        except ExecutionCatalogError:
            return self._validated_error(name, arguments, "invalid_request", "tool arguments failed contract validation", False)
        try:
            if name == "climax_workspaces_list":
                data = self.service.list_workspaces(context)
            elif name == "climax_execution_capabilities":
                data = self.service.list_capabilities(context)
            elif name == "climax_execution_submit":
                data = self.service.submit(context, _without_request_id(arguments))
            elif name == "climax_execution_get":
                data = self.service.get(context, str(arguments["operation_id"]))
            elif name == "climax_execution_cancel":
                data = self.service.cancel(context, str(arguments["operation_id"]))
            else:  # pragma: no cover - closed enum above
                raise AssertionError(name)
            result = {
                "schema_version": "1.0",
                "request_id": str(arguments["request_id"]),
                "observed_at": _now(),
                "data": data,
            }
            self.catalog.validate_result(name, result)
            return result
        except ExecutionServiceError as exc:
            return self._validated_error(
                name,
                arguments,
                _map_error(exc.code),
                exc.message,
                exc.code in {"capacity_exhausted", "internal_error"},
            )
        except Exception:
            return self._validated_error(
                name,
                arguments,
                "internal_error",
                "execution tool failed without exposing internal details",
                False,
            )

    def _validated_error(
        self,
        name: str,
        arguments: Mapping[str, Any],
        code: str,
        message: str,
        retryable: bool,
    ) -> dict[str, Any]:
        request_id = arguments.get("request_id")
        if not isinstance(request_id, str) or not request_id:
            request_id = "unbound-request"
        result = {
            "schema_version": "1.0",
            "request_id": request_id,
            "observed_at": _now(),
            "error": {
                "code": code,
                "message": message[:500],
                "retryable": retryable,
                "correlation_id": request_id,
            },
        }
        if name in EXECUTION_TOOL_NAMES:
            self.catalog.validate_result(name, result)
        return result


class ExecutionMcpProtocol:
    """Execution-only MCP protocol requiring a pre-authenticated trusted context.

    This protocol is intentionally not wired into the production read ingress by
    this task. A future deployment may compose it only behind the separately
    reviewed execution resource/scope.
    """

    def __init__(
        self,
        catalog: ExecutionToolCatalog,
        router: ExecutionToolRouter,
        *,
        supported_protocol_versions: frozenset[str] | None = None,
    ) -> None:
        versions = supported_protocol_versions or frozenset({"2025-11-25"})
        if not versions or not versions.issubset(AVAILABLE_PROTOCOL_VERSIONS):
            raise ValueError("supported MCP protocol versions are not exact")
        self.catalog = catalog
        self.router = router
        self.supported_protocol_versions = versions

    def new_session(self, session_id: str) -> McpSession:
        if not session_id or any(ord(char) < 0x21 or ord(char) > 0x7E for char in session_id):
            raise ValueError("MCP session ID must contain visible ASCII characters")
        return McpSession(session_id=session_id)

    def handle(
        self,
        session: McpSession,
        message: Mapping[str, Any],
        *,
        context: TrustedExecutionContext,
    ) -> dict[str, Any] | None:
        request_id = message.get("id")
        is_notification = "id" not in message
        try:
            _validate_message(message)
            method = message["method"]
            if method in {"initialize", "ping", "tools/list", "tools/call"} and is_notification:
                raise ProtocolError(-32600, "Request method requires an id")
            if method == "notifications/initialized" and not is_notification:
                raise ProtocolError(-32600, "Notification method must not include an id")
            params = message.get("params", {})
            if method == "initialize":
                result = self._initialize(session, params)
            elif method == "notifications/initialized":
                _validate_meta_only(params)
                if session.negotiated_version is None:
                    raise ProtocolError(-32600, "Initialize request required")
                session.initialized = True
                return None
            elif method == "ping":
                _validate_meta_only(params)
                result = {}
            elif method == "tools/list":
                _require_initialized(session)
                if set(params) - {"cursor", "_meta"}:
                    raise ProtocolError(-32602, "Tool catalog is not paginated")
                _validate_meta(params)
                if params.get("cursor") not in {None, ""}:
                    raise ProtocolError(-32602, "Tool catalog is not paginated")
                result = {"tools": list(self.catalog.list_tools())}
            elif method == "tools/call":
                _require_initialized(session)
                result = self._call_tool(params, context=context)
            else:
                raise ProtocolError(-32601, "Method not found")
            return {"jsonrpc": JSONRPC, "id": request_id, "result": result}
        except ProtocolError as exc:
            if is_notification:
                raise
            return {"jsonrpc": JSONRPC, "id": request_id, "error": {"code": exc.code, "message": exc.message}}
        except Exception as exc:
            if is_notification:
                raise ProtocolError(-32603, "Internal error") from exc
            return {"jsonrpc": JSONRPC, "id": request_id, "error": {"code": -32603, "message": "Internal error"}}

    def _initialize(self, session: McpSession, params: Mapping[str, Any]) -> dict[str, Any]:
        if session.negotiated_version is not None:
            raise ProtocolError(-32600, "Session already initialized")
        if set(params) - {"protocolVersion", "capabilities", "clientInfo", "_meta"}:
            raise ProtocolError(-32602, "Invalid initialize params")
        if not {"protocolVersion", "capabilities", "clientInfo"}.issubset(params):
            raise ProtocolError(-32602, "Invalid initialize params")
        _validate_meta(params)
        version = params.get("protocolVersion")
        if version not in self.supported_protocol_versions:
            raise ProtocolError(-32602, "Unsupported MCP protocol version")
        if not isinstance(params.get("capabilities"), Mapping):
            raise ProtocolError(-32602, "Invalid client capabilities")
        client_info = params.get("clientInfo")
        if not isinstance(client_info, Mapping) or not isinstance(client_info.get("name"), str) or not isinstance(client_info.get("version"), str):
            raise ProtocolError(-32602, "Invalid clientInfo")
        assert isinstance(version, str)
        session.negotiated_version = version
        return {
            "protocolVersion": version,
            "capabilities": {"tools": {"listChanged": False}},
            "serverInfo": {
                "name": "climax-deterministic-execution",
                "title": "CLImax Deterministic Execution",
                "version": "1.0.0",
                "description": "Typed, capability-scoped deterministic execution lifecycle only.",
            },
            "instructions": "No generic shell, argv, host-path, network-target, crun, credential or Pi-native authority is exposed.",
        }

    def _call_tool(
        self,
        params: Mapping[str, Any],
        *,
        context: TrustedExecutionContext,
    ) -> dict[str, Any]:
        if set(params) - {"name", "arguments", "_meta", "task"} or "name" not in params:
            raise ProtocolError(-32602, "Invalid tool call params")
        _validate_meta(params)
        if "task" in params:
            raise ProtocolError(-32602, "Task-augmented tool execution is not supported")
        name = params.get("name")
        arguments = params.get("arguments", {})
        if not isinstance(name, str) or not isinstance(arguments, Mapping):
            raise ProtocolError(-32602, "Invalid tool call params")
        if name not in EXECUTION_TOOL_NAMES:
            raise ProtocolError(-32602, "Unknown tool")
        payload = self.router.call(name, arguments, context=context)
        text = json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
        return {
            "content": [{"type": "text", "text": text}],
            "structuredContent": payload,
            "isError": "error" in payload,
        }


def _load_json(root: Path, relative: str) -> dict[str, Any]:
    path = root / relative
    try:
        metadata = path.lstat()
    except OSError as exc:
        raise ExecutionCatalogError(f"missing execution catalog file: {relative}") from exc
    if stat.S_ISLNK(metadata.st_mode) or not stat.S_ISREG(metadata.st_mode) or metadata.st_size > MAX_FILE_BYTES:
        raise ExecutionCatalogError(f"invalid execution catalog file: {relative}")
    if not path.resolve(strict=True).is_relative_to(root):
        raise ExecutionCatalogError("execution catalog path escaped root")

    def pairs(items: list[tuple[str, Any]]) -> dict[str, Any]:
        result: dict[str, Any] = {}
        for key, value in items:
            if key in result:
                raise ExecutionCatalogError(f"duplicate JSON member in {relative}: {key}")
            result[key] = value
        return result

    try:
        value = json.loads(path.read_text(encoding="utf-8"), object_pairs_hook=pairs)
    except ExecutionCatalogError:
        raise
    except Exception as exc:
        raise ExecutionCatalogError(f"invalid execution catalog JSON: {relative}") from exc
    if not isinstance(value, dict):
        raise ExecutionCatalogError("execution catalog root must be an object")
    return value


def _public_schema(schema: Mapping[str, Any]) -> dict[str, Any]:
    return {key: value for key, value in schema.items() if key != "$id"}


def _without_request_id(arguments: Mapping[str, Any]) -> dict[str, Any]:
    return {key: value for key, value in arguments.items() if key != "request_id"}


def _validate_message(message: Mapping[str, Any]) -> None:
    if not isinstance(message, Mapping):
        raise ProtocolError(-32600, "Invalid Request")
    if set(message) - {"jsonrpc", "id", "method", "params"}:
        raise ProtocolError(-32600, "Invalid Request")
    if message.get("jsonrpc") != JSONRPC or not isinstance(message.get("method"), str):
        raise ProtocolError(-32600, "Invalid Request")
    if "id" in message and (not isinstance(message["id"], (str, int)) or isinstance(message["id"], bool)):
        raise ProtocolError(-32600, "Invalid Request")
    if "params" in message and not isinstance(message["params"], Mapping):
        raise ProtocolError(-32602, "Invalid params")


def _validate_meta(params: Mapping[str, Any]) -> None:
    if "_meta" in params and not isinstance(params["_meta"], Mapping):
        raise ProtocolError(-32602, "Invalid _meta")


def _validate_meta_only(params: Mapping[str, Any]) -> None:
    if set(params) - {"_meta"}:
        raise ProtocolError(-32602, "Invalid params")
    _validate_meta(params)


def _require_initialized(session: McpSession) -> None:
    if not session.initialized:
        raise ProtocolError(-32002, "MCP session is not initialized")


def _title(name: str) -> str:
    return {
        "climax_workspaces_list": "CLImax Workspaces",
        "climax_execution_capabilities": "CLImax Execution Capabilities",
        "climax_execution_submit": "Submit Deterministic Execution",
        "climax_execution_get": "Get Deterministic Execution",
        "climax_execution_cancel": "Cancel Deterministic Execution",
    }[name]


def _description(name: str) -> str:
    return {
        "climax_workspaces_list": "List only execution workspaces privately owned by the authenticated CLImax principal.",
        "climax_execution_capabilities": "List only reviewed typed deterministic capabilities effective for this execution ingress.",
        "climax_execution_submit": "Submit one typed deterministic capability request. No executable, argv, shell, host path, environment, network target, crun or Pi-native fields are accepted.",
        "climax_execution_get": "Read bounded status/result for an operation owned by the authenticated CLImax principal.",
        "climax_execution_cancel": "Request cancellation of an operation owned by the authenticated CLImax principal.",
    }[name]


def _map_error(code: str) -> str:
    return {
        "invalid_request": "invalid_request",
        "policy_rejected": "forbidden",
        "authority_unverified": "authority_unverified",
        "unauthorized_workspace": "forbidden",
        "operation_not_found": "not_found",
        "idempotency_conflict": "execution_conflict",
        "capacity_exhausted": "backend_unavailable",
        "cancel_failed": "internal_error",
        "internal_error": "internal_error",
    }.get(code, "internal_error")


def _now() -> str:
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


__all__ = [
    "EXECUTION_TOOL_NAMES",
    "ExecutionCatalogError",
    "ExecutionMcpProtocol",
    "ExecutionToolCatalog",
    "ExecutionToolRouter",
]
