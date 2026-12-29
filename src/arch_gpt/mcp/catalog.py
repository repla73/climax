"""Fixed, self-contained MCP tool catalog for the approved read surface."""
from __future__ import annotations

import json
import stat
import urllib.parse
from dataclasses import dataclass
from pathlib import Path
from types import MappingProxyType
from typing import Any, Mapping

from jsonschema import Draft202012Validator, FormatChecker
from referencing import Registry, Resource

PROTOCOL_VERSION = "2025-11-25"
TOOL_NAMES = (
    "project_get_state",
    "task_get",
    "task_list",
    "execution_get_status",
    "receipt_get",
    "review_get_subject",
    "pr_get_ratification_context",
    "audit_log_query",
)
IMPLEMENTED_BACKENDS = frozenset(
    {"project_get_state", "task_get", "receipt_get", "review_get_subject"}
)
TOOL_TITLES = {
    "project_get_state": "Project State",
    "task_get": "Task Contract",
    "task_list": "Task List",
    "execution_get_status": "Execution Status",
    "receipt_get": "Task Receipt",
    "review_get_subject": "Review Subject",
    "pr_get_ratification_context": "PR Ratification Context",
    "audit_log_query": "Audit Log Query",
}
TOOL_DESCRIPTIONS = {
    "project_get_state": "Read the allowlisted project manifest and versioned program-state projection at one immutable Git commit.",
    "task_get": "Read one canonical task contract and optional effective revision at one immutable Git commit.",
    "task_list": "List bounded task identities at one immutable Git commit. The backing source remains fail-closed until implemented.",
    "execution_get_status": "Read redacted normalized backend execution status. The backing source remains fail-closed until founder-approved.",
    "receipt_get": "Read one cumulative task receipt at one immutable Git commit.",
    "review_get_subject": "Read one review request, optional decision, and exact review subject at one immutable Git commit.",
    "pr_get_ratification_context": "Read bounded pull-request ratification context. The backing source remains fail-closed until implemented.",
    "audit_log_query": "Query redacted audit events. The backing store remains fail-closed until implemented.",
}
SCHEMA_PATHS = tuple(
    [
        "schemas/v1/evidence-reference.schema.json",
        "schemas/v1/execution-status.schema.json",
        "schemas/v1/audit-event.schema.json",
        "schemas/v1/error-response.schema.json",
    ]
    + [f"schemas/v1/tools/{name}.request.schema.json" for name in TOOL_NAMES]
    + [f"schemas/v1/tools/{name}.result.schema.json" for name in TOOL_NAMES]
)
PROFILE_PATH = "profiles/mcp/read-only.json"
PROFILE_SCHEMA_PATH = "schemas/v1/mcp-server-profile.schema.json"
MAX_SCHEMA_BYTES = 262_144


class CatalogError(RuntimeError):
    """A deterministic catalog construction failure."""


@dataclass(frozen=True, slots=True)
class ToolDefinition:
    name: str
    title: str
    description: str
    input_schema: Mapping[str, Any]
    output_schema: Mapping[str, Any]
    annotations: Mapping[str, bool]

    def to_mcp(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "title": self.title,
            "description": self.description,
            "inputSchema": _thaw(self.input_schema),
            "outputSchema": _thaw(self.output_schema),
            "annotations": dict(self.annotations),
            "execution": {"taskSupport": "forbidden"},
        }


def _freeze(value: Any) -> Any:
    if isinstance(value, Mapping):
        return MappingProxyType({str(key): _freeze(child) for key, child in value.items()})
    if isinstance(value, list):
        return tuple(_freeze(child) for child in value)
    return value


def _thaw(value: Any) -> Any:
    if isinstance(value, Mapping):
        return {str(key): _thaw(child) for key, child in value.items()}
    if isinstance(value, tuple):
        return [_thaw(child) for child in value]
    return value


def _load_json(
    root: Path, relative: str, *, maximum_bytes: int = MAX_SCHEMA_BYTES
) -> dict[str, Any]:
    root_real = root.resolve(strict=True)
    path = root / relative
    try:
        metadata = path.lstat()
    except OSError as exc:
        raise CatalogError(f"missing catalog file: {relative}") from exc
    if stat.S_ISLNK(metadata.st_mode) or not stat.S_ISREG(metadata.st_mode):
        raise CatalogError(f"catalog file must be a regular non-symlink: {relative}")
    resolved = path.resolve(strict=True)
    if not resolved.is_relative_to(root_real):
        raise CatalogError(f"catalog file escaped repository root: {relative}")
    if metadata.st_size > maximum_bytes:
        raise CatalogError(f"catalog file exceeded size bound: {relative}")

    def pairs(items: list[tuple[str, Any]]) -> dict[str, Any]:
        result: dict[str, Any] = {}
        for key, value in items:
            if key in result:
                raise CatalogError(f"duplicate JSON member in {relative}: {key}")
            result[key] = value
        return result

    try:
        value = json.loads(path.read_text(encoding="utf-8"), object_pairs_hook=pairs)
    except CatalogError:
        raise
    except Exception as exc:
        raise CatalogError(f"invalid UTF-8 JSON catalog file: {relative}") from exc
    if not isinstance(value, dict):
        raise CatalogError(f"catalog root must be an object: {relative}")
    return value


class ReadOnlyToolCatalog:
    """Load exactly eight reviewed tools from fixed repository schema paths."""

    def __init__(self, root: Path) -> None:
        self.root = root.resolve(strict=True)
        profile_schema = _load_json(self.root, PROFILE_SCHEMA_PATH)
        profile = _load_json(self.root, PROFILE_PATH)
        Draft202012Validator.check_schema(profile_schema)
        errors = list(Draft202012Validator(profile_schema).iter_errors(profile))
        if errors:
            raise CatalogError(f"MCP profile failed validation: {errors[0].message}")
        if tuple(profile["tool_names"]) != TOOL_NAMES:
            raise CatalogError("MCP tool order or identity drifted")
        if frozenset(profile["implemented_backends"]) != IMPLEMENTED_BACKENDS:
            raise CatalogError("implemented MCP backend set drifted")
        if frozenset(profile["fail_closed_backends"]) != frozenset(TOOL_NAMES) - IMPLEMENTED_BACKENDS:
            raise CatalogError("fail-closed MCP backend set drifted")

        schemas = {path: _load_json(self.root, path) for path in SCHEMA_PATHS}
        by_id: dict[str, dict[str, Any]] = {}
        resources: list[tuple[str, Resource[Any]]] = []
        for path, schema in schemas.items():
            Draft202012Validator.check_schema(schema)
            identifier = schema.get("$id")
            if not isinstance(identifier, str) or identifier in by_id:
                raise CatalogError(f"schema identifier is missing or duplicated: {path}")
            by_id[identifier] = schema
            resources.append((identifier, Resource.from_contents(schema)))
        self._schemas = schemas
        self._by_id = by_id
        self._registry = Registry().with_resources(resources)
        self._checker = FormatChecker()
        annotations = _freeze(profile["annotations"])
        definitions: dict[str, ToolDefinition] = {}
        for name in TOOL_NAMES:
            input_path = f"schemas/v1/tools/{name}.request.schema.json"
            result_path = f"schemas/v1/tools/{name}.result.schema.json"
            input_schema = self._public_schema(schemas[input_path])
            output_schema = {
                "$schema": "https://json-schema.org/draft/2020-12/schema",
                "type": "object",
                "oneOf": [
                    self._public_schema(schemas[result_path]),
                    self._public_schema(
                        schemas["schemas/v1/error-response.schema.json"]
                    ),
                ],
            }
            definitions[name] = ToolDefinition(
                name=name,
                title=TOOL_TITLES[name],
                description=TOOL_DESCRIPTIONS[name],
                input_schema=_freeze(input_schema),
                output_schema=_freeze(output_schema),
                annotations=annotations,
            )
        self._definitions = MappingProxyType(definitions)
        self.profile = _freeze(profile)

    def list_tools(self) -> tuple[dict[str, Any], ...]:
        return tuple(self._definitions[name].to_mcp() for name in TOOL_NAMES)

    def definition(self, name: str) -> ToolDefinition:
        try:
            return self._definitions[name]
        except KeyError as exc:
            raise CatalogError("tool is not in the approved MCP catalog") from exc

    def validate_request(self, name: str, payload: Mapping[str, Any]) -> None:
        self._validate(f"schemas/v1/tools/{name}.request.schema.json", payload)

    def validate_result(self, name: str, payload: Mapping[str, Any]) -> None:
        path = (
            "schemas/v1/error-response.schema.json"
            if "error" in payload
            else f"schemas/v1/tools/{name}.result.schema.json"
        )
        self._validate(path, payload)

    def _validate(self, path: str, payload: Mapping[str, Any]) -> None:
        validator = Draft202012Validator(
            self._schemas[path], registry=self._registry, format_checker=self._checker
        )
        errors = sorted(
            validator.iter_errors(payload), key=lambda error: list(error.absolute_path)
        )
        if errors:
            raise CatalogError(f"{path}: {errors[0].message}")

    def _public_schema(self, schema: Mapping[str, Any]) -> dict[str, Any]:
        root_id = schema.get("$id")
        if not isinstance(root_id, str):
            raise CatalogError("public MCP schema lacks an absolute identifier")

        def dereference(
            node: Any,
            base_id: str,
            stack: tuple[str, ...] = (),
        ) -> Any:
            if isinstance(node, Mapping):
                current_base = node.get("$id", base_id)
                if not isinstance(current_base, str):
                    raise CatalogError("public MCP schema contains an invalid $id")
                current_base = urllib.parse.urljoin(base_id, current_base)
                if "$ref" in node:
                    if len(node) != 1 or not isinstance(node["$ref"], str):
                        raise CatalogError(
                            "public MCP schema contains an unsupported $ref form"
                        )
                    target_id = urllib.parse.urljoin(current_base, node["$ref"])
                    if target_id in stack:
                        raise CatalogError("public MCP schema reference is cyclic")
                    target = self._by_id.get(target_id)
                    if target is None:
                        raise CatalogError("public MCP schema reference is unknown")
                    return dereference(target, target_id, stack + (target_id,))
                return {
                    key: dereference(value, current_base, stack)
                    for key, value in node.items()
                    if key not in {"$id", "$schema"}
                }
            if isinstance(node, list):
                return [dereference(value, base_id, stack) for value in node]
            return node

        public = dereference(schema, root_id, (root_id,))
        if not isinstance(public, dict):
            raise CatalogError("public MCP schema root is not an object")
        return {
            "$schema": "https://json-schema.org/draft/2020-12/schema",
            **public,
        }


__all__ = [
    "CatalogError",
    "IMPLEMENTED_BACKENDS",
    "PROTOCOL_VERSION",
    "ReadOnlyToolCatalog",
    "TOOL_NAMES",
    "ToolDefinition",
]
