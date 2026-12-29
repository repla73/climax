"""Strict fixed-path loader for the P1-06 ChatGPT acceptance profile."""
from __future__ import annotations

import json
from dataclasses import dataclass
from pathlib import Path
from typing import Any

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
FUNCTIONAL_TOOLS = ("project_get_state", "task_get", "receipt_get", "review_get_subject")
FAIL_CLOSED_TOOLS = ("task_list", "execution_get_status", "pr_get_ratification_context", "audit_log_query")


class AcceptanceProfileError(RuntimeError):
    """Raised when the fixed acceptance profile is unsafe or inconsistent."""


def _load_json(path: Path, *, maximum_bytes: int = 65_536) -> dict[str, Any]:
    if path.is_symlink() or not path.is_file():
        raise AcceptanceProfileError("acceptance profile must be a regular non-symlink file")
    raw = path.read_bytes()
    if len(raw) > maximum_bytes:
        raise AcceptanceProfileError("acceptance profile exceeds the size limit")

    def pairs(items: list[tuple[str, Any]]) -> dict[str, Any]:
        result: dict[str, Any] = {}
        for key, value in items:
            if key in result:
                raise AcceptanceProfileError(f"duplicate acceptance profile member: {key}")
            result[key] = value
        return result

    try:
        value = json.loads(raw.decode("utf-8"), object_pairs_hook=pairs)
    except AcceptanceProfileError:
        raise
    except Exception as exc:
        raise AcceptanceProfileError("acceptance profile is invalid JSON") from exc
    if not isinstance(value, dict):
        raise AcceptanceProfileError("acceptance profile root must be an object")
    return value


@dataclass(frozen=True, slots=True)
class AcceptanceProfile:
    """Reviewed ChatGPT Pro read/fetch and media-canary boundary."""

    profile_id: str
    verified_at: str
    tool_names: tuple[str, ...]
    functional_tools: tuple[str, ...]
    fail_closed_tools: tuple[str, ...]
    external_gate_complete: bool
    blocking_code: str

    @classmethod
    def load(cls, root: Path) -> "AcceptanceProfile":
        payload = _load_json(root / "profiles/acceptance/chatgpt-pro-read-fetch.json")
        client = payload.get("client")
        connectivity = payload.get("connectivity")
        server = payload.get("server")
        canary = payload.get("canary")
        external = payload.get("external_gate")
        if not all(isinstance(value, dict) for value in (client, connectivity, server, canary, external)):
            raise AcceptanceProfileError("acceptance profile sections are missing")
        exact_top = {
            "schema_version": "1.0",
            "profile_id": "chatgpt-pro-read-fetch-v1",
            "activation_state": "repository_only_unconfigured",
            "official_source": "https://help.openai.com/en/articles/12584461-developer-mode-and-mcp-apps-in-chatgpt",
        }
        for field, expected in exact_top.items():
            if payload.get(field) != expected:
                raise AcceptanceProfileError(f"acceptance profile field drifted: {field}")
        expected_client = {
            "plan": "pro",
            "surface": "chatgpt_web",
            "developer_mode_required": True,
            "permission_mode": "read_fetch_only",
            "full_mcp_write_available": False,
            "agent_mode_supported": False,
            "deep_research_mode": "read_fetch_only",
            "tool_snapshot_refresh_required": True,
        }
        if client != expected_client:
            raise AcceptanceProfileError("ChatGPT client capability boundary drifted")
        expected_connectivity = {
            "remote_mcp_required": True,
            "private_server_transport": "openai_secure_mcp_tunnel",
            "loopback_backend_required": True,
            "public_ingress_allowed": False,
            "nginx_changes_allowed": False,
            "reserved_ports_forbidden": ["8778-8878"],
        }
        if connectivity != expected_connectivity:
            raise AcceptanceProfileError("private connectivity boundary drifted")
        tool_names = tuple(server.get("tool_names", ()))
        functional = tuple(server.get("functional_tools", ()))
        fail_closed = tuple(server.get("fail_closed_tools", ()))
        if server.get("protocol_version") != "2025-11-25" or server.get("endpoint_path") != "/mcp":
            raise AcceptanceProfileError("MCP protocol or endpoint drifted")
        if tool_names != TOOL_NAMES or functional != FUNCTIONAL_TOOLS or fail_closed != FAIL_CLOSED_TOOLS:
            raise AcceptanceProfileError("reviewed tool partition drifted")
        if server.get("write_tools") != []:
            raise AcceptanceProfileError("write tools are forbidden")
        expected_canary = {
            "agent_id": "media",
            "authoritative": False,
            "workspace_isolation_required": True,
            "skill_package": "canary/media-agent/skills/arch-gpt-read-only/SKILL.md",
            "skill_installed": False,
            "runtime_activated": False,
            "main_agent_unchanged": True,
            "existing_workflow_authoritative": True,
            "manual_fallback_retained": True,
        }
        if canary != expected_canary:
            raise AcceptanceProfileError("media-canary non-activation boundary drifted")
        if external.get("completed") is not False or external.get("blocking_code") != "external_activation_evidence_missing":
            raise AcceptanceProfileError("repository profile must not claim live acceptance")
        for field in (
            "live_chatgpt_connection_required",
            "secure_tunnel_configuration_required",
            "live_credentials_required",
            "founder_owned_ui_action_required",
        ):
            if external.get(field) is not True:
                raise AcceptanceProfileError(f"external gate requirement missing: {field}")
        verified_at = payload.get("verified_at")
        if not isinstance(verified_at, str) or len(verified_at) != 10:
            raise AcceptanceProfileError("verified_at must be an ISO date")
        return cls(
            profile_id="chatgpt-pro-read-fetch-v1",
            verified_at=verified_at,
            tool_names=tool_names,
            functional_tools=functional,
            fail_closed_tools=fail_closed,
            external_gate_complete=False,
            blocking_code="external_activation_evidence_missing",
        )


__all__ = [
    "AcceptanceProfile",
    "AcceptanceProfileError",
    "FAIL_CLOSED_TOOLS",
    "FUNCTIONAL_TOOLS",
    "TOOL_NAMES",
]
