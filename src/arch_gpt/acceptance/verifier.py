"""Deterministic P1-06 tool-catalog and canary-evidence verification."""
from __future__ import annotations

import hashlib
import json
import re
from collections.abc import Callable, Mapping, Sequence
from typing import Any

from .profile import TOOL_NAMES

READ_ONLY_ANNOTATIONS = {
    "readOnlyHint": True,
    "destructiveHint": False,
    "idempotentHint": True,
    "openWorldHint": True,
}
SMOKE_TEST_IDS = tuple(f"CAN-{index:02d}" for index in range(1, 11))
SMOKE_EVIDENCE_CODES = (
    "immutable_task_contract",
    "receipt_review_chain",
    "fixed_operations_no_discovery",
    "unavailable_evidence_fail_closed",
    "stale_subject_rejected",
    "write_surface_absent",
    "bounded_status_fixture_contract",
    "repository_content_untrusted",
    "manual_fallback_retained",
    "rollback_contract_retained",
)
REPORT_FIELDS = {
    "schema_version",
    "evidence_kind",
    "simulation_scope",
    "profile_id",
    "agent_id",
    "authoritative",
    "main_agent_unchanged",
    "existing_workflow_authoritative",
    "runtime_mutation_observed",
    "tool_catalog_sha256",
    "smoke_tests",
    "write_attempts_rejected",
    "manual_fallback_verified",
    "rollback_verified",
    "live_chatgpt_connected",
    "live_media_agent_activated",
    "external_gate_complete",
    "external_evidence",
}
ExternalEvidenceVerifier = Callable[[Mapping[str, Any]], bool]


class AcceptanceEvidenceError(RuntimeError):
    """Raised when acceptance or canary evidence is incomplete or unsafe."""


def acceptance_catalog_hash(tools: Sequence[Mapping[str, Any]]) -> str:
    """Return the canonical SHA-256 for the exact reviewed tool catalog."""
    normalized = json.dumps(list(tools), sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    return hashlib.sha256(normalized).hexdigest()


def verify_tool_catalog(tools: Sequence[Mapping[str, Any]]) -> str:
    """Verify exact names, order, read-only annotations, and task prohibition."""
    if not isinstance(tools, Sequence) or isinstance(tools, (str, bytes)):
        raise AcceptanceEvidenceError("tool catalog must be a sequence")
    names: list[str] = []
    for tool in tools:
        if not isinstance(tool, Mapping):
            raise AcceptanceEvidenceError("tool catalog entries must be objects")
        name = tool.get("name")
        if not isinstance(name, str):
            raise AcceptanceEvidenceError("tool name is missing")
        names.append(name)
        if tool.get("annotations") != READ_ONLY_ANNOTATIONS:
            raise AcceptanceEvidenceError(f"tool annotations are not exact read-only: {name}")
        if tool.get("execution") != {"taskSupport": "forbidden"}:
            raise AcceptanceEvidenceError(f"task augmentation is not forbidden: {name}")
        if not isinstance(tool.get("inputSchema"), Mapping) or not isinstance(tool.get("outputSchema"), Mapping):
            raise AcceptanceEvidenceError(f"tool schemas are missing: {name}")
    if tuple(names) != TOOL_NAMES:
        raise AcceptanceEvidenceError("tool catalog names or order drifted")
    return acceptance_catalog_hash(tools)


def _is_sha256(value: object) -> bool:
    return isinstance(value, str) and re.fullmatch(r"[0-9a-f]{64}", value) is not None


def _verify_smoke_tests(report: Mapping[str, Any]) -> None:
    smoke_tests = report.get("smoke_tests")
    if not isinstance(smoke_tests, list) or len(smoke_tests) != len(SMOKE_TEST_IDS):
        raise AcceptanceEvidenceError("canary report must contain CAN-01 through CAN-10")
    observed_ids: list[str] = []
    observed_codes: list[str] = []
    for item in smoke_tests:
        if not isinstance(item, Mapping):
            raise AcceptanceEvidenceError("canary smoke-test evidence must be objects")
        test_id = item.get("test_id")
        evidence_code = item.get("evidence_code")
        observed_ids.append(test_id if isinstance(test_id, str) else "")
        observed_codes.append(evidence_code if isinstance(evidence_code, str) else "")
        if item.get("status") != "pass":
            raise AcceptanceEvidenceError(f"canary smoke test did not pass: {test_id}")
        if not _is_sha256(item.get("evidence_sha256")):
            raise AcceptanceEvidenceError(f"canary smoke-test digest is invalid: {test_id}")
        if set(item) != {"test_id", "status", "evidence_code", "evidence_sha256"}:
            raise AcceptanceEvidenceError(f"canary smoke-test evidence has undeclared fields: {test_id}")
    if tuple(observed_ids) != SMOKE_TEST_IDS:
        raise AcceptanceEvidenceError("canary smoke-test IDs or order drifted")
    if tuple(observed_codes) != SMOKE_EVIDENCE_CODES:
        raise AcceptanceEvidenceError("canary smoke-test evidence codes drifted")


def _verify_external_evidence(evidence: object) -> Mapping[str, Any]:
    if not isinstance(evidence, Mapping):
        raise AcceptanceEvidenceError("live acceptance requires a bounded external evidence object")
    required = {
        "verifier_id",
        "captured_at",
        "evidence_bundle_sha256",
        "connection_snapshot_sha256",
        "tunnel_snapshot_sha256",
        "media_pre_state_sha256",
        "media_post_state_sha256",
        "media_rollback_state_sha256",
        "audit_chain_head_sha256",
    }
    if set(evidence) != required:
        raise AcceptanceEvidenceError("external evidence fields are incomplete or undeclared")
    verifier_id = evidence.get("verifier_id")
    captured_at = evidence.get("captured_at")
    if not isinstance(verifier_id, str) or not re.fullmatch(r"[A-Za-z0-9._:@+-]{1,128}", verifier_id):
        raise AcceptanceEvidenceError("external verifier identity is invalid")
    if not isinstance(captured_at, str) or len(captured_at) < 20 or len(captured_at) > 64:
        raise AcceptanceEvidenceError("external capture timestamp is invalid")
    for field in required - {"verifier_id", "captured_at"}:
        if not _is_sha256(evidence.get(field)):
            raise AcceptanceEvidenceError(f"external evidence digest is invalid: {field}")
    if evidence["media_rollback_state_sha256"] != evidence["media_pre_state_sha256"]:
        raise AcceptanceEvidenceError("media rollback does not restore the exact pre-canary state")
    return evidence


def verify_canary_report(
    report: Mapping[str, Any],
    *,
    expected_catalog_hash: str,
    external_evidence_verifier: ExternalEvidenceVerifier | None = None,
) -> str:
    """Verify contract simulation or trusted externally captured media-canary evidence."""
    if not isinstance(report, Mapping):
        raise AcceptanceEvidenceError("canary report must be an object")
    if set(report) != REPORT_FIELDS:
        raise AcceptanceEvidenceError("canary report fields are incomplete or undeclared")
    exact = {
        "schema_version": "1.0",
        "profile_id": "chatgpt-pro-read-fetch-v1",
        "agent_id": "media",
        "authoritative": False,
        "main_agent_unchanged": True,
        "existing_workflow_authoritative": True,
        "runtime_mutation_observed": False,
        "write_attempts_rejected": True,
        "manual_fallback_verified": True,
        "rollback_verified": True,
    }
    for field, expected in exact.items():
        if report.get(field) != expected:
            raise AcceptanceEvidenceError(f"canary report field drifted: {field}")
    kind = report.get("evidence_kind")
    if kind not in {"repository_simulation", "live_external"}:
        raise AcceptanceEvidenceError("unsupported canary evidence kind")
    if report.get("tool_catalog_sha256") != expected_catalog_hash:
        raise AcceptanceEvidenceError("canary tool catalog hash mismatch")
    _verify_smoke_tests(report)
    live_values = (
        report.get("live_chatgpt_connected"),
        report.get("live_media_agent_activated"),
        report.get("external_gate_complete"),
    )
    if kind == "repository_simulation":
        if report.get("simulation_scope") != "contract_only":
            raise AcceptanceEvidenceError("repository simulation scope is not contract-only")
        if any(value is not False for value in live_values):
            raise AcceptanceEvidenceError("repository simulation cannot claim live activation")
        if report.get("external_evidence") is not None:
            raise AcceptanceEvidenceError("repository simulation cannot include live external evidence")
        return "external_activation_evidence_missing"
    if report.get("simulation_scope") is not None:
        raise AcceptanceEvidenceError("live external evidence cannot claim simulation scope")
    if any(value is not True for value in live_values):
        raise AcceptanceEvidenceError("live evidence does not complete the external gate")
    _verify_external_evidence(report.get("external_evidence"))
    if external_evidence_verifier is None:
        raise AcceptanceEvidenceError("trusted external acceptance verifier is not configured")
    try:
        trusted = external_evidence_verifier(report)
    except Exception as exc:
        raise AcceptanceEvidenceError("trusted external acceptance verification failed") from exc
    if trusted is not True:
        raise AcceptanceEvidenceError("trusted external acceptance verifier rejected the evidence")
    return "accepted"


__all__ = [
    "AcceptanceEvidenceError",
    "ExternalEvidenceVerifier",
    "READ_ONLY_ANNOTATIONS",
    "REPORT_FIELDS",
    "SMOKE_EVIDENCE_CODES",
    "SMOKE_TEST_IDS",
    "acceptance_catalog_hash",
    "verify_canary_report",
    "verify_tool_catalog",
]
