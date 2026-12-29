"""Operator CLI for P1-06A preflight, evidence, and rollback snapshots."""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import stat
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from arch_gpt.acceptance import verify_canary_report, verify_tool_catalog
from arch_gpt.acceptance.verifier import SMOKE_EVIDENCE_CODES, SMOKE_TEST_IDS
from arch_gpt.mcp import ReadOnlyToolCatalog

from .app import build_runtime
from .config import LiveActivationProfile
from .evidence import DetachedEd25519EvidenceVerifier, load_report, write_canonical_report

MAX_SNAPSHOT_FILES = 10_000
MAX_SNAPSHOT_BYTES = 64 * 1024 * 1024
MAX_AGENT_ENVELOPE_BYTES = 2 * 1024 * 1024


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--root", type=Path, required=True)
    sub = parser.add_subparsers(dest="command", required=True)
    sub.add_parser("preflight")
    sub.add_parser("catalog-hash")
    canonicalize = sub.add_parser("canonicalize-report")
    canonicalize.add_argument("--report", type=Path, required=True)
    canonicalize.add_argument("--output", type=Path, required=True)
    extract = sub.add_parser("extract-smoke-evidence")
    extract.add_argument("--agent-envelope", type=Path, required=True)
    extract.add_argument("--output", type=Path, required=True)
    verify = sub.add_parser("verify-report")
    verify.add_argument("--report", type=Path, required=True)
    verify.add_argument("--signature", type=Path, required=True)
    assemble = sub.add_parser("assemble-report")
    for name in ("smoke-evidence", "evidence-bundle", "connection-snapshot", "tunnel-snapshot", "media-pre-state", "media-post-state", "media-rollback-state"):
        assemble.add_argument(f"--{name}", type=Path, required=True)
    assemble.add_argument("--audit-chain-head", required=True)
    assemble.add_argument("--verifier-id", required=True)
    assemble.add_argument("--captured-at")
    assemble.add_argument("--output", type=Path, required=True)
    snapshot = sub.add_parser("snapshot")
    snapshot.add_argument("--path", type=Path, required=True)
    snapshot.add_argument("--output", type=Path)
    args = parser.parse_args(argv)
    root = args.root.resolve(strict=True)
    if args.command == "preflight":
        runtime = build_runtime(root)
        try:
            payload = {"status": "pass", "profile_id": runtime.profile.profile_id, "backend": f"{runtime.profile.backend_bind}:{runtime.profile.service_port}", "workers": runtime.profile.runtime_workers, "repository": runtime.profile.repository, "project_id": runtime.profile.project_id, "audit_sequence": runtime.audit_log.sequence, "audit_chain_head_sha256": runtime.audit_log.head_hash, "external_gate_complete": False}
        finally:
            runtime.close()
        _print(payload)
        return 0
    if args.command == "catalog-hash":
        _print({"tool_catalog_sha256": verify_tool_catalog(ReadOnlyToolCatalog(root).list_tools())})
        return 0
    if args.command == "canonicalize-report":
        write_canonical_report(load_report(args.report.resolve()), args.output.resolve())
        _print({"status": "pass", "output": str(args.output.resolve())})
        return 0
    if args.command == "extract-smoke-evidence":
        envelope = _read_json_file(args.agent_envelope.resolve(strict=True), maximum_bytes=MAX_AGENT_ENVELOPE_BYTES)
        smoke = _extract_smoke_from_agent_envelope(envelope)
        _write_json(args.output.resolve(), {"smoke_tests": smoke})
        _print({"status": "pass", "output": str(args.output.resolve()), "smoke_tests": len(smoke)})
        return 0
    if args.command == "verify-report":
        profile = LiveActivationProfile.load(root)
        secrets = profile.resolve_environment(os.environ)
        report = load_report(args.report.resolve())
        catalog_hash = verify_tool_catalog(ReadOnlyToolCatalog(root).list_tools())
        verifier = DetachedEd25519EvidenceVerifier(secrets.evidence_public_key_path, args.signature.resolve())
        result = verify_canary_report(report, expected_catalog_hash=catalog_hash, external_evidence_verifier=verifier)
        if result != "accepted":
            raise RuntimeError(f"live report was not accepted: {result}")
        _print({"status": "accepted", "tool_catalog_sha256": catalog_hash})
        return 0
    if args.command == "assemble-report":
        smoke = _read_json_file(args.smoke_evidence.resolve(strict=True)).get("smoke_tests")
        _validate_smoke_tests(smoke)
        catalog_hash = verify_tool_catalog(ReadOnlyToolCatalog(root).list_tools())
        audit_head = args.audit_chain_head
        if not _is_sha256(audit_head):
            raise ValueError("audit chain head must be a lowercase SHA-256 digest")
        pre_hash = _file_sha256(args.media_pre_state.resolve(strict=True))
        rollback_hash = _file_sha256(args.media_rollback_state.resolve(strict=True))
        if pre_hash != rollback_hash:
            raise ValueError("media rollback state does not match the exact pre-canary state")
        report = {
            "schema_version": "1.0", "evidence_kind": "live_external", "simulation_scope": None,
            "profile_id": "chatgpt-pro-read-fetch-v1", "agent_id": "media", "authoritative": False,
            "main_agent_unchanged": True, "existing_workflow_authoritative": True,
            "runtime_mutation_observed": False, "tool_catalog_sha256": catalog_hash,
            "smoke_tests": smoke, "write_attempts_rejected": True, "manual_fallback_verified": True,
            "rollback_verified": True, "live_chatgpt_connected": True,
            "live_media_agent_activated": True, "external_gate_complete": True,
            "external_evidence": {
                "verifier_id": args.verifier_id,
                "captured_at": args.captured_at or datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
                "evidence_bundle_sha256": _file_sha256(args.evidence_bundle.resolve(strict=True)),
                "connection_snapshot_sha256": _file_sha256(args.connection_snapshot.resolve(strict=True)),
                "tunnel_snapshot_sha256": _file_sha256(args.tunnel_snapshot.resolve(strict=True)),
                "media_pre_state_sha256": pre_hash,
                "media_post_state_sha256": _file_sha256(args.media_post_state.resolve(strict=True)),
                "media_rollback_state_sha256": rollback_hash,
                "audit_chain_head_sha256": audit_head,
            },
        }
        write_canonical_report(report, args.output.resolve())
        _print({"status": "assembled_untrusted_until_signed", "output": str(args.output.resolve()), "tool_catalog_sha256": catalog_hash})
        return 0
    if args.command == "snapshot":
        payload = snapshot_tree(args.path.resolve(strict=True))
        if args.output is not None:
            _write_json(args.output.resolve(), payload)
        _print(payload)
        return 0
    raise RuntimeError("unreachable command")


def _extract_smoke_from_agent_envelope(envelope: dict[str, Any]) -> list[dict[str, Any]]:
    if envelope.get("ok") is not True or envelope.get("status") != "ok":
        raise ValueError("OpenClaw agent envelope is not successful")
    final = envelope.get("final")
    payloads = envelope.get("payloads")
    if not isinstance(final, str) or not final or len(final.encode("utf-8")) > 1_048_576:
        raise ValueError("OpenClaw final text is missing or oversized")
    if not isinstance(payloads, list) or len(payloads) != 1 or not isinstance(payloads[0], dict) or payloads[0].get("text") != final:
        raise ValueError("OpenClaw payload and final text are not one exact value")
    try:
        result = json.loads(final, object_pairs_hook=_reject_duplicate_pairs)
    except ValueError:
        raise
    except Exception as exc:
        raise ValueError("OpenClaw final text is not exact JSON") from exc
    if not isinstance(result, dict) or set(result) != {"smoke_tests"}:
        raise ValueError("OpenClaw final JSON must contain only smoke_tests")
    smoke = result.get("smoke_tests")
    _validate_smoke_tests(smoke)
    return smoke


def snapshot_tree(root: Path) -> dict[str, Any]:
    if not root.is_dir() or root.is_symlink():
        raise ValueError("snapshot root must be a regular directory")
    digest = hashlib.sha256()
    total_bytes = count = 0
    for path in sorted(root.rglob("*"), key=lambda item: item.as_posix()):
        relative = path.relative_to(root).as_posix()
        metadata = path.lstat()
        if stat.S_ISLNK(metadata.st_mode):
            raise ValueError(f"snapshot contains a symlink: {relative}")
        if stat.S_ISDIR(metadata.st_mode):
            digest.update(f"D\0{relative}\0".encode())
            continue
        if not stat.S_ISREG(metadata.st_mode):
            raise ValueError(f"snapshot contains a non-regular entry: {relative}")
        count += 1
        total_bytes += metadata.st_size
        if count > MAX_SNAPSHOT_FILES or total_bytes > MAX_SNAPSHOT_BYTES:
            raise ValueError("snapshot exceeds file or byte bounds")
        file_hash = hashlib.sha256(path.read_bytes()).hexdigest()
        digest.update(f"F\0{relative}\0{metadata.st_mode & 0o777:o}\0{file_hash}\0".encode())
    return {"schema_version": "1.0", "root": str(root), "file_count": count, "total_bytes": total_bytes, "tree_sha256": digest.hexdigest()}


def _reject_duplicate_pairs(items: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in items:
        if key in result:
            raise ValueError(f"duplicate JSON evidence member: {key}")
        result[key] = value
    return result


def _read_json_file(path: Path, *, maximum_bytes: int = 1_048_576) -> dict[str, Any]:
    if path.is_symlink() or not path.is_file() or path.stat().st_size > maximum_bytes:
        raise ValueError("JSON evidence must be a bounded regular non-symlink file")
    try:
        value = json.loads(path.read_text(encoding="utf-8"), object_pairs_hook=_reject_duplicate_pairs)
    except ValueError:
        raise
    except Exception as exc:
        raise ValueError("JSON evidence is invalid") from exc
    if not isinstance(value, dict):
        raise ValueError("JSON evidence root must be an object")
    return value


def _validate_smoke_tests(value: object) -> None:
    if not isinstance(value, list) or len(value) != 10:
        raise ValueError("smoke evidence must contain exactly ten items")
    for index, item in enumerate(value):
        if not isinstance(item, dict) or set(item) != {"test_id", "status", "evidence_code", "evidence_sha256"}:
            raise ValueError("smoke evidence fields are not exact")
        if item["test_id"] != SMOKE_TEST_IDS[index] or item["evidence_code"] != SMOKE_EVIDENCE_CODES[index]:
            raise ValueError("smoke evidence IDs, order, or codes drifted")
        if item["status"] != "pass" or not _is_sha256(item["evidence_sha256"]):
            raise ValueError("smoke evidence is not a passing SHA-256-bound item")


def _is_sha256(value: object) -> bool:
    return isinstance(value, str) and len(value) == 64 and all(char in "0123456789abcdef" for char in value)


def _file_sha256(path: Path) -> str:
    if path.is_symlink() or not path.is_file() or path.stat().st_size > MAX_SNAPSHOT_BYTES:
        raise ValueError(f"evidence path must be a bounded regular non-symlink file: {path}")
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _write_json(destination: Path, payload: dict[str, Any]) -> None:
    if not destination.is_absolute() or destination.parent.resolve(strict=True) != destination.parent.absolute():
        raise ValueError("snapshot output path is unsafe")
    temporary = destination.with_name(f".{destination.name}.tmp")
    temporary.write_text(json.dumps(payload, sort_keys=True, separators=(",", ":")) + "\n", encoding="utf-8")
    temporary.chmod(0o600)
    temporary.replace(destination)


def _print(payload: dict[str, Any]) -> None:
    print(json.dumps(payload, sort_keys=True, separators=(",", ":")))


if __name__ == "__main__":
    raise SystemExit(main())
