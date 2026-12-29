"""Detached, operator-signed verification for live P1-06 acceptance evidence."""
from __future__ import annotations

import base64
import binascii
import json
import stat
from collections.abc import Mapping
from pathlib import Path
from typing import Any

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

MAX_REPORT_BYTES = 1_048_576
MAX_SIGNATURE_BYTES = 1_024
MAX_PUBLIC_KEY_BYTES = 16_384


class EvidenceSignatureError(ValueError):
    """Raised when detached live-acceptance evidence is not trusted."""


class DetachedEd25519EvidenceVerifier:
    """Verify one exact canary report against one detached Ed25519 signature."""

    def __init__(self, public_key_path: Path, signature_path: Path) -> None:
        self._public_key = _load_public_key(public_key_path)
        self._signature = _load_signature(signature_path)

    def __call__(self, report: Mapping[str, Any]) -> bool:
        try:
            self._public_key.verify(self._signature, canonical_report_bytes(report))
        except (InvalidSignature, EvidenceSignatureError):
            return False
        except Exception:
            return False
        return True


def canonical_report_bytes(report: Mapping[str, Any]) -> bytes:
    if not isinstance(report, Mapping):
        raise EvidenceSignatureError("canary report must be an object")
    try:
        encoded = json.dumps(dict(report), sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False).encode("utf-8")
    except Exception as exc:
        raise EvidenceSignatureError("canary report is not canonicalizable") from exc
    if len(encoded) > MAX_REPORT_BYTES:
        raise EvidenceSignatureError("canary report exceeds size bound")
    return encoded


def load_report(path: Path) -> dict[str, Any]:
    if not path.is_absolute():
        raise EvidenceSignatureError("canary report path must be absolute")
    try:
        metadata = path.lstat()
    except OSError as exc:
        raise EvidenceSignatureError("canary report is missing") from exc
    if stat.S_ISLNK(metadata.st_mode) or not stat.S_ISREG(metadata.st_mode) or metadata.st_size > MAX_REPORT_BYTES:
        raise EvidenceSignatureError("canary report must be a bounded regular non-symlink file")
    def pairs(items: list[tuple[str, object]]) -> dict[str, object]:
        result: dict[str, object] = {}
        for key, value in items:
            if key in result:
                raise EvidenceSignatureError(f"duplicate canary report member: {key}")
            result[key] = value
        return result
    try:
        value = json.loads(path.read_text(encoding="utf-8"), object_pairs_hook=pairs)
    except EvidenceSignatureError:
        raise
    except Exception as exc:
        raise EvidenceSignatureError("canary report is invalid JSON") from exc
    if not isinstance(value, dict):
        raise EvidenceSignatureError("canary report root must be an object")
    canonical_report_bytes(value)
    return value


def write_canonical_report(report: Mapping[str, Any], destination: Path) -> None:
    if not destination.is_absolute():
        raise EvidenceSignatureError("canonical report destination must be absolute")
    parent = destination.parent
    try:
        if parent.resolve(strict=True) != parent.absolute():
            raise EvidenceSignatureError("report destination parent must not use symlinks")
    except OSError as exc:
        raise EvidenceSignatureError("report destination parent does not exist") from exc
    if destination.exists() and (destination.is_symlink() or not destination.is_file()):
        raise EvidenceSignatureError("report destination must be a regular file")
    temporary = destination.with_name(f".{destination.name}.tmp")
    if temporary.exists():
        temporary.unlink()
    temporary.write_bytes(canonical_report_bytes(report))
    temporary.chmod(0o600)
    temporary.replace(destination)


def _load_public_key(path: Path) -> Ed25519PublicKey:
    if not path.is_absolute():
        raise EvidenceSignatureError("evidence public-key path must be absolute")
    try:
        metadata = path.lstat()
    except OSError as exc:
        raise EvidenceSignatureError("evidence public key is missing") from exc
    if stat.S_ISLNK(metadata.st_mode) or not stat.S_ISREG(metadata.st_mode) or metadata.st_size > MAX_PUBLIC_KEY_BYTES or metadata.st_mode & 0o022:
        raise EvidenceSignatureError("evidence public key is unsafe")
    try:
        key = serialization.load_pem_public_key(path.read_bytes())
    except Exception as exc:
        raise EvidenceSignatureError("evidence public key is invalid") from exc
    if not isinstance(key, Ed25519PublicKey):
        raise EvidenceSignatureError("evidence public key must be Ed25519")
    return key


def _load_signature(path: Path) -> bytes:
    if not path.is_absolute():
        raise EvidenceSignatureError("evidence signature path must be absolute")
    try:
        metadata = path.lstat()
    except OSError as exc:
        raise EvidenceSignatureError("evidence signature is missing") from exc
    if stat.S_ISLNK(metadata.st_mode) or not stat.S_ISREG(metadata.st_mode) or metadata.st_size > MAX_SIGNATURE_BYTES or metadata.st_mode & 0o022:
        raise EvidenceSignatureError("evidence signature is unsafe")
    try:
        signature = base64.b64decode(b"".join(path.read_bytes().split()), validate=True)
    except (binascii.Error, ValueError) as exc:
        raise EvidenceSignatureError("evidence signature is invalid base64") from exc
    if len(signature) != 64:
        raise EvidenceSignatureError("Ed25519 signature must be exactly 64 bytes")
    return signature


__all__ = ["DetachedEd25519EvidenceVerifier", "EvidenceSignatureError", "canonical_report_bytes", "load_report", "write_canonical_report"]
