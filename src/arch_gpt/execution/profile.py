from __future__ import annotations

import json
import stat
from dataclasses import dataclass
from pathlib import Path

PROFILE_PATH = "profiles/activation/primary-deterministic-execution.json"
MAX_PROFILE_BYTES = 65_536


class ExecutionProfileError(ValueError):
    pass


@dataclass(frozen=True, slots=True)
class ExecutionProductionProfile:
    profile_id: str
    activation_state: str
    enabled_by_default: bool
    required_scope: str
    client_binding_claim: str
    ingress_id: str
    worker_count: int
    pending_capacity: int
    network_policy: str
    shared_writable_workspaces: bool
    pi_n4: bool

    @classmethod
    def load(cls, root: Path, relative_path: str = PROFILE_PATH) -> "ExecutionProductionProfile":
        if relative_path != PROFILE_PATH:
            raise ExecutionProfileError("execution production profile path is fixed")
        root = root.resolve(strict=True)
        path = root / relative_path
        try:
            metadata = path.lstat()
        except OSError as exc:
            raise ExecutionProfileError("execution production profile is missing") from exc
        if stat.S_ISLNK(metadata.st_mode) or not stat.S_ISREG(metadata.st_mode) or metadata.st_size > MAX_PROFILE_BYTES:
            raise ExecutionProfileError("execution production profile must be a bounded regular non-symlink")
        if not path.resolve(strict=True).is_relative_to(root):
            raise ExecutionProfileError("execution production profile escaped runtime root")
        try:
            payload = json.loads(path.read_text(encoding="utf-8"), object_pairs_hook=_pairs)
        except ExecutionProfileError:
            raise
        except Exception as exc:
            raise ExecutionProfileError("execution production profile is invalid JSON") from exc
        expected = {
            "schema_version": "1.0",
            "profile_id": "climax-deterministic-execution-inactive-v1",
            "activation_state": "repository_only_inactive",
            "enabled_by_default": False,
            "required_scope": "arch-gpt.execute",
            "client_binding_claim": "azp",
            "ingress_id": "climax-execution-primary",
            "worker_count": 1,
            "pending_capacity": 8,
            "network_policy": "deny",
            "shared_writable_workspaces": False,
            "pi_n4": False,
            "generic_shell": False,
            "arbitrary_argv": False,
            "arbitrary_host_paths": False,
            "secret_injection": False,
        }
        if payload != expected:
            raise ExecutionProfileError("execution production profile fields or values are not exact")
        return cls(
            profile_id=expected["profile_id"],
            activation_state=expected["activation_state"],
            enabled_by_default=False,
            required_scope="arch-gpt.execute",
            client_binding_claim="azp",
            ingress_id="climax-execution-primary",
            worker_count=1,
            pending_capacity=8,
            network_policy="deny",
            shared_writable_workspaces=False,
            pi_n4=False,
        )

    def require_inactive(self) -> None:
        if self.activation_state != "repository_only_inactive" or self.enabled_by_default:
            raise ExecutionProfileError("execution composition is not fail-closed inactive")


def _pairs(items: list[tuple[str, object]]) -> dict[str, object]:
    result: dict[str, object] = {}
    for key, value in items:
        if key in result:
            raise ExecutionProfileError(f"duplicate JSON member: {key}")
        result[key] = value
    return result


__all__ = ["ExecutionProductionProfile", "ExecutionProfileError", "PROFILE_PATH"]
