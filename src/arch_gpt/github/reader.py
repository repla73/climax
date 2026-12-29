"""Allowlisted semantic GitHub evidence reads."""

from __future__ import annotations

import hashlib
import json
import re
import urllib.parse
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Mapping

import yaml
from jsonschema import Draft202012Validator, FormatChecker
from referencing import Registry, Resource
from yaml.resolver import BaseResolver

from .errors import ReaderError
from .transport import RepositoryFile, RepositoryTransport

SHA = re.compile(r"^[0-9a-f]{40}$")
IDENT = re.compile(r"^[A-Za-z0-9._:/@+-]{1,200}$")
SEGMENT = re.compile(r"^[A-Za-z0-9._:@+-]{1,200}$")
ATTEMPT = re.compile(r"^attempt-[0-9]{3}$")
REVISION_SUFFIX = re.compile(r"(?:^|-)revision-([0-9]{3})$")
YAML_BLOCK = re.compile(r"```ya?ml\s*\n(.*?)\n```", re.S | re.I)
ERRORS = {
    "invalid_request",
    "not_found",
    "forbidden",
    "authority_unverified",
    "unsupported_operation",
    "stale_subject",
    "backend_unavailable",
    "internal_error",
}


class UniqueKeyLoader(yaml.SafeLoader):
    """Safe YAML loader that rejects duplicate mapping keys."""


def _construct_unique_mapping(
    loader: UniqueKeyLoader, node: yaml.nodes.MappingNode, deep: bool = False
) -> dict[Any, Any]:
    mapping: dict[Any, Any] = {}
    for key_node, value_node in node.value:
        key = loader.construct_object(key_node, deep=deep)
        try:
            duplicate = key in mapping
        except TypeError as exc:
            raise ValueError("YAML mapping key is not hashable") from exc
        if duplicate:
            raise ValueError(f"duplicate YAML member: {key!r}")
        mapping[key] = loader.construct_object(value_node, deep=deep)
    return mapping


UniqueKeyLoader.add_constructor(BaseResolver.DEFAULT_MAPPING_TAG, _construct_unique_mapping)


@dataclass(frozen=True, slots=True)
class RepositoryPolicy:
    """Server-owned repository, path, and evidence constraints."""

    project_repositories: Mapping[str, str]
    max_file_bytes: int = 1_000_000
    github_web_base_url: str = "https://github.com"

    def repository(self, repository: str, project_id: str | None = None) -> None:
        bound = self.project_repositories.get(repository)
        if bound is None:
            raise ReaderError("forbidden", "repository is not allowlisted")
        if project_id is not None and bound != project_id:
            raise ReaderError(
                "authority_unverified", "project and repository binding did not match"
            )

    @staticmethod
    def segment(value: Any, field: str) -> str:
        if (
            not isinstance(value, str)
            or value in {".", ".."}
            or not SEGMENT.fullmatch(value)
        ):
            raise ReaderError("invalid_request", f"{field} is invalid")
        return value

    @staticmethod
    def attempt(value: Any) -> str:
        if not isinstance(value, str) or not ATTEMPT.fullmatch(value):
            raise ReaderError("invalid_request", "attempt_id is invalid")
        return value

    @staticmethod
    def commit(value: Any, field: str) -> str:
        if not isinstance(value, str) or not SHA.fullmatch(value):
            raise ReaderError(
                "invalid_request",
                f"{field} must be an immutable 40-character commit SHA",
            )
        return value

    @staticmethod
    def revision_filename(revision_id: str) -> str:
        match = REVISION_SUFFIX.search(revision_id)
        if match is None:
            raise ReaderError(
                "invalid_request",
                "revision_id must end with the canonical revision-NNN suffix",
            )
        return f"revision-{match.group(1)}.md"

    def verify_evidence_url(
        self, repository: str, commit_sha: str, path: str, url: str
    ) -> None:
        expected_prefix = (
            f"{self.github_web_base_url.rstrip('/')}/{repository}/blob/{commit_sha}/"
        )
        if not url.startswith(expected_prefix):
            raise ReaderError(
                "stale_subject", "transport evidence was not bound to the requested commit"
            )
        if urllib.parse.unquote(url[len(expected_prefix) :]) != path:
            raise ReaderError(
                "authority_unverified", "transport evidence URL contained a different path"
            )


class ContractValidator:
    """Validate requests, results, and errors against committed contracts."""

    def __init__(self, root: Path) -> None:
        self.root = root
        schemas: dict[str, Any] = {}
        for path in sorted((root / "schemas/v1").rglob("*.schema.json")):
            schema = self._json(path)
            Draft202012Validator.check_schema(schema)
            if isinstance(schema.get("$id"), str):
                schemas[schema["$id"]] = schema
        self.registry = Registry().with_resources(
            (key, Resource.from_contents(value)) for key, value in schemas.items()
        )
        self.checker = FormatChecker()

    @staticmethod
    def _json(path: Path) -> Any:
        def pairs(items: list[tuple[str, Any]]) -> dict[str, Any]:
            result: dict[str, Any] = {}
            for key, value in items:
                if key in result:
                    raise ValueError(f"duplicate JSON member: {key}")
                result[key] = value
            return result

        return json.loads(path.read_text(encoding="utf-8"), object_pairs_hook=pairs)

    def validate(
        self, schema_path: str, payload: Mapping[str, Any], *, request: bool
    ) -> None:
        try:
            schema = self._json(self.root / schema_path)
            validator = Draft202012Validator(
                schema, registry=self.registry, format_checker=self.checker
            )
            errors = sorted(
                validator.iter_errors(payload), key=lambda error: list(error.absolute_path)
            )
        except Exception as exc:
            raise ReaderError(
                "internal_error", "contract validation could not be initialized"
            ) from exc
        if errors:
            code = "invalid_request" if request else "internal_error"
            raise ReaderError(code, f"contract validation failed: {errors[0].message}")


class GitHubEvidenceReader:
    """Four bounded semantic reads over exact GitHub evidence."""

    OPERATIONS = {
        "project_get_state",
        "task_get",
        "receipt_get",
        "review_get_subject",
    }

    def __init__(
        self,
        *,
        transport: RepositoryTransport,
        policy: RepositoryPolicy,
        contracts: ContractValidator,
        clock: Callable[[], datetime] | None = None,
    ) -> None:
        self.transport = transport
        self.policy = policy
        self.contracts = contracts
        self.clock = clock or (lambda: datetime.now(timezone.utc))

    def handle(self, operation: str, request: Mapping[str, Any]) -> dict[str, Any]:
        request_id = request.get("request_id") if isinstance(request, Mapping) else None
        if not isinstance(request_id, str) or not IDENT.fullmatch(request_id):
            request_id = "unbound-request"
        try:
            if operation not in self.OPERATIONS:
                raise ReaderError(
                    "unsupported_operation", "GitHub reader does not support this operation"
                )
            result = getattr(self, operation)(dict(request))
            self.contracts.validate(
                f"schemas/v1/tools/{operation}.result.schema.json",
                result,
                request=False,
            )
            return result
        except ReaderError as exc:
            return self.error(request_id, exc)
        except Exception:
            return self.error(
                request_id,
                ReaderError(
                    "internal_error", "reader failed without exposing internal details"
                ),
            )

    def project_get_state(self, request: dict[str, Any]) -> dict[str, Any]:
        self._validate_request("project_get_state", request)
        repository = request["repository"]
        project_id = request["project_id"]
        commit_sha = self.policy.commit(request["commit_sha"], "commit_sha")
        self.policy.repository(repository, project_id)

        manifest_file = self._read(repository, commit_sha, "project/manifest.yaml")
        state_file = self._read(repository, commit_sha, "project/program-state.yaml")
        manifest = self._yaml(manifest_file)
        state = self._yaml(state_file)
        if (
            manifest.get("project_id") != project_id
            or state.get("project_id") != project_id
            or manifest.get("repository", {}).get("slug") != repository
        ):
            raise ReaderError(
                "authority_unverified", "project evidence binding did not match"
            )

        manifest_ref = self._evidence(manifest_file)
        state_ref = self._evidence(state_file)
        data = {
            "project_id": project_id,
            "repository": repository,
            "status": self._required(state, "status"),
            "current_phase": self._required(state, "current_phase"),
            "next_phase": self._required(state, "next_phase"),
            "implementation_status": self._required(state, "implementation_status"),
            "manifest": manifest_ref,
            "program_state": state_ref,
        }
        return self._result(request, data, [manifest_ref, state_ref])

    def task_get(self, request: dict[str, Any]) -> dict[str, Any]:
        self._validate_request("task_get", request)
        repository = request["repository"]
        task_id = self.policy.segment(request["task_id"], "task_id")
        revision_id = request["revision_id"]
        task_commit = self.policy.commit(request["task_commit"], "task_commit")
        self.policy.repository(repository)
        if revision_id is not None:
            revision_id = self.policy.segment(revision_id, "revision_id")

        task_file = self._read(
            repository, task_commit, f"claw/bridge/tasks/{task_id}/task.md"
        )
        task_metadata = self._fenced(task_file)
        self._match(task_metadata, "task_id", task_id)
        if "repository" in task_metadata:
            self._match(task_metadata, "repository", repository)

        task_ref = self._evidence(task_file)
        effective_ref = task_ref
        effective_metadata = task_metadata
        provenance = [task_ref]
        if revision_id is not None:
            revision_filename = self.policy.revision_filename(revision_id)
            revision_file = self._read(
                repository,
                task_commit,
                f"claw/bridge/tasks/{task_id}/revisions/{revision_filename}",
            )
            revision_metadata = self._fenced(revision_file)
            self._match(revision_metadata, "task_id", task_id)
            self._match(revision_metadata, "revision_id", revision_id)
            if "repository" in revision_metadata:
                self._match(revision_metadata, "repository", repository)
            effective_ref = self._evidence(revision_file)
            effective_metadata = {**task_metadata, **revision_metadata}
            provenance.append(effective_ref)

        branch = effective_metadata.get("branch")
        base_commit = effective_metadata.get("base_commit")
        if (
            not isinstance(branch, str)
            or not branch
            or not isinstance(base_commit, str)
            or not SHA.fullmatch(base_commit)
        ):
            raise ReaderError(
                "authority_unverified", "task branch or base commit was invalid"
            )
        data = {
            "task_id": task_id,
            "revision_id": revision_id,
            "branch": branch,
            "base_commit": base_commit,
            "task_contract": task_ref,
            "effective_contract": effective_ref,
        }
        return self._result(request, data, provenance)

    def receipt_get(self, request: dict[str, Any]) -> dict[str, Any]:
        self._validate_request("receipt_get", request)
        repository = request["repository"]
        task_id = self.policy.segment(request["task_id"], "task_id")
        attempt_id = self.policy.attempt(request["attempt_id"])
        receipt_commit = self.policy.commit(request["receipt_commit"], "receipt_commit")
        self.policy.repository(repository)

        receipt_file = self._read(
            repository,
            receipt_commit,
            f"claw/bridge/tasks/{task_id}/attempts/{attempt_id}/receipt.json",
        )
        receipt = self._json(receipt_file)
        self._match(receipt, "task_id", task_id)
        if "repository" in receipt:
            self._match(receipt, "repository", repository)
        if receipt.get("attempt_id", receipt.get("attempt")) != attempt_id:
            raise ReaderError(
                "stale_subject", "receipt attempt did not match requested evidence"
            )
        status = receipt.get("status")
        implementation_subject = receipt.get("implementation_subject")
        if (
            not isinstance(status, str)
            or not IDENT.fullmatch(status)
            or (
                implementation_subject is not None
                and (
                    not isinstance(implementation_subject, str)
                    or not SHA.fullmatch(implementation_subject)
                )
            )
        ):
            raise ReaderError(
                "authority_unverified",
                "receipt status or implementation subject was invalid",
            )
        receipt_ref = self._evidence(receipt_file)
        return self._result(
            request,
            {
                "task_id": task_id,
                "attempt_id": attempt_id,
                "status": status,
                "implementation_subject": implementation_subject,
                "receipt": receipt_ref,
            },
            [receipt_ref],
        )

    def review_get_subject(self, request: dict[str, Any]) -> dict[str, Any]:
        self._validate_request("review_get_subject", request)
        repository = request["repository"]
        review_id = self.policy.segment(request["review_id"], "review_id")
        review_commit = self.policy.commit(request["review_commit"], "review_commit")
        self.policy.repository(repository)

        request_file = self._read(
            repository,
            review_commit,
            f"claw/bridge/reviews/{review_id}/request.md",
        )
        request_metadata = self._fenced(request_file)
        self._match(request_metadata, "review_id", review_id)
        if "repository" in request_metadata:
            self._match(request_metadata, "repository", repository)

        task_id = request_metadata.get("task_id")
        implementation_subject = request_metadata.get("implementation_subject")
        subject_commit = request_metadata.get("subject_commit") or implementation_subject
        if (
            not isinstance(task_id, str)
            or not IDENT.fullmatch(task_id)
            or not isinstance(subject_commit, str)
            or not SHA.fullmatch(subject_commit)
            or (
                implementation_subject is not None
                and (
                    not isinstance(implementation_subject, str)
                    or not SHA.fullmatch(implementation_subject)
                )
            )
        ):
            raise ReaderError(
                "authority_unverified", "review identity or subject was invalid"
            )

        request_ref = self._evidence(request_file)
        decision_ref = None
        verdict = None
        try:
            decision_file = self._read(
                repository,
                review_commit,
                f"claw/bridge/reviews/{review_id}/decision.md",
            )
        except ReaderError as exc:
            if exc.code != "not_found":
                raise
        else:
            decision_metadata = self._fenced(decision_file)
            if "review_id" in decision_metadata:
                self._match(decision_metadata, "review_id", review_id)
            if "task_id" in decision_metadata:
                self._match(decision_metadata, "task_id", task_id)
            if "repository" in decision_metadata:
                self._match(decision_metadata, "repository", repository)
            if "subject_commit" in decision_metadata:
                self._match(decision_metadata, "subject_commit", subject_commit)
            if "implementation_subject" in decision_metadata:
                expected_implementation = implementation_subject or subject_commit
                self._match(
                    decision_metadata,
                    "implementation_subject",
                    expected_implementation,
                )
            verdict = decision_metadata.get("verdict", decision_metadata.get("status"))
            if verdict not in {
                "pass",
                "revision_required",
                "blocked",
                "rejected",
            }:
                raise ReaderError(
                    "authority_unverified", "review decision verdict was invalid"
                )
            decision_ref = self._evidence(decision_file)

        data = {
            "review_id": review_id,
            "task_id": task_id,
            "subject_commit": subject_commit,
            "implementation_subject": implementation_subject,
            "verdict": verdict,
            "request": request_ref,
            "decision": decision_ref,
        }
        provenance = [request_ref]
        if decision_ref is not None:
            provenance.append(decision_ref)
        return self._result(request, data, provenance)

    def _validate_request(self, operation: str, request: dict[str, Any]) -> None:
        self.contracts.validate(
            f"schemas/v1/tools/{operation}.request.schema.json",
            request,
            request=True,
        )

    def _read(self, repository: str, commit_sha: str, path: str) -> RepositoryFile:
        file = self.transport.read_file(repository, commit_sha, path)
        if file.repository != repository or file.path != path:
            raise ReaderError(
                "authority_unverified", "transport returned different repository evidence"
            )
        if file.commit_sha != commit_sha:
            raise ReaderError("stale_subject", "transport evidence used a different commit")
        self.policy.verify_evidence_url(repository, commit_sha, path, file.html_url)
        if len(file.content) > self.policy.max_file_bytes:
            raise ReaderError(
                "authority_unverified", "repository evidence exceeded the configured limit"
            )
        return file

    @staticmethod
    def _json(file: RepositoryFile) -> dict[str, Any]:
        def pairs(items: list[tuple[str, Any]]) -> dict[str, Any]:
            result: dict[str, Any] = {}
            for key, value in items:
                if key in result:
                    raise ReaderError(
                        "authority_unverified", f"duplicate JSON member in {file.path}"
                    )
                result[key] = value
            return result

        try:
            value = json.loads(file.content.decode("utf-8"), object_pairs_hook=pairs)
        except ReaderError:
            raise
        except Exception as exc:
            raise ReaderError(
                "authority_unverified", f"{file.path} was not valid UTF-8 JSON"
            ) from exc
        if not isinstance(value, dict):
            raise ReaderError(
                "authority_unverified", f"{file.path} did not contain an object"
            )
        return value

    @staticmethod
    def _load_yaml(text: str, path: str) -> dict[str, Any]:
        try:
            value = yaml.load(text, Loader=UniqueKeyLoader)
        except Exception as exc:
            raise ReaderError(
                "authority_unverified", f"{path} metadata was invalid"
            ) from exc
        if not isinstance(value, dict):
            raise ReaderError(
                "authority_unverified", f"{path} metadata was not an object"
            )
        return value

    @classmethod
    def _yaml(cls, file: RepositoryFile) -> dict[str, Any]:
        try:
            text = file.content.decode("utf-8")
        except UnicodeDecodeError as exc:
            raise ReaderError(
                "authority_unverified", f"{file.path} was not valid UTF-8 YAML"
            ) from exc
        return cls._load_yaml(text, file.path)

    @classmethod
    def _fenced(cls, file: RepositoryFile) -> dict[str, Any]:
        try:
            text = file.content.decode("utf-8")
        except UnicodeDecodeError as exc:
            raise ReaderError(
                "authority_unverified", f"{file.path} was not valid UTF-8"
            ) from exc
        match = YAML_BLOCK.search(text)
        if match is None:
            raise ReaderError(
                "authority_unverified", f"{file.path} lacked bounded YAML metadata"
            )
        return cls._load_yaml(match.group(1), file.path)

    @staticmethod
    def _match(mapping: Mapping[str, Any], field: str, expected: Any) -> None:
        if mapping.get(field) != expected:
            raise ReaderError(
                "stale_subject", f"{field} did not match requested evidence"
            )

    @staticmethod
    def _required(mapping: Mapping[str, Any], field: str) -> str:
        value = mapping.get(field)
        if not isinstance(value, str) or not IDENT.fullmatch(value):
            raise ReaderError(
                "authority_unverified", f"{field} was missing or invalid"
            )
        return value

    @staticmethod
    def _evidence(file: RepositoryFile) -> dict[str, Any]:
        digest = hashlib.sha256(file.content).hexdigest()
        return {
            "schema_version": "1.0",
            "evidence_id": f"evidence:{digest[:24]}",
            "repository": file.repository,
            "commit_sha": file.commit_sha,
            "path": file.path,
            "url": file.html_url,
            "sha256": digest,
        }

    def _observed(self) -> str:
        value = self.clock()
        if value.tzinfo is None:
            raise ReaderError("internal_error", "clock returned a naive timestamp")
        return value.astimezone(timezone.utc).isoformat().replace("+00:00", "Z")

    def _result(
        self,
        request: Mapping[str, Any],
        data: dict[str, Any],
        provenance: list[dict[str, Any]],
    ) -> dict[str, Any]:
        return {
            "schema_version": "1.0",
            "request_id": request["request_id"],
            "observed_at": self._observed(),
            "data": data,
            "provenance": provenance,
            "next_cursor": None,
        }

    def error(self, request_id: str, exc: ReaderError) -> dict[str, Any]:
        code = exc.code if exc.code in ERRORS else "internal_error"
        response = {
            "schema_version": "1.0",
            "request_id": request_id,
            "observed_at": self._observed(),
            "error": {
                "code": code,
                "message": (exc.message or "request failed")[:500],
                "retryable": bool(exc.retryable),
                "correlation_id": f"corr:{request_id}:{code}"[:200],
            },
        }
        try:
            self.contracts.validate(
                "schemas/v1/error-response.schema.json", response, request=False
            )
        except ReaderError:
            return {
                "schema_version": "1.0",
                "request_id": "unbound-request",
                "observed_at": self._observed(),
                "error": {
                    "code": "internal_error",
                    "message": "error response contract failed",
                    "retryable": False,
                    "correlation_id": "corr:unbound-request:internal_error",
                },
            }
        return response
