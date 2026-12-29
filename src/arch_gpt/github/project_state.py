"""Repository-native project-state adapters over immutable governance evidence."""

from __future__ import annotations

import re
from typing import Any, Mapping

from .errors import ReaderError
from .reader import GitHubEvidenceReader, IDENT, SHA
from .transport import RepositoryCommit, RepositoryFile

SECONDARY_REPOSITORY = "example/secondary"
SECONDARY_PROJECT_ID = "secondary"
SECONDARY_ARCHITECTURE_INDEX = "docs/secondary-research-architecture/INDEX.md"
SECONDARY_TRANSITION_PLAN = "docs/secondary-research-architecture/TRANSITION-PLAN.md"
SECONDARY_HISTORY_LIMIT = 128

_DECISION_PATH = re.compile(
    r"^claw/bridge/reviews/(?P<review>[A-Za-z0-9._:@+-]{1,200})/decision\.md$"
)
_SECONDARY_TASK = re.compile(
    r"^secondary-research-t(?P<phase>[0-9]+)(?P<unit>[a-z][0-9]+)?-[A-Za-z0-9._:@+-]+$"
)
_MARKDOWN_SCALAR = re.compile(
    r"^- (?P<key>[a-z][a-z0-9_]*):\s*(?:`(?P<quoted>[^`]+)`|(?P<plain>[^`].*))$"
)
_NEXT_PHASE = re.compile(r"^(?P<next>T[0-9]+(?:[A-Z][0-9]+)?) not authorized$")


class MultiProjectEvidenceReader:
    """Keep canonical reads isolated while adapting explicit SECONDARY project state."""

    def __init__(
        self,
        delegate: GitHubEvidenceReader,
        secondary_reader: GitHubEvidenceReader,
    ) -> None:
        self.delegate = delegate
        self.secondary_reader = secondary_reader

    def handle(self, operation: str, request: Mapping[str, Any]) -> dict[str, Any]:
        if operation != "project_get_state":
            return self.delegate.handle(operation, request)

        repository = request.get("repository") if isinstance(request, Mapping) else None
        project_id = request.get("project_id") if isinstance(request, Mapping) else None
        if repository == SECONDARY_REPOSITORY or project_id == SECONDARY_PROJECT_ID:
            request_id = request.get("request_id") if isinstance(request, Mapping) else None
            if not isinstance(request_id, str) or not IDENT.fullmatch(request_id):
                request_id = "unbound-request"
            if repository != SECONDARY_REPOSITORY or project_id != SECONDARY_PROJECT_ID:
                return self.delegate.error(
                    request_id,
                    ReaderError(
                        "authority_unverified",
                        "SECONDARY repository and project identity must match exactly",
                    ),
                )
            return self._handle_secondary(request, request_id)
        return self.delegate.handle(operation, request)

    def _handle_secondary(
        self,
        request: Mapping[str, Any],
        request_id: str,
    ) -> dict[str, Any]:
        try:
            payload = dict(request)
            self.secondary_reader._validate_request("project_get_state", payload)
            commit_sha = self.secondary_reader.policy.commit(payload["commit_sha"], "commit_sha")
            self.secondary_reader.policy.repository(SECONDARY_REPOSITORY, SECONDARY_PROJECT_ID)
            result = self._secondary_project_state(payload, commit_sha)
            self.secondary_reader.contracts.validate(
                "schemas/v1/tools/project_get_state.result.schema.json",
                result,
                request=False,
            )
            return result
        except ReaderError as exc:
            return self.secondary_reader.error(request_id, exc)
        except Exception:
            return self.secondary_reader.error(
                request_id,
                ReaderError(
                    "internal_error", "project state adapter failed without exposing internals"
                ),
            )

    def _secondary_project_state(
        self, request: Mapping[str, Any], commit_sha: str
    ) -> dict[str, Any]:
        index_file = self.secondary_reader._read(
            SECONDARY_REPOSITORY, commit_sha, SECONDARY_ARCHITECTURE_INDEX
        )
        plan_file = self.secondary_reader._read(SECONDARY_REPOSITORY, commit_sha, SECONDARY_TRANSITION_PLAN)
        index_text = self._utf8(index_file)
        plan_text = self._utf8(plan_file)
        if SECONDARY_REPOSITORY not in index_text or "TRANSITION-PLAN.md" not in index_text:
            raise ReaderError(
                "authority_unverified", "SECONDARY architecture authority binding was invalid"
            )

        decision_commit, decision_path = self._latest_decision(commit_sha)
        decision_file = self.secondary_reader._read(
            SECONDARY_REPOSITORY, decision_commit.commit_sha, decision_path
        )
        decision_text = self._utf8(decision_file)
        metadata = self._decision_metadata(decision_file, decision_text)

        path_match = _DECISION_PATH.fullmatch(decision_path)
        if path_match is None:
            raise ReaderError("internal_error", "SECONDARY decision path classification failed")
        review_id = self._required_metadata(metadata, "review_id")
        if review_id != path_match.group("review"):
            raise ReaderError("stale_subject", "SECONDARY review identity did not match its path")

        task_id = self._required_metadata(metadata, "task_id")
        task_match = _SECONDARY_TASK.fullmatch(task_id)
        if task_match is None:
            raise ReaderError("authority_unverified", "SECONDARY task identity was invalid")
        attempt_id = self.secondary_reader.policy.attempt(
            self._required_metadata(metadata, "attempt")
        )
        verdict = self._required_metadata(metadata, "verdict")
        if verdict != "ratified":
            raise ReaderError(
                "authority_unverified", "latest SECONDARY governance decision was not ratified"
            )

        implementation_subject = self._required_metadata(metadata, "implementation_subject")
        reviewed_pr_head = self._required_metadata(metadata, "reviewed_pr_head")
        merge_commit_sha = self._required_metadata(metadata, "merge_commit")
        for field, value in (
            ("implementation_subject", implementation_subject),
            ("reviewed_pr_head", reviewed_pr_head),
            ("merge_commit", merge_commit_sha),
        ):
            if not SHA.fullmatch(value):
                raise ReaderError(
                    "authority_unverified", f"SECONDARY decision {field} was invalid"
                )
        self._require_merge_closure(
            decision_commit,
            merge_commit_sha,
            reviewed_pr_head,
        )

        receipt_path = (
            f"claw/bridge/tasks/{task_id}/attempts/{attempt_id}/receipt.json"
        )
        receipt_file = self.secondary_reader._read(
            SECONDARY_REPOSITORY, decision_commit.commit_sha, receipt_path
        )
        receipt = self.secondary_reader._json(receipt_file)
        self._match_receipt(receipt, "task_id", task_id)
        self._match_receipt(receipt, "review_id", review_id)
        self._match_receipt(receipt, "repository", SECONDARY_REPOSITORY)
        self._match_receipt(receipt, "implementation_subject", implementation_subject)
        if receipt.get("attempt_id", receipt.get("attempt")) != attempt_id:
            raise ReaderError("stale_subject", "SECONDARY receipt attempt did not match decision")

        next_phase_value = receipt.get("next_phase")
        if not isinstance(next_phase_value, str):
            raise ReaderError("authority_unverified", "SECONDARY receipt next phase was missing")
        next_match = _NEXT_PHASE.fullmatch(next_phase_value)
        if next_match is None:
            raise ReaderError("authority_unverified", "SECONDARY receipt next phase was invalid")
        next_phase = f"{next_match.group('next')}_unapproved"

        phase = f"T{task_match.group('phase')}"
        unit_suffix = task_match.group("unit")
        unit = phase if unit_suffix is None else f"{phase}{unit_suffix.upper()}"
        if not re.search(rf"^### {re.escape(phase)}\s+—", plan_text, re.MULTILINE):
            raise ReaderError(
                "authority_unverified", "SECONDARY transition plan did not contain the ratified phase"
            )

        index_ref = self.secondary_reader._evidence(index_file)
        plan_ref = self.secondary_reader._evidence(plan_file)
        decision_ref = self.secondary_reader._evidence(decision_file)
        receipt_ref = self.secondary_reader._evidence(receipt_file)
        return self.secondary_reader._result(
            request,
            {
                "project_id": SECONDARY_PROJECT_ID,
                "repository": SECONDARY_REPOSITORY,
                "status": verdict,
                "current_phase": phase,
                "next_phase": next_phase,
                "implementation_status": f"{unit}_ratified",
                "manifest": index_ref,
                "program_state": decision_ref,
            },
            [index_ref, plan_ref, decision_ref, receipt_ref],
        )

    def _latest_decision(self, commit_sha: str) -> tuple[RepositoryCommit, str]:
        cursor = commit_sha
        for _ in range(SECONDARY_HISTORY_LIMIT):
            commit = self._read_commit(cursor)
            decisions = [
                path for path in commit.changed_paths if _DECISION_PATH.fullmatch(path)
            ]
            if len(decisions) > 1:
                raise ReaderError(
                    "authority_unverified",
                    "SECONDARY governance commit contained multiple project-state decisions",
                )
            if decisions:
                return commit, decisions[0]
            if not commit.parents:
                break
            cursor = commit.parents[0]
        raise ReaderError(
            "authority_unverified", "no bounded SECONDARY ratification decision was found"
        )

    def _require_merge_closure(
        self,
        decision_commit: RepositoryCommit,
        merge_commit_sha: str,
        reviewed_pr_head: str,
    ) -> None:
        if not decision_commit.parents:
            raise ReaderError(
                "authority_unverified", "SECONDARY ratification decision had no prior history"
            )

        cursor = decision_commit.parents[0]
        for _ in range(SECONDARY_HISTORY_LIMIT):
            commit = self._read_commit(cursor)
            if commit.commit_sha == merge_commit_sha:
                if len(commit.parents) < 2:
                    raise ReaderError(
                        "authority_unverified",
                        "SECONDARY recorded merge closure was not a merge commit",
                    )
                if reviewed_pr_head not in commit.parents[1:]:
                    raise ReaderError(
                        "stale_subject",
                        "SECONDARY merge closure did not contain the reviewed PR head",
                    )
                return
            if not commit.parents:
                break
            cursor = commit.parents[0]
        raise ReaderError(
            "stale_subject",
            "SECONDARY recorded merge closure was not on ratified first-parent history",
        )

    def _read_commit(self, commit_sha: str) -> RepositoryCommit:
        read_commit = getattr(self.secondary_reader.transport, "read_commit", None)
        if not callable(read_commit):
            raise ReaderError(
                "internal_error", "repository transport lacks immutable history support"
            )
        commit = read_commit(SECONDARY_REPOSITORY, commit_sha)
        self._verify_commit(commit, commit_sha)
        return commit

    @staticmethod
    def _verify_commit(commit: RepositoryCommit, expected_sha: str) -> None:
        if commit.repository != SECONDARY_REPOSITORY or commit.commit_sha != expected_sha:
            raise ReaderError("stale_subject", "history transport used a different commit")
        expected_url = f"https://github.com/{SECONDARY_REPOSITORY}/commit/{expected_sha}"
        if commit.html_url != expected_url:
            raise ReaderError("stale_subject", "history provenance URL was not exact")
        for parent in commit.parents:
            if not SHA.fullmatch(parent):
                raise ReaderError("authority_unverified", "history parent identity was invalid")

    @staticmethod
    def _utf8(file: RepositoryFile) -> str:
        try:
            return file.content.decode("utf-8")
        except UnicodeDecodeError as exc:
            raise ReaderError(
                "authority_unverified", f"{file.path} was not valid UTF-8"
            ) from exc

    @staticmethod
    def _decision_metadata(file: RepositoryFile, text: str) -> dict[str, str]:
        lines = text.splitlines()
        index = 0
        while index < len(lines) and not lines[index].strip():
            index += 1
        if index >= len(lines) or not lines[index].startswith("# "):
            raise ReaderError(
                "authority_unverified", f"{file.path} lacked a bounded decision title"
            )
        index += 1
        while index < len(lines) and not lines[index].strip():
            index += 1

        metadata: dict[str, str] = {}
        while index < len(lines):
            line = lines[index].strip()
            if not line:
                break
            if not line.startswith("- "):
                raise ReaderError(
                    "authority_unverified", f"{file.path} metadata block was invalid"
                )
            match = _MARKDOWN_SCALAR.fullmatch(line)
            if match is None:
                raise ReaderError(
                    "authority_unverified", f"{file.path} metadata scalar was invalid"
                )
            key = match.group("key")
            value = (match.group("quoted") or match.group("plain")).strip()
            if key in metadata:
                raise ReaderError(
                    "authority_unverified", f"duplicate governance metadata in {file.path}"
                )
            metadata[key] = value
            index += 1
        if not metadata:
            raise ReaderError(
                "authority_unverified", f"{file.path} lacked bounded decision metadata"
            )
        return metadata

    @staticmethod
    def _required_metadata(metadata: Mapping[str, str], field: str) -> str:
        value = metadata.get(field)
        if not isinstance(value, str) or not value:
            raise ReaderError(
                "authority_unverified", f"SECONDARY decision {field} was missing"
            )
        return value

    @staticmethod
    def _match_receipt(receipt: Mapping[str, Any], field: str, expected: Any) -> None:
        if receipt.get(field) != expected:
            raise ReaderError(
                "stale_subject", f"SECONDARY receipt {field} did not match decision evidence"
            )


__all__ = [
    "MultiProjectEvidenceReader",
    "SECONDARY_PROJECT_ID",
    "SECONDARY_REPOSITORY",
]
