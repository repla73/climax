"""Read-only GitHub Contents and immutable commit API transport."""

from __future__ import annotations

import base64
import binascii
import json
import re
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass
from typing import Any, Protocol

from .errors import ReaderError

_SHA40 = re.compile(r"^[0-9a-f]{40}$")
_REPOSITORY = re.compile(r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$")


@dataclass(frozen=True, slots=True)
class RepositoryFile:
    """One immutable repository file response."""

    repository: str
    commit_sha: str
    path: str
    content: bytes
    html_url: str
    blob_sha: str | None = None


@dataclass(frozen=True, slots=True)
class RepositoryCommit:
    """Bounded metadata for one immutable repository commit."""

    repository: str
    commit_sha: str
    html_url: str
    parents: tuple[str, ...]
    changed_paths: tuple[str, ...]


class RepositoryTransport(Protocol):
    """Minimal transport required by the evidence reader."""

    def read_file(self, repository: str, commit_sha: str, path: str) -> RepositoryFile:
        """Read exactly one file at one immutable commit."""


def _unique_json_object(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise ValueError(f"duplicate JSON member: {key}")
        result[key] = value
    return result


class GitHubContentsTransport:
    """GET-only GitHub evidence transport.

    Tokens are accepted by the constructor but never exposed in return values or
    errors. Authentication/provider configuration remains outside repository state.
    """

    def __init__(
        self,
        *,
        token: str | None = None,
        api_base_url: str = "https://api.github.com",
        web_base_url: str = "https://github.com",
        timeout_seconds: float = 10.0,
        max_response_bytes: int = 1_500_000,
    ) -> None:
        if token is not None and not isinstance(token, str):
            raise TypeError("token must be a string or None")
        if timeout_seconds <= 0:
            raise ValueError("timeout_seconds must be positive")
        if max_response_bytes < 1:
            raise ValueError("max_response_bytes must be positive")
        for field, value in (("api_base_url", api_base_url), ("web_base_url", web_base_url)):
            parsed = urllib.parse.urlparse(value)
            if parsed.scheme != "https" or not parsed.netloc or parsed.username or parsed.password:
                raise ValueError(f"{field} must be an authenticated-free HTTPS origin or base URL")
        self._token = token
        self._api_base_url = api_base_url.rstrip("/")
        self._web_base_url = web_base_url.rstrip("/")
        self._timeout_seconds = timeout_seconds
        self._max_response_bytes = max_response_bytes

    def _headers(self) -> dict[str, str]:
        headers = {
            "Accept": "application/vnd.github+json",
            "User-Agent": "arch-gpt-read-only-evidence-reader/0.1",
            "X-GitHub-Api-Version": "2022-11-28",
        }
        if self._token:
            headers["Authorization"] = f"Bearer {self._token}"
        return headers

    def _get_json(self, url: str) -> Any:
        request = urllib.request.Request(url=url, method="GET", headers=self._headers())
        try:
            with urllib.request.urlopen(request, timeout=self._timeout_seconds) as response:
                body = response.read(self._max_response_bytes + 1)
        except urllib.error.HTTPError as exc:
            if exc.code == 404:
                raise ReaderError("not_found", "repository evidence was not found") from exc
            if exc.code in {401, 403}:
                raise ReaderError("forbidden", "repository evidence access was denied") from exc
            if exc.code == 429:
                raise ReaderError(
                    "backend_unavailable", "GitHub rate limit prevented the read", True
                ) from exc
            if 500 <= exc.code <= 599:
                raise ReaderError("backend_unavailable", "GitHub was unavailable", True) from exc
            raise ReaderError("authority_unverified", "GitHub response could not be verified") from exc
        except (urllib.error.URLError, TimeoutError) as exc:
            raise ReaderError("backend_unavailable", "GitHub transport failed", True) from exc

        if len(body) > self._max_response_bytes:
            raise ReaderError("authority_unverified", "GitHub response exceeded the configured limit")
        try:
            return json.loads(body, object_pairs_hook=_unique_json_object)
        except (UnicodeDecodeError, json.JSONDecodeError, ValueError) as exc:
            raise ReaderError("authority_unverified", "GitHub returned malformed metadata") from exc

    @staticmethod
    def _validate_read_identity(repository: str, commit_sha: str) -> None:
        if not _REPOSITORY.fullmatch(repository):
            raise ReaderError("invalid_request", "repository identifier is invalid")
        if not _SHA40.fullmatch(commit_sha):
            raise ReaderError("invalid_request", "an immutable 40-character commit SHA is required")

    def read_file(self, repository: str, commit_sha: str, path: str) -> RepositoryFile:
        self._validate_read_identity(repository, commit_sha)
        if not path or path.startswith("/") or "\\" in path or ".." in path.split("/"):
            raise ReaderError("invalid_request", "repository path is invalid")

        owner, name = repository.split("/", 1)
        encoded_path = urllib.parse.quote(path, safe="/")
        query = urllib.parse.urlencode({"ref": commit_sha})
        url = (
            f"{self._api_base_url}/repos/{urllib.parse.quote(owner)}/"
            f"{urllib.parse.quote(name)}/contents/{encoded_path}?{query}"
        )
        payload = self._get_json(url)
        if not isinstance(payload, dict) or payload.get("type") != "file":
            raise ReaderError("authority_unverified", "GitHub response was not a file")
        encoded_content = payload.get("content")
        if payload.get("encoding") != "base64" or not isinstance(encoded_content, str):
            raise ReaderError("authority_unverified", "GitHub file encoding was unsupported")

        try:
            compact_content = "".join(encoded_content.split()).encode("ascii")
            content = base64.b64decode(compact_content, validate=True)
        except (UnicodeEncodeError, binascii.Error, ValueError, TypeError) as exc:
            raise ReaderError("authority_unverified", "GitHub file content was malformed") from exc
        if len(content) > self._max_response_bytes:
            raise ReaderError("authority_unverified", "repository file exceeded the configured limit")

        html_url = payload.get("html_url")
        response_path = payload.get("path")
        if not isinstance(html_url, str) or not isinstance(response_path, str):
            raise ReaderError("authority_unverified", "GitHub provenance fields were missing")
        if response_path != path:
            raise ReaderError("authority_unverified", "GitHub returned a different repository path")
        expected_prefix = f"{self._web_base_url}/{repository}/blob/{commit_sha}/"
        if not html_url.startswith(expected_prefix):
            raise ReaderError("stale_subject", "GitHub did not bind the response to the requested commit")
        if urllib.parse.unquote(html_url[len(expected_prefix) :]) != path:
            raise ReaderError("authority_unverified", "GitHub provenance URL contained a different path")

        blob_sha = payload.get("sha")
        if blob_sha is not None and (
            not isinstance(blob_sha, str) or not re.fullmatch(r"[0-9a-f]{40}", blob_sha)
        ):
            raise ReaderError("authority_unverified", "GitHub blob identifier was malformed")
        return RepositoryFile(
            repository=repository,
            commit_sha=commit_sha,
            path=path,
            content=content,
            html_url=html_url,
            blob_sha=blob_sha,
        )

    def read_commit(self, repository: str, commit_sha: str) -> RepositoryCommit:
        """Read one exact commit and a bounded complete changed-path listing."""

        self._validate_read_identity(repository, commit_sha)
        owner, name = repository.split("/", 1)
        encoded_owner = urllib.parse.quote(owner)
        encoded_name = urllib.parse.quote(name)
        changed_paths: list[str] = []
        parents: tuple[str, ...] | None = None
        html_url: str | None = None

        for page in range(1, 5):
            query = urllib.parse.urlencode({"per_page": 100, "page": page})
            url = (
                f"{self._api_base_url}/repos/{encoded_owner}/{encoded_name}/"
                f"commits/{commit_sha}?{query}"
            )
            payload = self._get_json(url)
            if not isinstance(payload, dict) or payload.get("sha") != commit_sha:
                raise ReaderError("stale_subject", "GitHub returned a different commit")

            current_html = payload.get("html_url")
            expected_html = f"{self._web_base_url}/{repository}/commit/{commit_sha}"
            if current_html != expected_html:
                raise ReaderError("stale_subject", "GitHub commit provenance was not exact")
            if html_url is None:
                html_url = current_html
            elif html_url != current_html:
                raise ReaderError("authority_unverified", "GitHub commit pagination drifted")

            raw_parents = payload.get("parents")
            if not isinstance(raw_parents, list):
                raise ReaderError("authority_unverified", "GitHub commit parents were missing")
            current_parents: list[str] = []
            for parent in raw_parents:
                if not isinstance(parent, dict):
                    raise ReaderError("authority_unverified", "GitHub commit parent was malformed")
                parent_sha = parent.get("sha")
                if not isinstance(parent_sha, str) or not _SHA40.fullmatch(parent_sha):
                    raise ReaderError("authority_unverified", "GitHub commit parent SHA was malformed")
                current_parents.append(parent_sha)
            page_parents = tuple(current_parents)
            if parents is None:
                parents = page_parents
            elif parents != page_parents:
                raise ReaderError("authority_unverified", "GitHub commit parents changed across pages")

            files = payload.get("files")
            if files is None:
                files = []
            if not isinstance(files, list):
                raise ReaderError("authority_unverified", "GitHub commit file list was malformed")
            for item in files:
                if not isinstance(item, dict):
                    raise ReaderError("authority_unverified", "GitHub changed path was malformed")
                filename = item.get("filename")
                if (
                    not isinstance(filename, str)
                    or not filename
                    or filename.startswith("/")
                    or "\\" in filename
                    or ".." in filename.split("/")
                ):
                    raise ReaderError("authority_unverified", "GitHub changed path was invalid")
                if filename in changed_paths:
                    raise ReaderError("authority_unverified", "GitHub repeated a changed path")
                changed_paths.append(filename)

            if len(files) < 100:
                break
        else:
            raise ReaderError(
                "authority_unverified", "GitHub changed-path listing exceeded the bounded limit"
            )

        if html_url is None or parents is None:
            raise ReaderError("authority_unverified", "GitHub commit metadata was incomplete")
        return RepositoryCommit(
            repository=repository,
            commit_sha=commit_sha,
            html_url=html_url,
            parents=parents,
            changed_paths=tuple(changed_paths),
        )
