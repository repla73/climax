"""Deterministic inactive Nginx candidate generation for P1-06H-B."""
from __future__ import annotations

import hashlib
import json
import os
import stat
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any, Iterable

import click
from jsonschema import Draft202012Validator

from arch_gpt.runtime_root import RuntimeRootError, resolve_runtime_root

_PROFILE_RELATIVE = Path("profiles/ingress/primary-nginx-direct.json")
_SCHEMA_RELATIVE = Path("schemas/v1/ingress-profile.schema.json")
_MAX_PROFILE_BYTES = 32 * 1024
_MAX_CANDIDATE_BYTES = 64 * 1024
_EXPECTED_ROUTES = (
    "/.well-known/oauth-protected-resource",
    "/.well-known/oauth-protected-resource/mcp",
)
_EXPECTED_KEYS = frozenset(
    {
        "profile_id",
        "activation_state",
        "hostname",
        "resource_path",
        "protected_resource_paths",
        "backend_origin",
        "backend_port",
        "site_path",
        "enable_path",
        "secondary_site_path",
        "reserved_port_min",
        "reserved_port_max",
        "certificate_mode",
        "certificate_fullchain",
        "certificate_private_key",
        "acme_challenge_root",
        "public_ports",
        "maximum_body_bytes",
        "hsts_enabled",
        "service_activation",
        "nginx_installation",
        "nginx_enablement",
        "nginx_reload",
        "firewall_mutation",
    }
)


class IngressProfileError(ValueError):
    """Raised when the reviewed ingress profile or candidate is invalid."""


def _no_duplicate_object(pairs: Iterable[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise IngressProfileError(f"duplicate JSON member: {key}")
        result[key] = value
    return result


def _read_regular_text(path: Path, maximum_bytes: int) -> str:
    try:
        metadata = path.lstat()
    except OSError as exc:
        raise IngressProfileError(f"required file is unavailable: {path}") from exc
    if stat.S_ISLNK(metadata.st_mode) or not stat.S_ISREG(metadata.st_mode):
        raise IngressProfileError(f"required file must be a regular non-symlink: {path}")
    if metadata.st_size > maximum_bytes:
        raise IngressProfileError(f"file exceeds reviewed bound: {path}")
    flags = os.O_RDONLY | os.O_CLOEXEC
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    try:
        descriptor = os.open(path, flags)
    except OSError as exc:
        raise IngressProfileError(f"unable to open required file securely: {path}") from exc
    try:
        observed = os.fstat(descriptor)
        if (
            not stat.S_ISREG(observed.st_mode)
            or observed.st_dev != metadata.st_dev
            or observed.st_ino != metadata.st_ino
            or observed.st_size > maximum_bytes
        ):
            raise IngressProfileError(f"file identity changed while opening: {path}")
        chunks: list[bytes] = []
        remaining = maximum_bytes + 1
        while remaining > 0:
            chunk = os.read(descriptor, min(64 * 1024, remaining))
            if not chunk:
                break
            chunks.append(chunk)
            remaining -= len(chunk)
        payload = b"".join(chunks)
        if len(payload) > maximum_bytes:
            raise IngressProfileError(f"file exceeds reviewed bound: {path}")
    finally:
        os.close(descriptor)
    try:
        return payload.decode("utf-8", "strict")
    except UnicodeError as exc:
        raise IngressProfileError(f"file must be strict UTF-8: {path}") from exc


@dataclass(frozen=True)
class IngressProfile:
    profile_id: str
    activation_state: str
    hostname: str
    resource_path: str
    protected_resource_paths: tuple[str, str]
    backend_origin: str
    backend_port: int
    site_path: str
    enable_path: str
    secondary_site_path: str
    reserved_port_min: int
    reserved_port_max: int
    certificate_mode: str
    certificate_fullchain: str
    certificate_private_key: str
    acme_challenge_root: str
    public_ports: tuple[int, int]
    maximum_body_bytes: int
    hsts_enabled: bool
    service_activation: bool
    nginx_installation: bool
    nginx_enablement: bool
    nginx_reload: bool
    firewall_mutation: bool

    @classmethod
    def load(cls, root: Path | None = None) -> "IngressProfile":
        try:
            runtime_root = resolve_runtime_root(root)
        except RuntimeRootError as exc:
            raise IngressProfileError(str(exc)) from exc
        profile_path = runtime_root / _PROFILE_RELATIVE
        schema_path = runtime_root / _SCHEMA_RELATIVE
        try:
            profile_data = json.loads(
                _read_regular_text(profile_path, _MAX_PROFILE_BYTES),
                object_pairs_hook=_no_duplicate_object,
            )
            schema_data = json.loads(
                _read_regular_text(schema_path, _MAX_PROFILE_BYTES),
                object_pairs_hook=_no_duplicate_object,
            )
        except json.JSONDecodeError as exc:
            raise IngressProfileError(f"invalid JSON: {exc}") from exc
        if not isinstance(profile_data, dict) or set(profile_data) != _EXPECTED_KEYS:
            raise IngressProfileError("ingress profile member set is not exact")
        Draft202012Validator.check_schema(schema_data)
        errors = sorted(
            Draft202012Validator(schema_data).iter_errors(profile_data),
            key=lambda error: list(error.absolute_path),
        )
        if errors:
            raise IngressProfileError(f"ingress profile failed schema validation: {errors[0].message}")
        profile = cls(
            profile_id=profile_data["profile_id"],
            activation_state=profile_data["activation_state"],
            hostname=profile_data["hostname"],
            resource_path=profile_data["resource_path"],
            protected_resource_paths=tuple(profile_data["protected_resource_paths"]),
            backend_origin=profile_data["backend_origin"],
            backend_port=profile_data["backend_port"],
            site_path=profile_data["site_path"],
            enable_path=profile_data["enable_path"],
            secondary_site_path=profile_data["secondary_site_path"],
            reserved_port_min=profile_data["reserved_port_min"],
            reserved_port_max=profile_data["reserved_port_max"],
            certificate_mode=profile_data["certificate_mode"],
            certificate_fullchain=profile_data["certificate_fullchain"],
            certificate_private_key=profile_data["certificate_private_key"],
            acme_challenge_root=profile_data["acme_challenge_root"],
            public_ports=tuple(profile_data["public_ports"]),
            maximum_body_bytes=profile_data["maximum_body_bytes"],
            hsts_enabled=profile_data["hsts_enabled"],
            service_activation=profile_data["service_activation"],
            nginx_installation=profile_data["nginx_installation"],
            nginx_enablement=profile_data["nginx_enablement"],
            nginx_reload=profile_data["nginx_reload"],
            firewall_mutation=profile_data["firewall_mutation"],
        )
        profile._validate_exact_contract()
        return profile

    def _validate_exact_contract(self) -> None:
        if self.protected_resource_paths != _EXPECTED_ROUTES:
            raise IngressProfileError("protected-resource route order drifted")
        if self.public_ports != (80, 443):
            raise IngressProfileError("public port contract drifted")
        if self.reserved_port_min <= self.backend_port <= self.reserved_port_max:
            raise IngressProfileError("backend entered the SECONDARY-reserved port range")
        if self.backend_origin != f"http://127.0.0.1:{self.backend_port}":
            raise IngressProfileError("backend must be exact loopback HTTP")
        if self.site_path != "/etc/nginx/sites-available/arch-gpt":
            raise IngressProfileError("site path must be /etc/nginx/sites-available/arch-gpt")
        if self.enable_path != "/etc/nginx/sites-enabled/arch-gpt":
            raise IngressProfileError("enablement path must be /etc/nginx/sites-enabled/arch-gpt")
        if self.secondary_site_path != "/etc/nginx/sites-available/secondary":
            raise IngressProfileError("SECONDARY preservation path drifted")
        if self.maximum_body_bytes != 1024 * 1024:
            raise IngressProfileError("request-body contract drifted")
        if any(
            (
                self.hsts_enabled,
                self.service_activation,
                self.nginx_installation,
                self.nginx_enablement,
                self.nginx_reload,
                self.firewall_mutation,
            )
        ):
            raise IngressProfileError("inactive profile claims a forbidden activation or mutation")
        if self.certificate_mode != "acme_http_01":
            raise IngressProfileError("certificate mode is not the reviewed HTTP-01 candidate")
        for value in (
            self.hostname,
            self.backend_origin,
            self.site_path,
            self.enable_path,
            self.certificate_fullchain,
            self.certificate_private_key,
            self.acme_challenge_root,
        ):
            if "\n" in value or "\r" in value or "\x00" in value:
                raise IngressProfileError("profile contains unsafe control characters")

    def public_summary(self) -> dict[str, Any]:
        result = asdict(self)
        result["protected_resource_paths"] = list(self.protected_resource_paths)
        result["public_ports"] = list(self.public_ports)
        return result


def _proxy_block(profile: IngressProfile) -> str:
    return f"""        proxy_pass {profile.backend_origin};
        proxy_http_version 1.1;
        proxy_set_header Connection "";
        proxy_set_header Host {profile.hostname};
        proxy_set_header X-Forwarded-Host {profile.hostname};
        proxy_set_header X-Forwarded-Proto https;
        proxy_set_header X-Forwarded-Port 443;
        proxy_set_header X-Forwarded-For $remote_addr;
        proxy_set_header X-Real-IP $remote_addr;
        proxy_set_header X-Request-ID $request_id;
        proxy_set_header Authorization $http_authorization;
        proxy_connect_timeout 5s;
        proxy_send_timeout 300s;
        proxy_read_timeout 300s;
        proxy_buffering off;
        proxy_request_buffering off;
        proxy_cache off;
        chunked_transfer_encoding on;
        proxy_hide_header X-Powered-By;
"""


def render_nginx_candidate(profile: IngressProfile) -> str:
    """Render the exact inactive reviewed Nginx candidate."""
    metadata_one, metadata_two = profile.protected_resource_paths
    proxy = _proxy_block(profile)
    return rf"""# CLImax P1-06H-B inactive candidate.
# Generated from {profile.profile_id}. Do not edit manually.
# Installation, enablement, reload, service activation and firewall mutation are not authorized.

limit_req_zone $binary_remote_addr zone=arch_gpt_ip:10m rate=10r/s;
limit_conn_zone $binary_remote_addr zone=arch_gpt_conn:10m;
log_format arch_gpt_sanitized escape=json '{{"time":"$time_iso8601","remote_addr":"$remote_addr","request_id":"$request_id","method":"$request_method","uri":"$uri","status":$status,"bytes":$body_bytes_sent,"request_time":$request_time,"upstream_time":"$upstream_response_time"}}';

server {{
    listen 80 default_server;
    listen [::]:80 default_server;
    server_name _;
    return 444;
}}

server {{
    listen 443 ssl default_server;
    listen [::]:443 ssl default_server;
    server_name _;
    ssl_reject_handshake on;
}}

server {{
    listen 80;
    listen [::]:80;
    server_name {profile.hostname};
    server_tokens off;
    autoindex off;

    location ^~ /.well-known/acme-challenge/ {{
        if ($request_method != GET) {{ return 405; }}
        if ($uri !~ ^/\.well-known/acme-challenge/[A-Za-z0-9_-]{{1,128}}$) {{ return 404; }}
        root {profile.acme_challenge_root};
        default_type text/plain;
        try_files $uri =404;
    }}

    location / {{
        return 308 https://{profile.hostname}$request_uri;
    }}
}}

server {{
    listen 443 ssl http2;
    listen [::]:443 ssl http2;
    server_name {profile.hostname};

    ssl_certificate {profile.certificate_fullchain};
    ssl_certificate_key {profile.certificate_private_key};
    ssl_protocols TLSv1.2 TLSv1.3;
    ssl_session_cache shared:ARCHGPT_TLS:10m;
    ssl_session_timeout 1d;
    ssl_session_tickets off;

    server_tokens off;
    autoindex off;
    client_max_body_size 1m;
    client_body_timeout 15s;
    client_header_timeout 15s;
    keepalive_timeout 30s;
    send_timeout 300s;

    access_log /var/log/nginx/arch-gpt-access.log arch_gpt_sanitized;
    error_log /var/log/nginx/arch-gpt-error.log warn;

    limit_conn arch_gpt_conn 20;
    limit_req zone=arch_gpt_ip burst=20 nodelay;

    location = {metadata_one} {{
        if ($request_method != GET) {{ return 405; }}
{proxy}    }}

    location = {metadata_two} {{
        if ($request_method != GET) {{ return 405; }}
{proxy}    }}

    location = {profile.resource_path} {{
        if ($request_method !~ ^(GET|POST|DELETE)$) {{ return 405; }}
{proxy}    }}

    location / {{
        return 404;
    }}
}}
"""


def candidate_sha256(candidate: str) -> str:
    return hashlib.sha256(candidate.encode("utf-8")).hexdigest()


def validate_nginx_candidate(candidate: str, profile: IngressProfile) -> str:
    if "\r" in candidate or "\x00" in candidate:
        raise IngressProfileError("candidate contains forbidden control characters")
    if len(candidate.encode("utf-8")) > _MAX_CANDIDATE_BYTES:
        raise IngressProfileError("candidate exceeds reviewed byte bound")
    expected = render_nginx_candidate(profile)
    if candidate != expected:
        raise IngressProfileError("candidate is not byte-for-byte equal to the reviewed renderer")
    forbidden = (
        "/etc/nginx/sites-available/secondary",
        "127.0.0.1:8891",
        "127.0.0.1:8892",
        "proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for",
        "add_header Strict-Transport-Security",
        "proxy_pass http://0.0.0.0",
        "proxy_pass http://[::]",
    )
    if any(value in candidate for value in forbidden):
        raise IngressProfileError("candidate contains a forbidden ingress directive")
    if candidate.count(f"proxy_pass {profile.backend_origin};") != 3:
        raise IngressProfileError("candidate does not expose exactly three reviewed upstream routes")
    return candidate_sha256(candidate)


def _write_exclusive(path: Path, payload: str) -> None:
    if not path.is_absolute():
        raise IngressProfileError("output path must be absolute")
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    parent = path.parent.lstat()
    if stat.S_ISLNK(parent.st_mode) or not stat.S_ISDIR(parent.st_mode):
        raise IngressProfileError("output parent must be a regular non-symlink directory")
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_CLOEXEC
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    try:
        descriptor = os.open(path, flags, 0o600)
    except FileExistsError as exc:
        raise IngressProfileError(f"refusing to replace existing output: {path}") from exc
    except OSError as exc:
        raise IngressProfileError(f"unable to create output securely: {path}") from exc
    try:
        metadata = os.fstat(descriptor)
        if not stat.S_ISREG(metadata.st_mode):
            raise IngressProfileError("output is not a regular file")
        encoded = payload.encode("utf-8")
        written = 0
        while written < len(encoded):
            count = os.write(descriptor, encoded[written:])
            if count <= 0:
                raise IngressProfileError("short write while creating candidate")
            written += count
        os.fsync(descriptor)
    finally:
        os.close(descriptor)
    directory = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
    try:
        os.fsync(directory)
    finally:
        os.close(directory)


@click.group()
def main() -> None:
    """Generate and validate the inactive P1-06H-B Nginx candidate."""


@main.command("show")
@click.option("--root", type=click.Path(path_type=Path, exists=True, file_okay=False))
def show(root: Path | None) -> None:
    try:
        profile = IngressProfile.load(root)
    except IngressProfileError as exc:
        raise click.ClickException(str(exc)) from exc
    click.echo(json.dumps(profile.public_summary(), sort_keys=True, separators=(",", ":")))


@main.command("render")
@click.option("--output", type=click.Path(path_type=Path), required=True)
@click.option("--root", type=click.Path(path_type=Path, exists=True, file_okay=False))
def render(output: Path, root: Path | None) -> None:
    try:
        profile = IngressProfile.load(root)
        candidate = render_nginx_candidate(profile)
        digest = validate_nginx_candidate(candidate, profile)
        _write_exclusive(output, candidate)
    except IngressProfileError as exc:
        raise click.ClickException(str(exc)) from exc
    click.echo(
        json.dumps(
            {"status": "rendered_inactive", "output": str(output), "sha256": digest},
            sort_keys=True,
            separators=(",", ":"),
        )
    )


@main.command("validate")
@click.option(
    "--candidate",
    "candidate_path",
    type=click.Path(path_type=Path, exists=True, dir_okay=False),
    required=True,
)
@click.option("--root", type=click.Path(path_type=Path, exists=True, file_okay=False))
def validate(candidate_path: Path, root: Path | None) -> None:
    try:
        profile = IngressProfile.load(root)
        candidate = _read_regular_text(candidate_path, _MAX_CANDIDATE_BYTES)
        digest = validate_nginx_candidate(candidate, profile)
    except IngressProfileError as exc:
        raise click.ClickException(str(exc)) from exc
    click.echo(
        json.dumps(
            {"status": "valid_inactive_candidate", "candidate": str(candidate_path), "sha256": digest},
            sort_keys=True,
            separators=(",", ":"),
        )
    )


if __name__ == "__main__":
    main()
