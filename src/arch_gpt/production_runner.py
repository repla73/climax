"""Unified supervisor for the production MCP backend and reviewed tunnel client."""
from __future__ import annotations

import argparse
import contextlib
import hashlib
import http.client
import json
import os
import secrets
import signal
import stat
import subprocess
import sys
import threading
import time
from dataclasses import dataclass
from pathlib import Path
from typing import BinaryIO, Iterator, Mapping

from arch_gpt.chatgpt_carrier import CONFIG_ENV
from arch_gpt.production_profile import ProductionTunnelProfile
from arch_gpt.production_security import ProductionSecurityProfile
from arch_gpt.runtime_root import resolve_runtime_root
from arch_gpt.tunnel import TunnelSecrets
from arch_gpt.tunnel_routes import ROUTE_ENV, selected_route
from arch_gpt.tunnel_runner import LOCAL_METADATA_ALIAS, PROBE_SECRET_ENV

CONTROL_PLANE_KEY_ENV = "CONTROL_PLANE_API_KEY"
MAX_CONTROL_PLANE_KEY_BYTES = 4096
MAX_PROCESS_LOG_BYTES = 1024 * 1024
STARTUP_TIMEOUT_SECONDS = 30.0
STOP_TIMEOUT_SECONDS = 10.0
_STOP = threading.Event()
_BASE_ENVIRONMENT_KEYS = (
    "HOME",
    "PATH",
    "LANG",
    "LC_ALL",
    "TZ",
    "HTTP_PROXY",
    "HTTPS_PROXY",
    "NO_PROXY",
    "http_proxy",
    "https_proxy",
    "no_proxy",
    "SSL_CERT_FILE",
    "SSL_CERT_DIR",
    "REQUESTS_CA_BUNDLE",
    "XDG_CONFIG_HOME",
    "XDG_DATA_HOME",
    "XDG_STATE_HOME",
    "XDG_CACHE_HOME",
    "XDG_RUNTIME_DIR",
    "ARCH_GPT_RUNTIME_ROOT",
    ROUTE_ENV,
)


class ProductionRunnerError(RuntimeError):
    pass


@dataclass(frozen=True, slots=True)
class RuntimeConfiguration:
    root: Path
    profile: ProductionTunnelProfile
    security: ProductionSecurityProfile
    secrets: TunnelSecrets
    control_plane_api_key: str


def _configuration(environ: Mapping[str, str] | None = None) -> RuntimeConfiguration:
    source = os.environ if environ is None else environ
    from arch_gpt.provider_ingress import provider_projection
    from arch_gpt.connection_runtime import CONNECTIONS_ENV
    if CONNECTIONS_ENV in source:
        root = resolve_runtime_root(None, environ=source, mode="connections")
        return ConnectionsConfiguration(root, source[CONNECTIONS_ENV])
    provider = provider_projection(None, source)
    if provider is not None:
        root = resolve_runtime_root(None, environ=source, mode="provider")
        return ProviderConfiguration(root, provider, dict(source))
    from arch_gpt.personal_chatgpt import selection
    if CONFIG_ENV in source:
        root = None
        def personal_root():
            nonlocal root
            root = resolve_runtime_root(None, environ=source, mode="selection")
            return root
        personal = selection(personal_root, source)
        if personal is not None:
            root = resolve_runtime_root(root, environ=source, mode="personal")
            return PersonalConfiguration(root, personal, dict(source))
    root = resolve_runtime_root(None, environ=source)
    route = selected_route(source)
    profile = ProductionTunnelProfile.load(root, route.production_profile_path)
    security = ProductionSecurityProfile.load(root, route.production_security_profile_path)
    secrets_value = profile.resolve_environment(source)
    key = source.get(CONTROL_PLANE_KEY_ENV)
    if (
        not isinstance(key, str)
        or not key
        or key.strip() != key
        or len(key.encode("utf-8")) > MAX_CONTROL_PLANE_KEY_BYTES
        or any(character.isspace() for character in key)
    ):
        raise ProductionRunnerError("control-plane API key is missing or malformed")
    if (
        profile.backend_bind != security.backend_bind
        or profile.service_port != security.service_port
        or profile.tunnel_health_bind != security.tunnel_health_bind
        or profile.tunnel_health_port != security.tunnel_health_port
        or profile.runtime_workers != security.runtime_workers
        or not profile.persistent_units
        or not security.persistent_units
        or profile.route_id != security.route_id
    ):
        raise ProductionRunnerError("production profile and security bindings differ")
    return RuntimeConfiguration(root, profile, security, secrets_value, key)


def _base_environment(source: Mapping[str, str]) -> dict[str, str]:
    result = {key: source[key] for key in _BASE_ENVIRONMENT_KEYS if key in source}
    result.setdefault("HOME", str(Path.home()))
    result.setdefault("PATH", "/usr/local/bin:/usr/bin:/bin")
    result.setdefault("LANG", "C.UTF-8")
    result.setdefault("LC_ALL", "C.UTF-8")
    result.update(
        {
            "PYTHONDONTWRITEBYTECODE": "1",
            "PYTHONNOUSERSITE": "1",
            "PIP_DISABLE_PIP_VERSION_CHECK": "1",
            "PIP_NO_CACHE_DIR": "1",
            "PIP_CONFIG_FILE": os.devnull,
        }
    )
    return result


def _backend_environment(
    configuration: RuntimeConfiguration,
    probe_secret: str,
    source: Mapping[str, str],
) -> dict[str, str]:
    names = configuration.profile.environment
    value = configuration.secrets
    result = _base_environment(source)
    result.update(
        {
            names["tunnel_id"]: value.tunnel_id,
            names["resource_uri"]: value.resource_uri,
            names["authorization_server"]: value.authorization_server,
            names["jwks_path"]: str(value.jwks_path),
            names["github_token"]: value.github_token,
            names["audit_path"]: str(value.audit_path),
            names["tunnel_client"]: str(value.tunnel_client),
            names["tunnel_client_sha256"]: value.tunnel_client_sha256,
            PROBE_SECRET_ENV: probe_secret,
        }
    )
    for key in (CONFIG_ENV,):
        if key in source:
            result[key] = source[key]
    if CONTROL_PLANE_KEY_ENV in result:
        raise ProductionRunnerError("backend environment contains the control-plane key")
    return result


def _tunnel_environment(
    configuration: RuntimeConfiguration,
    probe_secret: str,
    source: Mapping[str, str],
) -> dict[str, str]:
    del probe_secret
    result = _base_environment(source)
    result.update(
        {
            "CONTROL_PLANE_TUNNEL_ID": configuration.secrets.tunnel_id,
            CONTROL_PLANE_KEY_ENV: configuration.control_plane_api_key,
            "MCP_SERVER_URL": (
                f"http://127.0.0.1:{configuration.profile.service_port}/mcp"
            ),
            "HEALTH_LISTEN_ADDR": (
                f"127.0.0.1:{configuration.profile.tunnel_health_port}"
            ),
            "HARPOON_ALLOW_PLAINTEXT_HTTP": "true",
        }
    )
    forbidden = set(configuration.profile.environment.values()) | {CONFIG_ENV}
    leaked = forbidden.intersection(result)
    if leaked:
        raise ProductionRunnerError(
            f"tunnel environment contains backend-only values: {sorted(leaked)}"
        )
    return result


def _sha256_descriptor(descriptor: int) -> str:
    os.lseek(descriptor, 0, os.SEEK_SET)
    digest = hashlib.sha256()
    while True:
        chunk = os.read(descriptor, 1024 * 1024)
        if not chunk:
            break
        digest.update(chunk)
    os.lseek(descriptor, 0, os.SEEK_SET)
    return digest.hexdigest()


@contextlib.contextmanager
def _authorized_client(configuration: RuntimeConfiguration) -> Iterator[int]:
    path = configuration.secrets.tunnel_client
    before = path.lstat()
    descriptor = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
    try:
        opened = os.fstat(descriptor)
        if (
            not stat.S_ISREG(opened.st_mode)
            or (opened.st_dev, opened.st_ino) != (before.st_dev, before.st_ino)
            or _sha256_descriptor(descriptor) != configuration.secrets.tunnel_client_sha256
        ):
            raise ProductionRunnerError("tunnel-client descriptor identity or digest mismatch")
        yield descriptor
    finally:
        os.close(descriptor)


def _state_directory() -> Path:
    value = os.environ.get("XDG_STATE_HOME")
    base = Path(value).expanduser() if value else Path.home() / ".local/state"
    if not base.is_absolute():
        raise ProductionRunnerError("XDG_STATE_HOME must be absolute")
    path = base / "arch-gpt/process"
    path.mkdir(parents=True, exist_ok=True, mode=0o700)
    metadata = path.lstat()
    if (
        stat.S_ISLNK(metadata.st_mode)
        or not stat.S_ISDIR(metadata.st_mode)
        or metadata.st_uid != os.getuid()
        or metadata.st_gid != os.getgid()
        or metadata.st_mode & 0o077
    ):
        raise ProductionRunnerError("process log directory is not private and operator-owned")
    return path


def _open_log(directory: Path, label: str) -> BinaryIO:
    name = f"{int(time.time())}-{os.getpid()}-{secrets.token_hex(8)}-{label}.log"
    path = directory / name
    descriptor = os.open(
        path,
        os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC,
        0o600,
    )
    metadata = os.fstat(descriptor)
    if not stat.S_ISREG(metadata.st_mode) or metadata.st_uid != os.getuid() or metadata.st_mode & 0o077:
        os.close(descriptor)
        path.unlink(missing_ok=True)
        raise ProductionRunnerError("private process log creation failed")
    return os.fdopen(descriptor, "wb", closefd=True)


def _drain_log(stream: BinaryIO, output: BinaryIO) -> None:
    # Limit just this private process log. Keep draining after the cap or a
    # disk error so incidental diagnostics cannot block the backend's audit.
    remaining = MAX_PROCESS_LOG_BYTES
    with stream:
        while chunk := stream.read(65536):
            if remaining:
                try:
                    remaining -= output.write(chunk[:remaining])
                    output.flush()
                except (OSError, ValueError):
                    remaining = 0


def _spawn(
    command: list[str],
    *,
    environment: Mapping[str, str],
    stdout: BinaryIO,
    stderr: BinaryIO,
    drains: list[threading.Thread],
    pass_fds: tuple[int, ...] = (),
) -> subprocess.Popen[bytes]:
    child = subprocess.Popen(
        command,
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        bufsize=0,
        env=dict(environment),
        close_fds=True,
        pass_fds=pass_fds,
        start_new_session=True,
    )
    try:
        for stream, log in ((child.stdout, stdout), (child.stderr, stderr)):
            thread = threading.Thread(target=_drain_log, args=(stream, log), daemon=True)
            thread.start()
            drains.append(thread)
    except BaseException:
        _terminate(child)
        raise
    return child


def _request(port: int, path: str) -> tuple[int, bytes]:
    connection = http.client.HTTPConnection("127.0.0.1", port, timeout=2)
    try:
        connection.request("GET", path, headers={"Host": "127.0.0.1"})
        response = connection.getresponse()
        body = response.read(65537)
        if len(body) > 65536:
            raise ProductionRunnerError("local readiness response exceeds reviewed bound")
        return response.status, body
    finally:
        connection.close()


def _wait(
    process: subprocess.Popen[bytes],
    port: int,
    path: str,
    *,
    expected_json: dict[str, object] | None = None,
) -> None:
    deadline = time.monotonic() + STARTUP_TIMEOUT_SECONDS
    last = "no response"
    while time.monotonic() < deadline and not _STOP.is_set():
        if process.poll() is not None:
            raise ProductionRunnerError(f"child exited during readiness: {process.returncode}")
        try:
            status, body = _request(port, path)
            if status == 200:
                if expected_json is not None:
                    try:
                        value = json.loads(body.decode("utf-8"))
                    except Exception as exc:
                        raise ProductionRunnerError("local metadata is not valid JSON") from exc
                    if value != expected_json:
                        raise ProductionRunnerError("local protected-resource metadata is not exact")
                return
            last = f"HTTP {status}"
        except (OSError, ProductionRunnerError) as exc:
            last = str(exc)
        time.sleep(0.2)
    raise ProductionRunnerError(f"readiness timeout for {path}: {last}")


def _terminate(process: subprocess.Popen[bytes] | None) -> None:
    if process is None or process.poll() is not None:
        return
    try:
        os.killpg(process.pid, signal.SIGTERM)
    except ProcessLookupError:
        return
    deadline = time.monotonic() + STOP_TIMEOUT_SECONDS
    while time.monotonic() < deadline:
        if process.poll() is not None:
            return
        time.sleep(0.1)
    try:
        os.killpg(process.pid, signal.SIGKILL)
    except ProcessLookupError:
        return
    try:
        process.wait(timeout=5)
    except subprocess.TimeoutExpired as exc:
        raise ProductionRunnerError("child process group did not terminate") from exc


def _signal_handler(signum: int, frame: object) -> None:
    del signum, frame
    _STOP.set()


@dataclass(frozen=True)
class ProviderConfiguration:
    root: Path
    projection: dict
    source: dict


@dataclass(frozen=True)
class ConnectionsConfiguration:
    root: Path
    path: str


@dataclass(frozen=True)
class PersonalConfiguration:
    root: Path
    config: dict
    source: dict


def _personal_command(value: PersonalConfiguration, deployment=None):
    import shlex
    from arch_gpt.connection_launch_policy import (ProviderDeployment, POLICY_FD_ENV,
        LEASE_FD_ENV, deployment_environment)
    if deployment is None:
        admitted = ProviderDeployment(value.root, value.config, source=value.source)
        try:
            command, environment = _personal_command(value, admitted)
            # Read-only check callers do not launch after closing the held FD.
            return [admitted.client['path'], *command[1:]], environment
        finally:
            admitted.close()
    deployment.check()
    from arch_gpt.chatgpt_carrier import _json_file
    from arch_gpt.connection_runtime import openai_runtime_key
    projection = _json_file(Path(value.source[CONFIG_ENV]))
    if projection.get('schema') != 'climax.connection-projection/3':
        raise ProductionRunnerError('unsupported_configuration')
    key = openai_runtime_key(projection)
    if not isinstance(key, str) or not key or len(key)>MAX_CONTROL_PLANE_KEY_BYTES or any(c.isspace() for c in key):
        raise ProductionRunnerError('tunnel runtime credential missing')
    # Vendor MCP spawning may close non-stdio descriptors. Its backend verifies
    # the fixed root projection and actual parent image; the guardian retains
    # the lease and root drain also requires the entire unit cgroup to be empty.
    child = shlex.join(['/usr/bin/env','-u',CONTROL_PLANE_KEY_ENV,'-u','OPENAI_API_KEY',
        '-u','CONTROL_PLANE_ORGANIZATION_ID',
        '-u',POLICY_FD_ENV,'-u',LEASE_FD_ENV,
        sys.executable,'-I','-B','-m','arch_gpt.production_backend','--root',str(value.root)])
    environment = {k:v for k,v in _base_environment(value.source).items()
        if k not in {'HTTP_PROXY','HTTPS_PROXY','http_proxy','https_proxy','XDG_CONFIG_HOME'}}
    environment.update({CONTROL_PLANE_KEY_ENV:key,
        'CONTROL_PLANE_TUNNEL_ID':value.config['authentication']['carriers']['chatgpt']['tunnel_id'],
        CONFIG_ENV:value.source[CONFIG_ENV], 'MCP_COMMAND':child,
        'MCP_MAX_CONCURRENT_REQUESTS':'1', 'HEALTH_LISTEN_ADDR':'127.0.0.1:0',
        **deployment_environment(value.source)})
    selected = value.config['connection']
    if selected.get('schema') == 'climax.dedicated-tunnel/2':
        from arch_gpt.tunnel_associations import tunnel_identity_context
        organization = tunnel_identity_context(selected['tunnel'])['organization_id']
        if organization is not None:
            environment['CONTROL_PLANE_ORGANIZATION_ID'] = organization
    return [f'/proc/self/fd/{deployment.client_fd}','run'], environment


def _run_personal_generation(value: PersonalConfiguration):
    from arch_gpt.connection_launch_policy import ProviderDeployment
    deployment = ProviderDeployment(value.root, value.config, source=value.source)
    try:
        return _run_personal_admitted(value, deployment)
    finally:
        deployment.close()


def _run_personal_admitted(value, deployment):
    from arch_gpt.connection_process import BRIDGE_UNAVAILABLE
    check(value)
    command, environment = _personal_command(value, deployment)
    from arch_gpt.chatgpt_carrier import _json_file
    from arch_gpt.connection_runtime import credential_fingerprint
    from arch_gpt.connection_observation import GenerationWait, observation_paths
    from arch_gpt.connection_launch_policy import inherited_deployment_fds
    # This owner alone preflights changed projection/credentials and restarts.
    wake = GenerationWait(observation_paths(value.config, value.source.get(CONFIG_ENV), deployment=deployment))
    child = None
    previous = {}
    try:
        managed = _json_file(Path(value.source[CONFIG_ENV])) if CONFIG_ENV in value.source else None
        if managed is not None and managed.get('schema') != 'climax.connection-projection/3':managed = None
        if managed:
            wake.replace_paths(observation_paths(value.config, value.source.get(CONFIG_ENV), managed, deployment))
        fingerprint = credential_fingerprint(managed) if managed else None
        def stop(signum, frame):
            _signal_handler(signum, frame)
            wake.wake()
        for item in (signal.SIGINT, signal.SIGTERM, signal.SIGHUP):
            previous[item] = signal.signal(item, stop)
        # A managed tunnel must remain attached. Even a clean vendor exit
        # loses this generation. Never interpret its exit code as the private
        # reload signal (75). Only the manager may restart after guardian drain.
        deployment.admission_check()
        child = subprocess.Popen(command, env=environment, stdin=subprocess.DEVNULL, start_new_session=True,
            pass_fds=(deployment.client_fd, *inherited_deployment_fds(value.source)))
        while not _STOP.is_set():
            if child.poll() is not None:
                return BRIDGE_UNAVAILABLE if managed else child.returncode
            changed = wake.wait()
            if _STOP.is_set():break
            if child.poll() is not None:
                return BRIDGE_UNAVAILABLE if managed else child.returncode
            if managed and changed:
                try:
                    next_projection = _json_file(Path(value.source[CONFIG_ENV]))
                    if next_projection != managed or credential_fingerprint(managed) != fingerprint:
                        from arch_gpt.personal_chatgpt import selection
                        candidate = selection(value.root, value.source)
                        if candidate is None:raise ValueError('provider_changed')
                        _personal_command(PersonalConfiguration(value.root, candidate, value.source))
                        return 75
                except (OSError, ValueError, KeyError):
                    pass  # Invalid replacement retains this isolated process.
        return 0
    finally:
        wake.close()
        if child is not None:child.terminate()
        for item, handler in previous.items():signal.signal(item, handler)
        _STOP.clear()


def _run_personal(value: PersonalConfiguration):
    return _run_personal_generation(value)


def check(configuration: RuntimeConfiguration | None = None) -> dict[str, object]:
    value = configuration or _configuration()
    if isinstance(value, ProviderConfiguration):
        from arch_gpt.connection_runtime import check_provider
        return check_provider(value.root, value.projection, source=value.source)
    if isinstance(value, ConnectionsConfiguration):
        from arch_gpt.chatgpt_carrier import _json_file
        selected = _json_file(Path(value.path))
        if selected.get('schema') != 'climax.configuration/3':raise ProductionRunnerError('unsupported_configuration')
        return {'status':'configuration_loaded','connections':list(selected['connections']),'runtime_readiness':False}
    if isinstance(value, PersonalConfiguration):
        _personal_command(value)
        from arch_gpt.personal_chatgpt import AssociationApproval, open_personal_audit
        from arch_gpt.security import SecurityProfile
        security=SecurityProfile.load(value.root)
        audit=open_personal_audit(value.config,security.maximum_event_bytes)
        try:AssociationApproval(value.config,audit).check()
        finally:audit.close()
        return {"status":"configuration_verified", "authentication":("dedicated_tunnel" if "connection" in value.config else "whole_tunnel_read_only_trial"), "transport":"protected_stdio", "native_admission":"checked_on_start", "oauth":False}
    with _authorized_client(value):
        pass
    return {
        "status": "pass",
        "profile_id": value.profile.profile_id,
        "security_profile_id": value.security.profile_id,
        "backend": f"{value.profile.backend_bind}:{value.profile.service_port}",
        "health": f"{value.profile.tunnel_health_bind}:{value.profile.tunnel_health_port}",
        "persistent_unit": True,
        "public_ingress": False,
        "tunnel_client_sha256": value.secrets.tunnel_client_sha256,
    }


def run(configuration: RuntimeConfiguration | None = None) -> int:
    value = configuration or _configuration()
    if isinstance(value, ProviderConfiguration):
        from arch_gpt.connection_runtime import run_provider
        return run_provider(value.root,value.projection,value.source)
    if isinstance(value, ConnectionsConfiguration):
        from arch_gpt.connection_runtime import run_collection
        return run_collection(value.root,value.path)
    if isinstance(value, PersonalConfiguration):
        return _run_personal(value)
    probe = secrets.token_urlsafe(48)
    directory = _state_directory()
    logs = [
        _open_log(directory, "backend-stdout"),
        _open_log(directory, "backend-stderr"),
        _open_log(directory, "tunnel-stdout"),
        _open_log(directory, "tunnel-stderr"),
    ]
    app: subprocess.Popen[bytes] | None = None
    tunnel: subprocess.Popen[bytes] | None = None
    drains: list[threading.Thread] = []
    previous = {item: signal.getsignal(item) for item in (signal.SIGINT, signal.SIGTERM, signal.SIGHUP)}
    for item in previous:
        signal.signal(item, _signal_handler)
    try:
        with _authorized_client(value) as descriptor:
            source = os.environ
            app = _spawn(
                [sys.executable, "-I", "-B", "-m", "arch_gpt.production_backend"],
                environment=_backend_environment(value, probe, source),
                stdout=logs[0],
                stderr=logs[1],
                drains=drains,
            )
            _wait(
                app,
                value.profile.service_port,
                LOCAL_METADATA_ALIAS,
                expected_json=value.profile.protected_resource_metadata(value.secrets),
            )
            tunnel = _spawn(
                [
                    f"/proc/self/fd/{descriptor}",
                    "run",
                    "--log.level=info",
                    "--log.format=struct-text",
                    f"--health.listen-addr=127.0.0.1:{value.profile.tunnel_health_port}",
                ],
                environment=_tunnel_environment(value, probe, source),
                stdout=logs[2],
                stderr=logs[3],
                drains=drains,
                pass_fds=(descriptor,),
            )
            _wait(tunnel, value.profile.tunnel_health_port, "/healthz")
            _wait(tunnel, value.profile.tunnel_health_port, "/readyz")
            while not _STOP.wait(0.25):
                if app.poll() is not None or tunnel.poll() is not None:
                    return 1
            return 0
    finally:
        _terminate(tunnel)
        _terminate(app)
        deadline = time.monotonic() + STOP_TIMEOUT_SECONDS
        for thread in drains:
            thread.join(max(0, deadline - time.monotonic()))
        for handle in logs:
            handle.close()
        for item, handler in previous.items():
            signal.signal(item, handler)
        _STOP.clear()


def _run_owned_entry(configuration):
    from arch_gpt.connection_process import ConnectionProcess
    from arch_gpt.chatgpt_carrier import _json_file
    source = configuration.source
    previous = {item:signal.getsignal(item) for item in (signal.SIGINT,signal.SIGTERM,signal.SIGHUP)}
    stopped = False
    def stop(*_):
        nonlocal stopped
        stopped = True
    for item in previous:signal.signal(item,stop)
    process = None
    try:
        while not stopped:
            managed = _json_file(Path(source[CONFIG_ENV]))
            drain = managed.get('instance', {}).get('lifecycle', {}).get('drain_timeout_ms', 10000) / 1000
            process = ConnectionProcess([sys.executable,'-I','-B','-m','arch_gpt.connection_process','worker'],
                env=source, stdin=subprocess.DEVNULL, drain_seconds=drain)
            process.wait_started()
            while not stopped:
                result = process.poll()
                if result is not None:break
                time.sleep(.1)
            if stopped:
                process.stop()
                return 0
            if result != 75:return result
            # The guardian has acknowledged empty before new material is loaded.
            configuration = _configuration(source)
            check(configuration)
        return 0
    finally:
        try:
            if process is not None:process.stop()
        finally:
            for item, handler in previous.items():signal.signal(item,handler)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--check", action="store_true")
    args = parser.parse_args(argv)
    from arch_gpt.connection_process import ProcessStopIncomplete
    try:
        configuration = _configuration()
        if args.check:
            print(json.dumps(check(configuration), sort_keys=True, separators=(",", ":")))
            return 0
        if isinstance(configuration, (ProviderConfiguration, PersonalConfiguration)):
            return _run_owned_entry(configuration)
        return run(configuration)
    except (ProductionRunnerError, ProcessStopIncomplete, OSError, ValueError, subprocess.SubprocessError) as exc:
        print(f"ARCH_GPT_PRODUCTION=failed:{exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
