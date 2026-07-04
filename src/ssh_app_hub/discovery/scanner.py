from __future__ import annotations

import asyncio
import json
import secrets
import shlex
import time
from urllib.parse import urlsplit

from ssh_app_hub.core.config import AppPaths, RuntimeSettings
from ssh_app_hub.core.security import validate_ssh_alias
from ssh_app_hub.db.repositories import AppInput, AppRepository, HealthInput, HostRepository
from ssh_app_hub.discovery.detectors import detect_apps, merge_discovered_apps, stable_key, token_from_url
from ssh_app_hub.discovery.manifests import load_manifest_apps
from ssh_app_hub.discovery.models import DiscoveredApp, DiscoveryWarning, JupyterServer, ScanResult
from ssh_app_hub.discovery.parse_ports import parse_lsof, parse_ps, parse_ss
from ssh_app_hub.ssh.runner import SshRunner

JUPYTER_TOKEN_TTL_SECONDS = 300.0


class DiscoveryScanner:
    """Оркестрирует read-only discovery одного SSH host"""

    def __init__(
        self,
        paths: AppPaths,
        runtime: RuntimeSettings,
        ssh_runner: SshRunner,
        host_repository: HostRepository,
        app_repository: AppRepository,
    ) -> None:
        self.paths = paths
        self.runtime = runtime
        self.ssh_runner = ssh_runner
        self.host_repository = host_repository
        self.app_repository = app_repository
        self.scan_semaphore = asyncio.Semaphore(runtime.max_parallel_scans)
        self.transient_jupyter_tokens_by_app_id: dict[str, tuple[str, float]] = {}

    async def scan(
        self,
        ssh_alias: str,
        timeout_seconds: int,
        include_manifests: bool,
        detectors: list[str],
    ) -> ScanResult:
        """Выполняет discovery scan и сохраняет host/apps в SQLite"""

        safe_alias = validate_ssh_alias(ssh_alias)
        async with self.scan_semaphore:
            started_at = time.monotonic()
            self.prune_expired_jupyter_tokens(started_at)
            await self.ssh_runner.validate_config(safe_alias)
            host = await self.host_repository.upsert_host(safe_alias, safe_alias, [])
            marker = "__APPHUB_" + secrets.token_hex(8) + "__"
            command = build_remote_collection_command(marker)
            result = await self.ssh_runner.run_remote(
                safe_alias,
                command,
                timeout_seconds=timeout_seconds,
                output_limit_bytes=self.runtime.remote_output_limit_bytes,
            )
            sections = split_sections(result.stdout, marker)
            warnings = collect_warnings(sections, result.stdout_truncated)
            processes = parse_ps(sections.get("ps", ""))
            sockets = parse_ss(sections.get("ss", ""))
            sockets.extend(parse_lsof(sections.get("lsof", "")))
            jupyter_servers = parse_jupyter_servers(sections.get("jupyter", ""))
            auto_apps = detect_apps(processes, sockets, jupyter_servers, detectors)
            manifest_apps: list[DiscoveredApp] = []
            if include_manifests:
                manifest_apps, manifest_warnings = await asyncio.to_thread(
                    load_manifest_apps,
                    self.paths.manifest_dir,
                    safe_alias,
                )
                warnings.extend(manifest_warnings)
            apps = merge_discovered_apps(auto_apps, manifest_apps)
            persisted_apps = []
            jupyter_tokens_by_stable_key = jupyter_tokens_by_key(jupyter_servers)
            for app in apps:
                stored_app = await self.app_repository.upsert_app(host.id, app_to_input(app))
                persisted_apps.append(app)
                token = jupyter_tokens_by_stable_key.get(app.stable_key)
                if token:
                    self.transient_jupyter_tokens_by_app_id[stored_app.id] = (
                        token,
                        time.monotonic() + JUPYTER_TOKEN_TTL_SECONDS,
                    )
            await self.app_repository.mark_auto_apps_inactive(host.id, [app.stable_key for app in apps])
            duration_seconds = time.monotonic() - started_at
            return ScanResult(safe_alias, persisted_apps, warnings, duration_seconds, bool(warnings))

    def consume_jupyter_token(self, app_id: str) -> str | None:
        """Возвращает transient Jupyter token один раз и удаляет его из памяти"""

        now = time.monotonic()
        self.prune_expired_jupyter_tokens(now)
        token_record = self.transient_jupyter_tokens_by_app_id.pop(app_id, None)
        if token_record is None:
            return None
        token, expires_at = token_record
        if expires_at <= now:
            return None
        return token

    def prune_expired_jupyter_tokens(self, now: float) -> None:
        """Удаляет неиспользованные transient Jupyter tokens после короткого TTL"""

        expired_app_ids = [
            app_id
            for app_id, (_token, expires_at) in self.transient_jupyter_tokens_by_app_id.items()
            if expires_at <= now
        ]
        for app_id in expired_app_ids:
            self.transient_jupyter_tokens_by_app_id.pop(app_id, None)


def build_remote_collection_command(marker: str) -> str:
    """Строит один read-only remote collection command"""

    script = (
        "set +e\n"
        "printf '%s:uname\\n' \"$APPHUB_MARKER\"\n"
        "uname -a 2>/dev/null\n"
        "printf '\\n%s:ps\\n' \"$APPHUB_MARKER\"\n"
        "ps -eo pid=,comm=,args= 2>/dev/null\n"
        "printf '\\n%s:ss\\n' \"$APPHUB_MARKER\"\n"
        "ss -H -ltnp 2>/dev/null\n"
        "printf '\\n%s:lsof\\n' \"$APPHUB_MARKER\"\n"
        "lsof -nP -iTCP -sTCP:LISTEN 2>/dev/null\n"
        "printf '\\n%s:jupyter\\n' \"$APPHUB_MARKER\"\n"
        "jupyter server list --json 2>/dev/null\n"
        "jupyter notebook list --json 2>/dev/null\n"
        "exit 0\n"
    )
    quoted_marker = shlex.quote(marker)
    quoted_script = shlex.quote(script)
    return (
        f"APPHUB_MARKER={quoted_marker}; export APPHUB_MARKER; "
        f"if command -v bash >/dev/null 2>&1; then bash -lc {quoted_script}; else sh -c {quoted_script}; fi"
    )


def split_sections(output: str, marker: str) -> dict[str, str]:
    """Разделяет remote stdout на marker sections"""

    sections: dict[str, list[str]] = {}
    current_section = ""
    seen_marker = False
    for line in output.splitlines():
        if line.startswith(marker + ":"):
            current_section = line.split(":", maxsplit=1)[1]
            sections[current_section] = []
            seen_marker = True
            continue
        if seen_marker and current_section:
            sections[current_section].append(line)
    return {key: "\n".join(value).strip() for key, value in sections.items()}


def collect_warnings(sections: dict[str, str], stdout_truncated: bool) -> list[DiscoveryWarning]:
    """Создает warnings для partial discovery"""

    warnings: list[DiscoveryWarning] = []
    if stdout_truncated:
        warnings.append(DiscoveryWarning("REMOTE_OUTPUT_TRUNCATED", "Remote output reached configured limit"))
    for section_name, code in [("ps", "PS_NOT_AVAILABLE"), ("ss", "SS_NOT_AVAILABLE"), ("lsof", "LSOF_NOT_AVAILABLE")]:
        if not sections.get(section_name):
            warnings.append(DiscoveryWarning(code, f"{section_name} output is unavailable"))
    return warnings


def parse_jupyter_servers(output: str) -> list[JupyterServer]:
    """Парсит JSON lines из jupyter server/notebook list"""

    servers: list[JupyterServer] = []
    for line in output.splitlines():
        if not line.strip():
            continue
        try:
            data = json.loads(line)
        except json.JSONDecodeError:
            continue
        url_value = data.get("url")
        if type(url_value) is not str:
            continue
        servers.append(JupyterServer(url=url_value, token=token_from_url(url_value)))
    return servers


def jupyter_tokens_by_key(servers: list[JupyterServer]) -> dict[str, str]:
    """Индексирует transient Jupyter tokens по stable key"""

    tokens: dict[str, str] = {}
    for server in servers:
        if server.token is None:
            continue
        parts = urlsplit(server.url)
        if parts.hostname is None or parts.port is None:
            continue
        path = parts.path or "/"
        tokens[stable_key("jupyter", parts.hostname, parts.port, path)] = server.token
    return tokens


def app_to_input(app: DiscoveredApp) -> AppInput:
    """Преобразует DiscoveredApp в DB AppInput без secrets"""

    health = None
    if app.health is not None:
        health = HealthInput(app.health.path, app.health.expected_statuses, app.health.timeout_seconds)
    return AppInput(
        stable_key=app.stable_key,
        app_type=app.app_type,
        name=app.name,
        scheme=app.scheme,
        remote_host=app.remote_host,
        remote_port=app.remote_port,
        path=app.path,
        source=app.source,
        confidence=app.confidence,
        pid=app.pid,
        process_name=app.process_name,
        auth_hint=app.auth_hint,
        tags=app.tags,
        metadata=app.metadata,
        health=health,
        is_default=app.is_default,
    )
