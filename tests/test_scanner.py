from __future__ import annotations

import re
from typing import Any, cast

import pytest

from ssh_app_hub.core.config import AppPaths, AppSettings
from ssh_app_hub.db.repositories import AppRepository, HostRepository
from ssh_app_hub.discovery.scanner import DiscoveryScanner
from ssh_app_hub.ssh.runner import CommandResult, SshRunner


class FakeRunner:
    """Возвращает deterministic remote discovery output"""

    async def validate_config(self, ssh_alias: str, **options: Any) -> CommandResult:
        return CommandResult(["ssh", "-G", "--", ssh_alias], 0, "", "", 0.01)

    async def run_remote(self, ssh_alias: str, command: str, **options: Any) -> CommandResult:
        match = re.search(r"APPHUB_MARKER='?([^';]+)'?", command)
        marker = match.group(1) if match else "__APPHUB_TEST__"
        stdout = (
            f"{marker}:uname\nLinux\n"
            f"{marker}:ps\n 1 python python -m jupyter lab --port=8888\n"
            f'{marker}:ss\nLISTEN 0 128 127.0.0.1:8888 0.0.0.0:* users:(("python",pid=1,fd=6))\n'
            f"{marker}:lsof\n"
            f"{marker}:jupyter\n"
            '{"url":"http://127.0.0.1:8888/lab?token=secret"}\n'
        )
        return CommandResult(["ssh", "--", ssh_alias, command], 0, stdout, "", 0.05)


async def test_scanner_persists_apps_and_keeps_jupyter_token_transient(
    isolated_env: AppPaths,
    settings: AppSettings,
    repositories: tuple[HostRepository, AppRepository, Any],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # ARRANGE
    host_repository, app_repository, _event_repository = repositories
    to_thread_calls: list[str] = []

    async def fake_to_thread(function: Any, *args: Any) -> Any:
        to_thread_calls.append(function.__name__)
        return function(*args)

    monkeypatch.setattr("ssh_app_hub.discovery.scanner.asyncio.to_thread", fake_to_thread)
    scanner = DiscoveryScanner(
        isolated_env,
        settings.runtime,
        cast(SshRunner, FakeRunner()),
        host_repository,
        app_repository,
    )

    # ACT
    result = await scanner.scan("gpu-box", 20, True, [])
    host = await host_repository.get_host_by_alias("gpu-box")
    apps = await app_repository.list_apps(host.id if host else None)

    # ASSERT
    assert result.ssh_alias == "gpu-box"
    assert apps[0].app_type == "jupyter"
    assert apps[0].auth_hint == "token_required"
    assert "token" not in apps[0].metadata.values()
    assert scanner.consume_jupyter_token(apps[0].id) == "secret"
    assert scanner.consume_jupyter_token(apps[0].id) is None
    assert "load_manifest_apps" in to_thread_calls


async def test_scanner_expires_unconsumed_jupyter_tokens(
    isolated_env: AppPaths,
    settings: AppSettings,
    repositories: tuple[HostRepository, AppRepository, Any],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    host_repository, app_repository, _event_repository = repositories
    scanner = DiscoveryScanner(
        isolated_env,
        settings.runtime,
        cast(SshRunner, FakeRunner()),
        host_repository,
        app_repository,
    )
    scanner.transient_jupyter_tokens_by_app_id["a" * 32] = ("secret", 10.0)
    monkeypatch.setattr("ssh_app_hub.discovery.scanner.time.monotonic", lambda: 11.0)

    assert scanner.consume_jupyter_token("a" * 32) is None
    assert scanner.transient_jupyter_tokens_by_app_id == {}


def test_scanner_ignores_output_before_marker() -> None:
    from ssh_app_hub.discovery.scanner import split_sections

    sections = split_sections("noise\n__APPHUB_X__:ps\n 1 python args\n", "__APPHUB_X__")

    assert "noise" not in sections["ps"]
