from __future__ import annotations

import asyncio
import subprocess
from asyncio.subprocess import Process
from pathlib import Path
from typing import Any

import pytest

from ssh_app_hub.core.config import AppPaths, AppSettings
from ssh_app_hub.ssh.errors import RemoteCommandTimeout, SshAuthFailed, SshConfigInvalid, classify_ssh_error
from ssh_app_hub.ssh.parser import ensure_ssh_binary, list_ssh_aliases, resolve_ssh_config
from ssh_app_hub.ssh.runner import SshRunner, read_limited


def test_list_ssh_aliases_excludes_wildcards_and_unsafe(tmp_path: Path) -> None:
    config = tmp_path / "config"
    config.write_text("Host gpu-box *.example !bad bad;host\nHost user@safe\n", encoding="utf-8")

    aliases = list_ssh_aliases([config])

    assert [alias.alias for alias in aliases] == ["gpu-box", "user@safe"]


def test_list_ssh_aliases_handles_safe_include(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("HOME", str(tmp_path))
    ssh_dir = tmp_path / ".ssh"
    ssh_dir.mkdir()
    (ssh_dir / "extra.conf").write_text("Host included\n", encoding="utf-8")
    config = ssh_dir / "config"
    config.write_text("Include extra.conf\nHost root\n", encoding="utf-8")

    aliases = list_ssh_aliases([config])

    assert [alias.alias for alias in aliases] == ["included", "root"]


def test_ensure_ssh_binary() -> None:
    assert ensure_ssh_binary().endswith("ssh")


def test_resolve_ssh_config_uses_ssh_g(monkeypatch: pytest.MonkeyPatch) -> None:
    spawned: list[list[str]] = []

    def fake_run(command: list[str], **_kwargs: object) -> subprocess.CompletedProcess[str]:
        spawned.append(command)
        return subprocess.CompletedProcess(
            command,
            0,
            stdout="hostname gpu.example\nuser alice\nport 2222\n",
            stderr="",
        )

    monkeypatch.setattr("ssh_app_hub.ssh.parser.subprocess.run", fake_run)

    config = resolve_ssh_config("gpu-box")

    assert spawned[0][-3:] == ["-G", "--", "gpu-box"]
    assert config.hostname == "gpu.example"
    assert config.user == "alice"
    assert config.port == 2222


def test_ssh_error_classification() -> None:
    assert isinstance(classify_ssh_error("Permission denied (publickey)", "gpu"), SshAuthFailed)
    assert isinstance(classify_ssh_error("Could not resolve hostname bad", "bad"), SshConfigInvalid)


def test_runner_remote_argv_contains_separator(isolated_env: AppPaths, settings: AppSettings) -> None:
    runner = SshRunner(isolated_env, settings.runtime, settings.security)
    argv = runner._remote_argv("gpu-box", "echo ok", {})

    assert "--" in argv
    assert argv[argv.index("--") + 1] == "gpu-box"
    assert "BatchMode=yes" in argv


async def test_read_limited_marks_truncated() -> None:
    reader = asyncio.StreamReader()
    reader.feed_data(b"x" * 100)
    reader.feed_eof()

    data, truncated = await read_limited(reader, 10)

    assert data == b"x" * 10
    assert truncated is True


def test_runner_rejects_unsafe_alias(isolated_env: AppPaths, settings: AppSettings) -> None:
    runner = SshRunner(isolated_env, settings.runtime, settings.security)

    with pytest.raises(ValueError):
        runner._remote_argv("-oProxyCommand=x", "true", {})


class FakeProcess:
    """Fake process для SshRunner tests"""

    def __init__(self, stdout: bytes, stderr: bytes, exit_code: int) -> None:
        self.stdout = asyncio.StreamReader()
        self.stdout.feed_data(stdout)
        self.stdout.feed_eof()
        self.stderr = asyncio.StreamReader()
        self.stderr.feed_data(stderr)
        self.stderr.feed_eof()
        self.exit_code = exit_code
        self.killed = False

    async def wait(self) -> int:
        return self.exit_code

    def kill(self) -> None:
        self.killed = True


class GoneProcess:
    """Fake process that exits before kill reaches the OS"""

    def __init__(self) -> None:
        self.stdout = asyncio.StreamReader()
        self.stderr = asyncio.StreamReader()

    async def wait(self) -> int:
        return 255

    def kill(self) -> None:
        raise ProcessLookupError


async def test_runner_validate_and_remote_success(
    isolated_env: AppPaths,
    settings: AppSettings,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    spawned: list[list[str]] = []

    async def fake_spawn(*argv: str, **_kwargs: Any) -> FakeProcess:
        spawned.append(list(argv))
        return FakeProcess(b"hostname example\n", b"", 0)

    monkeypatch.setattr("ssh_app_hub.ssh.runner.asyncio.create_subprocess_exec", fake_spawn)
    runner = SshRunner(isolated_env, settings.runtime, settings.security)

    config_result = await runner.validate_config("gpu-box")
    remote_result = await runner.run_remote("gpu-box", "echo ok")

    assert config_result.exit_code == 0
    assert remote_result.stdout == "hostname example\n"
    assert spawned[0][1:4] == ["-G", "--", "gpu-box"]


async def test_runner_remote_nonzero_maps_error(
    isolated_env: AppPaths,
    settings: AppSettings,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    async def fake_spawn(*_argv: str, **_kwargs: Any) -> FakeProcess:
        return FakeProcess(b"", b"Permission denied (publickey)", 255)

    monkeypatch.setattr("ssh_app_hub.ssh.runner.asyncio.create_subprocess_exec", fake_spawn)
    runner = SshRunner(isolated_env, settings.runtime, settings.security)

    with pytest.raises(SshAuthFailed):
        await runner.run_remote("gpu-box", "true")


async def test_runner_timeout_keeps_typed_error_when_process_already_exited(
    isolated_env: AppPaths,
    settings: AppSettings,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # ARRANGE
    async def fake_spawn(*_argv: str, **_kwargs: Any) -> GoneProcess:
        return GoneProcess()

    monkeypatch.setattr("ssh_app_hub.ssh.runner.asyncio.create_subprocess_exec", fake_spawn)
    runner = SshRunner(isolated_env, settings.runtime, settings.security)

    # ACT / ASSERT
    with pytest.raises(RemoteCommandTimeout):
        await runner._run(["ssh"], 0, 10, "gpu-box", "remote")


async def test_runner_cancel_reraises_when_process_already_exited(
    isolated_env: AppPaths,
    settings: AppSettings,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # ARRANGE
    async def fake_spawn(*_argv: str, **_kwargs: Any) -> GoneProcess:
        return GoneProcess()

    async def cancel_output(_process: Process, _output_limit_bytes: int) -> tuple[str, str, bool]:
        raise asyncio.CancelledError

    monkeypatch.setattr("ssh_app_hub.ssh.runner.asyncio.create_subprocess_exec", fake_spawn)
    monkeypatch.setattr("ssh_app_hub.ssh.runner.read_process_output", cancel_output)
    runner = SshRunner(isolated_env, settings.runtime, settings.security)

    # ACT / ASSERT
    with pytest.raises(asyncio.CancelledError):
        await runner._run(["ssh"], 20, 10, "gpu-box", "remote")
