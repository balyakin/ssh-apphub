from __future__ import annotations

import asyncio
import contextlib
import shlex
import time
from asyncio.subprocess import Process
from dataclasses import dataclass
from typing import NotRequired, TypedDict, Unpack

from ssh_app_hub.core.config import AppPaths, RuntimeSettings, SecuritySettings, chmod_private
from ssh_app_hub.core.security import redact_text, validate_ssh_alias
from ssh_app_hub.ssh.errors import (
    RemoteCommandTimeout,
    SshConfigInvalid,
    classify_ssh_error,
)
from ssh_app_hub.ssh.parser import ensure_ssh_binary


class SshRunOptions(TypedDict):
    """Описывает optional параметры запуска ssh"""

    timeout_seconds: NotRequired[int]
    connect_timeout_seconds: NotRequired[int]
    use_multiplexing: NotRequired[bool]
    control_path: NotRequired[str | None]
    control_persist_seconds: NotRequired[int]
    host_key_checking: NotRequired[str]
    output_limit_bytes: NotRequired[int]


@dataclass(frozen=True)
class CommandResult:
    """Описывает результат subprocess command"""

    argv: list[str]
    exit_code: int
    stdout: str
    stderr: str
    duration_seconds: float
    stdout_truncated: bool = False


class SshRunner:
    """Запускает системный OpenSSH client"""

    def __init__(self, paths: AppPaths, runtime: RuntimeSettings, security: SecuritySettings) -> None:
        self.paths = paths
        self.runtime = runtime
        self.security = security

    async def validate_config(self, ssh_alias: str, **options: Unpack[SshRunOptions]) -> CommandResult:
        """Валидирует SSH alias через ssh -G"""

        safe_alias = validate_ssh_alias(ssh_alias)
        argv = [ensure_ssh_binary(), "-G", "--", safe_alias]
        timeout_seconds = options.get("timeout_seconds", self.runtime.ssh_connect_timeout_seconds)
        result = await self._run(argv, timeout_seconds, self.runtime.remote_output_limit_bytes, safe_alias, "connect")
        if result.exit_code != 0:
            raise SshConfigInvalid(f"SSH config invalid for host {safe_alias}", {"ssh_alias": safe_alias})
        return result

    async def run_remote(self, ssh_alias: str, command: str, **options: Unpack[SshRunOptions]) -> CommandResult:
        """Выполняет remote command через системный ssh"""

        safe_alias = validate_ssh_alias(ssh_alias)
        argv = self._remote_argv(safe_alias, command, options)
        timeout_seconds = options.get("timeout_seconds", self.runtime.remote_command_timeout_seconds)
        output_limit_bytes = options.get("output_limit_bytes", self.runtime.remote_output_limit_bytes)
        result = await self._run(argv, timeout_seconds, output_limit_bytes, safe_alias, "remote")
        if result.exit_code != 0:
            raise classify_ssh_error(result.stderr, safe_alias)
        return result

    def _remote_argv(self, ssh_alias: str, command: str, options: SshRunOptions) -> list[str]:
        safe_alias = validate_ssh_alias(ssh_alias)
        host_key_checking = options.get("host_key_checking", self.security.host_key_checking)
        strict_value = "yes" if host_key_checking == "strict" else "accept-new"
        connect_timeout = options.get("connect_timeout_seconds", self.runtime.ssh_connect_timeout_seconds)
        argv = [
            ensure_ssh_binary(),
            "-o",
            "BatchMode=yes",
            "-o",
            f"ConnectTimeout={connect_timeout}",
            "-o",
            f"StrictHostKeyChecking={strict_value}",
        ]
        if options.get("use_multiplexing", self.runtime.ssh_multiplexing):
            self.paths.ssh_control_dir.mkdir(parents=True, exist_ok=True)
            chmod_private(self.paths.ssh_control_dir, 0o700)
            control_path = options.get("control_path", str(self.paths.ssh_control_dir / "%C"))
            persist_seconds = options.get("control_persist_seconds", self.runtime.ssh_control_persist_seconds)
            argv.extend(
                [
                    "-o",
                    "ControlMaster=auto",
                    "-o",
                    f"ControlPath={control_path}",
                    "-o",
                    f"ControlPersist={persist_seconds}",
                ]
            )
        quoted_command = shlex.quote(command)
        argv.extend(["--", safe_alias, f"sh -c {quoted_command}"])
        return argv

    async def _run(
        self,
        argv: list[str],
        timeout_seconds: int,
        output_limit_bytes: int,
        ssh_alias: str,
        timeout_kind: str,
    ) -> CommandResult:
        started_at = time.monotonic()
        process = await asyncio.create_subprocess_exec(
            *argv,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
        )
        try:
            stdout, stderr, truncated = await asyncio.wait_for(
                read_process_output(process, output_limit_bytes),
                timeout=timeout_seconds,
            )
        except TimeoutError as exc:
            with contextlib.suppress(ProcessLookupError):
                process.kill()
            await process.wait()
            raise classify_ssh_error("", ssh_alias, timeout_kind) from exc
        except asyncio.CancelledError:
            with contextlib.suppress(ProcessLookupError):
                process.kill()
            await process.wait()
            raise
        exit_code = await process.wait()
        duration_seconds = time.monotonic() - started_at
        redacted_stderr = redact_text(stderr) or ""
        if truncated and exit_code == 0:
            return CommandResult(argv, exit_code, stdout, redacted_stderr, duration_seconds, stdout_truncated=True)
        return CommandResult(argv, exit_code, stdout, redacted_stderr, duration_seconds)


async def read_process_output(process: Process, output_limit_bytes: int) -> tuple[str, str, bool]:
    """Читает stdout и stderr subprocess без риска блокировки PIPE"""

    stdout_reader = process.stdout
    stderr_reader = process.stderr
    if stdout_reader is None or stderr_reader is None:
        raise RemoteCommandTimeout("SSH process pipes were not created")
    stdout_task = asyncio.create_task(read_limited(stdout_reader, output_limit_bytes))
    stderr_task = asyncio.create_task(read_limited(stderr_reader, output_limit_bytes))
    try:
        stdout_bytes, stdout_truncated = await stdout_task
        stderr_bytes, _stderr_truncated = await stderr_task
    except asyncio.CancelledError:
        stdout_task.cancel()
        stderr_task.cancel()
        raise
    return (
        stdout_bytes.decode("utf-8", errors="replace"),
        stderr_bytes.decode("utf-8", errors="replace"),
        stdout_truncated,
    )


async def read_limited(reader: asyncio.StreamReader, output_limit_bytes: int) -> tuple[bytes, bool]:
    """Читает stream до EOF с лимитом bytes"""

    chunks: list[bytes] = []
    total = 0
    truncated = False
    while True:
        chunk = await reader.read(65_536)
        if not chunk:
            break
        if total < output_limit_bytes:
            remaining = output_limit_bytes - total
            chunks.append(chunk[:remaining])
        total = total + len(chunk)
        if total > output_limit_bytes:
            truncated = True
    return b"".join(chunks), truncated
