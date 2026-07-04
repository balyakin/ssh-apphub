from __future__ import annotations

import shutil
import subprocess  # nosec B404
from dataclasses import dataclass
from pathlib import Path

from ssh_app_hub.core.security import validate_ssh_alias
from ssh_app_hub.ssh.errors import SshBinaryNotFound, SshConfigInvalid


@dataclass(frozen=True)
class SshAlias:
    """Описывает alias из OpenSSH config"""

    alias: str


@dataclass(frozen=True)
class SshConfig:
    """Описывает resolved OpenSSH config subset"""

    ssh_alias: str
    hostname: str | None = None
    user: str | None = None
    port: int | None = None


def ensure_ssh_binary() -> str:
    """Возвращает путь к системному ssh или typed error"""

    ssh_path = shutil.which("ssh")
    if ssh_path is None:
        raise SshBinaryNotFound("system ssh binary not found")
    return ssh_path


def resolve_ssh_config(ssh_alias: str) -> SshConfig:
    """Возвращает resolved subset OpenSSH config через ssh -G"""

    safe_alias = validate_ssh_alias(ssh_alias)
    argv = [ensure_ssh_binary(), "-G", "--", safe_alias]
    try:
        result = subprocess.run(argv, capture_output=True, text=True, timeout=10, check=False)  # noqa: S603  # nosec B603
    except subprocess.TimeoutExpired as exc:
        raise SshConfigInvalid(
            f"SSH config resolution timed out for host {safe_alias}",
            {"ssh_alias": safe_alias},
        ) from exc
    if result.returncode != 0:
        raise SshConfigInvalid(f"SSH config invalid for host {safe_alias}", {"ssh_alias": safe_alias})
    values = parse_ssh_g_output(result.stdout)
    return SshConfig(
        ssh_alias=safe_alias,
        hostname=values.get("hostname"),
        user=values.get("user"),
        port=parse_optional_port(values.get("port")),
    )


def parse_ssh_g_output(output: str) -> dict[str, str]:
    """Парсит key-value output команды ssh -G"""

    values: dict[str, str] = {}
    for line in output.splitlines():
        parts = line.strip().split(None, maxsplit=1)
        if len(parts) != 2:
            continue
        key, value = parts
        values[key.lower()] = value
    return values


def parse_optional_port(value: str | None) -> int | None:
    """Парсит optional SSH port из ssh -G output"""

    if value is None:
        return None
    try:
        return int(value)
    except ValueError:
        return None


def list_ssh_aliases(config_paths: list[Path]) -> list[SshAlias]:
    """Возвращает безопасные non-wildcard aliases из OpenSSH config files"""

    aliases: set[str] = set()
    visited: set[Path] = set()
    for config_path in config_paths:
        parse_config_file(config_path.expanduser(), aliases, visited)
    return [SshAlias(alias=alias) for alias in sorted(aliases)]


def parse_config_file(config_path: Path, aliases: set[str], visited: set[Path]) -> None:
    """Парсит один OpenSSH config file и безопасные Include directives"""

    resolved_path = config_path.expanduser()
    if resolved_path in visited:
        return
    visited.add(resolved_path)
    if not resolved_path.exists() or not resolved_path.is_file():
        return
    ssh_dir = Path.home() / ".ssh"
    for line in resolved_path.read_text(encoding="utf-8", errors="ignore").splitlines():
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        words = stripped.split()
        keyword = words[0].lower()
        if keyword == "host":
            collect_host_patterns(words[1:], aliases)
        if keyword == "include":
            collect_includes(words[1:], ssh_dir, aliases, visited)


def collect_host_patterns(patterns: list[str], aliases: set[str]) -> None:
    """Добавляет безопасные Host patterns в aliases"""

    for pattern in patterns:
        if "*" in pattern or "?" in pattern or "!" in pattern:
            continue
        try:
            aliases.add(validate_ssh_alias(pattern))
        except ValueError:
            continue


def collect_includes(patterns: list[str], ssh_dir: Path, aliases: set[str], visited: set[Path]) -> None:
    """Обрабатывает Include только для безопасных config paths"""

    for pattern in patterns:
        include_path = Path(pattern).expanduser()
        if not include_path.is_absolute():
            include_path = ssh_dir / include_path
        if not include_allowed(include_path, ssh_dir):
            continue
        for matched_path in include_path.parent.glob(include_path.name):
            parse_config_file(matched_path, aliases, visited)


def include_allowed(include_path: Path, ssh_dir: Path) -> bool:
    """Проверяет, что Include не уводит за пределы пользовательского SSH config scope"""

    resolved = include_path.resolve(strict=False)
    ssh_root = ssh_dir.resolve(strict=False)
    if resolved.is_relative_to(ssh_root):
        return True
    return resolved.is_absolute() and resolved.is_relative_to(Path.home().resolve(strict=False))
