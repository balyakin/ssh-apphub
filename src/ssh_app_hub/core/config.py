from __future__ import annotations

import os
import secrets
from collections.abc import Callable
from pathlib import Path
from typing import Any, Literal

import yaml
from pydantic import BaseModel, ConfigDict, Field, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

from ssh_app_hub.core.constants import (
    CONFIG_FILE_NAME,
    DATABASE_FILE_NAME,
    DEFAULT_COMMAND_REDACTED_MAX_CHARS,
    DEFAULT_HTTP_HEALTH_TIMEOUT_SECONDS,
    DEFAULT_LOCAL_PORT_MAX,
    DEFAULT_LOCAL_PORT_MIN,
    DEFAULT_MAX_PARALLEL_SCANS,
    DEFAULT_REMOTE_COMMAND_TIMEOUT_SECONDS,
    DEFAULT_REMOTE_OUTPUT_LIMIT_BYTES,
    DEFAULT_SCAN_TIMEOUT_SECONDS,
    DEFAULT_SERVER_HOST,
    DEFAULT_SERVER_PORT,
    DEFAULT_SSH_CONNECT_TIMEOUT_SECONDS,
    DEFAULT_SSH_CONTROL_PERSIST_SECONDS,
    DEFAULT_TUNNEL_START_TIMEOUT_SECONDS,
    LOG_DIR_NAME,
    LOG_FILE_NAME,
    MANIFEST_DIR_NAME,
    SSH_CONTROL_DIR_NAME,
    TOKEN_FILE_NAME,
)


class ServerSettings(BaseModel):
    """Описывает настройки локального HTTP-сервера"""

    model_config = ConfigDict(extra="forbid", strict=True)

    host: str = Field(default=DEFAULT_SERVER_HOST)
    port: int = Field(default=DEFAULT_SERVER_PORT, ge=1, le=65535)
    open_browser: bool = Field(default=True)


class RuntimeSettings(BaseModel):
    """Описывает runtime-лимиты приложения"""

    model_config = ConfigDict(extra="forbid", strict=True)

    default_scan_timeout_seconds: int = Field(default=DEFAULT_SCAN_TIMEOUT_SECONDS, ge=3, le=60)
    ssh_connect_timeout_seconds: int = Field(default=DEFAULT_SSH_CONNECT_TIMEOUT_SECONDS, ge=2, le=60)
    remote_command_timeout_seconds: int = Field(default=DEFAULT_REMOTE_COMMAND_TIMEOUT_SECONDS, ge=3, le=120)
    tunnel_start_timeout_seconds: int = Field(default=DEFAULT_TUNNEL_START_TIMEOUT_SECONDS, ge=1, le=30)
    http_health_timeout_seconds: int = Field(default=DEFAULT_HTTP_HEALTH_TIMEOUT_SECONDS, ge=1, le=30)
    max_parallel_scans: int = Field(default=DEFAULT_MAX_PARALLEL_SCANS, ge=1, le=16)
    local_port_min: int = Field(default=DEFAULT_LOCAL_PORT_MIN, ge=1024, le=65535)
    local_port_max: int = Field(default=DEFAULT_LOCAL_PORT_MAX, ge=1024, le=65535)
    ssh_multiplexing: bool = Field(default=True)
    ssh_control_persist_seconds: int = Field(default=DEFAULT_SSH_CONTROL_PERSIST_SECONDS, ge=10, le=600)
    remote_output_limit_bytes: int = Field(default=DEFAULT_REMOTE_OUTPUT_LIMIT_BYTES, ge=65_536, le=52_428_800)
    command_redacted_max_chars: int = Field(default=DEFAULT_COMMAND_REDACTED_MAX_CHARS, ge=256, le=16384)

    @model_validator(mode="after")
    def validate_port_range(self) -> RuntimeSettings:
        """Проверяет диапазон локальных портов"""

        if self.local_port_min > self.local_port_max:
            raise ValueError("local_port_min must be less than or equal to local_port_max")
        return self


class SecuritySettings(BaseModel):
    """Описывает настройки безопасности локального приложения"""

    model_config = ConfigDict(extra="forbid", strict=True)

    local_bind_host: str = Field(default=DEFAULT_SERVER_HOST)
    allow_public_bind: bool = Field(default=False)
    host_key_checking: Literal["accept-new", "strict"] = Field(default="accept-new")
    redact_tokens_in_logs: bool = Field(default=True)
    allow_jupyter_token_open: bool = Field(default=False)


class AppSettings(BaseSettings):
    """Описывает итоговые настройки приложения после слияния yaml и env"""

    model_config = SettingsConfigDict(env_prefix="SSH_APPHUB_", env_nested_delimiter="__", extra="forbid")

    version: int = Field(default=1)
    log_level: Literal["DEBUG", "INFO", "WARNING", "ERROR", "CRITICAL"] = Field(default="INFO")
    server: ServerSettings = Field(default_factory=ServerSettings)
    runtime: RuntimeSettings = Field(default_factory=RuntimeSettings)
    security: SecuritySettings = Field(default_factory=SecuritySettings)


class AppPaths(BaseModel):
    """Описывает все локальные пути приложения"""

    model_config = ConfigDict(arbitrary_types_allowed=True, extra="forbid")

    config_dir: Path
    data_dir: Path
    manifest_dir: Path
    log_dir: Path
    ssh_control_dir: Path
    config_file: Path
    token_file: Path
    db_file: Path
    log_file: Path


def resolve_app_paths() -> AppPaths:
    """Вычисляет все пути приложения из env, XDG и home directory"""

    home = Path.home()
    config_dir_value = os.environ.get("SSH_APPHUB_CONFIG_DIR")
    data_dir_value = os.environ.get("SSH_APPHUB_DATA_DIR")
    xdg_config_home = Path(os.environ.get("XDG_CONFIG_HOME", home / ".config"))
    xdg_data_home = Path(os.environ.get("XDG_DATA_HOME", home / ".local" / "share"))
    config_dir = Path(config_dir_value).expanduser() if config_dir_value else xdg_config_home / "ssh-apphub"
    data_dir = Path(data_dir_value).expanduser() if data_dir_value else xdg_data_home / "ssh-apphub"
    log_dir = data_dir / LOG_DIR_NAME
    return AppPaths(
        config_dir=config_dir,
        data_dir=data_dir,
        manifest_dir=config_dir / MANIFEST_DIR_NAME,
        log_dir=log_dir,
        ssh_control_dir=data_dir / SSH_CONTROL_DIR_NAME,
        config_file=config_dir / CONFIG_FILE_NAME,
        token_file=data_dir / TOKEN_FILE_NAME,
        db_file=data_dir / DATABASE_FILE_NAME,
        log_file=log_dir / LOG_FILE_NAME,
    )


def ensure_app_environment() -> tuple[AppPaths, AppSettings, str]:
    """Создает локальное окружение приложения и возвращает paths, settings и API token"""

    paths = resolve_app_paths()
    ensure_directories(paths)
    ensure_default_config(paths.config_file)
    raw_config = load_yaml_config(paths.config_file)
    apply_env_overrides(raw_config)
    settings = AppSettings(**raw_config)
    token = ensure_token(paths.token_file)
    return paths, settings, token


def ensure_directories(paths: AppPaths) -> None:
    """Создает директории приложения с приватными POSIX permissions"""

    for directory in [paths.config_dir, paths.data_dir, paths.manifest_dir, paths.log_dir, paths.ssh_control_dir]:
        directory.mkdir(parents=True, exist_ok=True)
        chmod_private(directory, 0o700)


def ensure_default_config(config_file: Path) -> None:
    """Создает default config.yaml без secrets"""

    if not config_file.exists():
        config_file.write_text(default_config_yaml(), encoding="utf-8")
    chmod_private(config_file, 0o600)


def default_config_yaml() -> str:
    """Возвращает default config.yaml без API token"""

    return (
        "version: 1\n"
        "server:\n"
        '  host: "127.0.0.1"\n'
        "  port: 8765\n"
        "  open_browser: true\n"
        "runtime:\n"
        "  default_scan_timeout_seconds: 20\n"
        "  ssh_connect_timeout_seconds: 10\n"
        "  remote_command_timeout_seconds: 20\n"
        "  tunnel_start_timeout_seconds: 5\n"
        "  http_health_timeout_seconds: 5\n"
        "  max_parallel_scans: 3\n"
        "  local_port_min: 49152\n"
        "  local_port_max: 65535\n"
        "  ssh_multiplexing: true\n"
        "  ssh_control_persist_seconds: 60\n"
        "  remote_output_limit_bytes: 5242880\n"
        "  command_redacted_max_chars: 4096\n"
        "security:\n"
        '  local_bind_host: "127.0.0.1"\n'
        "  allow_public_bind: false\n"
        '  host_key_checking: "accept-new"\n'
        "  redact_tokens_in_logs: true\n"
        "  allow_jupyter_token_open: false\n"
    )


def load_yaml_config(config_file: Path) -> dict[str, Any]:
    """Загружает config.yaml через yaml.safe_load"""

    loaded = yaml.safe_load(config_file.read_text(encoding="utf-8"))
    if loaded is None:
        return {}
    if type(loaded) is not dict:
        raise ValueError("config.yaml must contain a YAML mapping")
    return loaded


def apply_env_overrides(config: dict[str, Any]) -> None:
    """Применяет поддержанные SSH_APPHUB env overrides к config mapping"""

    env_map: dict[str, tuple[str, str, Callable[[str], object]]] = {
        "SSH_APPHUB_SERVER__PORT": ("server", "port", int),
        "SSH_APPHUB_SERVER__HOST": ("server", "host", str),
        "SSH_APPHUB_SERVER__OPEN_BROWSER": ("server", "open_browser", env_bool),
        "SSH_APPHUB_RUNTIME__MAX_PARALLEL_SCANS": ("runtime", "max_parallel_scans", int),
    }
    for env_name, mapping in env_map.items():
        env_value = os.environ.get(env_name)
        if env_value is not None:
            section = mapping[0]
            key = mapping[1]
            converter = mapping[2]
            section_value = config.setdefault(section, {})
            if type(section_value) is not dict:
                raise ValueError(f"{section} config section must be a mapping")
            section_value[key] = converter(env_value)
    log_level = os.environ.get("SSH_APPHUB_LOG_LEVEL")
    if log_level is not None:
        config["log_level"] = log_level.strip().upper()
    if env_bool(os.environ.get("SSH_APPHUB_NO_BROWSER", "false")):
        server_section = config.setdefault("server", {})
        if type(server_section) is not dict:
            raise ValueError("server config section must be a mapping")
        server_section["open_browser"] = False


def env_bool(value: str) -> bool:
    """Парсит boolean env value"""

    return value.strip().lower() in {"1", "true", "yes", "on"}


def write_private_text(path: Path, value: str, mode: int = 0o600) -> None:
    """Записывает text file с private POSIX permissions при создании"""

    path.parent.mkdir(parents=True, exist_ok=True)
    chmod_private(path.parent, 0o700)
    if os.name != "posix":
        path.write_text(value, encoding="utf-8")
        return
    file_descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, mode)
    with os.fdopen(file_descriptor, "w", encoding="utf-8") as file_obj:
        file_obj.write(value)


def ensure_token(token_file: Path) -> str:
    """Создает или читает API token из отдельного файла"""

    if not token_file.exists():
        write_private_text(token_file, secrets.token_urlsafe(32))
    chmod_private(token_file, 0o600)
    return token_file.read_text(encoding="utf-8").strip()


def rotate_token(token_file: Path) -> str:
    """Перезаписывает API token новым значением и возвращает его"""

    token = secrets.token_urlsafe(32)
    write_private_text(token_file, token)
    chmod_private(token_file, 0o600)
    return token


def chmod_private(path: Path, mode: int) -> None:
    """Устанавливает private POSIX permissions, если платформа их поддерживает"""

    if os.name == "posix":
        path.chmod(mode)
