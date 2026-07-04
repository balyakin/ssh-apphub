from __future__ import annotations

from pathlib import Path
from typing import Literal

import yaml
from pydantic import BaseModel, ConfigDict, Field, ValidationError, field_validator

from ssh_app_hub.core.security import validate_path_value, validate_remote_host, validate_ssh_alias
from ssh_app_hub.discovery.detectors import stable_key
from ssh_app_hub.discovery.models import DiscoveredApp, DiscoveryWarning, HealthSpec


class ManifestHealth(BaseModel):
    """Описывает health block manifest app"""

    model_config = ConfigDict(extra="forbid", strict=True)

    path: str = Field(default="/", min_length=1, max_length=512)
    expected_statuses: list[int] = Field(default_factory=lambda: [200, 301, 302, 401, 403], min_length=1)
    timeout_seconds: int = Field(default=5, ge=1, le=30)

    @field_validator("path")
    @classmethod
    def validate_path(cls, value: str) -> str:
        """Проверяет manifest health path"""

        validate_path_value(value)
        return value


class ManifestConnect(BaseModel):
    """Описывает connect block manifest app"""

    model_config = ConfigDict(extra="forbid", strict=True)

    scheme: Literal["http", "https"] = "http"
    remote_host: str
    remote_port: int = Field(ge=1, le=65535)
    path: str = "/"

    @field_validator("remote_host")
    @classmethod
    def validate_host(cls, value: str) -> str:
        """Проверяет manifest remote host"""

        return validate_remote_host(value)

    @field_validator("path")
    @classmethod
    def validate_path(cls, value: str) -> str:
        """Проверяет manifest app path"""

        validate_path_value(value)
        return value


class ManifestApp(BaseModel):
    """Описывает один app из manifest"""

    model_config = ConfigDict(extra="forbid", strict=True)

    id: str = Field(min_length=1, max_length=128)
    host: str
    type: Literal["jupyter", "tensorboard", "mlflow", "streamlit", "grafana", "prometheus", "code-server", "custom"]
    name: str = Field(min_length=1, max_length=255)
    is_default: bool = False
    connect: ManifestConnect
    health: ManifestHealth | None = None
    tags: list[str] = Field(default_factory=list, max_length=20)

    @field_validator("host")
    @classmethod
    def validate_host_alias(cls, value: str) -> str:
        """Проверяет manifest SSH alias"""

        return validate_ssh_alias(value)


class ManifestFile(BaseModel):
    """Описывает manifest YAML file"""

    model_config = ConfigDict(extra="forbid", strict=True)

    version: int = 1
    apps: list[ManifestApp] = Field(default_factory=list)


def load_manifest_apps(manifest_dir: Path, ssh_alias: str) -> tuple[list[DiscoveredApp], list[DiscoveryWarning]]:
    """Загружает manifest apps только из config manifest directory"""

    if not manifest_dir.exists():
        return [], []
    apps: list[DiscoveredApp] = []
    warnings: list[DiscoveryWarning] = []
    for manifest_file in sorted(list(manifest_dir.glob("*.yaml")) + list(manifest_dir.glob("*.yml"))):
        loaded_apps, loaded_warnings = load_one_manifest(manifest_file, ssh_alias)
        apps.extend(loaded_apps)
        warnings.extend(loaded_warnings)
    return apps, warnings


def load_one_manifest(manifest_file: Path, ssh_alias: str) -> tuple[list[DiscoveredApp], list[DiscoveryWarning]]:
    """Загружает один manifest YAML file"""

    try:
        data = yaml.safe_load(manifest_file.read_text(encoding="utf-8"))
        manifest = ManifestFile.model_validate(data)
    except (OSError, ValidationError, yaml.YAMLError, ValueError) as exc:
        warning = DiscoveryWarning("MANIFEST_INVALID", f"{manifest_file.name}: {exc.__class__.__name__}")
        return [], [warning]
    apps = [manifest_app_to_discovered(app) for app in manifest.apps if app.host == ssh_alias]
    return apps, []


def manifest_app_to_discovered(app: ManifestApp) -> DiscoveredApp:
    """Преобразует manifest app в DiscoveredApp"""

    health = None
    if app.health is not None:
        health = HealthSpec(app.health.path, app.health.expected_statuses, app.health.timeout_seconds)
    return DiscoveredApp(
        stable_key=stable_key(app.type, app.connect.remote_host, app.connect.remote_port, app.connect.path),
        app_type=app.type,
        name=app.name,
        scheme=app.connect.scheme,
        remote_host=app.connect.remote_host,
        remote_port=app.connect.remote_port,
        path=app.connect.path,
        source="manifest",
        confidence=1.0,
        pid=None,
        process_name=None,
        auth_hint="unknown",
        tags=app.tags,
        metadata={"detector": "manifest", "remote_bind": app.connect.remote_host, "confidence_reason": "manifest"},
        health=health,
        is_default=app.is_default,
    )
