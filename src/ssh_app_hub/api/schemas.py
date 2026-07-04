from __future__ import annotations

from datetime import datetime
from typing import Annotated, Literal

from pydantic import BaseModel, ConfigDict, Field, field_serializer, field_validator

from ssh_app_hub.core.constants import HEX_ID_PATTERN
from ssh_app_hub.core.security import validate_path_value, validate_remote_host, validate_ssh_alias
from ssh_app_hub.core.time import to_rfc3339_z

HexId = Annotated[str, Field(pattern=HEX_ID_PATTERN)]
AppType = Literal["jupyter", "tensorboard", "mlflow", "streamlit", "grafana", "prometheus", "code-server", "custom"]
DetectorName = Literal["jupyter", "tensorboard", "mlflow", "streamlit", "grafana", "prometheus", "code-server"]
AppSource = Literal["auto", "manifest"]
TunnelStatus = Literal["starting", "ready", "failed", "stopped"]


class StrictSchema(BaseModel):
    """Задает строгую базовую схему API"""

    model_config = ConfigDict(extra="forbid", strict=True)


class HealthSpec(StrictSchema):
    """Описывает optional HTTP health check для manifest-приложения"""

    path: str = Field(default="/", min_length=1, max_length=512)
    expected_statuses: list[int] = Field(default_factory=lambda: [200, 301, 302, 401, 403], min_length=1)
    timeout_seconds: int = Field(default=5, ge=1, le=30)

    @field_validator("path")
    @classmethod
    def validate_path(cls, value: str) -> str:
        """Проверяет path optional health check"""

        validate_path_value(value)
        return value


class HostCreateRequest(StrictSchema):
    """Описывает запрос создания host"""

    ssh_alias: str = Field(min_length=1, max_length=255)
    display_name: str | None = Field(default=None, min_length=1, max_length=255)
    tags: list[str] = Field(default_factory=list, max_length=20)

    @field_validator("ssh_alias")
    @classmethod
    def validate_alias(cls, value: str) -> str:
        """Проверяет SSH alias"""

        return validate_ssh_alias(value)


class HostResponse(StrictSchema):
    """Описывает сохраненный SSH host"""

    id: HexId
    ssh_alias: str
    display_name: str
    tags: list[str]
    created_at: datetime
    updated_at: datetime

    @field_serializer("created_at", "updated_at")
    def serialize_datetime(self, value: datetime) -> str:
        """Сериализует timestamp в RFC3339 UTC"""

        return to_rfc3339_z(value)


class SshAliasResponse(StrictSchema):
    """Описывает SSH alias из локального OpenSSH config"""

    alias: str
    suggested: bool


class ScanRequest(StrictSchema):
    """Описывает запрос discovery scan"""

    ssh_alias: str = Field(min_length=1, max_length=255)
    timeout_seconds: int = Field(default=20, ge=3, le=60)
    include_manifests: bool = Field(default=True)
    detectors: list[DetectorName] = Field(default_factory=list)

    @field_validator("ssh_alias")
    @classmethod
    def validate_alias(cls, value: str) -> str:
        """Проверяет SSH alias"""

        return validate_ssh_alias(value)


class DiscoveryWarningResponse(StrictSchema):
    """Описывает warning частичного discovery"""

    code: str
    message: str


class AppResponse(StrictSchema):
    """Описывает приложение, найденное на remote host"""

    id: HexId
    host_id: HexId
    app_type: AppType
    name: str = Field(min_length=1, max_length=255)
    scheme: Literal["http", "https"]
    remote_host: str
    remote_port: int = Field(ge=1, le=65535)
    path: str
    source: AppSource
    confidence: float = Field(ge=0, le=1)
    pid: int | None = None
    process_name: str | None = Field(default=None, max_length=255)
    auth_hint: Literal["token_required", "token_disabled", "unknown"] | None = None
    tags: list[str] = Field(default_factory=list)
    metadata: dict[str, str] = Field(default_factory=dict)
    is_default: bool = Field(default=False)
    is_active: bool = Field(default=True)
    last_seen_at: datetime

    @field_validator("remote_host")
    @classmethod
    def validate_host(cls, value: str) -> str:
        """Проверяет remote host"""

        return validate_remote_host(value)

    @field_validator("path")
    @classmethod
    def validate_path(cls, value: str) -> str:
        """Проверяет application path"""

        validate_path_value(value)
        return value

    @field_serializer("last_seen_at")
    def serialize_last_seen_at(self, value: datetime) -> str:
        """Сериализует timestamp в RFC3339 UTC"""

        return to_rfc3339_z(value)


class ScanResponse(StrictSchema):
    """Описывает результат discovery scan"""

    ssh_alias: str
    apps: list[AppResponse]
    warnings: list[DiscoveryWarningResponse]
    duration_seconds: float
    is_partial: bool


class TunnelCreateRequest(StrictSchema):
    """Описывает запрос создания или переиспользования tunnel"""

    app_id: HexId
    open_browser: bool = Field(default=True)
    health_check: bool = Field(default=True)
    open_with_token: bool = Field(default=False)


class TunnelResponse(StrictSchema):
    """Описывает активный SSH tunnel"""

    tunnel_id: HexId
    app_id: HexId
    local_url: str
    local_host: str
    local_port: int = Field(ge=1, le=65535)
    status: TunnelStatus
    pid: int | None
    created_at: datetime

    @field_serializer("created_at")
    def serialize_created_at(self, value: datetime) -> str:
        """Сериализует timestamp в RFC3339 UTC"""

        return to_rfc3339_z(value)


class TunnelEventResponse(StrictSchema):
    """Описывает diagnostic event tunnel lifecycle"""

    id: HexId
    tunnel_id: HexId
    app_id: HexId | None
    host_id: HexId
    event_type: str
    local_url: str | None
    message: str | None
    created_at: datetime

    @field_serializer("created_at")
    def serialize_created_at(self, value: datetime) -> str:
        """Сериализует timestamp в RFC3339 UTC"""

        return to_rfc3339_z(value)


class SystemServerResponse(StrictSchema):
    """Описывает настройки локального server без secrets"""

    host: str
    port: int


class SystemSecurityResponse(StrictSchema):
    """Описывает security settings без secrets"""

    local_bind_host: str
    allow_public_bind: bool
    host_key_checking: Literal["accept-new", "strict"]


class SystemResponse(StrictSchema):
    """Описывает system metadata без secrets"""

    version: str
    config_dir: str
    data_dir: str
    server: SystemServerResponse
    security: SystemSecurityResponse


class HealthResponse(StrictSchema):
    """Описывает health response локального API"""

    status: Literal["ok"]
    version: str


class ErrorBody(StrictSchema):
    """Описывает тело API error"""

    code: str
    message: str
    details: dict[str, object]
    request_id: str


class ErrorResponse(StrictSchema):
    """Описывает стандартный API error response"""

    error: ErrorBody
