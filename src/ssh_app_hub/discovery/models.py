from __future__ import annotations

from dataclasses import dataclass, field
from typing import Literal

AppType = Literal["jupyter", "tensorboard", "mlflow", "streamlit", "grafana", "prometheus", "code-server", "custom"]
AppSource = Literal["auto", "manifest"]


@dataclass(frozen=True)
class RemoteProcess:
    """Описывает remote process из ps output"""

    pid: int
    comm: str
    args_redacted_for_memory_only: str


@dataclass(frozen=True)
class ListenSocket:
    """Описывает listening TCP socket на remote host"""

    local_address: str
    local_port: int
    process_name: str | None
    pid: int | None


@dataclass(frozen=True)
class HealthSpec:
    """Описывает optional HTTP health check"""

    path: str
    expected_statuses: list[int]
    timeout_seconds: int


@dataclass(frozen=True)
class DiscoveredApp:
    """Описывает найденное или manifest-приложение"""

    stable_key: str
    app_type: AppType
    name: str
    scheme: Literal["http", "https"]
    remote_host: str
    remote_port: int
    path: str
    source: AppSource
    confidence: float
    pid: int | None
    process_name: str | None
    auth_hint: str | None
    tags: list[str] = field(default_factory=list)
    metadata: dict[str, str] = field(default_factory=dict)
    health: HealthSpec | None = None
    is_default: bool = False


@dataclass(frozen=True)
class DiscoveryWarning:
    """Описывает warning discovery без HTTP error"""

    code: str
    message: str


@dataclass(frozen=True)
class ScanResult:
    """Описывает полный результат scan"""

    ssh_alias: str
    apps: list[DiscoveredApp]
    warnings: list[DiscoveryWarning]
    duration_seconds: float
    is_partial: bool


@dataclass(frozen=True)
class JupyterServer:
    """Описывает Jupyter server list entry в памяти scan"""

    url: str
    token: str | None
