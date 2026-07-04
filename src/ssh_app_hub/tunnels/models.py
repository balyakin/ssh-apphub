from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime
from typing import Literal

TunnelStatus = Literal["starting", "ready", "failed", "stopped"]


@dataclass(frozen=True)
class TunnelHealthSpec:
    """Описывает optional HTTP health check tunnel target"""

    path: str
    expected_statuses: list[int]
    timeout_seconds: int


@dataclass(frozen=True)
class TunnelTarget:
    """Описывает target для запуска SSH tunnel"""

    app_id: str
    host_id: str
    ssh_alias: str
    remote_host: str
    remote_port: int
    scheme: str
    path: str
    health: TunnelHealthSpec | None
    open_browser: bool
    health_check: bool
    open_with_token: bool
    jupyter_token: str | None


@dataclass(frozen=True)
class TunnelState:
    """Описывает состояние активного SSH tunnel"""

    tunnel_id: str
    app_id: str
    host_id: str
    ssh_alias: str
    local_url: str
    local_host: str
    local_port: int
    status: TunnelStatus
    pid: int | None
    created_at: datetime


class TunnelError(Exception):
    """Описывает typed ошибку tunnel lifecycle"""

    def __init__(self, code: str, message: str, status_code: int = 502) -> None:
        self.code = code
        self.status_code = status_code
        super().__init__(message)
