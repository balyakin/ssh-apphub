from __future__ import annotations

from dataclasses import dataclass
from typing import Annotated, cast

from fastapi import Header, Request

from ssh_app_hub.api.errors import AppHubError
from ssh_app_hub.core.config import AppPaths, AppSettings
from ssh_app_hub.core.security import compare_token
from ssh_app_hub.db.repositories import AppRepository, HostRepository, TunnelEventRepository
from ssh_app_hub.discovery.scanner import DiscoveryScanner
from ssh_app_hub.ssh.runner import SshRunner
from ssh_app_hub.tunnels.manager import TunnelManager


@dataclass(frozen=True)
class AppState:
    """Описывает singletons локального serve process"""

    paths: AppPaths
    settings: AppSettings
    api_token: str
    host_repository: HostRepository
    app_repository: AppRepository
    tunnel_event_repository: TunnelEventRepository
    ssh_runner: SshRunner
    scanner: DiscoveryScanner
    tunnel_manager: TunnelManager


def get_state(request: Request) -> AppState:
    """Возвращает AppState из FastAPI app.state"""

    return cast(AppState, request.app.state.app_state)


def require_token(
    request: Request,
    token: Annotated[str | None, Header(alias="X-AppHub-Token")] = None,
) -> AppState:
    """Проверяет X-AppHub-Token и возвращает AppState"""

    state = get_state(request)
    if not compare_token(token, state.api_token):
        raise AppHubError("UNAUTHORIZED", "Invalid or missing API token", 401)
    return state
