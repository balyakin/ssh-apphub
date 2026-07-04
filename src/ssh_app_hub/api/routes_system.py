from __future__ import annotations

from typing import Annotated

from fastapi import APIRouter, Depends

from ssh_app_hub import __version__
from ssh_app_hub.api.deps import AppState, require_token
from ssh_app_hub.api.schemas import HealthResponse, SystemResponse, SystemSecurityResponse, SystemServerResponse

router = APIRouter(prefix="/api/v1", tags=["system"])


@router.get("/healthz", response_model=HealthResponse)
async def healthz() -> HealthResponse:
    """Возвращает health status без auth"""

    return HealthResponse(status="ok", version=__version__)


@router.get("/system", response_model=SystemResponse)
async def system(state: Annotated[AppState, Depends(require_token)]) -> SystemResponse:
    """Возвращает system metadata без secrets"""

    return SystemResponse(
        version=__version__,
        config_dir=str(state.paths.config_dir),
        data_dir=str(state.paths.data_dir),
        server=SystemServerResponse(host=state.settings.server.host, port=state.settings.server.port),
        security=SystemSecurityResponse(
            local_bind_host=state.settings.security.local_bind_host,
            allow_public_bind=state.settings.security.allow_public_bind,
            host_key_checking=state.settings.security.host_key_checking,
        ),
    )
