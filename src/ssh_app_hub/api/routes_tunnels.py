from __future__ import annotations

from typing import Annotated

from fastapi import APIRouter, Depends, Response

from ssh_app_hub.api.deps import AppState, require_token
from ssh_app_hub.api.errors import AppHubError
from ssh_app_hub.api.schemas import HexId, TunnelCreateRequest, TunnelEventResponse, TunnelResponse
from ssh_app_hub.db.repositories import AppRecord, HealthInput, TunnelEventRecord
from ssh_app_hub.tunnels.models import TunnelError, TunnelHealthSpec, TunnelState, TunnelTarget

router = APIRouter(prefix="/api/v1", tags=["tunnels"])


@router.post("/tunnels", response_model=TunnelResponse)
async def create_tunnel(
    request: TunnelCreateRequest,
    state: Annotated[AppState, Depends(require_token)],
) -> TunnelResponse:
    """Создает или переиспользует tunnel для app"""

    app = await state.app_repository.get_app(request.app_id)
    if app is None or (not app.is_active and app.source == "auto"):
        raise AppHubError("APP_NOT_FOUND", "App not found", 404, {"app_id": request.app_id})
    jupyter_token = None
    if request.open_with_token and app.app_type == "jupyter" and state.settings.security.allow_jupyter_token_open:
        jupyter_token = state.scanner.consume_jupyter_token(app.id)
    target = app_to_tunnel_target(app, request, jupyter_token)
    try:
        tunnel = await state.tunnel_manager.start_tunnel(target)
    except TunnelError as exc:
        raise AppHubError(exc.code, str(exc), exc.status_code, {"app_id": app.id}) from exc
    return tunnel_to_response(tunnel)


@router.get("/tunnels", response_model=list[TunnelResponse])
async def list_tunnels(state: Annotated[AppState, Depends(require_token)]) -> list[TunnelResponse]:
    """Возвращает active tunnels"""

    tunnels = await state.tunnel_manager.list_tunnels()
    return [tunnel_to_response(tunnel) for tunnel in tunnels]


@router.get("/tunnels/{tunnel_id}", response_model=TunnelResponse)
async def get_tunnel(tunnel_id: HexId, state: Annotated[AppState, Depends(require_token)]) -> TunnelResponse:
    """Возвращает один tunnel"""

    tunnel = await state.tunnel_manager.get_tunnel(tunnel_id)
    if tunnel is None:
        raise AppHubError("TUNNEL_NOT_FOUND", "Tunnel not found", 404, {"tunnel_id": tunnel_id})
    return tunnel_to_response(tunnel)


@router.delete("/tunnels/{tunnel_id}", status_code=204)
async def delete_tunnel(tunnel_id: HexId, state: Annotated[AppState, Depends(require_token)]) -> Response:
    """Останавливает tunnel"""

    stopped = await state.tunnel_manager.stop_tunnel(tunnel_id)
    if not stopped:
        raise AppHubError("TUNNEL_NOT_FOUND", "Tunnel not found", 404, {"tunnel_id": tunnel_id})
    return Response(status_code=204)


@router.get("/tunnels/{tunnel_id}/events", response_model=list[TunnelEventResponse])
async def tunnel_events(
    tunnel_id: HexId,
    state: Annotated[AppState, Depends(require_token)],
) -> list[TunnelEventResponse]:
    """Возвращает tunnel events для диагностики"""

    tunnel = await state.tunnel_manager.get_tunnel(tunnel_id)
    events = await state.tunnel_event_repository.list_events_for_tunnel(tunnel_id)
    if tunnel is None and not events:
        raise AppHubError("TUNNEL_NOT_FOUND", "Tunnel not found", 404, {"tunnel_id": tunnel_id})
    return [event_to_response(event) for event in events]


def app_to_tunnel_target(app: AppRecord, request: TunnelCreateRequest, jupyter_token: str | None) -> TunnelTarget:
    """Преобразует app и request в TunnelTarget"""

    health = health_to_tunnel(app.health)
    if app.ssh_alias is None:
        raise AppHubError("HOST_NOT_FOUND", "Host not found for app", 404, {"app_id": app.id})
    return TunnelTarget(
        app_id=app.id,
        host_id=app.host_id,
        ssh_alias=app.ssh_alias,
        remote_host=app.remote_host,
        remote_port=app.remote_port,
        scheme=app.scheme,
        path=app.path,
        health=health,
        open_browser=request.open_browser,
        health_check=request.health_check,
        open_with_token=request.open_with_token,
        jupyter_token=jupyter_token,
    )


def health_to_tunnel(health: HealthInput | None) -> TunnelHealthSpec | None:
    """Преобразует DB health model в tunnel health model"""

    if health is None:
        return None
    return TunnelHealthSpec(health.path, health.expected_statuses, health.timeout_seconds)


def tunnel_to_response(tunnel: TunnelState) -> TunnelResponse:
    """Преобразует TunnelState в API response"""

    return TunnelResponse(
        tunnel_id=tunnel.tunnel_id,
        app_id=tunnel.app_id,
        local_url=tunnel.local_url,
        local_host=tunnel.local_host,
        local_port=tunnel.local_port,
        status=tunnel.status,
        pid=tunnel.pid,
        created_at=tunnel.created_at,
    )


def event_to_response(event: TunnelEventRecord) -> TunnelEventResponse:
    """Преобразует TunnelEventRecord в API response"""

    return TunnelEventResponse(
        id=event.id,
        tunnel_id=event.tunnel_id,
        app_id=event.app_id,
        host_id=event.host_id,
        event_type=event.event_type,
        local_url=event.local_url,
        message=event.message,
        created_at=event.created_at,
    )
