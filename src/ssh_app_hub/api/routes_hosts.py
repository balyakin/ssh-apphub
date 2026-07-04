from __future__ import annotations

from typing import Annotated

from fastapi import APIRouter, Depends, Response

from ssh_app_hub.api.deps import AppState, require_token
from ssh_app_hub.api.errors import AppHubError
from ssh_app_hub.api.schemas import HexId, HostCreateRequest, HostResponse
from ssh_app_hub.db.repositories import HostRecord
from ssh_app_hub.ssh.errors import SshError

router = APIRouter(prefix="/api/v1", tags=["hosts"])


@router.get("/hosts", response_model=list[HostResponse])
async def list_hosts(state: Annotated[AppState, Depends(require_token)]) -> list[HostResponse]:
    """Возвращает сохраненные hosts"""

    hosts = await state.host_repository.list_hosts()
    return [host_to_response(host) for host in hosts]


@router.post("/hosts", response_model=HostResponse)
async def create_host(
    request: HostCreateRequest,
    response: Response,
    state: Annotated[AppState, Depends(require_token)],
) -> HostResponse:
    """Валидирует SSH alias через ssh -G и создает или обновляет host"""

    try:
        await state.ssh_runner.validate_config(request.ssh_alias)
    except SshError as exc:
        raise AppHubError(exc.code, str(exc), exc.status_code, exc.details) from exc
    existing = await state.host_repository.get_host_by_alias(request.ssh_alias)
    display_name = request.display_name or request.ssh_alias
    host = await state.host_repository.upsert_host(request.ssh_alias, display_name, request.tags)
    response.status_code = 200 if existing else 201
    return host_to_response(host)


@router.delete("/hosts/{host_id}", status_code=204)
async def delete_host(host_id: HexId, state: Annotated[AppState, Depends(require_token)]) -> Response:
    """Удаляет host и останавливает его active tunnels"""

    host = await state.host_repository.get_host(host_id)
    if host is None:
        raise AppHubError("HOST_NOT_FOUND", "Host not found", 404, {"host_id": host_id})
    await state.tunnel_manager.stop_tunnels_for_host(host_id)
    await state.host_repository.delete_host(host_id)
    return Response(status_code=204)


def host_to_response(host: HostRecord) -> HostResponse:
    """Преобразует HostRecord в API response"""

    return HostResponse(
        id=host.id,
        ssh_alias=host.ssh_alias,
        display_name=host.display_name,
        tags=host.tags,
        created_at=host.created_at,
        updated_at=host.updated_at,
    )
