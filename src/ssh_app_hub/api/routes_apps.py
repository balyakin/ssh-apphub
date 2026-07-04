from __future__ import annotations

from typing import Annotated, Literal, cast

from fastapi import APIRouter, Depends, Query

from ssh_app_hub.api.deps import AppState, require_token
from ssh_app_hub.api.schemas import AppResponse, AppSource, AppType, HexId
from ssh_app_hub.db.repositories import AppRecord

AuthHint = Literal["token_required", "token_disabled", "unknown"]
Scheme = Literal["http", "https"]

router = APIRouter(prefix="/api/v1", tags=["apps"])


@router.get("/apps", response_model=list[AppResponse])
async def list_apps(
    state: Annotated[AppState, Depends(require_token)],
    host_id: Annotated[HexId | None, Query()] = None,
    active_only: bool = True,
) -> list[AppResponse]:
    """Возвращает apps для host или всех hosts"""

    apps = await state.app_repository.list_apps(host_id, active_only)
    return [app_record_to_response(app) for app in apps]


def app_record_to_response(app: AppRecord) -> AppResponse:
    """Преобразует AppRecord в API response без secrets"""

    return AppResponse(
        id=app.id,
        host_id=app.host_id,
        app_type=cast(AppType, app.app_type),
        name=app.name,
        scheme=cast(Scheme, app.scheme),
        remote_host=app.remote_host,
        remote_port=app.remote_port,
        path=app.path,
        source=cast(AppSource, app.source),
        confidence=app.confidence,
        pid=app.pid,
        process_name=app.process_name,
        auth_hint=cast(AuthHint | None, app.auth_hint),
        tags=app.tags,
        metadata=app.metadata,
        is_default=app.is_default,
        is_active=app.is_active,
        last_seen_at=app.last_seen_at,
    )
