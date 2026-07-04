from __future__ import annotations

from typing import Annotated

from fastapi import APIRouter, Depends

from ssh_app_hub.api.deps import AppState, require_token
from ssh_app_hub.api.errors import AppHubError
from ssh_app_hub.api.routes_apps import app_record_to_response
from ssh_app_hub.api.schemas import DiscoveryWarningResponse, ScanRequest, ScanResponse
from ssh_app_hub.ssh.errors import SshError

router = APIRouter(prefix="/api/v1", tags=["scan"])


@router.post("/scan", response_model=ScanResponse)
async def scan(request: ScanRequest, state: Annotated[AppState, Depends(require_token)]) -> ScanResponse:
    """Выполняет discovery scan и возвращает apps/warnings"""

    try:
        result = await state.scanner.scan(
            request.ssh_alias,
            request.timeout_seconds,
            request.include_manifests,
            list(request.detectors),
        )
    except SshError as exc:
        raise AppHubError(exc.code, str(exc), exc.status_code, exc.details) from exc
    host = await state.host_repository.get_host_by_alias(result.ssh_alias)
    if host is None:
        raise AppHubError(
            "HOST_NOT_FOUND",
            "Host disappeared during scan",
            409,
            {"ssh_alias": result.ssh_alias},
        )
    app_records = await state.app_repository.list_apps(host.id, active_only=True)
    warnings = [DiscoveryWarningResponse(code=warning.code, message=warning.message) for warning in result.warnings]
    return ScanResponse(
        ssh_alias=result.ssh_alias,
        apps=[app_record_to_response(app) for app in app_records],
        warnings=warnings,
        duration_seconds=result.duration_seconds,
        is_partial=result.is_partial,
    )
