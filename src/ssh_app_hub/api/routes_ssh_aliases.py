from __future__ import annotations

import asyncio
from pathlib import Path
from typing import Annotated

from fastapi import APIRouter, Depends

from ssh_app_hub.api.deps import AppState, require_token
from ssh_app_hub.api.schemas import SshAliasResponse
from ssh_app_hub.ssh.parser import list_ssh_aliases

router = APIRouter(prefix="/api/v1", tags=["ssh-aliases"])


@router.get("/ssh-aliases", response_model=list[SshAliasResponse])
async def ssh_aliases(state: Annotated[AppState, Depends(require_token)]) -> list[SshAliasResponse]:
    """Возвращает безопасные SSH aliases из ~/.ssh/config"""

    hosts = await state.host_repository.list_hosts()
    saved_aliases = {host.ssh_alias for host in hosts}
    aliases = await asyncio.to_thread(list_ssh_aliases, [Path.home() / ".ssh" / "config"])
    return [SshAliasResponse(alias=item.alias, suggested=item.alias not in saved_aliases) for item in aliases]
