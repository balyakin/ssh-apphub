from __future__ import annotations

import asyncio
from asyncio.subprocess import Process
from typing import cast

import pytest
import respx

from ssh_app_hub.tunnels.health import run_http_health, wait_for_tcp_ready
from ssh_app_hub.tunnels.models import TunnelError, TunnelHealthSpec


class ReadyProcess:
    """Fake process для health tests"""

    returncode: int | None = None


async def test_wait_for_tcp_ready_success() -> None:
    server = await asyncio.start_server(lambda _reader, writer: writer.close(), "127.0.0.1", 0)
    port = server.sockets[0].getsockname()[1]
    try:
        await wait_for_tcp_ready("127.0.0.1", port, 1, cast(Process, ReadyProcess()))
    finally:
        server.close()
        await server.wait_closed()


async def test_wait_for_tcp_ready_process_exited() -> None:
    process = ReadyProcess()
    process.returncode = 1

    with pytest.raises(TunnelError):
        await wait_for_tcp_ready("127.0.0.1", 9, 1, cast(Process, process))


async def test_http_health_success_and_failure() -> None:
    health = TunnelHealthSpec("/", [200], 1)
    with respx.mock:
        respx.get("http://127.0.0.1:50000/").respond(200)
        await run_http_health("http", "127.0.0.1", 50000, health)
        respx.get("http://[::1]:50002/").respond(200)
        await run_http_health("http", "::1", 50002, health)
        respx.get("http://127.0.0.1:50001/").respond(500)
        with pytest.raises(TunnelError):
            await run_http_health("http", "127.0.0.1", 50001, health)
