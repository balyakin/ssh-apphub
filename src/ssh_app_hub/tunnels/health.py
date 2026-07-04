from __future__ import annotations

import asyncio
from asyncio.subprocess import Process

import httpx

from ssh_app_hub.core.ports import bracket_ipv6
from ssh_app_hub.tunnels.models import TunnelError, TunnelHealthSpec


async def wait_for_tcp_ready(
    local_host: str,
    local_port: int,
    deadline_seconds: int,
    process: Process,
) -> None:
    """Ожидает TCP readiness локального tunnel port с backoff"""

    deadline = asyncio.get_running_loop().time() + deadline_seconds
    delay = 0.05
    while asyncio.get_running_loop().time() < deadline:
        if process.returncode is not None:
            raise TunnelError("TUNNEL_START_FAILED", "Tunnel process exited before readiness")
        try:
            reader, writer = await asyncio.open_connection(local_host, local_port)
            writer.close()
            await writer.wait_closed()
            reader.feed_eof()
            return
        except OSError:
            await asyncio.sleep(delay)
            delay = min(delay * 2, 0.4)
    raise TunnelError("TUNNEL_START_FAILED", "Tunnel TCP readiness timed out")


async def run_http_health(
    scheme: str,
    local_host: str,
    local_port: int,
    health: TunnelHealthSpec,
) -> None:
    """Выполняет optional HTTP health check внутри SSH tunnel"""

    url = f"{scheme}://{bracket_ipv6(local_host)}:{local_port}{health.path}"
    verify = scheme != "https"
    try:
        async with httpx.AsyncClient(verify=verify, timeout=health.timeout_seconds) as client:
            response = await client.get(url)
    except httpx.HTTPError as exc:
        raise TunnelError("TUNNEL_HEALTH_FAILED", "Tunnel HTTP health check failed") from exc
    if response.status_code not in health.expected_statuses:
        raise TunnelError("TUNNEL_HEALTH_FAILED", "Tunnel HTTP health returned unexpected status")
