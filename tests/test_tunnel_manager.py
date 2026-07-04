from __future__ import annotations

import asyncio
from asyncio.subprocess import Process
from typing import cast

import pytest

from ssh_app_hub.core.config import AppPaths, AppSettings
from ssh_app_hub.db.repositories import AppRepository, HostRepository, TunnelEventRepository
from ssh_app_hub.tunnels.manager import TunnelManager, build_local_url, drain_stderr, local_url_with_token
from ssh_app_hub.tunnels.models import TunnelError, TunnelHealthSpec, TunnelTarget


class FakeEventRepository:
    """Хранит tunnel events в памяти для manager tests"""

    def __init__(self) -> None:
        self.events: list[str] = []

    async def insert_event(
        self,
        tunnel_id: str,
        host_id: str,
        event_type: str,
        local_url: str | None,
        message: str | None,
        app_id: str | None = None,
    ) -> None:
        self.events.append(event_type)


class FakeProcess:
    """Минимальный fake asyncio subprocess для TunnelManager tests"""

    def __init__(self) -> None:
        self.pid = 123
        self.returncode: int | None = None
        self.exited = asyncio.Event()
        self.stderr = asyncio.StreamReader()
        self.stderr.feed_data(b"x" * 70_000)
        self.stderr.feed_eof()

    async def wait(self) -> int:
        await self.exited.wait()
        if self.returncode is None:
            self.returncode = 0
        return self.returncode

    def terminate(self) -> None:
        self.returncode = 0
        self.exited.set()

    def send_signal(self, _signal: int) -> None:
        self.returncode = 0
        self.exited.set()


def target() -> TunnelTarget:
    """Создает test tunnel target"""

    return TunnelTarget(
        app_id="a" * 32,
        host_id="b" * 32,
        ssh_alias="gpu-box",
        remote_host="127.0.0.1",
        remote_port=8888,
        scheme="http",
        path="/",
        health=None,
        open_browser=False,
        health_check=True,
        open_with_token=False,
        jupyter_token=None,
    )


async def test_tunnel_manager_concurrent_start_reuses_one_tunnel(
    isolated_env: AppPaths,
    settings: AppSettings,
    repositories: tuple[HostRepository, AppRepository, TunnelEventRepository],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _host_repository, _app_repository, _event_repository = repositories
    process = FakeProcess()

    async def fake_spawn(*_args: object, **_kwargs: object) -> FakeProcess:
        return process

    async def ready(*_args: object, **_kwargs: object) -> None:
        return None

    monkeypatch.setattr("ssh_app_hub.tunnels.manager.asyncio.create_subprocess_exec", fake_spawn)
    monkeypatch.setattr("ssh_app_hub.tunnels.manager.wait_for_tcp_ready", ready)
    monkeypatch.setattr("ssh_app_hub.tunnels.manager.webbrowser.open", lambda _url: True)
    manager = TunnelManager(
        isolated_env,
        settings.runtime,
        settings.security,
        cast(TunnelEventRepository, FakeEventRepository()),
    )

    first, second = await asyncio.gather(manager.start_tunnel(target()), manager.start_tunnel(target()))

    assert first.tunnel_id == second.tunnel_id
    assert first.status == "ready"
    await manager.stop_all()


async def test_tunnel_health_failure_cleans_process(
    isolated_env: AppPaths,
    settings: AppSettings,
    repositories: tuple[HostRepository, AppRepository, TunnelEventRepository],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _host_repository, _app_repository, _event_repository = repositories
    process = FakeProcess()

    async def fake_spawn(*_args: object, **_kwargs: object) -> FakeProcess:
        return process

    async def ready(*_args: object, **_kwargs: object) -> None:
        return None

    async def fail_health(*_args: object, **_kwargs: object) -> None:
        raise TunnelError("TUNNEL_HEALTH_FAILED", "health failed")

    app_target = target()
    app_target = TunnelTarget(
        app_target.app_id,
        app_target.host_id,
        app_target.ssh_alias,
        app_target.remote_host,
        app_target.remote_port,
        app_target.scheme,
        app_target.path,
        health=TunnelHealthSpec("/", [200], 1),
        open_browser=False,
        health_check=True,
        open_with_token=False,
        jupyter_token=None,
    )
    monkeypatch.setattr("ssh_app_hub.tunnels.manager.asyncio.create_subprocess_exec", fake_spawn)
    monkeypatch.setattr("ssh_app_hub.tunnels.manager.wait_for_tcp_ready", ready)
    monkeypatch.setattr("ssh_app_hub.tunnels.manager.run_http_health", fail_health)
    manager = TunnelManager(
        isolated_env,
        settings.runtime,
        settings.security,
        cast(TunnelEventRepository, FakeEventRepository()),
    )

    with pytest.raises(TunnelError):
        await manager.start_tunnel(app_target)

    assert manager.states_by_tunnel_id == {}
    assert process.returncode == 0


async def test_tunnel_start_cancel_during_registration_cleans_process(
    isolated_env: AppPaths,
    settings: AppSettings,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # ARRANGE
    process = FakeProcess()

    async def fake_spawn(*_args: object, **_kwargs: object) -> FakeProcess:
        return process

    async def cancel_register(*_args: object, **_kwargs: object) -> None:
        raise asyncio.CancelledError

    monkeypatch.setattr("ssh_app_hub.tunnels.manager.asyncio.create_subprocess_exec", fake_spawn)
    manager = TunnelManager(
        isolated_env,
        settings.runtime,
        settings.security,
        cast(TunnelEventRepository, FakeEventRepository()),
    )
    monkeypatch.setattr(manager, "register_starting", cancel_register)

    # ACT
    with pytest.raises(asyncio.CancelledError):
        await manager.start_tunnel(target())

    # ASSERT
    assert process.returncode == 0
    assert manager.states_by_tunnel_id == {}
    assert manager.reserved_local_ports == set()


async def test_drain_stderr_handles_large_output() -> None:
    process = FakeProcess()

    await drain_stderr(cast(Process, process))

    assert process.stderr.at_eof()


async def test_manager_empty_list_get_stop_and_url_helpers(
    isolated_env: AppPaths,
    settings: AppSettings,
) -> None:
    manager = TunnelManager(
        isolated_env,
        settings.runtime,
        settings.security,
        cast(TunnelEventRepository, FakeEventRepository()),
    )

    assert await manager.list_tunnels() == []
    assert await manager.get_tunnel("a" * 32) is None
    assert await manager.stop_tunnel("a" * 32) is False
    assert build_local_url("http", "::1", 1234, "lab") == "http://[::1]:1234/lab"
    assert local_url_with_token("http://127.0.0.1:1/lab", "secret").endswith("?token=secret")
