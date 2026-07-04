from __future__ import annotations

import asyncio
import contextlib
import os
import signal
import webbrowser
from asyncio.subprocess import Process
from urllib.parse import urlencode, urlsplit, urlunsplit

from ssh_app_hub.core.config import AppPaths, RuntimeSettings, SecuritySettings, chmod_private
from ssh_app_hub.core.ids import new_hex_id
from ssh_app_hub.core.ports import LocalPortUnavailable, allocate_local_port, format_forward_spec
from ssh_app_hub.core.security import validate_remote_host, validate_ssh_alias
from ssh_app_hub.core.time import utc_now
from ssh_app_hub.db.repositories import TunnelEventRepository
from ssh_app_hub.ssh.parser import ensure_ssh_binary
from ssh_app_hub.tunnels.health import run_http_health, wait_for_tcp_ready
from ssh_app_hub.tunnels.models import TunnelError, TunnelState, TunnelTarget


class TunnelManager:
    """Управляет lifecycle SSH tunnel subprocess в serve process"""

    def __init__(
        self,
        paths: AppPaths,
        runtime: RuntimeSettings,
        security: SecuritySettings,
        event_repository: TunnelEventRepository,
    ) -> None:
        self.paths = paths
        self.runtime = runtime
        self.security = security
        self.event_repository = event_repository
        self.states_by_tunnel_id: dict[str, TunnelState] = {}
        self.processes_by_tunnel_id: dict[str, Process] = {}
        self.tunnel_id_by_app_id: dict[str, str] = {}
        self.locks_by_app_id: dict[str, asyncio.Lock] = {}
        self.drain_tasks_by_tunnel_id: dict[str, list[asyncio.Task[None]]] = {}
        self.watch_tasks_by_tunnel_id: dict[str, asyncio.Task[None]] = {}
        self.reserved_local_ports: set[int] = set()
        self.global_lock = asyncio.Lock()

    async def start_tunnel(self, target: TunnelTarget) -> TunnelState:
        """Создает или переиспользует ready tunnel для app"""

        app_lock = await self.lock_for_app(target.app_id)
        async with app_lock:
            existing = await self.get_reusable_tunnel(target.app_id)
            if existing is not None:
                return existing
            last_error: Exception | None = None
            for _attempt in range(5):
                try:
                    return await self.start_once(target)
                except LocalPortUnavailable as exc:
                    last_error = exc
                    continue
                except TunnelError as exc:
                    if exc.code == "LOCAL_PORT_UNAVAILABLE":
                        last_error = exc
                        continue
                    raise
            if last_error is None:
                raise TunnelError("TUNNEL_START_FAILED", "Tunnel start failed")
            raise TunnelError("LOCAL_PORT_UNAVAILABLE", "No local port available", 409) from last_error

    async def list_tunnels(self) -> list[TunnelState]:
        """Возвращает active tunnels после lazy cleanup dead processes"""

        await self.cleanup_dead_processes()
        async with self.global_lock:
            return list(self.states_by_tunnel_id.values())

    async def get_tunnel(self, tunnel_id: str) -> TunnelState | None:
        """Возвращает tunnel state по id"""

        await self.cleanup_dead_processes()
        async with self.global_lock:
            return self.states_by_tunnel_id.get(tunnel_id)

    async def stop_tunnel(self, tunnel_id: str) -> bool:
        """Останавливает tunnel process и записывает stopped event"""

        async with self.global_lock:
            state = self.states_by_tunnel_id.pop(tunnel_id, None)
            process = self.processes_by_tunnel_id.pop(tunnel_id, None)
            if state is not None:
                self.tunnel_id_by_app_id.pop(state.app_id, None)
        if state is None:
            return False
        if process is not None:
            await terminate_process(process)
        await self.cancel_tasks(tunnel_id)
        await self.release_local_port(state.local_port)
        await self.event_repository.insert_event(
            tunnel_id, state.host_id, "stopped", state.local_url, None, state.app_id
        )
        return True

    async def stop_tunnels_for_host(self, host_id: str) -> None:
        """Останавливает все active tunnels указанного host"""

        async with self.global_lock:
            tunnel_ids = [state.tunnel_id for state in self.states_by_tunnel_id.values() if state.host_id == host_id]
        await asyncio.gather(*(self.stop_tunnel(tunnel_id) for tunnel_id in tunnel_ids), return_exceptions=True)

    async def stop_all(self) -> None:
        """Останавливает все active tunnels конкурентно"""

        async with self.global_lock:
            tunnel_ids = list(self.states_by_tunnel_id.keys())
        await asyncio.gather(*(self.stop_tunnel(tunnel_id) for tunnel_id in tunnel_ids), return_exceptions=True)

    async def start_once(self, target: TunnelTarget) -> TunnelState:
        """Выполняет одну попытку запуска tunnel"""

        safe_alias = validate_ssh_alias(target.ssh_alias)
        remote_host = validate_remote_host(target.remote_host)
        local_port = await self.reserve_local_port()
        try:
            tunnel_id = new_hex_id()
            local_url = build_local_url(target.scheme, self.security.local_bind_host, local_port, target.path)
            argv = self.build_argv(safe_alias, remote_host, target.remote_port, local_port)
            process = await asyncio.create_subprocess_exec(
                *argv,
                stdout=asyncio.subprocess.DEVNULL,
                stderr=asyncio.subprocess.PIPE,
            )
        except BaseException:
            await self.release_local_port(local_port)
            raise
        try:
            state = TunnelState(
                tunnel_id,
                target.app_id,
                target.host_id,
                safe_alias,
                local_url,
                self.security.local_bind_host,
                local_port,
                "starting",
                process.pid,
                utc_now(),
            )
            await self.register_starting(tunnel_id, target.app_id, state, process)
            await wait_for_tcp_ready(
                self.security.local_bind_host,
                local_port,
                self.runtime.tunnel_start_timeout_seconds,
                process,
            )
            if target.health is not None and target.health_check:
                await run_http_health(target.scheme, self.security.local_bind_host, local_port, target.health)
            ready_state = TunnelState(
                tunnel_id,
                target.app_id,
                target.host_id,
                safe_alias,
                local_url,
                self.security.local_bind_host,
                local_port,
                "ready",
                process.pid,
                state.created_at,
            )
            async with self.global_lock:
                self.states_by_tunnel_id[tunnel_id] = ready_state
            await self.event_repository.insert_event(tunnel_id, target.host_id, "ready", local_url, None, target.app_id)
            if target.open_browser:
                browser_url = (
                    local_url_with_token(local_url, target.jupyter_token) if target.open_with_token else local_url
                )
                await asyncio.to_thread(webbrowser.open, browser_url)
            return ready_state
        except asyncio.CancelledError:
            await self.cleanup_failed_start(tunnel_id, process)
            await self.release_local_port(local_port)
            raise
        except TunnelError:
            await self.cleanup_failed_start(tunnel_id, process)
            await self.release_local_port(local_port)
            raise
        except Exception as exc:
            await self.cleanup_failed_start(tunnel_id, process)
            await self.release_local_port(local_port)
            raise TunnelError("TUNNEL_START_FAILED", "Tunnel start failed") from exc

    async def reserve_local_port(self) -> int:
        """Резервирует локальный port до остановки tunnel process"""

        async with self.global_lock:
            local_port = allocate_local_port(
                self.security.local_bind_host,
                self.runtime.local_port_min,
                self.runtime.local_port_max,
                self.reserved_local_ports,
            )
            self.reserved_local_ports.add(local_port)
            return local_port

    async def release_local_port(self, local_port: int) -> None:
        """Освобождает локальный port из process-local reservation set"""

        async with self.global_lock:
            self.reserved_local_ports.discard(local_port)

    async def register_starting(self, tunnel_id: str, app_id: str, state: TunnelState, process: Process) -> None:
        """Регистрирует starting process и фоновые tasks"""

        drain_task = asyncio.create_task(drain_stderr(process))
        watch_task = asyncio.create_task(self.watch_process(tunnel_id))
        async with self.global_lock:
            self.states_by_tunnel_id[tunnel_id] = state
            self.processes_by_tunnel_id[tunnel_id] = process
            self.tunnel_id_by_app_id[app_id] = tunnel_id
            self.drain_tasks_by_tunnel_id[tunnel_id] = [drain_task]
            self.watch_tasks_by_tunnel_id[tunnel_id] = watch_task
        await self.event_repository.insert_event(
            tunnel_id, state.host_id, "starting", state.local_url, None, state.app_id
        )

    async def watch_process(self, tunnel_id: str) -> None:
        """Следит за неожиданным завершением tunnel process"""

        async with self.global_lock:
            process = self.processes_by_tunnel_id.get(tunnel_id)
        if process is None:
            return
        await process.wait()
        async with self.global_lock:
            state = self.states_by_tunnel_id.get(tunnel_id)
            if state is None:
                return
            failed_state = TunnelState(
                state.tunnel_id,
                state.app_id,
                state.host_id,
                state.ssh_alias,
                state.local_url,
                state.local_host,
                state.local_port,
                "failed",
                state.pid,
                state.created_at,
            )
            self.states_by_tunnel_id[tunnel_id] = failed_state
            self.tunnel_id_by_app_id.pop(state.app_id, None)
        await self.release_local_port(state.local_port)
        await self.event_repository.insert_event(
            tunnel_id, state.host_id, "failed", state.local_url, None, state.app_id
        )

    async def cleanup_dead_processes(self) -> None:
        """Удаляет dead processes из ready list"""

        async with self.global_lock:
            dead_ids = [
                tunnel_id
                for tunnel_id, process in self.processes_by_tunnel_id.items()
                if process.returncode is not None
            ]
        for tunnel_id in dead_ids:
            await self.stop_tunnel(tunnel_id)

    async def cleanup_failed_start(self, tunnel_id: str, process: Process) -> None:
        """Очищает process/state/tasks после failed start"""

        async with self.global_lock:
            state = self.states_by_tunnel_id.pop(tunnel_id, None)
            self.processes_by_tunnel_id.pop(tunnel_id, None)
            if state is not None:
                self.tunnel_id_by_app_id.pop(state.app_id, None)
        await terminate_process(process)
        await self.cancel_tasks(tunnel_id)
        if state is not None:
            await self.event_repository.insert_event(
                tunnel_id, state.host_id, "failed", state.local_url, None, state.app_id
            )

    async def cancel_tasks(self, tunnel_id: str) -> None:
        """Отменяет watcher и drain tasks для tunnel"""

        async with self.global_lock:
            drain_tasks = self.drain_tasks_by_tunnel_id.pop(tunnel_id, [])
            watch_task = self.watch_tasks_by_tunnel_id.pop(tunnel_id, None)
        for task in drain_tasks:
            task.cancel()
        if watch_task is not None:
            watch_task.cancel()
        tasks = drain_tasks + ([watch_task] if watch_task is not None else [])
        if tasks:
            await asyncio.gather(*tasks, return_exceptions=True)

    async def lock_for_app(self, app_id: str) -> asyncio.Lock:
        """Возвращает per-app lock"""

        async with self.global_lock:
            lock = self.locks_by_app_id.get(app_id)
            if lock is None:
                lock = asyncio.Lock()
                self.locks_by_app_id[app_id] = lock
            return lock

    async def get_reusable_tunnel(self, app_id: str) -> TunnelState | None:
        """Ищет existing ready tunnel для app"""

        async with self.global_lock:
            tunnel_id = self.tunnel_id_by_app_id.get(app_id)
            if tunnel_id is None:
                return None
            state = self.states_by_tunnel_id.get(tunnel_id)
            process = self.processes_by_tunnel_id.get(tunnel_id)
        if state is None or process is None:
            return None
        if state.status == "ready" and process.returncode is None:
            return state
        await self.stop_tunnel(tunnel_id)
        return None

    def build_argv(self, ssh_alias: str, remote_host: str, remote_port: int, local_port: int) -> list[str]:
        """Строит argv для ssh -N -L tunnel"""

        strict_value = "yes" if self.security.host_key_checking == "strict" else "accept-new"
        forward_spec = format_forward_spec(self.security.local_bind_host, local_port, remote_host, remote_port)
        argv = [
            ensure_ssh_binary(),
            "-N",
            "-L",
            forward_spec,
            "-o",
            "BatchMode=yes",
            "-o",
            "ExitOnForwardFailure=yes",
            "-o",
            "ServerAliveInterval=30",
            "-o",
            "ServerAliveCountMax=3",
            "-o",
            f"StrictHostKeyChecking={strict_value}",
        ]
        if self.runtime.ssh_multiplexing:
            self.paths.ssh_control_dir.mkdir(parents=True, exist_ok=True)
            chmod_private(self.paths.ssh_control_dir, 0o700)
            argv.extend(
                [
                    "-o",
                    "ControlMaster=auto",
                    "-o",
                    f"ControlPath={self.paths.ssh_control_dir / '%C'}",
                    "-o",
                    f"ControlPersist={self.runtime.ssh_control_persist_seconds}",
                ]
            )
        argv.extend(["--", ssh_alias])
        return argv


async def drain_stderr(process: Process) -> None:
    """Дрейнит stderr SSH process без логирования raw output"""

    reader = process.stderr
    if reader is None:
        return
    while True:
        chunk = await reader.read(65_536)
        if not chunk:
            return


async def terminate_process(process: Process) -> None:
    """Останавливает subprocess через SIGTERM и SIGKILL fallback"""

    if process.returncode is not None:
        return
    with contextlib.suppress(ProcessLookupError):
        process.terminate()
    try:
        await asyncio.wait_for(process.wait(), timeout=2.0)
        return
    except TimeoutError:
        if os.name == "posix":
            with contextlib.suppress(ProcessLookupError):
                process.send_signal(signal.SIGKILL)
        await process.wait()


def build_local_url(scheme: str, local_host: str, local_port: int, path: str) -> str:
    """Строит local URL без transient secrets"""

    normalized_path = path if path.startswith("/") else "/" + path
    host = f"[{local_host}]" if ":" in local_host and not local_host.startswith("[") else local_host
    return f"{scheme}://{host}:{local_port}{normalized_path}"


def local_url_with_token(local_url: str, token: str | None) -> str:
    """Добавляет transient Jupyter token только к browser URL"""

    if token is None:
        return local_url
    parts = urlsplit(local_url)
    query = urlencode({"token": token})
    return urlunsplit((parts.scheme, parts.netloc, parts.path, query, ""))
