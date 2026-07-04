from __future__ import annotations

import logging
import time
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from pathlib import Path

from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse, Response
from fastapi.staticfiles import StaticFiles
from starlette.middleware.base import RequestResponseEndpoint

from ssh_app_hub.api.deps import AppState
from ssh_app_hub.api.errors import install_error_handlers
from ssh_app_hub.api.routes_apps import router as apps_router
from ssh_app_hub.api.routes_hosts import router as hosts_router
from ssh_app_hub.api.routes_scan import router as scan_router
from ssh_app_hub.api.routes_ssh_aliases import router as ssh_aliases_router
from ssh_app_hub.api.routes_system import router as system_router
from ssh_app_hub.api.routes_tunnels import router as tunnels_router
from ssh_app_hub.core.config import AppPaths, AppSettings
from ssh_app_hub.core.logging import reset_request_id, set_request_id
from ssh_app_hub.core.security import create_request_id, host_header_allowed
from ssh_app_hub.db.database import Database
from ssh_app_hub.db.repositories import AppRepository, HostRepository, TunnelEventRepository
from ssh_app_hub.discovery.scanner import DiscoveryScanner
from ssh_app_hub.ssh.runner import SshRunner
from ssh_app_hub.tunnels.manager import TunnelManager

logger = logging.getLogger(__name__)


def create_app(paths: AppPaths, settings: AppSettings, api_token: str) -> FastAPI:
    """Создает FastAPI app и singleton state без I/O в route handlers"""

    migrations_dir = Path(__file__).parent / "db" / "migrations"
    database = Database(paths.db_file, migrations_dir)
    host_repository = HostRepository(database)
    app_repository = AppRepository(database)
    tunnel_event_repository = TunnelEventRepository(database)
    ssh_runner = SshRunner(paths, settings.runtime, settings.security)
    scanner = DiscoveryScanner(paths, settings.runtime, ssh_runner, host_repository, app_repository)
    tunnel_manager = TunnelManager(paths, settings.runtime, settings.security, tunnel_event_repository)

    @asynccontextmanager
    async def lifespan(app: FastAPI) -> AsyncIterator[None]:
        await database.connect()
        await database.apply_migrations()
        try:
            yield
        finally:
            await tunnel_manager.stop_all()
            await database.close()

    app = FastAPI(title="SSH App Hub", version="0.1.0", lifespan=lifespan)
    app.state.app_state = AppState(
        paths=paths,
        settings=settings,
        api_token=api_token,
        host_repository=host_repository,
        app_repository=app_repository,
        tunnel_event_repository=tunnel_event_repository,
        ssh_runner=ssh_runner,
        scanner=scanner,
        tunnel_manager=tunnel_manager,
    )
    install_middlewares(app, settings)
    install_error_handlers(app)
    app.include_router(system_router)
    app.include_router(ssh_aliases_router)
    app.include_router(hosts_router)
    app.include_router(scan_router)
    app.include_router(apps_router)
    app.include_router(tunnels_router)
    static_dir = Path(__file__).parent / "web" / "static"
    app.mount("/", StaticFiles(directory=static_dir, html=True, check_dir=False), name="static")
    return app


def install_middlewares(app: FastAPI, settings: AppSettings) -> None:
    """Подключает request id, security headers и Host-header middleware"""

    @app.middleware("http")
    async def request_context_middleware(request: Request, call_next: RequestResponseEndpoint) -> Response:
        request_id = create_request_id()
        request.state.request_id = request_id
        token = set_request_id(request_id)
        started_at = time.perf_counter()
        try:
            response = await call_next(request)
        except Exception:
            reset_request_id(token)
            raise
        reset_request_id(token)
        duration_ms = int((time.perf_counter() - started_at) * 1000)
        logger.info(
            "request",
            extra={
                "request_id": request_id,
                "method": request.method,
                "path": request.url.path,
                "status_code": response.status_code,
                "duration_ms": duration_ms,
            },
        )
        response.headers["X-Request-ID"] = request_id
        return response

    @app.middleware("http")
    async def security_headers_middleware(request: Request, call_next: RequestResponseEndpoint) -> Response:
        response = await call_next(request)
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["Referrer-Policy"] = "no-referrer"
        response.headers["Content-Security-Policy"] = (
            "default-src 'self'; style-src 'self' 'unsafe-inline'; script-src 'self'"
        )
        return response

    @app.middleware("http")
    async def host_header_middleware(request: Request, call_next: RequestResponseEndpoint) -> Response:
        if request.url.path.startswith("/api/v1/"):
            host_header = request.headers.get("host", "")
            if not host_header_allowed(host_header, settings.server.port):
                request_id = create_request_id()
                response = JSONResponse(
                    status_code=403,
                    content={
                        "error": {
                            "code": "FORBIDDEN_HOST_HEADER",
                            "message": "Forbidden Host header",
                            "details": {},
                            "request_id": request_id,
                        }
                    },
                )
                response.headers["X-Content-Type-Options"] = "nosniff"
                response.headers["Referrer-Policy"] = "no-referrer"
                response.headers["Content-Security-Policy"] = (
                    "default-src 'self'; style-src 'self' 'unsafe-inline'; script-src 'self'"
                )
                response.headers["X-Request-ID"] = request_id
                return response
        return await call_next(request)
