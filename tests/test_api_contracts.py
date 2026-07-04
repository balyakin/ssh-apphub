from __future__ import annotations

import json
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, cast

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from ssh_app_hub.api.deps import AppState
from ssh_app_hub.api.errors import AppHubError
from ssh_app_hub.api.routes_tunnels import app_to_tunnel_target
from ssh_app_hub.api.schemas import TunnelCreateRequest
from ssh_app_hub.app import create_app
from ssh_app_hub.core.config import AppPaths, AppSettings
from ssh_app_hub.db.repositories import AppInput, AppRecord
from ssh_app_hub.discovery.models import DiscoveredApp, DiscoveryWarning, ScanResult
from ssh_app_hub.ssh.errors import SshAuthFailed
from ssh_app_hub.ssh.runner import CommandResult
from ssh_app_hub.tunnels.models import TunnelState

TOKEN = "test-" + "token"
HOST_HEADER = {"host": "127.0.0.1:8765"}
AUTH_HEADERS = {"host": "127.0.0.1:8765", "X-AppHub-Token": TOKEN}


def make_client(paths: AppPaths, settings: AppSettings) -> TestClient:
    """Создает TestClient с temp app"""

    return TestClient(create_app(paths, settings, TOKEN))


def state_from_client(client: TestClient) -> AppState:
    """Возвращает typed AppState из TestClient"""

    app = cast(FastAPI, client.app)
    return cast(AppState, app.state.app_state)


async def fake_validate(ssh_alias: str, **_options: Any) -> CommandResult:
    """Fake ssh -G success"""

    return CommandResult(["ssh", "-G", "--", ssh_alias], 0, "", "", 0.01)


def test_health_and_auth_contracts(isolated_env: AppPaths, settings: AppSettings) -> None:
    with make_client(isolated_env, settings) as client:
        assert client.get("/api/v1/healthz", headers=HOST_HEADER).status_code == 200
        assert client.get("/api/v1/system", headers=HOST_HEADER).status_code == 401
        bad_token_headers = {"host": "127.0.0.1:8765", "X-AppHub-Token": "bad"}
        assert client.get("/api/v1/system", headers=bad_token_headers).status_code == 401
        forbidden = client.get("/api/v1/system", headers={"host": "evil.test", "X-AppHub-Token": TOKEN})

        assert forbidden.status_code == 403
        assert forbidden.headers["X-Request-ID"] == forbidden.json()["error"]["request_id"]


def test_ssh_aliases_route_uses_thread_for_config_io(
    isolated_env: AppPaths,
    settings: AppSettings,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # ARRANGE
    to_thread_calls: list[str] = []

    async def fake_to_thread(function: Any, *args: Any) -> list[Any]:
        to_thread_calls.append(function.__name__)
        return []

    monkeypatch.setattr("ssh_app_hub.api.routes_ssh_aliases.asyncio.to_thread", fake_to_thread)

    # ACT
    with make_client(isolated_env, settings) as client:
        response = client.get("/api/v1/ssh-aliases", headers=AUTH_HEADERS)

    # ASSERT
    assert response.status_code == 200
    assert response.json() == []
    assert to_thread_calls == ["list_ssh_aliases"]


def test_hosts_routes_duplicate_and_validation(
    isolated_env: AppPaths,
    settings: AppSettings,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    with make_client(isolated_env, settings) as client:
        state = state_from_client(client)
        monkeypatch.setattr(state.ssh_runner, "validate_config", fake_validate)

        invalid = client.post("/api/v1/hosts", headers=AUTH_HEADERS, json={"ssh_alias": "-oProxyCommand=x"})
        created = client.post("/api/v1/hosts", headers=AUTH_HEADERS, json={"ssh_alias": "gpu-box"})
        duplicate = client.post("/api/v1/hosts", headers=AUTH_HEADERS, json={"ssh_alias": "gpu-box"})

        assert invalid.status_code == 422
        assert created.status_code == 201
        assert duplicate.status_code == 200
        assert client.get("/api/v1/hosts", headers=AUTH_HEADERS).json()[0]["ssh_alias"] == "gpu-box"
        assert client.delete("/api/v1/hosts/" + created.json()["id"], headers=AUTH_HEADERS).status_code == 204


def test_scan_apps_and_ssh_auth_mapping(
    isolated_env: AppPaths,
    settings: AppSettings,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    with make_client(isolated_env, settings) as client:
        state = state_from_client(client)

        async def fake_scan(
            ssh_alias: str,
            timeout_seconds: int,
            include_manifests: bool,
            detectors: list[str],
        ) -> ScanResult:
            host = await state.host_repository.upsert_host(ssh_alias, ssh_alias, [])
            await state.app_repository.upsert_app(
                host.id,
                AppInput(
                    stable_key="jupyter|127.0.0.1|8888|/lab",
                    app_type="jupyter",
                    name="Jupyter",
                    scheme="http",
                    remote_host="127.0.0.1",
                    remote_port=8888,
                    path="/lab",
                    source="auto",
                    confidence=0.94,
                    pid=None,
                    process_name=None,
                    auth_hint="unknown",
                    metadata={"detector": "jupyter"},
                ),
            )
            app = DiscoveredApp(
                "jupyter|127.0.0.1|8888|/lab",
                "jupyter",
                "Jupyter",
                "http",
                "127.0.0.1",
                8888,
                "/lab",
                "auto",
                0.94,
                None,
                None,
                "unknown",
            )
            return ScanResult(ssh_alias, [app], [DiscoveryWarning("PS_NOT_AVAILABLE", "ps missing")], 0.1, True)

        monkeypatch.setattr(state.scanner, "scan", fake_scan)
        response = client.post("/api/v1/scan", headers=AUTH_HEADERS, json={"ssh_alias": "gpu-box"})
        apps = client.get("/api/v1/apps", headers=AUTH_HEADERS).json()

        assert response.status_code == 200
        assert response.json()["is_partial"] is True
        assert response.json()["warnings"][0]["code"] == "PS_NOT_AVAILABLE"
        assert apps[0]["app_type"] == "jupyter"

        async def auth_failed(*_args: Any, **_kwargs: Any) -> ScanResult:
            raise SshAuthFailed("SSH authentication failed for host gpu-box", {"ssh_alias": "gpu-box"})

        monkeypatch.setattr(state.scanner, "scan", auth_failed)
        failed = client.post("/api/v1/scan", headers=AUTH_HEADERS, json={"ssh_alias": "gpu-box"})

        assert failed.status_code == 502
        assert failed.json()["error"]["code"] == "SSH_AUTH_FAILED"


def test_scan_returns_conflict_when_host_disappears(
    isolated_env: AppPaths,
    settings: AppSettings,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # ARRANGE
    with make_client(isolated_env, settings) as client:
        state = state_from_client(client)

        async def fake_scan(
            ssh_alias: str,
            timeout_seconds: int,
            include_manifests: bool,
            detectors: list[str],
        ) -> ScanResult:
            host = await state.host_repository.upsert_host(ssh_alias, ssh_alias, [])
            await state.host_repository.delete_host(host.id)
            return ScanResult(ssh_alias, [], [], 0.1, False)

        monkeypatch.setattr(state.scanner, "scan", fake_scan)

        # ACT
        response = client.post("/api/v1/scan", headers=AUTH_HEADERS, json={"ssh_alias": "gpu-box"})

    # ASSERT
    assert response.status_code == 409
    assert response.json()["error"]["code"] == "HOST_NOT_FOUND"


def test_tunnel_routes_and_events(
    isolated_env: AppPaths,
    settings: AppSettings,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    with make_client(isolated_env, settings) as client:
        state = state_from_client(client)

        async def fake_scan(
            ssh_alias: str,
            timeout_seconds: int,
            include_manifests: bool,
            detectors: list[str],
        ) -> ScanResult:
            host = await state.host_repository.upsert_host(ssh_alias, ssh_alias, [])
            await state.app_repository.upsert_app(
                host.id,
                AppInput(
                    stable_key="custom|127.0.0.1|9999|/",
                    app_type="custom",
                    name="Custom",
                    scheme="http",
                    remote_host="127.0.0.1",
                    remote_port=9999,
                    path="/",
                    source="manifest",
                    confidence=1.0,
                    pid=None,
                    process_name=None,
                    auth_hint="unknown",
                ),
            )
            return ScanResult(ssh_alias, [], [], 0.1, False)

        async def fake_start(target: Any) -> TunnelState:
            tunnel = TunnelState(
                "c" * 32,
                target.app_id,
                target.host_id,
                target.ssh_alias,
                "http://127.0.0.1:50000/",
                "127.0.0.1",
                50000,
                "ready",
                123,
                datetime.now(UTC),
            )
            await state.tunnel_event_repository.insert_event(
                tunnel.tunnel_id,
                tunnel.host_id,
                "ready",
                tunnel.local_url,
                None,
                tunnel.app_id,
            )
            return tunnel

        async def fake_get(tunnel_id: str) -> TunnelState | None:
            if tunnel_id == "c" * 32:
                return TunnelState(
                    tunnel_id,
                    "d" * 32,
                    "e" * 32,
                    "gpu-box",
                    "http://127.0.0.1:50000/",
                    "127.0.0.1",
                    50000,
                    "ready",
                    123,
                    datetime.now(UTC),
                )
            return None

        async def fake_list() -> list[TunnelState]:
            tunnel = await fake_get("c" * 32)
            return [tunnel] if tunnel else []

        async def fake_stop(_tunnel_id: str) -> bool:
            return True

        monkeypatch.setattr(state.scanner, "scan", fake_scan)
        monkeypatch.setattr(state.tunnel_manager, "start_tunnel", fake_start)
        monkeypatch.setattr(state.tunnel_manager, "get_tunnel", fake_get)
        monkeypatch.setattr(state.tunnel_manager, "list_tunnels", fake_list)
        monkeypatch.setattr(state.tunnel_manager, "stop_tunnel", fake_stop)

        client.post("/api/v1/scan", headers=AUTH_HEADERS, json={"ssh_alias": "gpu-box"})
        app_id = client.get("/api/v1/apps", headers=AUTH_HEADERS).json()[0]["id"]
        created = client.post("/api/v1/tunnels", headers=AUTH_HEADERS, json={"app_id": app_id, "open_browser": False})

        assert created.status_code == 200
        assert created.json()["local_url"] == "http://127.0.0.1:50000/"
        assert "host_id" not in created.json()
        assert client.get("/api/v1/tunnels", headers=AUTH_HEADERS).status_code == 200
        assert client.get("/api/v1/tunnels/" + "c" * 32, headers=AUTH_HEADERS).status_code == 200
        assert client.get("/api/v1/tunnels/" + "c" * 32 + "/events", headers=AUTH_HEADERS).status_code == 200
        assert client.delete("/api/v1/tunnels/" + "c" * 32, headers=AUTH_HEADERS).status_code == 204


def test_app_to_tunnel_target_rejects_missing_ssh_alias() -> None:
    now = datetime.now(UTC)
    app = AppRecord(
        id="a" * 32,
        host_id="b" * 32,
        stable_key="custom|127.0.0.1|9999|/",
        app_type="custom",
        name="Custom",
        scheme="http",
        remote_host="127.0.0.1",
        remote_port=9999,
        path="/",
        source="manifest",
        confidence=1.0,
        pid=None,
        process_name=None,
        auth_hint="unknown",
        tags=[],
        metadata={},
        health=None,
        is_default=False,
        is_active=True,
        first_seen_at=now,
        last_seen_at=now,
        ssh_alias=None,
    )
    request = TunnelCreateRequest(app_id=app.id, open_browser=False, health_check=True, open_with_token=False)

    with pytest.raises(AppHubError) as exc_info:
        app_to_tunnel_target(app, request, None)

    assert exc_info.value.code == "HOST_NOT_FOUND"


def test_openapi_snapshot_and_static_mount(isolated_env: AppPaths, settings: AppSettings) -> None:
    app = create_app(isolated_env, settings, TOKEN)
    schema = app.openapi()
    snapshot_path = Path("tests/snapshots/openapi.json")

    assert "/api/v1/apps" in schema["paths"]
    assert "post" not in schema["paths"]["/api/v1/apps"]
    assert json.loads(snapshot_path.read_text(encoding="utf-8")) == schema
    with TestClient(app) as client:
        assert client.get("/api/v1/healthz", headers=HOST_HEADER).status_code == 200
