from __future__ import annotations

from pathlib import Path

from ssh_app_hub.core.config import AppPaths, AppSettings


def test_static_files_exist_and_no_token_in_html() -> None:
    static = Path("src/ssh_app_hub/web/static")

    assert (static / "index.html").exists()
    assert (static / "styles.css").exists()
    assert (static / "app.js").exists()
    assert "test-token" not in (static / "index.html").read_text(encoding="utf-8")


def test_app_js_security_rules() -> None:
    script = Path("src/ssh_app_hub/web/static/app.js").read_text(encoding="utf-8")

    assert "innerHTML" not in script
    assert "insertAdjacentHTML" not in script
    assert "outerHTML" not in script
    assert "document.write" not in script
    assert "localStorage" not in script
    assert "textContent" in script
    assert "history.replaceState" in script
    assert "sessionStorage" in script
    assert "selectedHostId" in script
    assert "/apps?host_id=" in script


def test_csp_header_exists_in_app(isolated_env: AppPaths, settings: AppSettings) -> None:
    from fastapi.testclient import TestClient

    from ssh_app_hub.app import create_app

    with TestClient(create_app(isolated_env, settings, "token")) as client:
        response = client.get("/api/v1/healthz", headers={"host": "127.0.0.1:8765"})

    assert "Content-Security-Policy" in response.headers
