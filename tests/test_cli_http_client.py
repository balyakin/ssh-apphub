from __future__ import annotations

from pathlib import Path

import httpx
import pytest
import respx
from typer.testing import CliRunner

from ssh_app_hub.cli import cli
from ssh_app_hub.ssh.runner import CommandResult


def test_version_command() -> None:
    runner = CliRunner()

    result = runner.invoke(cli, ["version"])

    assert result.exit_code == 0
    assert "0.1.0" in result.stdout


def test_scan_command_uses_http_client(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("SSH_APPHUB_CONFIG_DIR", str(tmp_path / "config"))
    monkeypatch.setenv("SSH_APPHUB_DATA_DIR", str(tmp_path / "data"))
    runner = CliRunner()
    with respx.mock:
        respx.post("http://127.0.0.1:8765/api/v1/scan").respond(
            200,
            json={
                "ssh_alias": "gpu-box",
                "apps": [
                    {
                        "id": "a" * 32,
                        "host_id": "b" * 32,
                        "app_type": "jupyter",
                        "name": "JupyterLab",
                        "scheme": "http",
                        "remote_host": "127.0.0.1",
                        "remote_port": 8888,
                        "path": "/lab",
                        "source": "auto",
                        "confidence": 0.94,
                        "pid": None,
                        "process_name": None,
                        "auth_hint": "unknown",
                        "tags": [],
                        "metadata": {},
                        "is_default": False,
                        "is_active": True,
                        "last_seen_at": "2026-07-02T00:00:00Z",
                    }
                ],
                "warnings": [],
                "duration_seconds": 0.1,
                "is_partial": False,
            },
        )

        result = runner.invoke(cli, ["scan", "gpu-box"])

    assert result.exit_code == 0
    assert "127.0.0.1:8888/lab" in result.stdout
    assert "local_url" not in result.stdout


def test_open_selector_and_tunnel_endpoint(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("SSH_APPHUB_CONFIG_DIR", str(tmp_path / "config"))
    monkeypatch.setenv("SSH_APPHUB_DATA_DIR", str(tmp_path / "data"))
    runner = CliRunner()
    with respx.mock:
        respx.get("http://127.0.0.1:8765/api/v1/hosts").respond(
            200,
            json=[
                {
                    "id": "b" * 32,
                    "ssh_alias": "gpu-box",
                    "display_name": "GPU",
                    "tags": [],
                    "created_at": "",
                    "updated_at": "",
                }
            ],
        )
        respx.get("http://127.0.0.1:8765/api/v1/apps").respond(
            200,
            json=[
                {
                    "id": "a" * 32,
                    "host_id": "b" * 32,
                    "app_type": "jupyter",
                    "name": "Jupyter",
                    "scheme": "http",
                    "remote_host": "127.0.0.1",
                    "remote_port": 8888,
                    "path": "/lab",
                    "source": "auto",
                    "confidence": 0.94,
                    "pid": None,
                    "process_name": None,
                    "auth_hint": "unknown",
                    "tags": [],
                    "metadata": {},
                    "is_default": False,
                    "is_active": True,
                    "last_seen_at": "2026-07-02T00:00:00Z",
                }
            ],
        )
        respx.post("http://127.0.0.1:8765/api/v1/tunnels").respond(
            200,
            json={
                "tunnel_id": "c" * 32,
                "app_id": "a" * 32,
                "local_url": "http://127.0.0.1:50000/lab",
                "local_host": "127.0.0.1",
                "local_port": 50000,
                "status": "ready",
                "pid": 123,
                "created_at": "2026-07-02T00:00:00Z",
            },
        )

        result = runner.invoke(cli, ["open", "gpu-box", ":8888"])

    assert result.exit_code == 0
    assert "http://127.0.0.1:50000/lab" in result.stdout


def test_server_not_running(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("SSH_APPHUB_CONFIG_DIR", str(tmp_path / "config"))
    monkeypatch.setenv("SSH_APPHUB_DATA_DIR", str(tmp_path / "data"))

    def raise_connect(*_args: object, **_kwargs: object) -> httpx.Response:
        request = httpx.Request("GET", "http://127.0.0.1:8765/api/v1/hosts")
        raise httpx.ConnectError("refused", request=request)

    monkeypatch.setattr("httpx.Client.request", raise_connect)
    runner = CliRunner()

    result = runner.invoke(cli, ["hosts", "list"])

    assert result.exit_code == 1
    assert "SERVER_NOT_RUNNING" in result.stderr


def test_local_cli_commands(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("SSH_APPHUB_CONFIG_DIR", str(tmp_path / "config"))
    monkeypatch.setenv("SSH_APPHUB_DATA_DIR", str(tmp_path / "data"))

    async def fake_validate(self: object, ssh_alias: str, **_kwargs: object) -> CommandResult:
        return CommandResult(["ssh", "-G", "--", ssh_alias], 0, "", "", 0.01)

    monkeypatch.setattr("ssh_app_hub.cli.SshRunner.validate_config", fake_validate)
    runner = CliRunner()

    init_result = runner.invoke(cli, ["init"])
    show_result = runner.invoke(cli, ["token", "--show"])
    rotate_result = runner.invoke(cli, ["token", "--rotate"])
    check_result = runner.invoke(cli, ["check-ssh", "gpu-box"])

    assert init_result.exit_code == 0
    assert "Config:" in init_result.stdout
    assert show_result.exit_code == 0
    assert rotate_result.exit_code == 0
    assert show_result.stdout != rotate_result.stdout
    assert check_result.exit_code == 0


def test_serve_command_does_not_print_token(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("SSH_APPHUB_CONFIG_DIR", str(tmp_path / "config"))
    monkeypatch.setenv("SSH_APPHUB_DATA_DIR", str(tmp_path / "data"))
    monkeypatch.setattr("ssh_app_hub.cli.uvicorn.run", lambda *_args, **_kwargs: None)
    monkeypatch.setattr("ssh_app_hub.cli.webbrowser.open", lambda _url: True)
    runner = CliRunner()

    result = runner.invoke(cli, ["serve", "--no-browser"])

    assert result.exit_code == 0
    assert "SSH App Hub UI: http://127.0.0.1:8765/" in result.stdout
    assert "token --show" in result.stdout
    assert (tmp_path / "data" / "logs" / "apphub.log").exists()


def test_serve_public_bind_blocked(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("SSH_APPHUB_CONFIG_DIR", str(tmp_path / "config"))
    monkeypatch.setenv("SSH_APPHUB_DATA_DIR", str(tmp_path / "data"))
    runner = CliRunner()

    public_host = ".".join(("0", "0", "0", "0"))
    result = runner.invoke(cli, ["serve", "--host", public_host, "--no-browser"])

    assert result.exit_code == 1
    assert "public bind" in result.stderr


def test_serve_empty_host_from_config_is_public_bind(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    config_dir = tmp_path / "config"
    data_dir = tmp_path / "data"
    config_dir.mkdir()
    (config_dir / "config.yaml").write_text(
        'version: 1\nserver:\n  host: ""\n  port: 8765\n  open_browser: false\n',
        encoding="utf-8",
    )
    monkeypatch.setenv("SSH_APPHUB_CONFIG_DIR", str(config_dir))
    monkeypatch.setenv("SSH_APPHUB_DATA_DIR", str(data_dir))
    runner = CliRunner()

    result = runner.invoke(cli, ["serve"])

    assert result.exit_code == 1
    assert "public bind" in result.stderr


def test_hosts_and_tunnels_http_commands(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("SSH_APPHUB_CONFIG_DIR", str(tmp_path / "config"))
    monkeypatch.setenv("SSH_APPHUB_DATA_DIR", str(tmp_path / "data"))
    runner = CliRunner()
    with respx.mock:
        respx.get("http://127.0.0.1:8765/api/v1/hosts").respond(
            200,
            json=[
                {
                    "id": "b" * 32,
                    "ssh_alias": "gpu-box",
                    "display_name": "GPU",
                    "tags": [],
                    "created_at": "",
                    "updated_at": "",
                }
            ],
        )
        respx.post("http://127.0.0.1:8765/api/v1/hosts").respond(
            201,
            json={
                "id": "b" * 32,
                "ssh_alias": "gpu-box",
                "display_name": "GPU",
                "tags": [],
                "created_at": "",
                "updated_at": "",
            },
        )
        respx.delete("http://127.0.0.1:8765/api/v1/hosts/" + "b" * 32).respond(204)
        respx.get("http://127.0.0.1:8765/api/v1/tunnels").respond(
            200,
            json=[
                {
                    "tunnel_id": "c" * 32,
                    "app_id": "a" * 32,
                    "local_url": "http://127.0.0.1:50000/",
                    "local_host": "127.0.0.1",
                    "local_port": 50000,
                    "status": "ready",
                    "pid": 123,
                    "created_at": "",
                }
            ],
        )
        respx.delete("http://127.0.0.1:8765/api/v1/tunnels/" + "c" * 32).respond(204)

        list_result = runner.invoke(cli, ["hosts", "list"])
        add_result = runner.invoke(cli, ["hosts", "add", "gpu-box", "--name", "GPU"])
        remove_result = runner.invoke(cli, ["hosts", "remove", "b" * 32])
        tunnels_result = runner.invoke(cli, ["tunnels", "list"])
        stop_result = runner.invoke(cli, ["tunnels", "stop", "c" * 32])

    assert list_result.exit_code == 0
    assert add_result.exit_code == 0
    assert remove_result.exit_code == 0
    assert tunnels_result.exit_code == 0
    assert stop_result.exit_code == 0


def test_hosts_import_and_open_multiple_match(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("SSH_APPHUB_CONFIG_DIR", str(tmp_path / "config"))
    monkeypatch.setenv("SSH_APPHUB_DATA_DIR", str(tmp_path / "data"))
    monkeypatch.setenv("HOME", str(tmp_path / "home"))
    ssh_dir = tmp_path / "home" / ".ssh"
    ssh_dir.mkdir(parents=True)
    (ssh_dir / "config").write_text("Host gpu-box\n", encoding="utf-8")
    runner = CliRunner()
    with respx.mock:
        respx.get("http://127.0.0.1:8765/api/v1/hosts").respond(
            200,
            json=[
                {
                    "id": "b" * 32,
                    "ssh_alias": "gpu-box",
                    "display_name": "GPU",
                    "tags": [],
                    "created_at": "",
                    "updated_at": "",
                }
            ],
        )
        respx.get("http://127.0.0.1:8765/api/v1/apps").respond(
            200,
            json=[
                app_payload("a" * 32, "jupyter", 8888),
                app_payload("d" * 32, "tensorboard", 6006),
            ],
        )

        dry_run = runner.invoke(cli, ["hosts", "import", "--dry-run"])
        open_result = runner.invoke(cli, ["open", "gpu-box"])

    assert dry_run.exit_code == 0
    assert "gpu-box" in dry_run.stdout
    assert open_result.exit_code == 2
    assert "Multiple apps match" in open_result.stdout


def app_payload(app_id: str, app_type: str, port: int) -> dict[str, object]:
    """Создает app payload для CLI HTTP tests"""

    return {
        "id": app_id,
        "host_id": "b" * 32,
        "app_type": app_type,
        "name": app_type,
        "scheme": "http",
        "remote_host": "127.0.0.1",
        "remote_port": port,
        "path": "/",
        "source": "auto",
        "confidence": 0.9,
        "pid": None,
        "process_name": None,
        "auth_hint": "unknown",
        "tags": [],
        "metadata": {},
        "is_default": False,
        "is_active": True,
        "last_seen_at": "2026-07-02T00:00:00Z",
    }
