from __future__ import annotations

import asyncio
import webbrowser
from pathlib import Path
from typing import Any

import httpx
import typer
import uvicorn
from rich.console import Console
from rich.table import Table

from ssh_app_hub import __version__
from ssh_app_hub.app import create_app
from ssh_app_hub.core.config import ensure_app_environment, rotate_token
from ssh_app_hub.core.logging import configure_logging
from ssh_app_hub.core.security import safe_text, validate_ssh_alias
from ssh_app_hub.ssh.errors import SshError
from ssh_app_hub.ssh.parser import list_ssh_aliases
from ssh_app_hub.ssh.runner import SshRunner

cli = typer.Typer(name="ssh-apphub", no_args_is_help=True)
hosts_cli = typer.Typer(name="hosts", no_args_is_help=True)
tunnels_cli = typer.Typer(name="tunnels", no_args_is_help=True)
cli.add_typer(hosts_cli, name="hosts")
cli.add_typer(tunnels_cli, name="tunnels")
console = Console()
error_console = Console(stderr=True)
PUBLIC_BIND_HOSTS = {"", ".".join(("0", "0", "0", "0")), "::"}


class LocalApiClient:
    """Выполняет HTTP-запросы к локальному serve process"""

    def __init__(self) -> None:
        paths, settings, token = ensure_app_environment()
        self.paths = paths
        self.settings = settings
        self.token = token
        self.base_url = f"http://{settings.server.host}:{settings.server.port}/api/v1"

    def request(self, method: str, path: str, json_body: dict[str, Any] | None = None) -> Any:
        """Выполняет HTTP request и парсит JSON response"""

        headers = {"X-AppHub-Token": self.token, "Host": f"127.0.0.1:{self.settings.server.port}"}
        try:
            with httpx.Client(timeout=30.0) as client:
                response = client.request(method, self.base_url + path, headers=headers, json=json_body)
        except httpx.ConnectError as exc:
            error_console.print("SERVER_NOT_RUNNING: Run 'ssh-apphub serve' first")
            raise typer.Exit(1) from exc
        if response.status_code >= 400:
            print_http_error(response)
            raise typer.Exit(1)
        if response.status_code == 204:
            return None
        return response.json()


@cli.command("version")
def version_command() -> None:
    """Печатает версию ssh-apphub"""

    console.print(__version__)


@cli.command("init")
def init_command() -> None:
    """Создает config/data directories, config.yaml и token file"""

    paths, _settings, _token = ensure_app_environment()
    console.print(f"Config: {paths.config_file}")
    console.print(f"Data: {paths.data_dir}")


@cli.command("token")
def token_command(show: bool = typer.Option(False, "--show"), rotate: bool = typer.Option(False, "--rotate")) -> None:
    """Показывает или ротирует локальный API token"""

    paths, _settings, token = ensure_app_environment()
    if rotate:
        token = rotate_token(paths.token_file)
    if show or rotate:
        console.print(token)
        return
    error_console.print("Use --show or --rotate")
    raise typer.Exit(2)


@cli.command("check-ssh")
def check_ssh_command(ssh_alias: str) -> None:
    """Проверяет SSH alias через ssh -G без подключения"""

    safe_alias = validate_ssh_alias(ssh_alias)
    paths, settings, _token = ensure_app_environment()
    runner = SshRunner(paths, settings.runtime, settings.security)
    try:
        asyncio.run(runner.validate_config(safe_alias))
    except SshError as exc:
        error_console.print(f"{exc.code}: {safe_text(str(exc))}")
        raise typer.Exit(1) from exc
    console.print(f"OK: {safe_alias}")


@cli.command("serve")
def serve_command(
    host: str | None = typer.Option(None, "--host"),
    port: int | None = typer.Option(None, "--port"),
    no_browser: bool = typer.Option(False, "--no-browser"),
) -> None:
    """Запускает локальный FastAPI server и static Web UI"""

    paths, settings, token = ensure_app_environment()
    bind_host = host if host is not None else settings.server.host
    bind_port = port if port is not None else settings.server.port
    if bind_host.strip() in PUBLIC_BIND_HOSTS and not settings.security.allow_public_bind:
        error_console.print("FORBIDDEN_HOST_HEADER: public bind requires security.allow_public_bind=true")
        raise typer.Exit(1)
    settings.server.host = bind_host
    settings.server.port = bind_port
    configure_logging(paths.log_file, settings.log_level)
    app = create_app(paths, settings, token)
    ui_url = f"http://{bind_host}:{bind_port}/"
    console.print(f"SSH App Hub UI: {ui_url}")
    console.print("API token: use 'ssh-apphub token --show' if the UI asks for it.")
    if settings.server.open_browser and not no_browser:
        webbrowser.open(ui_url)
    uvicorn.run(app, host=bind_host, port=bind_port, log_config=None)


@cli.command("scan")
def scan_command(ssh_alias: str) -> None:
    """Запускает discovery scan через локальный API"""

    client = LocalApiClient()
    data = client.request("POST", "/scan", {"ssh_alias": ssh_alias})
    render_scan_response(data)


@cli.command("open")
def open_command(ssh_alias: str, selector: str | None = typer.Argument(None)) -> None:
    """Открывает приложение через tunnel, запущенный serve process"""

    client = LocalApiClient()
    apps = apps_for_alias(client, ssh_alias)
    if not apps:
        scan_data = client.request("POST", "/scan", {"ssh_alias": ssh_alias})
        apps = list(scan_data["apps"])
    selected = select_app(apps, selector)
    if selected is None:
        render_numbered_apps(apps)
        raise typer.Exit(2)
    tunnel = client.request("POST", "/tunnels", {"app_id": selected["id"], "open_browser": True, "health_check": True})
    console.print(f"Opened: {safe_text(tunnel['local_url'])}")


@hosts_cli.command("list")
def hosts_list_command() -> None:
    """Показывает сохраненные hosts"""

    client = LocalApiClient()
    hosts = client.request("GET", "/hosts")
    table = Table("ID", "Alias", "Name")
    for host in hosts:
        table.add_row(host["id"], safe_text(host["ssh_alias"]), safe_text(host["display_name"]))
    console.print(table)


@hosts_cli.command("add")
def hosts_add_command(ssh_alias: str, name: str | None = typer.Option(None, "--name")) -> None:
    """Добавляет SSH alias через локальный API"""

    client = LocalApiClient()
    body: dict[str, object] = {"ssh_alias": ssh_alias, "display_name": name, "tags": []}
    host = client.request("POST", "/hosts", body)
    console.print(f"Host: {host['id']} {safe_text(host['ssh_alias'])}")


@hosts_cli.command("remove")
def hosts_remove_command(host_id: str) -> None:
    """Удаляет host по id"""

    client = LocalApiClient()
    client.request("DELETE", f"/hosts/{host_id}")
    console.print("Removed")


@hosts_cli.command("import")
def hosts_import_command(dry_run: bool = typer.Option(False, "--dry-run")) -> None:
    """Импортирует aliases из ~/.ssh/config через локальный API"""

    aliases = list_ssh_aliases([Path.home() / ".ssh" / "config"])
    if dry_run:
        for alias in aliases:
            console.print(alias.alias)
        return
    client = LocalApiClient()
    for alias in aliases:
        client.request("POST", "/hosts", {"ssh_alias": alias.alias, "display_name": alias.alias, "tags": []})
        console.print(f"Imported: {alias.alias}")


@tunnels_cli.command("list")
def tunnels_list_command() -> None:
    """Показывает active tunnels"""

    client = LocalApiClient()
    tunnels = client.request("GET", "/tunnels")
    table = Table("ID", "Local URL", "Status", "PID")
    for tunnel in tunnels:
        table.add_row(tunnel["tunnel_id"], safe_text(tunnel["local_url"]), tunnel["status"], str(tunnel["pid"]))
    console.print(table)


@tunnels_cli.command("stop")
def tunnels_stop_command(tunnel_id: str) -> None:
    """Останавливает tunnel по id"""

    client = LocalApiClient()
    client.request("DELETE", f"/tunnels/{tunnel_id}")
    console.print("Stopped")


def apps_for_alias(client: LocalApiClient, ssh_alias: str) -> list[dict[str, Any]]:
    """Возвращает apps для SSH alias, выполняя scan при необходимости"""

    hosts = client.request("GET", "/hosts")
    host_id = ""
    for host in hosts:
        if host["ssh_alias"] == ssh_alias:
            host_id = host["id"]
    if not host_id:
        return []
    apps = client.request("GET", f"/apps?host_id={host_id}&active_only=true")
    return list(apps)


def select_app(apps: list[dict[str, Any]], selector: str | None) -> dict[str, Any] | None:
    """Выбирает app по selector из CLI open"""

    if not apps:
        return None
    candidates = apps
    if selector:
        candidates = filter_apps(apps, selector)
    if not selector:
        defaults = [app for app in apps if app.get("source") == "manifest" and app.get("is_default")]
        if defaults:
            return defaults[0]
    if len(candidates) == 1:
        return candidates[0]
    return None


def filter_apps(apps: list[dict[str, Any]], selector: str) -> list[dict[str, Any]]:
    """Фильтрует apps по id, app type, :port или number"""

    if selector.isdigit():
        index = int(selector) - 1
        if 0 <= index < len(apps):
            return [apps[index]]
    if selector.startswith(":") and selector[1:].isdigit():
        port = int(selector[1:])
        return [app for app in apps if app.get("remote_port") == port]
    if len(selector) == 32:
        return [app for app in apps if app.get("id") == selector]
    return [app for app in apps if app.get("app_type") == selector]


def render_scan_response(data: dict[str, Any]) -> None:
    """Печатает scan result без local URLs"""

    console.print(f"Host: {safe_text(data['ssh_alias'])}")
    console.print("Found apps:")
    for index, app in enumerate(data["apps"], start=1):
        target = f"{app['remote_host']}:{app['remote_port']}{app['path']}"
        console.print(
            f"{index}. {safe_text(app['name'])} on remote {safe_text(target)}  "
            f"type={app['app_type']}  confidence={app['confidence']}"
        )
    for warning in data.get("warnings", []):
        error_console.print(f"WARNING {warning['code']}: {safe_text(warning['message'])}")


def render_numbered_apps(apps: list[dict[str, Any]]) -> None:
    """Печатает apps для выбора selector"""

    console.print("Multiple apps match:")
    for index, app in enumerate(apps, start=1):
        target = f"{app['remote_host']}:{app['remote_port']}{app['path']}"
        console.print(f"{index}. {app['id']} {safe_text(app['name'])} {app['app_type']} {safe_text(target)}")


def print_http_error(response: httpx.Response) -> None:
    """Печатает ErrorResponse в stderr"""

    try:
        payload = response.json()
    except ValueError:
        error_console.print(f"HTTP {response.status_code}")
        return
    error = payload.get("error", {})
    code = error.get("code", f"HTTP_{response.status_code}")
    message = error.get("message", "Request failed")
    error_console.print(f"{safe_text(str(code))}: {safe_text(str(message))}")


def main() -> None:
    """Запускает Typer CLI"""

    cli()
