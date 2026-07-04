from __future__ import annotations

import re
from collections.abc import Iterable
from typing import cast
from urllib.parse import parse_qs, urlsplit

from ssh_app_hub.core.security import strip_secret_query_params
from ssh_app_hub.discovery.models import AppType, DiscoveredApp, JupyterServer, ListenSocket, RemoteProcess

PORT_RE = re.compile(r"(?:--port(?:=|\s+)|-p\s+)(?P<port>\d{2,5})")
DETECTOR_ORDER = ["jupyter", "tensorboard", "mlflow", "streamlit", "grafana", "prometheus", "code-server"]


def detect_apps(
    processes: list[RemoteProcess],
    sockets: list[ListenSocket],
    jupyter_servers: list[JupyterServer],
    selected_detectors: list[str],
) -> list[DiscoveredApp]:
    """Запускает detectors в стабильном порядке"""

    enabled = selected_detectors if selected_detectors else DETECTOR_ORDER
    apps: list[DiscoveredApp] = []
    socket_by_pid = sockets_by_pid(sockets)
    for detector in DETECTOR_ORDER:
        if detector not in enabled:
            continue
        apps.extend(run_detector(detector, processes, sockets, socket_by_pid, jupyter_servers))
    return deduplicate_auto_apps(apps)


def run_detector(
    detector: str,
    processes: list[RemoteProcess],
    sockets: list[ListenSocket],
    socket_by_pid: dict[int, ListenSocket],
    jupyter_servers: list[JupyterServer],
) -> list[DiscoveredApp]:
    """Вызывает detector по имени"""

    if detector == "jupyter":
        return detect_jupyter(processes, socket_by_pid, jupyter_servers)
    rules = {
        "tensorboard": ("TensorBoard", ["tensorboard"], 6006, "/", 0.94, 0.86, 0.60),
        "mlflow": ("MLflow", ["mlflow ui", "mlflow server"], 5000, "/", 0.93, 0.84, 0.58),
        "streamlit": ("Streamlit", ["streamlit run"], 8501, "/", 0.93, 0.85, 0.55),
        "grafana": ("Grafana", ["grafana", "grafana-server"], 3000, "/", 0.96, 0.90, 0.50),
        "prometheus": ("Prometheus", ["prometheus"], 9090, "/graph", 0.96, 0.90, 0.50),
        "code-server": ("code-server", ["code-server"], 8080, "/", 0.95, 0.86, 0.55),
    }
    rule = rules[detector]
    return detect_process_app(detector, rule, processes, socket_by_pid)


def detect_jupyter(
    processes: list[RemoteProcess],
    socket_by_pid: dict[int, ListenSocket],
    jupyter_servers: list[JupyterServer],
) -> list[DiscoveredApp]:
    """Детектирует Jupyter из JSON URL и процессов"""

    apps: list[DiscoveredApp] = []
    for server in jupyter_servers:
        app = app_from_jupyter_url(server)
        if app is not None:
            apps.append(app)
    patterns = ["jupyter-lab", "jupyter lab", "jupyter notebook", "jupyter server"]
    for process in processes:
        text = process_text(process)
        if not contains_any(text, patterns):
            continue
        socket = socket_by_pid.get(process.pid)
        port = socket.local_port if socket else extract_port(text, 8888)
        host = socket.local_address if socket else "127.0.0.1"
        path = "/lab" if "lab" in text else "/tree"
        confidence = 0.94 if socket else 0.82
        apps.append(make_app("jupyter", "Jupyter", host, port, path, confidence, process, "process"))
    return apps


def app_from_jupyter_url(server: JupyterServer) -> DiscoveredApp | None:
    """Создает Jupyter app из server list URL без token query"""

    safe_url = strip_secret_query_params(server.url)
    parts = urlsplit(safe_url)
    if parts.hostname is None or parts.port is None:
        return None
    path = parts.path or "/"
    auth_hint = "token_required" if server.token else "unknown"
    return DiscoveredApp(
        stable_key=stable_key("jupyter", parts.hostname, parts.port, path),
        app_type="jupyter",
        name="Jupyter",
        scheme="https" if parts.scheme == "https" else "http",
        remote_host=parts.hostname,
        remote_port=parts.port,
        path=path,
        source="auto",
        confidence=0.98,
        pid=None,
        process_name=None,
        auth_hint=auth_hint,
        metadata={"detector": "jupyter", "remote_bind": parts.hostname, "confidence_reason": "jupyter_json_url"},
    )


def detect_process_app(
    detector: str,
    rule: tuple[str, list[str], int, str, float, float, float],
    processes: list[RemoteProcess],
    socket_by_pid: dict[int, ListenSocket],
) -> list[DiscoveredApp]:
    """Детектирует app по process args, socket pid и default port"""

    name = rule[0]
    patterns = rule[1]
    default_port = rule[2]
    default_path = rule[3]
    direct_confidence = rule[4]
    socket_confidence = rule[5]
    port_confidence = rule[6]
    apps: list[DiscoveredApp] = []
    for process in processes:
        text = process_text(process)
        matches_process = contains_any(text, patterns)
        socket = socket_by_pid.get(process.pid)
        matches_port = socket is not None and socket.local_port == default_port
        if not matches_process and not matches_port:
            continue
        port = socket.local_port if socket else extract_port(text, default_port)
        host = socket.local_address if socket else "127.0.0.1"
        confidence = direct_confidence if matches_process and socket else socket_confidence
        if matches_port and not matches_process:
            confidence = port_confidence
        apps.append(make_app(detector, name, host, port, default_path, confidence, process, "process_socket"))
    return apps


def make_app(
    app_type: str,
    name: str,
    host: str,
    port: int,
    path: str,
    confidence: float,
    process: RemoteProcess,
    reason: str,
) -> DiscoveredApp:
    """Создает DiscoveredApp для process detector"""

    typed_app = cast(AppType, app_type)
    return DiscoveredApp(
        stable_key=stable_key(typed_app, host, port, path),
        app_type=typed_app,
        name=name,
        scheme="http",
        remote_host=host,
        remote_port=port,
        path=path,
        source="auto",
        confidence=confidence,
        pid=process.pid,
        process_name=process.comm,
        auth_hint="unknown",
        metadata={"detector": typed_app, "remote_bind": host, "confidence_reason": reason},
    )


def deduplicate_auto_apps(apps: list[DiscoveredApp]) -> list[DiscoveredApp]:
    """Дедуплицирует auto apps по stable_key с confidence ranking"""

    selected: dict[str, DiscoveredApp] = {}
    for app in apps:
        current = selected.get(app.stable_key)
        if current is None or app.confidence > current.confidence:
            selected[app.stable_key] = app
    return list(selected.values())


def merge_discovered_apps(auto_apps: list[DiscoveredApp], manifest_apps: list[DiscoveredApp]) -> list[DiscoveredApp]:
    """Сливает auto и manifest apps с приоритетами из SPEC"""

    merged: dict[str, DiscoveredApp] = {app.stable_key: app for app in auto_apps}
    for manifest_app in manifest_apps:
        auto_app = merged.get(manifest_app.stable_key)
        if auto_app is None:
            merged[manifest_app.stable_key] = manifest_app
        else:
            merged[manifest_app.stable_key] = combine_manifest_auto(manifest_app, auto_app)
    return list(merged.values())


def combine_manifest_auto(manifest_app: DiscoveredApp, auto_app: DiscoveredApp) -> DiscoveredApp:
    """Объединяет manifest fields и auto runtime fields"""

    return DiscoveredApp(
        stable_key=manifest_app.stable_key,
        app_type=manifest_app.app_type,
        name=manifest_app.name,
        scheme=manifest_app.scheme,
        remote_host=manifest_app.remote_host,
        remote_port=manifest_app.remote_port,
        path=manifest_app.path,
        source="manifest",
        confidence=manifest_app.confidence,
        pid=auto_app.pid,
        process_name=auto_app.process_name,
        auth_hint=auto_app.auth_hint,
        tags=manifest_app.tags,
        metadata=manifest_app.metadata,
        health=manifest_app.health,
        is_default=manifest_app.is_default,
    )


def sockets_by_pid(sockets: Iterable[ListenSocket]) -> dict[int, ListenSocket]:
    """Индексирует sockets по pid"""

    indexed: dict[int, ListenSocket] = {}
    for socket in sockets:
        if socket.pid is not None:
            indexed[socket.pid] = socket
    return indexed


def process_text(process: RemoteProcess) -> str:
    """Возвращает lower-case process text для matching"""

    return f"{process.comm} {process.args_redacted_for_memory_only}".lower()


def contains_any(value: str, patterns: list[str]) -> bool:
    """Проверяет наличие любого detector pattern"""

    return any(pattern in value for pattern in patterns)


def extract_port(value: str, default_port: int) -> int:
    """Извлекает port из process args или возвращает default"""

    match = PORT_RE.search(value)
    if match is None:
        return default_port
    port = int(match.group("port"))
    if 1 <= port <= 65535:
        return port
    return default_port


def stable_key(app_type: str, remote_host: str, remote_port: int, path: str) -> str:
    """Строит stable key для dedup и DB upsert"""

    normalized_path = path if path == "/" else path.rstrip("/")
    return f"{app_type}|{remote_host}|{remote_port}|{normalized_path}"


def token_from_url(url: str) -> str | None:
    """Извлекает Jupyter token из URL только для transient in-memory flow"""

    query = parse_qs(urlsplit(url).query)
    tokens = query.get("token")
    if not tokens:
        return None
    return tokens[0]
