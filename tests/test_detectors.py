from __future__ import annotations

from ssh_app_hub.discovery.detectors import detect_apps, merge_discovered_apps
from ssh_app_hub.discovery.models import DiscoveredApp, JupyterServer, ListenSocket, RemoteProcess


def test_detector_rules_for_supported_apps() -> None:
    processes = [
        RemoteProcess(1, "python", "jupyter lab --port=8888"),
        RemoteProcess(2, "tensorboard", "tensorboard --port 6006"),
        RemoteProcess(3, "mlflow", "mlflow ui --port 5000"),
        RemoteProcess(4, "streamlit", "streamlit run app.py --server.port 8501"),
        RemoteProcess(5, "grafana-server", "grafana-server"),
        RemoteProcess(6, "prometheus", "prometheus"),
        RemoteProcess(7, "code-server", "code-server --port 8080"),
    ]
    sockets = [
        ListenSocket("127.0.0.1", 8888, "python", 1),
        ListenSocket("127.0.0.1", 6006, "tensorboard", 2),
        ListenSocket("127.0.0.1", 5000, "mlflow", 3),
        ListenSocket("127.0.0.1", 8501, "streamlit", 4),
        ListenSocket("127.0.0.1", 3000, "grafana", 5),
        ListenSocket("127.0.0.1", 9090, "prometheus", 6),
        ListenSocket("127.0.0.1", 8080, "node", 7),
    ]

    apps = detect_apps(processes, sockets, [JupyterServer("http://127.0.0.1:8888/lab?token=secret", "secret")], [])
    app_types = {app.app_type for app in apps}

    assert {"jupyter", "tensorboard", "mlflow", "streamlit", "grafana", "prometheus", "code-server"} <= app_types
    assert all("token" not in app.stable_key for app in apps)


def test_manifest_merge_wins_display_fields_and_auto_runtime_fields() -> None:
    auto = DiscoveredApp(
        stable_key="custom|127.0.0.1|1234|/",
        app_type="custom",
        name="Auto",
        scheme="http",
        remote_host="127.0.0.1",
        remote_port=1234,
        path="/",
        source="auto",
        confidence=0.5,
        pid=42,
        process_name="server",
        auth_hint="unknown",
        metadata={"detector": "auto"},
    )
    manifest = DiscoveredApp(
        stable_key=auto.stable_key,
        app_type="custom",
        name="Manifest",
        scheme="http",
        remote_host="127.0.0.1",
        remote_port=1234,
        path="/",
        source="manifest",
        confidence=1.0,
        pid=None,
        process_name=None,
        auth_hint=None,
        tags=["x"],
        metadata={"detector": "manifest"},
        is_default=True,
    )

    merged = merge_discovered_apps([auto], [manifest])

    assert merged[0].name == "Manifest"
    assert merged[0].pid == 42
    assert merged[0].is_default is True
