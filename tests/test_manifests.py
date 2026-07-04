from __future__ import annotations

from pathlib import Path

from ssh_app_hub.discovery.manifests import load_manifest_apps


def test_manifest_validation_and_loading(tmp_path: Path) -> None:
    manifest = tmp_path / "app.yaml"
    manifest.write_text(
        """
version: 1
apps:
  - id: "jupyter-main"
    host: "gpu-box"
    type: "jupyter"
    name: "JupyterLab main"
    is_default: true
    connect:
      scheme: "http"
      remote_host: "127.0.0.1"
      remote_port: 8888
      path: "/lab"
    health:
      path: "/api/status"
      expected_statuses: [200, 302, 401, 403]
      timeout_seconds: 5
    tags: ["ml"]
""",
        encoding="utf-8",
    )

    apps, warnings = load_manifest_apps(tmp_path, "gpu-box")

    assert not warnings
    assert apps[0].source == "manifest"
    assert apps[0].confidence == 1.0
    assert apps[0].health is not None


def test_invalid_manifest_creates_warning(tmp_path: Path) -> None:
    (tmp_path / "bad.yaml").write_text("version: 1\napps:\n  - host: bad host\n", encoding="utf-8")

    apps, warnings = load_manifest_apps(tmp_path, "gpu-box")

    assert apps == []
    assert warnings[0].code == "MANIFEST_INVALID"
