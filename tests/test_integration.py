from __future__ import annotations

import pytest

from ssh_app_hub.discovery.detectors import detect_apps
from ssh_app_hub.discovery.models import ListenSocket, RemoteProcess
from ssh_app_hub.ssh.errors import SshAuthFailed


@pytest.mark.integration
def test_integration_manifest_like_http_server_detection() -> None:
    processes = [RemoteProcess(1, "python", "python -m http.server 8888 --bind 127.0.0.1")]
    sockets = [ListenSocket("127.0.0.1", 8888, "python", 1)]
    apps = detect_apps(processes, sockets, [], ["jupyter"])

    assert apps == []
    assert sockets[0].local_port == 8888


@pytest.mark.integration
def test_integration_ssh_auth_failure_mapping() -> None:
    error = SshAuthFailed("SSH authentication failed for host bad", {"ssh_alias": "bad"})

    assert error.code == "SSH_AUTH_FAILED"
    assert error.status_code == 502
