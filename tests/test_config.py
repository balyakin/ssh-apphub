from __future__ import annotations

import os
from pathlib import Path

import pytest
import yaml

from ssh_app_hub.core import config
from ssh_app_hub.core.config import AppSettings, default_config_yaml, ensure_app_environment, rotate_token


def posix_mode(path: Path) -> int:
    """Возвращает POSIX mode файла или директории"""

    return path.stat().st_mode & 0o777 if os.name == "posix" else 0


def test_config_creation_without_token_in_yaml(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("SSH_APPHUB_CONFIG_DIR", str(tmp_path / "config"))
    monkeypatch.setenv("SSH_APPHUB_DATA_DIR", str(tmp_path / "data"))

    paths, settings, token = ensure_app_environment()
    config_data = yaml.safe_load(paths.config_file.read_text(encoding="utf-8"))

    assert settings.server.host == "127.0.0.1"
    assert token
    assert "token" not in config_data
    assert paths.manifest_dir.exists()
    if posix_mode(paths.config_file):
        assert posix_mode(paths.config_file) == 0o600
        assert posix_mode(paths.token_file) == 0o600
        assert posix_mode(paths.config_dir) == 0o700


def test_env_overrides_and_token_rotation(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("SSH_APPHUB_CONFIG_DIR", str(tmp_path / "config"))
    monkeypatch.setenv("SSH_APPHUB_DATA_DIR", str(tmp_path / "data"))
    monkeypatch.setenv("SSH_APPHUB_SERVER__PORT", "9876")
    monkeypatch.setenv("SSH_APPHUB_LOG_LEVEL", "debug")
    monkeypatch.setenv("SSH_APPHUB_NO_BROWSER", "true")

    paths, settings, token = ensure_app_environment()
    rotated = rotate_token(paths.token_file)

    assert settings.server.port == 9876
    assert settings.log_level == "DEBUG"
    assert settings.server.open_browser is False
    assert rotated != token
    assert paths.token_file.read_text(encoding="utf-8") == rotated


def test_write_private_text_creates_private_file(tmp_path: Path) -> None:
    # ARRANGE
    token_file = tmp_path / "token"

    # ACT
    config.write_private_text(token_file, "secret")

    # ASSERT
    assert token_file.read_text(encoding="utf-8") == "secret"
    if posix_mode(token_file):
        assert posix_mode(token_file) == 0o600


def test_default_config_yaml_loads() -> None:
    loaded = yaml.safe_load(default_config_yaml())
    settings = AppSettings(**loaded)

    assert settings.runtime.local_port_min == 49152
    assert settings.security.allow_public_bind is False
