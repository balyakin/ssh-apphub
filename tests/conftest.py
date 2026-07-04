from __future__ import annotations

import os
from collections.abc import AsyncIterator
from pathlib import Path
from typing import Any

import pytest
import pytest_asyncio

from ssh_app_hub.core.config import AppPaths, AppSettings, ensure_app_environment
from ssh_app_hub.db.database import Database
from ssh_app_hub.db.repositories import AppRepository, HostRepository, TunnelEventRepository

MIGRATIONS_DIR = Path("src/ssh_app_hub/db/migrations").resolve()


@pytest.fixture
def isolated_env(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> AppPaths:
    """Создает изолированные config/data dirs для теста"""

    monkeypatch.setenv("SSH_APPHUB_CONFIG_DIR", str(tmp_path / "config"))
    monkeypatch.setenv("SSH_APPHUB_DATA_DIR", str(tmp_path / "data"))
    monkeypatch.delenv("SSH_APPHUB_NO_BROWSER", raising=False)
    monkeypatch.delenv("SSH_APPHUB_SERVER__PORT", raising=False)
    paths, _settings, _token = ensure_app_environment()
    return paths


@pytest.fixture
def settings() -> AppSettings:
    """Возвращает default settings"""

    return AppSettings()


@pytest_asyncio.fixture
async def database(isolated_env: AppPaths) -> AsyncIterator[Database]:
    """Создает connected SQLite database с миграциями"""

    db = Database(isolated_env.db_file, MIGRATIONS_DIR)
    await db.connect()
    await db.apply_migrations()
    try:
        yield db
    finally:
        await db.close()


@pytest_asyncio.fixture
async def repositories(database: Database) -> tuple[HostRepository, AppRepository, TunnelEventRepository]:
    """Возвращает repositories поверх test database"""

    return HostRepository(database), AppRepository(database), TunnelEventRepository(database)


def posix_mode(path: Path) -> int:
    """Возвращает POSIX mode файла или директории"""

    return path.stat().st_mode & 0o777 if os.name == "posix" else 0


def assert_error(payload: dict[str, Any], code: str) -> None:
    """Проверяет ErrorResponse code"""

    assert payload["error"]["code"] == code
