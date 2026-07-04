from __future__ import annotations

import asyncio
from pathlib import Path

import aiosqlite
import pytest

from ssh_app_hub.core.config import AppPaths
from ssh_app_hub.db.database import Database
from ssh_app_hub.db.repositories import AppInput, AppRepository, HealthInput, HostRepository, TunnelEventRepository
from ssh_app_hub.discovery.detectors import stable_key

MIGRATIONS_DIR = Path("src/ssh_app_hub/db/migrations").resolve()


async def test_sqlite_migrations_and_host_upsert(
    repositories: tuple[HostRepository, AppRepository, TunnelEventRepository],
) -> None:
    host_repository, _app_repository, _event_repository = repositories

    first = await host_repository.upsert_host("gpu-box", "GPU", ["ml"])
    second = await host_repository.upsert_host("gpu-box", "GPU 2", ["dev"])
    hosts = await host_repository.list_hosts()

    assert first.id == second.id
    assert hosts[0].display_name == "GPU 2"


async def test_host_upsert_is_safe_across_connections(isolated_env: AppPaths) -> None:
    first_database = Database(isolated_env.db_file, MIGRATIONS_DIR)
    second_database = Database(isolated_env.db_file, MIGRATIONS_DIR)
    await first_database.connect()
    await first_database.apply_migrations()
    await second_database.connect()
    try:
        first_repository = HostRepository(first_database)
        second_repository = HostRepository(second_database)

        first, second = await asyncio.gather(
            first_repository.upsert_host("gpu-box", "GPU", ["ml"]),
            second_repository.upsert_host("gpu-box", "GPU 2", ["dev"]),
        )
        hosts = await first_repository.list_hosts()
    finally:
        await second_database.close()
        await first_database.close()

    assert first.id == second.id
    assert len(hosts) == 1


async def test_app_upsert_preserves_first_seen_and_marks_inactive(
    repositories: tuple[HostRepository, AppRepository, TunnelEventRepository],
) -> None:
    host_repository, app_repository, _event_repository = repositories
    host = await host_repository.upsert_host("gpu-box", "GPU", [])
    app = AppInput(
        stable_key=stable_key("jupyter", "127.0.0.1", 8888, "/lab"),
        app_type="jupyter",
        name="Jupyter",
        scheme="http",
        remote_host="127.0.0.1",
        remote_port=8888,
        path="/lab",
        source="auto",
        confidence=0.94,
        pid=10,
        process_name="python",
        auth_hint="unknown",
        tags=["ml"],
        metadata={"detector": "jupyter"},
        health=HealthInput("/", [200], 5),
        is_default=False,
    )

    first = await app_repository.upsert_app(host.id, app)
    second = await app_repository.upsert_app(host.id, app)
    disabled = await app_repository.mark_auto_apps_inactive(host.id, [])
    stored = await app_repository.get_app(first.id)

    assert first.id == second.id
    assert first.first_seen_at == second.first_seen_at
    assert disabled == 1
    assert stored is not None
    assert stored.is_active is False


async def test_transaction_rolls_back_on_cancelled_error(database: Database) -> None:
    # ARRANGE
    cancelled = False

    # ACT
    try:
        async with database.transaction() as connection:
            await connection.execute(
                "INSERT INTO host(id, ssh_alias, display_name, tags_json, created_at, updated_at) "
                "VALUES (?, ?, ?, ?, ?, ?)",
                ("c" * 32, "cancel-box", "Cancel Box", "[]", "2026-01-01T00:00:00Z", "2026-01-01T00:00:00Z"),
            )
            raise asyncio.CancelledError
    except asyncio.CancelledError:
        cancelled = True
    async with database.transaction() as connection:
        cursor = await connection.execute("SELECT COUNT(*) AS total FROM host")
        row = await cursor.fetchone()
        await cursor.close()

    # ASSERT
    assert cancelled is True
    assert row["total"] == 0


async def test_app_upsert_returns_existing_id_during_concurrent_insert(
    repositories: tuple[HostRepository, AppRepository, TunnelEventRepository],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # ARRANGE
    host_repository = repositories[0]
    app_repository = repositories[1]
    host = await host_repository.upsert_host("gpu-box", "GPU", [])
    app = AppInput(
        stable_key=stable_key("jupyter", "127.0.0.1", 8888, "/lab"),
        app_type="jupyter",
        name="Jupyter",
        scheme="http",
        remote_host="127.0.0.1",
        remote_port=8888,
        path="/lab",
        source="auto",
        confidence=0.94,
        pid=10,
        process_name="python",
        auth_hint="unknown",
        tags=["ml"],
        metadata={"detector": "jupyter"},
        health=HealthInput("/", [200], 5),
        is_default=False,
    )
    expected_waiters = 2
    waiters = 0
    release = asyncio.Event()

    async def fake_get_by_stable_key(_host_id: str, _stable_key: str) -> None:
        nonlocal waiters

        waiters = waiters + 1
        if waiters == expected_waiters:
            release.set()
        await release.wait()
        return None

    app_ids = iter(["d" * 32, "e" * 32])

    def fake_new_hex_id() -> str:
        return next(app_ids)

    monkeypatch.setattr(app_repository, "_get_by_stable_key", fake_get_by_stable_key)
    monkeypatch.setattr("ssh_app_hub.db.repositories.new_hex_id", fake_new_hex_id)

    # ACT
    first_result = app_repository.upsert_app(host.id, app)
    second_result = app_repository.upsert_app(host.id, app)
    stored_apps = await asyncio.gather(first_result, second_result)
    stored_ids = {stored_app.id for stored_app in stored_apps}

    # ASSERT
    assert len(stored_ids) == 1


async def test_apply_migrations_rolls_back_partial_script(tmp_path: Path) -> None:
    # ARRANGE
    migrations_dir = tmp_path / "migrations"
    migrations_dir.mkdir()
    migration_file = migrations_dir / "0001_broken.sql"
    migration_file.write_text(
        "CREATE TABLE demo_atomic (id INTEGER PRIMARY KEY);\n"
        "INSERT INTO missing_table(value) VALUES ('broken');\n",
        encoding="utf-8",
    )
    database = Database(tmp_path / "db.sqlite3", migrations_dir)
    await database.connect()
    row = None

    try:
        # ACT
        with pytest.raises(aiosqlite.OperationalError):
            await database.apply_migrations()
        connection = database.require_connection()
        cursor = await connection.execute(
            "SELECT name FROM sqlite_master WHERE type = ? AND name = ?",
            ("table", "demo_atomic"),
        )
        row = await cursor.fetchone()
        await cursor.close()
    finally:
        await database.close()

    # ASSERT
    assert row is None


async def test_tunnel_event_repository(
    repositories: tuple[HostRepository, AppRepository, TunnelEventRepository],
) -> None:
    host_repository, _app_repository, event_repository = repositories
    host = await host_repository.upsert_host("gpu-box", "GPU", [])

    await event_repository.insert_event("a" * 32, host.id, "ready", "http://127.0.0.1:1/", None)
    events = await event_repository.list_events_for_tunnel("a" * 32)

    assert events[0].event_type == "ready"
