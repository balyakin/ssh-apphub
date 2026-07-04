from __future__ import annotations

import json
from dataclasses import dataclass, field
from datetime import datetime

import aiosqlite

from ssh_app_hub.core.ids import new_hex_id
from ssh_app_hub.core.time import parse_utc_datetime, utc_now_iso
from ssh_app_hub.db.database import Database


@dataclass(frozen=True)
class HealthInput:
    """Описывает HTTP health check для записи app"""

    path: str
    expected_statuses: list[int]
    timeout_seconds: int


@dataclass(frozen=True)
class AppInput:
    """Описывает данные приложения для upsert в БД"""

    stable_key: str
    app_type: str
    name: str
    scheme: str
    remote_host: str
    remote_port: int
    path: str
    source: str
    confidence: float
    pid: int | None
    process_name: str | None
    auth_hint: str | None
    tags: list[str] = field(default_factory=list)
    metadata: dict[str, str] = field(default_factory=dict)
    health: HealthInput | None = None
    is_default: bool = False


@dataclass(frozen=True)
class HostRecord:
    """Описывает row таблицы host"""

    id: str
    ssh_alias: str
    display_name: str
    tags: list[str]
    created_at: datetime
    updated_at: datetime


@dataclass(frozen=True)
class AppRecord:
    """Описывает row таблицы app"""

    id: str
    host_id: str
    stable_key: str
    app_type: str
    name: str
    scheme: str
    remote_host: str
    remote_port: int
    path: str
    source: str
    confidence: float
    pid: int | None
    process_name: str | None
    auth_hint: str | None
    tags: list[str]
    metadata: dict[str, str]
    health: HealthInput | None
    is_default: bool
    is_active: bool
    first_seen_at: datetime
    last_seen_at: datetime
    ssh_alias: str | None = None


@dataclass(frozen=True)
class TunnelEventRecord:
    """Описывает row таблицы tunnel_event"""

    id: str
    tunnel_id: str
    app_id: str | None
    host_id: str
    event_type: str
    local_url: str | None
    message: str | None
    created_at: datetime


class HostRepository:
    """Выполняет SQL операции над host"""

    def __init__(self, database: Database) -> None:
        self.database = database

    async def upsert_host(self, ssh_alias: str, display_name: str, tags: list[str]) -> HostRecord:
        """Создает или обновляет host по ssh_alias"""

        now = utc_now_iso()
        tags_json = json.dumps(tags, sort_keys=True)
        async with self.database.transaction() as connection:
            cursor = await connection.execute(
                "INSERT INTO host(id, ssh_alias, display_name, tags_json, created_at, updated_at) "
                "VALUES (?, ?, ?, ?, ?, ?) "
                "ON CONFLICT(ssh_alias) DO UPDATE SET display_name = excluded.display_name, "
                "tags_json = excluded.tags_json, updated_at = excluded.updated_at "
                "RETURNING *",
                (new_hex_id(), ssh_alias, display_name, tags_json, now, now),
            )
            row = await cursor.fetchone()
            await cursor.close()
        if row is None:
            raise RuntimeError("host upsert failed")
        return host_record_from_row(row)

    async def get_host(self, host_id: str) -> HostRecord | None:
        """Возвращает host по id"""

        connection = self.database.require_connection()
        cursor = await connection.execute("SELECT * FROM host WHERE id = ?", (host_id,))
        row = await cursor.fetchone()
        await cursor.close()
        if row is None:
            return None
        return host_record_from_row(row)

    async def get_host_by_alias(self, ssh_alias: str) -> HostRecord | None:
        """Возвращает host по ssh_alias"""

        connection = self.database.require_connection()
        cursor = await connection.execute("SELECT * FROM host WHERE ssh_alias = ?", (ssh_alias,))
        row = await cursor.fetchone()
        await cursor.close()
        if row is None:
            return None
        return host_record_from_row(row)

    async def list_hosts(self) -> list[HostRecord]:
        """Возвращает все сохраненные hosts"""

        connection = self.database.require_connection()
        cursor = await connection.execute("SELECT * FROM host ORDER BY display_name COLLATE NOCASE")
        rows = await cursor.fetchall()
        await cursor.close()
        return [host_record_from_row(row) for row in rows]

    async def delete_host(self, host_id: str) -> bool:
        """Удаляет host и связанные apps через cascade"""

        async with self.database.transaction() as connection:
            cursor = await connection.execute("DELETE FROM host WHERE id = ?", (host_id,))
            deleted = cursor.rowcount > 0
            await cursor.close()
        return deleted


class AppRepository:
    """Выполняет SQL операции над app"""

    def __init__(self, database: Database) -> None:
        self.database = database

    async def upsert_app(self, host_id: str, app: AppInput) -> AppRecord:
        """Создает или обновляет app по stable_key"""

        now = utc_now_iso()
        health_path = app.health.path if app.health else None
        health_statuses = json.dumps(app.health.expected_statuses, sort_keys=True) if app.health else None
        health_timeout = app.health.timeout_seconds if app.health else None
        async with self.database.transaction() as connection:
            cursor = await connection.execute(
                "INSERT INTO app(id, host_id, stable_key, app_type, name, scheme, remote_host, remote_port, path, "
                "source, confidence, pid, process_name, auth_hint, tags_json, metadata_json, health_path, "
                "health_expected_statuses_json, health_timeout_seconds, is_default, is_active, first_seen_at, "
                "last_seen_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?) "
                "ON CONFLICT(host_id, stable_key) DO UPDATE SET app_type = excluded.app_type, "
                "name = excluded.name, scheme = excluded.scheme, remote_host = excluded.remote_host, "
                "remote_port = excluded.remote_port, path = excluded.path, source = excluded.source, "
                "confidence = excluded.confidence, pid = excluded.pid, process_name = excluded.process_name, "
                "auth_hint = excluded.auth_hint, tags_json = excluded.tags_json, "
                "metadata_json = excluded.metadata_json, health_path = excluded.health_path, "
                "health_expected_statuses_json = excluded.health_expected_statuses_json, "
                "health_timeout_seconds = excluded.health_timeout_seconds, is_default = excluded.is_default, "
                "is_active = 1, last_seen_at = excluded.last_seen_at RETURNING id",
                (
                    new_hex_id(),
                    host_id,
                    app.stable_key,
                    app.app_type,
                    app.name,
                    app.scheme,
                    app.remote_host,
                    app.remote_port,
                    app.path,
                    app.source,
                    app.confidence,
                    app.pid,
                    app.process_name,
                    app.auth_hint,
                    json.dumps(app.tags, sort_keys=True),
                    json.dumps(app.metadata, sort_keys=True),
                    health_path,
                    health_statuses,
                    health_timeout,
                    int(app.is_default),
                    1,
                    now,
                    now,
                ),
            )
            row = await cursor.fetchone()
            await cursor.close()
        if row is None:
            raise RuntimeError("app upsert failed")
        stored = await self.get_app(str(row["id"]))
        if stored is None:
            raise RuntimeError("app upsert failed")
        return stored

    async def mark_auto_apps_inactive(self, host_id: str, except_stable_keys: list[str]) -> int:
        """Помечает отсутствующие auto apps inactive после full scan"""

        auto_apps = await self.list_apps(host_id, active_only=True)
        to_disable = [
            app_record.id
            for app_record in auto_apps
            if app_record.source == "auto" and app_record.stable_key not in except_stable_keys
        ]
        if not to_disable:
            return 0
        async with self.database.transaction() as transaction:
            for app_id in to_disable:
                await transaction.execute("UPDATE app SET is_active = 0 WHERE id = ?", (app_id,))
        return len(to_disable)

    async def list_apps(self, host_id: str | None = None, active_only: bool = True) -> list[AppRecord]:
        """Возвращает apps с optional фильтрами"""

        connection = self.database.require_connection()
        if host_id is None:
            sql = "SELECT app.*, host.ssh_alias FROM app JOIN host ON host.id = app.host_id"
            params: tuple[object, ...] = ()
            if active_only:
                sql = sql + " WHERE app.is_active = 1"
        else:
            sql = "SELECT app.*, host.ssh_alias FROM app JOIN host ON host.id = app.host_id WHERE app.host_id = ?"
            params = (host_id,)
            if active_only:
                sql = sql + " AND app.is_active = 1"
        sql = sql + " ORDER BY app.is_default DESC, app.confidence DESC, app.name COLLATE NOCASE"
        cursor = await connection.execute(sql, params)
        rows = await cursor.fetchall()
        await cursor.close()
        return [app_record_from_row(row) for row in rows]

    async def get_app(self, app_id: str) -> AppRecord | None:
        """Возвращает app по id"""

        connection = self.database.require_connection()
        cursor = await connection.execute(
            "SELECT app.*, host.ssh_alias FROM app JOIN host ON host.id = app.host_id WHERE app.id = ?",
            (app_id,),
        )
        row = await cursor.fetchone()
        await cursor.close()
        if row is None:
            return None
        return app_record_from_row(row)

    async def set_default_app(self, host_id: str, app_id: str) -> None:
        """Устанавливает default app для host"""

        async with self.database.transaction() as connection:
            await connection.execute("UPDATE app SET is_default = 0 WHERE host_id = ?", (host_id,))
            await connection.execute("UPDATE app SET is_default = 1 WHERE host_id = ? AND id = ?", (host_id, app_id))

    async def _get_by_stable_key(self, host_id: str, stable_key: str) -> AppRecord | None:
        connection = self.database.require_connection()
        cursor = await connection.execute(
            "SELECT app.*, host.ssh_alias FROM app JOIN host ON host.id = app.host_id "
            "WHERE app.host_id = ? AND app.stable_key = ?",
            (host_id, stable_key),
        )
        row = await cursor.fetchone()
        await cursor.close()
        if row is None:
            return None
        return app_record_from_row(row)


class TunnelEventRepository:
    """Выполняет SQL операции над tunnel_event"""

    def __init__(self, database: Database) -> None:
        self.database = database

    async def insert_event(
        self,
        tunnel_id: str,
        host_id: str,
        event_type: str,
        local_url: str | None,
        message: str | None,
        app_id: str | None = None,
    ) -> None:
        """Записывает event жизненного цикла tunnel"""

        async with self.database.transaction() as connection:
            await connection.execute(
                "INSERT INTO tunnel_event(id, tunnel_id, app_id, host_id, event_type, local_url, message, created_at) "
                "VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                (new_hex_id(), tunnel_id, app_id, host_id, event_type, local_url, message, utc_now_iso()),
            )

    async def list_events_for_tunnel(self, tunnel_id: str) -> list[TunnelEventRecord]:
        """Возвращает события tunnel по времени создания"""

        connection = self.database.require_connection()
        cursor = await connection.execute(
            "SELECT * FROM tunnel_event WHERE tunnel_id = ? ORDER BY created_at",
            (tunnel_id,),
        )
        rows = await cursor.fetchall()
        await cursor.close()
        return [tunnel_event_record_from_row(row) for row in rows]


def host_record_from_row(row: aiosqlite.Row) -> HostRecord:
    """Преобразует SQLite row host в dataclass"""

    return HostRecord(
        id=str(row["id"]),
        ssh_alias=str(row["ssh_alias"]),
        display_name=str(row["display_name"]),
        tags=json_list(row["tags_json"]),
        created_at=parse_utc_datetime(str(row["created_at"])),
        updated_at=parse_utc_datetime(str(row["updated_at"])),
    )


def app_record_from_row(row: aiosqlite.Row) -> AppRecord:
    """Преобразует SQLite row app в dataclass"""

    health = health_from_row(row)
    row_keys = row.keys()
    ssh_alias = row["ssh_alias"] if "ssh_alias" in row_keys else None
    return AppRecord(
        id=str(row["id"]),
        host_id=str(row["host_id"]),
        stable_key=str(row["stable_key"]),
        app_type=str(row["app_type"]),
        name=str(row["name"]),
        scheme=str(row["scheme"]),
        remote_host=str(row["remote_host"]),
        remote_port=int(row["remote_port"]),
        path=str(row["path"]),
        source=str(row["source"]),
        confidence=float(row["confidence"]),
        pid=int(row["pid"]) if row["pid"] is not None else None,
        process_name=str(row["process_name"]) if row["process_name"] is not None else None,
        auth_hint=str(row["auth_hint"]) if row["auth_hint"] is not None else None,
        tags=json_list(row["tags_json"]),
        metadata=json_dict(row["metadata_json"]),
        health=health,
        is_default=bool(row["is_default"]),
        is_active=bool(row["is_active"]),
        first_seen_at=parse_utc_datetime(str(row["first_seen_at"])),
        last_seen_at=parse_utc_datetime(str(row["last_seen_at"])),
        ssh_alias=str(ssh_alias) if ssh_alias is not None else None,
    )


def health_from_row(row: aiosqlite.Row) -> HealthInput | None:
    """Преобразует health columns в HealthInput"""

    if row["health_path"] is None:
        return None
    return HealthInput(
        path=str(row["health_path"]),
        expected_statuses=json_int_list(row["health_expected_statuses_json"]),
        timeout_seconds=int(row["health_timeout_seconds"]),
    )


def tunnel_event_record_from_row(row: aiosqlite.Row) -> TunnelEventRecord:
    """Преобразует SQLite row tunnel_event в dataclass"""

    return TunnelEventRecord(
        id=str(row["id"]),
        tunnel_id=str(row["tunnel_id"]),
        app_id=str(row["app_id"]) if row["app_id"] is not None else None,
        host_id=str(row["host_id"]),
        event_type=str(row["event_type"]),
        local_url=str(row["local_url"]) if row["local_url"] is not None else None,
        message=str(row["message"]) if row["message"] is not None else None,
        created_at=parse_utc_datetime(str(row["created_at"])),
    )


def json_list(value: str) -> list[str]:
    """Парсит JSON list строк из SQLite"""

    parsed = json.loads(value)
    if type(parsed) is not list:
        return []
    return [str(item) for item in parsed]


def json_int_list(value: str | None) -> list[int]:
    """Парсит JSON list integer из SQLite"""

    if value is None:
        return []
    parsed = json.loads(value)
    if type(parsed) is not list:
        return []
    return [int(item) for item in parsed]


def json_dict(value: str) -> dict[str, str]:
    """Парсит JSON object строк из SQLite"""

    parsed = json.loads(value)
    if type(parsed) is not dict:
        return {}
    return {str(key): str(item) for key, item in parsed.items()}
