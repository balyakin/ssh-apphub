from __future__ import annotations

import asyncio
import sqlite3
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager, suppress
from pathlib import Path

import aiosqlite

from ssh_app_hub.core.config import chmod_private
from ssh_app_hub.core.time import utc_now_iso


def split_sql_statements(sql_text: str) -> list[str]:
    """Разбивает SQL script на statements без implicit commit"""

    statements: list[str] = []
    buffer: list[str] = []
    for line in sql_text.splitlines(keepends=True):
        buffer.append(line)
        statement = "".join(buffer).strip()
        if statement and sqlite3.complete_statement(statement):
            statements.append(statement)
            buffer = []
    tail = "".join(buffer).strip()
    if tail:
        statements.append(tail)
    return statements


class Database:
    """Управляет SQLite connection и транзакциями"""

    def __init__(self, db_path: Path, migrations_dir: Path) -> None:
        self.db_path = db_path
        self.migrations_dir = migrations_dir
        self.connection: aiosqlite.Connection | None = None
        self.write_lock = asyncio.Lock()

    async def connect(self) -> None:
        """Открывает SQLite connection и применяет PRAGMA profile"""

        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        connection = await aiosqlite.connect(self.db_path, timeout=5.0)
        connection.row_factory = aiosqlite.Row
        await connection.execute("PRAGMA foreign_keys = ON")
        await connection.execute("PRAGMA journal_mode = WAL")
        await connection.execute("PRAGMA synchronous = NORMAL")
        await connection.execute("PRAGMA busy_timeout = 5000")
        await connection.execute("PRAGMA temp_store = MEMORY")
        await connection.execute("PRAGMA mmap_size = 268435456")
        self.connection = connection
        chmod_private(self.db_path, 0o600)

    async def close(self) -> None:
        """Закрывает SQLite connection"""

        if self.connection is not None:
            await self.connection.close()
            self.connection = None

    async def apply_migrations(self) -> None:
        """Применяет SQL migrations из migrations directory"""

        if self.connection is None:
            raise RuntimeError("Database is not connected")
        async with self.transaction() as connection:
            await connection.execute(
                "CREATE TABLE IF NOT EXISTS schema_migration "
                "(version INTEGER PRIMARY KEY, name TEXT NOT NULL, applied_at TEXT NOT NULL)"
            )
            applied = await self._applied_versions(connection)
            for migration_file in sorted(self.migrations_dir.glob("*.sql")):
                version = int(migration_file.name.split("_", maxsplit=1)[0])
                if version in applied:
                    continue
                sql_text = migration_file.read_text(encoding="utf-8")
                for statement in split_sql_statements(sql_text):
                    await connection.execute(statement)
                await connection.execute(
                    "INSERT INTO schema_migration(version, name, applied_at) VALUES (?, ?, ?)",
                    (version, migration_file.name, utc_now_iso()),
                )

    @asynccontextmanager
    async def transaction(self) -> AsyncIterator[aiosqlite.Connection]:
        """Открывает write transaction под process-local lock"""

        if self.connection is None:
            raise RuntimeError("Database is not connected")
        async with self.write_lock:
            await self.connection.execute("BEGIN")
            try:
                yield self.connection
            except BaseException:
                with suppress(Exception):
                    await self.connection.rollback()
                raise
            else:
                await self.connection.commit()

    async def _applied_versions(self, connection: aiosqlite.Connection) -> set[int]:
        cursor = await connection.execute("SELECT version FROM schema_migration")
        rows = await cursor.fetchall()
        await cursor.close()
        return {int(row["version"]) for row in rows}

    def require_connection(self) -> aiosqlite.Connection:
        """Возвращает active connection или ошибку lifecycle"""

        if self.connection is None:
            raise RuntimeError("Database is not connected")
        return self.connection
