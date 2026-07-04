from __future__ import annotations

from datetime import UTC, datetime


def utc_now() -> datetime:
    """Возвращает текущий UTC timestamp"""

    return datetime.now(UTC)


def utc_now_iso() -> str:
    """Возвращает текущий UTC timestamp в RFC3339 формате для SQLite"""

    return utc_now().replace(microsecond=0).isoformat().replace("+00:00", "Z")


def parse_utc_datetime(value: str) -> datetime:
    """Парсит RFC3339 UTC timestamp из SQLite"""

    normalized = value.replace("Z", "+00:00")
    return datetime.fromisoformat(normalized).astimezone(UTC)


def to_rfc3339_z(value: datetime) -> str:
    """Сериализует datetime в UTC RFC3339 с суффиксом Z"""

    return value.astimezone(UTC).replace(microsecond=0).isoformat().replace("+00:00", "Z")
