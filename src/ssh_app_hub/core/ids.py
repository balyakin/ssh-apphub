from __future__ import annotations

import uuid


def new_hex_id() -> str:
    """Создает lower-case hex UUID для локальных сущностей"""

    return uuid.uuid4().hex
