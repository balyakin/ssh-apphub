from __future__ import annotations

import contextvars
import json
import logging
import sys
from logging.handlers import RotatingFileHandler
from pathlib import Path
from typing import Any

from ssh_app_hub.core.config import chmod_private
from ssh_app_hub.core.security import redact_text
from ssh_app_hub.core.time import utc_now_iso

request_id_var: contextvars.ContextVar[str | None] = contextvars.ContextVar("request_id", default=None)
tunnel_id_var: contextvars.ContextVar[str | None] = contextvars.ContextVar("tunnel_id", default=None)
EXTRA_LOG_FIELDS = ("request_id", "method", "path", "status_code", "duration_ms")


class JsonLogFormatter(logging.Formatter):
    """Форматирует log records как JSON lines с redaction"""

    def format(self, record: logging.LogRecord) -> str:
        """Сериализует record в безопасный JSON log entry"""

        message = redact_text(record.getMessage())
        event = redact_text(str(record.msg))
        payload: dict[str, Any] = {
            "ts": utc_now_iso(),
            "level": record.levelname,
            "logger": record.name,
            "event": event,
            "request_id": request_id_var.get(),
            "tunnel_id": tunnel_id_var.get(),
            "message": message,
        }
        for field_name in EXTRA_LOG_FIELDS:
            if field_name in record.__dict__:
                payload[field_name] = redact_text(str(record.__dict__[field_name]))
        if record.exc_info:
            payload["exception"] = self.formatException(record.exc_info)
        return json.dumps(payload, sort_keys=True)


def configure_logging(log_file: Path, level: str = "INFO") -> None:
    """Настраивает root logging с rotation и redaction"""

    log_file.parent.mkdir(parents=True, exist_ok=True)
    log_file.touch(exist_ok=True)
    chmod_private(log_file, 0o600)
    root_logger = logging.getLogger()
    root_logger.handlers.clear()
    root_logger.setLevel(level.upper())
    formatter = JsonLogFormatter()
    file_handler = RotatingFileHandler(log_file, maxBytes=5_000_000, backupCount=3)
    file_handler.setFormatter(formatter)
    stderr_handler = logging.StreamHandler(sys.stderr)
    stderr_handler.setFormatter(formatter)
    root_logger.addHandler(file_handler)
    root_logger.addHandler(stderr_handler)


def set_request_id(request_id: str | None) -> contextvars.Token[str | None]:
    """Устанавливает request_id в logging context"""

    return request_id_var.set(request_id)


def reset_request_id(token: contextvars.Token[str | None]) -> None:
    """Восстанавливает прежний request_id logging context"""

    request_id_var.reset(token)


def set_tunnel_id(tunnel_id: str | None) -> contextvars.Token[str | None]:
    """Устанавливает tunnel_id в logging context"""

    return tunnel_id_var.set(tunnel_id)


def reset_tunnel_id(token: contextvars.Token[str | None]) -> None:
    """Восстанавливает прежний tunnel_id logging context"""

    tunnel_id_var.reset(token)
