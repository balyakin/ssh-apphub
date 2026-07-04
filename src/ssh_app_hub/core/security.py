from __future__ import annotations

import ipaddress
import re
import secrets
import string
from collections.abc import Iterable
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

from ssh_app_hub.core.constants import REQUEST_ID_PREFIX, SECRET_REDACTION, SSH_ALIAS_PATTERN

SSH_ALIAS_RE = re.compile(SSH_ALIAS_PATTERN)
TOKEN_PARAM_NAMES = {"token", "auth_token", "access_token", "jwt", "key", "password", "passwd"}
TOKEN_VALUE_RE = re.compile(r"(?i)(token|password|passwd|secret|access_token)=([^\s&]+)")
BEARER_RE = re.compile(r"(?i)bearer\s+[a-z0-9._~+/=-]{12,}")
URL_CREDENTIALS_RE = re.compile(r"://([^/\s:@]+):([^/\s@]+)@")
ENV_SECRET_RE = re.compile(r"(?i)(AWS_SECRET_ACCESS_KEY|OPENAI_API_KEY|SECRET|TOKEN)=\S+")
JWT_RE = re.compile(r"eyJ[a-zA-Z0-9_-]*\.[a-zA-Z0-9_-]*\.[a-zA-Z0-9_-]*")
CONTROL_CHARS_RE = re.compile("[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")
SAFE_HOSTS_WITHOUT_PORT = {"127.0.0.1", "localhost", "[::1]"}


def create_request_id() -> str:
    """Создает идентификатор HTTP-запроса"""

    return REQUEST_ID_PREFIX + secrets.token_hex(8)


def validate_ssh_alias(value: str) -> str:
    """Проверяет SSH alias на безопасность для передачи в argv"""

    normalized_value = value.strip()
    if SSH_ALIAS_RE.fullmatch(normalized_value) is None:
        raise ValueError("ssh_alias must match safe allowlist")
    return normalized_value


def validate_remote_host(value: str) -> str:
    """Проверяет remote host для tunnel target"""

    normalized_value = value.strip()
    if normalized_value in {"localhost", "127.0.0.1", "::1"}:
        return normalized_value
    try:
        ip_address = ipaddress.ip_address(normalized_value)
    except ValueError as exc:
        raise ValueError("remote_host must be localhost, loopback or private IP") from exc
    if ip_address.is_loopback or ip_address.is_private:
        return normalized_value
    raise ValueError("remote_host must be localhost, loopback or private IP")


def validate_path_value(value: str) -> None:
    """Проверяет URL path без query, fragment и traversal"""

    if not value.startswith("/"):
        raise ValueError("path must start with slash")
    if ".." in value:
        raise ValueError("path must not contain traversal")
    if "?" in value or "#" in value:
        raise ValueError("path must not contain query or fragment")


def redact_text(value: str | None) -> str | None:
    """Удаляет секреты из текста перед логированием или API-ответом"""

    if value is None:
        return None
    redacted_value = URL_CREDENTIALS_RE.sub("://[REDACTED]:[REDACTED]@", value)
    redacted_value = TOKEN_VALUE_RE.sub(lambda match: f"{match.group(1)}={SECRET_REDACTION}", redacted_value)
    redacted_value = BEARER_RE.sub("Bearer [REDACTED]", redacted_value)
    redacted_value = ENV_SECRET_RE.sub("[REDACTED_ENV_SECRET]", redacted_value)
    return JWT_RE.sub("[REDACTED_JWT]", redacted_value)


def strip_secret_query_params(url: str) -> str:
    """Удаляет token-like query params из URL"""

    parts = urlsplit(url)
    safe_pairs = []
    for pair in parse_qsl(parts.query, keep_blank_values=True):
        key = pair[0]
        value = pair[1]
        if key.lower() not in TOKEN_PARAM_NAMES:
            safe_pairs.append((key, value))
    safe_query = urlencode(safe_pairs)
    return urlunsplit((parts.scheme, parts.netloc, parts.path or "/", safe_query, ""))


def compare_token(candidate: str | None, expected: str) -> bool:
    """Сравнивает API token в постоянное время"""

    if candidate is None:
        return False
    return secrets.compare_digest(candidate, expected)


def safe_text(value: str | None, max_chars: int = 4096) -> str:
    """Очищает remote/user text для безопасного вывода в CLI и UI"""

    redacted_value = redact_text(value)
    if redacted_value is None:
        return ""
    without_controls = CONTROL_CHARS_RE.sub("", redacted_value)
    printable = "".join(
        character for character in without_controls if character in string.printable or ord(character) > 127
    )
    if len(printable) <= max_chars:
        return printable
    return printable[:max_chars]


def host_header_allowed(host_header: str, server_port: int) -> bool:
    """Проверяет Host header для защиты локального API от DNS rebinding"""

    normalized = host_header.strip().lower()
    if normalized in SAFE_HOSTS_WITHOUT_PORT:
        return True
    allowed_with_port = {f"127.0.0.1:{server_port}", f"localhost:{server_port}", f"[::1]:{server_port}"}
    return normalized in allowed_with_port


def first_safe_value(values: Iterable[str]) -> str:
    """Возвращает первое безопасное значение из sequence или пустую строку"""

    for value in values:
        cleaned = safe_text(value)
        if cleaned:
            return cleaned
    return ""
