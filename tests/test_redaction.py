from __future__ import annotations

import pytest

from ssh_app_hub.core.security import (
    compare_token,
    host_header_allowed,
    redact_text,
    safe_text,
    strip_secret_query_params,
    validate_remote_host,
    validate_ssh_alias,
)


@pytest.mark.parametrize("alias", ["gpu-box", "user@host", "a.b_c-1"])
def test_validate_ssh_alias_accepts_safe(alias: str) -> None:
    assert validate_ssh_alias(alias) == alias


@pytest.mark.parametrize("alias", ["-oProxyCommand=x", "bad host", "bad;host", ""])
def test_validate_ssh_alias_rejects_unsafe(alias: str) -> None:
    with pytest.raises(ValueError):
        validate_ssh_alias(alias)


@pytest.mark.parametrize("host", ["127.0.0.1", "localhost", "::1", "10.0.0.5", "192.168.1.2"])
def test_validate_remote_host_accepts_safe(host: str) -> None:
    assert validate_remote_host(host) == host


@pytest.mark.parametrize("host", ["8.8.8.8", "evil.example.com"])
def test_validate_remote_host_rejects_public(host: str) -> None:
    with pytest.raises(ValueError):
        validate_remote_host(host)


def test_redaction_vectors() -> None:
    text = "http://user:pass@example.test/?token=abc Bearer abcdefghijklmnop OPENAI_API_KEY=secret eyJabc.eyJdef.sig"
    redacted = redact_text(text)

    assert redacted is not None
    assert "pass" not in redacted
    assert "abcdefghijklmnop" not in redacted
    assert "OPENAI_API_KEY=secret" not in redacted
    assert "eyJabc.eyJdef.sig" not in redacted


def test_strip_secret_query_params_and_safe_text() -> None:
    assert strip_secret_query_params("http://x/y?token=secret&a=1") == "http://x/y?a=1"
    assert safe_text("ok\x00value", max_chars=4) == "okva"


def test_compare_token_and_host_header() -> None:
    assert compare_token("abc", "abc") is True
    assert compare_token(None, "abc") is False
    assert host_header_allowed("127.0.0.1:8765", 8765) is True
    assert host_header_allowed("evil.test", 8765) is False
