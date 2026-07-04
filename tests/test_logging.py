from __future__ import annotations

import json
import logging
from pathlib import Path

from ssh_app_hub.core.logging import (
    configure_logging,
    reset_request_id,
    reset_tunnel_id,
    set_request_id,
    set_tunnel_id,
)


def test_configure_logging_redacts_and_writes_json(tmp_path: Path) -> None:
    log_file = tmp_path / "logs" / "apphub.log"
    configure_logging(log_file, "INFO")
    request_token = set_request_id("req_test")
    tunnel_token = set_tunnel_id("tun_test")
    try:
        logging.getLogger("test").info("event token=secret")
    finally:
        reset_request_id(request_token)
        reset_tunnel_id(tunnel_token)

    payload = json.loads(log_file.read_text(encoding="utf-8").splitlines()[0])

    assert payload["request_id"] == "req_test"
    assert payload["tunnel_id"] == "tun_test"
    assert "secret" not in payload["message"]


def test_json_logging_keeps_request_audit_extra_fields(tmp_path: Path) -> None:
    # ARRANGE
    log_file = tmp_path / "logs" / "apphub.log"
    configure_logging(log_file, "INFO")

    # ACT
    logging.getLogger("test").info(
        "request",
        extra={
            "request_id": "req_extra",
            "method": "GET",
            "path": "/api/v1/system",
            "status_code": 200,
            "duration_ms": 12,
        },
    )
    payload = json.loads(log_file.read_text(encoding="utf-8").splitlines()[0])

    # ASSERT
    assert payload["request_id"] == "req_extra"
    assert payload["method"] == "GET"
    assert payload["path"] == "/api/v1/system"
    assert payload["status_code"] == "200"
    assert payload["duration_ms"] == "12"
