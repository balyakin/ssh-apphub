from __future__ import annotations

from ssh_app_hub.core.time import parse_utc_datetime, to_rfc3339_z, utc_now, utc_now_iso


def test_time_helpers_roundtrip() -> None:
    now = utc_now()
    serialized = utc_now_iso()
    parsed = parse_utc_datetime(serialized)

    assert now.tzinfo is not None
    assert serialized.endswith("Z")
    assert to_rfc3339_z(parsed).endswith("Z")
