from __future__ import annotations

import socket

import pytest

from ssh_app_hub.core.ports import LocalPortUnavailable, allocate_local_port, format_forward_spec


def test_format_forward_spec_handles_ipv6() -> None:
    assert format_forward_spec("127.0.0.1", 49152, "127.0.0.1", 8888) == "127.0.0.1:49152:127.0.0.1:8888"
    assert format_forward_spec("::1", 49152, "localhost", 8888) == "[::1]:49152:localhost:8888"


def test_allocate_local_port_respects_range() -> None:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        occupied = sock.getsockname()[1]
        allocated = allocate_local_port("127.0.0.1", occupied, occupied + 1)

    assert allocated == occupied + 1


def test_allocate_local_port_exhausted() -> None:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        occupied = sock.getsockname()[1]
        with pytest.raises(LocalPortUnavailable):
            allocate_local_port("127.0.0.1", occupied, occupied)


def test_allocate_local_port_skips_reserved_port() -> None:
    # ARRANGE
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        occupied = sock.getsockname()[1]
        reserved_port = occupied + 1

        # ACT
        allocated = allocate_local_port("127.0.0.1", occupied, occupied + 2, {reserved_port})

    # ASSERT
    assert allocated == occupied + 2
