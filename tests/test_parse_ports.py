from __future__ import annotations

from hypothesis import given
from hypothesis import strategies as st

from ssh_app_hub.discovery.parse_ports import parse_lsof, parse_ps, parse_ss


def test_parse_ps() -> None:
    processes = parse_ps(" 41213 python python -m jupyter lab --port=8888\nbad")

    assert processes[0].pid == 41213
    assert processes[0].comm == "python"


def test_parse_ss_ipv4_ipv6_wildcard() -> None:
    output = "\n".join(
        [
            'LISTEN 0 128 127.0.0.1:8888 0.0.0.0:* users:(("python",pid=41213,fd=6))',
            'LISTEN 0 4096 [::1]:3000 [::]:* users:(("grafana",pid=1221,fd=9))',
            'LISTEN 0 4096 *:6006 *:* users:(("tensorboard",pid=2000,fd=8))',
        ]
    )
    sockets = parse_ss(output)

    assert [(socket.local_address, socket.local_port) for socket in sockets] == [
        ("127.0.0.1", 8888),
        ("localhost", 3000),
        ("127.0.0.1", 6006),
    ]


def test_parse_lsof_linux_and_macos() -> None:
    output = "\n".join(
        [
            "python 41213 user 6u IPv4 0t0 TCP 127.0.0.1:8888 (LISTEN)",
            "Grafana 1221 user 9u IPv6 0t0 TCP [::1]:3000 (LISTEN)",
        ]
    )
    sockets = parse_lsof(output)

    assert sockets[0].process_name == "python"
    assert sockets[1].local_port == 3000


@given(st.text())
def test_parsers_never_crash(value: str) -> None:
    parse_ps(value)
    parse_ss(value)
    parse_lsof(value)
