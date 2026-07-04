from __future__ import annotations

import socket

from ssh_app_hub.core.security import validate_remote_host


class LocalPortUnavailable(Exception):
    """Описывает исчерпанный диапазон локальных портов"""

    code = "LOCAL_PORT_UNAVAILABLE"
    status_code = 409


def allocate_local_port(
    local_host: str,
    port_min: int,
    port_max: int,
    reserved_ports: set[int] | None = None,
) -> int:
    """Выделяет свободный локальный port внутри настроенного диапазона"""

    family = socket.AF_INET6 if ":" in local_host else socket.AF_INET
    for port in range(port_min, port_max + 1):
        if reserved_ports is not None and port in reserved_ports:
            continue
        with socket.socket(family, socket.SOCK_STREAM) as sock:
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            try:
                sock.bind((local_host, port))
            except OSError:
                continue
            return port
    raise LocalPortUnavailable("No local port available in configured range")


def format_forward_spec(local_host: str, local_port: int, remote_host: str, remote_port: int) -> str:
    """Форматирует OpenSSH -L forward spec с корректным IPv6 local bind"""

    validate_remote_host(remote_host)
    formatted_local_host = bracket_ipv6(local_host)
    formatted_remote_host = bracket_ipv6(remote_host)
    return f"{formatted_local_host}:{local_port}:{formatted_remote_host}:{remote_port}"


def bracket_ipv6(host: str) -> str:
    """Добавляет square brackets для IPv6 host в forward spec"""

    if ":" in host and not host.startswith("["):
        return f"[{host}]"
    return host
