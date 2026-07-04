from __future__ import annotations

import re

from ssh_app_hub.core.security import redact_text
from ssh_app_hub.discovery.models import ListenSocket, RemoteProcess

SS_USERS_RE = re.compile(r'users:\(\("(?P<name>[^"]+)",pid=(?P<pid>\d+)')
PID_RE = re.compile(r"^\s*(?P<pid>\d+)\s+(?P<comm>\S+)\s*(?P<args>.*)$")
LSOF_ADDR_RE = re.compile(r"(?P<address>\S+):(?P<port>\d+)\s+\(LISTEN\)")
WILDCARD_IPV4 = ".".join(("0", "0", "0", "0"))


def parse_ps(output: str) -> list[RemoteProcess]:
    """Парсит ps output в total режиме"""

    processes: list[RemoteProcess] = []
    for line in output.splitlines():
        match = PID_RE.match(line)
        if match is None:
            continue
        pid = int(match.group("pid"))
        comm = match.group("comm")
        args = redact_text(match.group("args")) or ""
        processes.append(RemoteProcess(pid=pid, comm=comm, args_redacted_for_memory_only=args))
    return processes


def parse_ss(output: str) -> list[ListenSocket]:
    """Парсит Linux ss listening socket output в total режиме"""

    sockets: list[ListenSocket] = []
    for line in output.splitlines():
        parts = line.split()
        if len(parts) < 5:
            continue
        state = parts[0]
        if state != "LISTEN":
            continue
        address = parts[3]
        parsed = parse_address_port(address)
        if parsed is None:
            continue
        process_name = None
        pid = None
        users_match = SS_USERS_RE.search(line)
        if users_match is not None:
            process_name = users_match.group("name")
            pid = int(users_match.group("pid"))
        normalized_host = normalize_bind_address(parsed[0])
        sockets.append(ListenSocket(normalized_host, parsed[1], process_name, pid))
    return sockets


def parse_lsof(output: str) -> list[ListenSocket]:
    """Парсит Linux и macOS lsof listening socket output в total режиме"""

    sockets: list[ListenSocket] = []
    for line in output.splitlines():
        parts = line.split()
        if len(parts) < 9:
            continue
        if "LISTEN" not in line:
            continue
        parsed = parse_lsof_line(parts, line)
        if parsed is not None:
            sockets.append(parsed)
    return sockets


def parse_lsof_line(parts: list[str], line: str) -> ListenSocket | None:
    """Парсит одну строку lsof"""

    process_name = parts[0]
    try:
        pid = int(parts[1])
    except ValueError:
        return None
    match = LSOF_ADDR_RE.search(line)
    if match is None:
        return None
    address = match.group("address")
    port = int(match.group("port"))
    normalized_host = normalize_bind_address(clean_lsof_address(address))
    return ListenSocket(normalized_host, port, process_name, pid)


def parse_address_port(value: str) -> tuple[str, int] | None:
    """Парсит address:port, включая IPv6 в квадратных скобках"""

    clean_value = value.strip()
    if clean_value.startswith("["):
        closing_index = clean_value.find("]")
        if closing_index < 0:
            return None
        address = clean_value[1:closing_index]
        port_text = clean_value[closing_index + 2 :]
    else:
        address, port_text = split_last_colon(clean_value)
    if not port_text.isdigit():
        return None
    return address, int(port_text)


def split_last_colon(value: str) -> tuple[str, str]:
    """Делит socket endpoint по последнему colon"""

    index = value.rfind(":")
    if index < 0:
        return value, ""
    return value[:index], value[index + 1 :]


def clean_lsof_address(value: str) -> str:
    """Очищает lsof address от IPv4/IPv6 markers"""

    if value.startswith("TCP"):
        return value.removeprefix("TCP")
    if value == "*":
        return value
    return value


def normalize_bind_address(value: str) -> str:
    """Нормализует remote bind address в безопасный tunnel target"""

    stripped = value.strip("[]")
    if stripped in {"127.0.0.1", "localhost"}:
        return stripped
    if stripped == "::1":
        return "localhost"
    if stripped in {WILDCARD_IPV4, "::", "*", ""}:
        return "127.0.0.1"
    return stripped
