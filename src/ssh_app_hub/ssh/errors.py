from __future__ import annotations


class SshError(Exception):
    """Описывает typed ошибку OpenSSH subprocess"""

    code = "REMOTE_COMMAND_FAILED"
    status_code = 502

    def __init__(self, message: str, details: dict[str, str] | None = None) -> None:
        self.details = details or {}
        super().__init__(message)


class SshBinaryNotFound(SshError):
    """Описывает отсутствие системного ssh"""

    code = "SSH_BINARY_NOT_FOUND"
    status_code = 500


class SshConfigInvalid(SshError):
    """Описывает ошибку локального ssh config или alias"""

    code = "SSH_CONFIG_INVALID"
    status_code = 400


class SshAuthFailed(SshError):
    """Описывает ошибку SSH authentication"""

    code = "SSH_AUTH_FAILED"
    status_code = 502


class SshConnectTimeout(SshError):
    """Описывает timeout подключения ssh"""

    code = "SSH_CONNECT_TIMEOUT"
    status_code = 504


class RemoteCommandTimeout(SshError):
    """Описывает timeout remote command"""

    code = "REMOTE_COMMAND_TIMEOUT"
    status_code = 504


class RemoteCommandFailed(SshError):
    """Описывает non-zero remote command"""

    code = "REMOTE_COMMAND_FAILED"
    status_code = 502


def classify_ssh_error(stderr: str, ssh_alias: str, timeout_kind: str | None = None) -> SshError:
    """Классифицирует stderr OpenSSH в typed ошибку"""

    lowered = stderr.lower()
    details = {"ssh_alias": ssh_alias}
    if timeout_kind == "connect":
        return SshConnectTimeout(f"SSH connect timeout for host {ssh_alias}", details)
    if timeout_kind == "remote":
        return RemoteCommandTimeout(f"Remote command timeout for host {ssh_alias}", details)
    if "permission denied" in lowered or "publickey" in lowered:
        return SshAuthFailed(f"SSH authentication failed for host {ssh_alias}", details)
    if "could not resolve hostname" in lowered or "name or service not known" in lowered:
        return SshConfigInvalid(f"SSH config invalid for host {ssh_alias}", details)
    return RemoteCommandFailed(f"Remote command failed for host {ssh_alias}", details)
