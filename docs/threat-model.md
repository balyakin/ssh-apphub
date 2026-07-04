# Threat Model

## Assets

- Local API token in the data directory.
- SQLite state containing hosts, apps and tunnel events.
- Active SSH tunnel subprocesses.
- User SSH configuration and agent-managed credentials.

## Trust Boundaries

- The browser and CLI are local clients of the loopback API.
- The remote SSH host is semi-trusted. Process names, command lines and tool output are untrusted data.
- OpenSSH owns authentication, ProxyJump, agent use and private key handling.

## Controls

- API binds to loopback unless `security.allow_public_bind: true` is explicitly configured.
- Host-header middleware rejects non-localhost API requests to reduce DNS rebinding risk.
- API token comparison uses constant-time comparison and the token is not stored in config, DB, logs or query strings.
- Remote stdout/stderr and process args are redacted before display or logging.
- Jupyter token opening is a transient-secret flow: discovered tokens are kept only in memory, consumed once, and never
  returned by API responses.

## TOFU And known_hosts

The default `host_key_checking: accept-new` maps to `StrictHostKeyChecking=accept-new`. This is convenient but has a
TOFU risk on the first connection. To require pre-existing host keys, set:

```yaml
security:
  host_key_checking: strict
```

This maps to `StrictHostKeyChecking=yes`.

## Private Keys

`ssh-apphub` never reads private key files and does not implement SSH itself. It launches the system `ssh` binary, so
authentication remains under OpenSSH, ssh-agent and user SSH config control.

## HTTP Health Over SSH

HTTPS health checks may use `verify=False` because the HTTP request is made through a local SSH tunnel and many
developer tools use self-signed certificates. SSH protects the transport to the remote host.

## Residual Risks

- A compromised remote host can lie about process names or open ports.
- A malicious local process with access to the user account may read the token file.
- Public bind is risky and remains opt-in only.
