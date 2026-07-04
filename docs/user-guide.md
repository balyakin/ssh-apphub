# User Guide

## CLI

```bash
ssh-apphub init
ssh-apphub serve --host 127.0.0.1 --port 8765 --no-browser
ssh-apphub check-ssh gpu-box
ssh-apphub scan gpu-box
ssh-apphub open gpu-box :8888
ssh-apphub hosts list
ssh-apphub hosts add gpu-box --name "GPU box"
ssh-apphub tunnels list
ssh-apphub tunnels stop <tunnel_id>
```

`scan`, `open`, `hosts` and `tunnels` commands require a running `serve` process. If it is not running, they exit with
`SERVER_NOT_RUNNING`.

## Web UI

Open `http://127.0.0.1:8765/`. Paste the token from:

```bash
ssh-apphub token --show
```

The UI stores it only in session storage and clears `#token=...` fragments immediately after reading them.

## Token Rotation

```bash
ssh-apphub token --rotate
```

Refresh the UI and paste the new token.

## known_hosts

Default host key mode is `accept-new`. For strict checking, edit `config.yaml`:

```yaml
security:
  host_key_checking: strict
```

## Troubleshooting

- `SSH_CONFIG_INVALID`: run `ssh -G -- <alias>` and fix `~/.ssh/config`.
- `SSH_AUTH_FAILED`: confirm key auth and ssh-agent outside the app.
- `REMOTE_COMMAND_TIMEOUT`: increase scan timeout or check remote shell responsiveness.
- `LOCAL_PORT_UNAVAILABLE`: adjust `runtime.local_port_min` and `runtime.local_port_max`.
