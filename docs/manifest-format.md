# Manifest Format

Manifest files live only in:

```text
~/.config/ssh-apphub/manifests/*.yaml
~/.config/ssh-apphub/manifests/*.yml
```

Current working directory manifests are not supported.

## Schema

```yaml
version: 1
apps:
  - id: "jupyter-lab-main"
    host: "gpu-box"
    type: "jupyter"
    name: "JupyterLab main"
    is_default: true
    connect:
      scheme: "http"
      remote_host: "127.0.0.1"
      remote_port: 8888
      path: "/lab"
    health:
      path: "/api/status"
      expected_statuses: [200, 302, 401, 403]
      timeout_seconds: 5
    tags: ["ml", "gpu"]
```

## Validation Rules

- `host` must be a safe SSH alias.
- `remote_host` must be localhost, loopback or a private IP.
- `path` and `health.path` must start with `/` and must not contain traversal, query or fragment.
- Manifest apps always use source `manifest` and confidence `1.0`.
- Invalid files create a `MANIFEST_INVALID` scan warning instead of failing the whole scan.
