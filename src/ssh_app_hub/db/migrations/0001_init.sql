PRAGMA foreign_keys = ON;

CREATE TABLE IF NOT EXISTS schema_migration (
    version INTEGER PRIMARY KEY,
    name TEXT NOT NULL,
    applied_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS host (
    id TEXT PRIMARY KEY,
    ssh_alias TEXT NOT NULL UNIQUE,
    display_name TEXT NOT NULL,
    tags_json TEXT NOT NULL DEFAULT '[]',
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS app (
    id TEXT PRIMARY KEY,
    host_id TEXT NOT NULL,
    stable_key TEXT NOT NULL,
    app_type TEXT NOT NULL,
    name TEXT NOT NULL,
    scheme TEXT NOT NULL,
    remote_host TEXT NOT NULL,
    remote_port INTEGER NOT NULL,
    path TEXT NOT NULL,
    source TEXT NOT NULL,
    confidence REAL NOT NULL,
    pid INTEGER,
    process_name TEXT,
    auth_hint TEXT,
    tags_json TEXT NOT NULL DEFAULT '[]',
    metadata_json TEXT NOT NULL DEFAULT '{}',
    health_path TEXT,
    health_expected_statuses_json TEXT,
    health_timeout_seconds INTEGER,
    is_default INTEGER NOT NULL DEFAULT 0,
    is_active INTEGER NOT NULL DEFAULT 1,
    first_seen_at TEXT NOT NULL,
    last_seen_at TEXT NOT NULL,
    FOREIGN KEY(host_id) REFERENCES host(id) ON DELETE CASCADE,
    UNIQUE(host_id, stable_key)
);

CREATE TABLE IF NOT EXISTS tunnel_event (
    id TEXT PRIMARY KEY,
    tunnel_id TEXT NOT NULL,
    app_id TEXT,
    host_id TEXT NOT NULL,
    event_type TEXT NOT NULL,
    local_url TEXT,
    message TEXT,
    created_at TEXT NOT NULL,
    FOREIGN KEY(app_id) REFERENCES app(id) ON DELETE SET NULL,
    FOREIGN KEY(host_id) REFERENCES host(id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_app_host_id ON app(host_id);
CREATE INDEX IF NOT EXISTS idx_app_last_seen_at ON app(last_seen_at);
CREATE INDEX IF NOT EXISTS idx_app_active ON app(host_id, is_active);
CREATE INDEX IF NOT EXISTS idx_tunnel_event_tunnel_id ON tunnel_event(tunnel_id);
CREATE INDEX IF NOT EXISTS idx_tunnel_event_host_id ON tunnel_event(host_id);
