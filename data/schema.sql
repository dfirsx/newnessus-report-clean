-- Schema only, no data exported from app.db
CREATE INDEX idx_findings_source ON findings(source_id);
CREATE TABLE ai_tokens (
            id INTEGER PRIMARY KEY AUTOINCREMENT, source_id INTEGER NOT NULL DEFAULT 0,
            kind TEXT NOT NULL DEFAULT '', prompt_tokens INTEGER NOT NULL DEFAULT 0,
            completion_tokens INTEGER NOT NULL DEFAULT 0, total_tokens INTEGER NOT NULL DEFAULT 0,
            created_at TEXT NOT NULL DEFAULT (datetime('now')));
CREATE TABLE findings (
            id INTEGER PRIMARY KEY AUTOINCREMENT, source_id INTEGER NOT NULL,
            plugin_id TEXT NOT NULL DEFAULT '', plugin_name TEXT NOT NULL DEFAULT '',
            severity INTEGER NOT NULL DEFAULT 0, host_count INTEGER NOT NULL DEFAULT 0,
            hosts_json TEXT NOT NULL DEFAULT '', ports_json TEXT NOT NULL DEFAULT '',
            synopsis TEXT NOT NULL DEFAULT '', description TEXT NOT NULL DEFAULT '',
            solution TEXT NOT NULL DEFAULT '', cvss TEXT NOT NULL DEFAULT '');
CREATE TABLE group_findings (
            group_id INTEGER NOT NULL, finding_id INTEGER NOT NULL,
            PRIMARY KEY(group_id,finding_id));
CREATE TABLE group_recommendations (
            group_id INTEGER NOT NULL, finding_id INTEGER NOT NULL,
            PRIMARY KEY(group_id,finding_id));
CREATE TABLE groups (
            id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT NOT NULL,
            severity TEXT NOT NULL DEFAULT '', description TEXT NOT NULL DEFAULT '',
            impact TEXT NOT NULL DEFAULT '', recommendation TEXT NOT NULL DEFAULT '',
            owasp TEXT NOT NULL DEFAULT '', "references" TEXT NOT NULL DEFAULT '', created_at TEXT NOT NULL, examples TEXT NOT NULL DEFAULT '');
CREATE TABLE meta (key TEXT PRIMARY KEY, value TEXT NOT NULL DEFAULT '');
CREATE TABLE reports (
            id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT NOT NULL, html TEXT NOT NULL DEFAULT '', created_at TEXT NOT NULL);
CREATE TABLE selected (
            source_id INTEGER NOT NULL, finding_id INTEGER NOT NULL,
            PRIMARY KEY(source_id,finding_id));
CREATE TABLE servers (
            id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT NOT NULL, base_url TEXT NOT NULL,
            username TEXT NOT NULL DEFAULT '', password_enc TEXT NOT NULL DEFAULT '', created_at TEXT NOT NULL, access_key_enc TEXT NOT NULL DEFAULT '', secret_key_enc TEXT NOT NULL DEFAULT '');
CREATE TABLE sources (
            id INTEGER PRIMARY KEY AUTOINCREMENT, kind TEXT NOT NULL, name TEXT NOT NULL,
            targets TEXT NOT NULL DEFAULT '', host_count INTEGER NOT NULL DEFAULT 0,
            finding_count INTEGER NOT NULL DEFAULT 0, scanned_at TEXT NOT NULL DEFAULT '', created_at TEXT NOT NULL);
CREATE TABLE sqlite_sequence(name,seq);
CREATE TABLE users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT NOT NULL UNIQUE, password_hash TEXT NOT NULL, role TEXT NOT NULL DEFAULT 'admin');
