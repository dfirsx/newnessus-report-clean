-- Schema only, no data exported from app.db
CREATE TABLE ai_tokens (
            id INTEGER PRIMARY KEY AUTOINCREMENT, source_id INTEGER NOT NULL DEFAULT 0,
            kind TEXT NOT NULL DEFAULT '', prompt_tokens INTEGER NOT NULL DEFAULT 0,
            completion_tokens INTEGER NOT NULL DEFAULT 0, total_tokens INTEGER NOT NULL DEFAULT 0, model TEXT NOT NULL DEFAULT '',
            input_rate_per_1m REAL NOT NULL DEFAULT 0, output_rate_per_1m REAL NOT NULL DEFAULT 0,
            estimated_cost_usd REAL NOT NULL DEFAULT 0, created_at TEXT NOT NULL DEFAULT (datetime('now')));
CREATE TABLE findings (
            id INTEGER PRIMARY KEY AUTOINCREMENT, source_id INTEGER NOT NULL,
            plugin_id TEXT NOT NULL DEFAULT '', plugin_name TEXT NOT NULL DEFAULT '',
            severity INTEGER NOT NULL DEFAULT 0, host_count INTEGER NOT NULL DEFAULT 0,
            hosts_json TEXT NOT NULL DEFAULT '', ports_json TEXT NOT NULL DEFAULT '',
            synopsis TEXT NOT NULL DEFAULT '', description TEXT NOT NULL DEFAULT '',
            solution TEXT NOT NULL DEFAULT '', cvss TEXT NOT NULL DEFAULT '',
            plugin_family TEXT NOT NULL DEFAULT '', risk_factor TEXT NOT NULL DEFAULT '',
            cve TEXT NOT NULL DEFAULT '', see_also TEXT NOT NULL DEFAULT '', output TEXT NOT NULL DEFAULT '',
            output_by_host_json TEXT NOT NULL DEFAULT '{}', matched INTEGER NOT NULL DEFAULT 0,
            finding_name_en TEXT NOT NULL DEFAULT '', finding_name_id TEXT NOT NULL DEFAULT '',
            rulebook_severity TEXT NOT NULL DEFAULT '', cvss_v4_score REAL NOT NULL DEFAULT 0,
            cvss_v4_vector TEXT NOT NULL DEFAULT '', description_id TEXT NOT NULL DEFAULT '',
            impact_id TEXT NOT NULL DEFAULT '', recommendation_id TEXT NOT NULL DEFAULT '',
            owasp_category TEXT NOT NULL DEFAULT '', references_text TEXT NOT NULL DEFAULT '',
            software_name TEXT NOT NULL DEFAULT '', rulebook_confidence TEXT NOT NULL DEFAULT 'none');
CREATE TABLE group_findings (
            group_id INTEGER NOT NULL, finding_id INTEGER NOT NULL,
            PRIMARY KEY(group_id,finding_id));
CREATE TABLE group_recommendations (
            group_id INTEGER NOT NULL, finding_id INTEGER NOT NULL,
            PRIMARY KEY(group_id,finding_id));
CREATE TABLE group_narratives (
            source_id INTEGER NOT NULL, group_id INTEGER NOT NULL,
            severity TEXT NOT NULL DEFAULT '', description TEXT NOT NULL DEFAULT '',
            impact TEXT NOT NULL DEFAULT '', recommendation TEXT NOT NULL DEFAULT '',
            owasp TEXT NOT NULL DEFAULT '', references_text TEXT NOT NULL DEFAULT '',
            updated_at TEXT NOT NULL, PRIMARY KEY(source_id,group_id));
CREATE TABLE groups (
            id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT NOT NULL,
            severity TEXT NOT NULL DEFAULT '', description TEXT NOT NULL DEFAULT '',
            impact TEXT NOT NULL DEFAULT '', recommendation TEXT NOT NULL DEFAULT '',
            owasp TEXT NOT NULL DEFAULT '', "references" TEXT NOT NULL DEFAULT '', created_at TEXT NOT NULL, examples TEXT NOT NULL DEFAULT '');
CREATE TABLE meta (key TEXT PRIMARY KEY, value TEXT NOT NULL DEFAULT '');
CREATE TABLE reports (
            id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT NOT NULL, html TEXT NOT NULL DEFAULT '', created_at TEXT NOT NULL,
            source_id INTEGER NOT NULL DEFAULT 0, ai_prompt_tokens INTEGER NOT NULL DEFAULT 0,
            ai_completion_tokens INTEGER NOT NULL DEFAULT 0, ai_total_tokens INTEGER NOT NULL DEFAULT 0,
            ai_requests INTEGER NOT NULL DEFAULT 0, ai_cost_usd REAL NOT NULL DEFAULT 0);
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
CREATE TABLE users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT NOT NULL UNIQUE, password_hash TEXT NOT NULL, role TEXT NOT NULL DEFAULT 'admin');

CREATE TABLE rulebook_findings (
            finding_name_en TEXT PRIMARY KEY, finding_name_id TEXT NOT NULL DEFAULT '',
            severity TEXT NOT NULL DEFAULT '', cvss_v4_score REAL NOT NULL DEFAULT 0,
            cvss_v4_vector TEXT NOT NULL DEFAULT '', description_id TEXT NOT NULL DEFAULT '',
            impact_id TEXT NOT NULL DEFAULT '', recommendation_id TEXT NOT NULL DEFAULT '',
            owasp_category TEXT NOT NULL DEFAULT '', "references" TEXT NOT NULL DEFAULT '');
CREATE TABLE rulebook_rules (
            plugin_name TEXT PRIMARY KEY, finding_name_en TEXT NOT NULL, software_name TEXT NOT NULL DEFAULT '');
CREATE TABLE finding_categories (
            id INTEGER PRIMARY KEY AUTOINCREMENT, pattern TEXT NOT NULL,
            category TEXT NOT NULL DEFAULT 'infra', match_type TEXT NOT NULL DEFAULT 'contains',
            priority INTEGER NOT NULL DEFAULT 0, note TEXT NOT NULL DEFAULT '');
CREATE TABLE finding_overrides (
            finding_key TEXT PRIMARY KEY, category TEXT NOT NULL DEFAULT 'infra',
            note TEXT NOT NULL DEFAULT '', updated_at TEXT NOT NULL DEFAULT (datetime('now')));
CREATE TABLE plugin_categories (
            plugin_id TEXT PRIMARY KEY, category TEXT NOT NULL DEFAULT 'infra',
            note TEXT NOT NULL DEFAULT '', updated_at TEXT NOT NULL DEFAULT (datetime('now')));
CREATE INDEX idx_group_findings_finding ON group_findings(finding_id);
CREATE INDEX idx_group_recommendations_finding ON group_recommendations(finding_id);
CREATE INDEX idx_group_narratives_source ON group_narratives(source_id);

CREATE INDEX idx_findings_source ON findings(source_id);

CREATE TABLE correlation_cases (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    source_id INTEGER NOT NULL, group_id INTEGER NOT NULL,
    title TEXT NOT NULL, root_cause TEXT NOT NULL DEFAULT '',
    description TEXT NOT NULL DEFAULT '', impact TEXT NOT NULL DEFAULT '',
    recommendation TEXT NOT NULL DEFAULT '', rationale TEXT NOT NULL DEFAULT '',
    confidence REAL NOT NULL DEFAULT 0,
    status TEXT NOT NULL DEFAULT 'proposed', created_at TEXT NOT NULL,
    reviewed_at TEXT NOT NULL DEFAULT ''
);
CREATE TABLE correlation_case_findings (
    case_id INTEGER NOT NULL, finding_id INTEGER NOT NULL,
    PRIMARY KEY(case_id, finding_id)
);
CREATE INDEX idx_correlation_cases_source_group ON correlation_cases(source_id,group_id);
CREATE INDEX idx_correlation_case_findings_finding ON correlation_case_findings(finding_id);

CREATE INDEX idx_ai_tokens_source_created ON ai_tokens(source_id,created_at);
CREATE INDEX idx_ai_tokens_created ON ai_tokens(created_at);

CREATE INDEX idx_reports_source_created ON reports(source_id,created_at);
