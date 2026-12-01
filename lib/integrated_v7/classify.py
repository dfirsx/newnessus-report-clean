"""Klasifikasi temuan Nessus: Infrastructure (IT Ops) vs Web Application (Dev).

Aturan disimpan di SQLite (`finding_categories`) dan bisa diubah admin.
Override per temuan disimpan di `finding_overrides` (kunci: nama plugin).
"""
from __future__ import annotations

import json

from .db import connect

CATEGORIES = {
    "infra": {"label": "Infrastructure", "team": "IT Operation Team", "color": "#2563eb"},
    "web": {"label": "Web Application", "team": "Web Developer", "color": "#7c3aed"},
}
SEV_LABELS = ["Info", "Low", "Medium", "High", "Critical"]

# (pattern, category, match_type, priority, note)
DEFAULT_RULES = [
    ("web application abuses", "web", "family", 100, "Nessus family: web application"),
    ("cgi abuses", "web", "family", 100, "Nessus family: CGI/web"),
    ("web servers", "web", "family", 100, "Nessus family: web server"),
    ("sql injection", "web", "contains", 95, "Injeksi SQL"),
    ("cross-site scripting", "web", "contains", 95, "XSS"),
    ("cross site scripting", "web", "contains", 95, "XSS"),
    ("wordpress", "web", "contains", 90, "CMS WordPress"),
    ("joomla", "web", "contains", 90, "CMS Joomla"),
    ("drupal", "web", "contains", 90, "CMS Drupal"),
    ("asp.net", "web", "contains", 85, "ASP.NET"),
    ("php", "web", "contains", 80, "PHP"),
    ("ssl", "infra", "contains", 30, "Konfigurasi SSL/TLS"),
    ("tls", "infra", "contains", 30, "Konfigurasi TLS"),
    ("certificate", "infra", "contains", 30, "Sertifikat"),
    ("openssh", "infra", "contains", 30, "SSH"),
    (" windows", "infra", "contains", 30, "Sistem Windows"),
    ("nfs", "infra", "contains", 30, "NFS share"),
    ("smb", "infra", "contains", 30, "SMB"),
    ("dns", "infra", "contains", 30, "DNS"),
]


def seed_rules() -> None:
    conn = connect()
    try:
        if conn.execute("SELECT COUNT(*) FROM finding_categories").fetchone()[0] == 0:
            conn.executemany(
                """INSERT INTO finding_categories
                   (pattern,category,match_type,priority,note) VALUES (?,?,?,?,?)""",
                DEFAULT_RULES)
            conn.commit()
    finally:
        conn.close()


def _normal(value) -> str:
    return str(value or "").strip().lower()


def _hosts_of(finding: dict) -> set:
    value = finding.get("hosts") or finding.get("hosts_json") or []
    if isinstance(value, str):
        try:
            value = json.loads(value)
        except (ValueError, TypeError):
            value = []
    return {str(h).strip() for h in (value or []) if str(h).strip()}


class Classifier:
    def __init__(self):
        conn = connect()
        try:
            self.overrides = {
                r["finding_key"]: r["category"]
                for r in conn.execute("SELECT finding_key,category FROM finding_overrides")
            }
            self.plugin_id_overrides = {
                str(r["plugin_id"]).strip(): r["category"]
                for r in conn.execute("SELECT plugin_id,category FROM plugin_categories")
            }
            self.rules = [dict(r) for r in conn.execute(
                "SELECT * FROM finding_categories ORDER BY priority DESC, id ASC")]
        finally:
            conn.close()

    def classify(self, finding: dict) -> str:
        name = finding.get("plugin_name") or ""
        pid = str(finding.get("plugin_id") or "").strip()
        if pid and pid in self.plugin_id_overrides:
            return self.plugin_id_overrides[pid]
        key = name or pid
        if key in self.overrides:
            return self.overrides[key]
        target_family = _normal(finding.get("plugin_family"))
        target_name = _normal(name)
        for rule in self.rules:
            target = target_family if rule["match_type"] == "family" else target_name
            pattern = _normal(rule["pattern"])
            if not pattern:
                continue
            if rule["match_type"] == "exact":
                hit = target == pattern
            else:
                hit = pattern in target
            if hit:
                return rule["category"] if rule["category"] in CATEGORIES else "infra"
        return "infra"


def classify_findings(findings: list[dict]) -> dict:
    """Kembalikan {'infra': [...], 'web': [...], 'counts': {...}}."""
    clf = Classifier()
    grouped = {"infra": [], "web": []}
    counts = {"infra": 0, "web": 0}
    for finding in findings:
        explicit = finding.get("category")
        category = explicit if explicit in CATEGORIES else clf.classify(finding)
        finding["_category"] = category
        grouped[category].append(finding)
        counts[category] += 1
    return {**grouped, "counts": counts}


def severity_hosts_for(findings: list[dict], fallback: int = 0) -> dict:
    """Host unik per severity untuk sekumpulan temuan."""
    sets = {label: set() for label in SEV_LABELS}
    max_hosts = {label: 0 for label in SEV_LABELS}
    for finding in findings:
        sev = int(finding.get("severity") or 0)
        label = SEV_LABELS[sev] if 0 <= sev < len(SEV_LABELS) else "Info"
        sets[label].update(_hosts_of(finding))
        max_hosts[label] = max(max_hosts[label], int(finding.get("host_count") or 0))
    result = {}
    for label in SEV_LABELS:
        if sets[label]:
            result[label] = len(sets[label])
        elif max_hosts[label]:
            # Tanpa nama host, pakai batas terbawah: host_count finding, dibatasi total host.
            result[label] = max(1, min(int(fallback or 0), max_hosts[label]))
        else:
            result[label] = 0
    return result
