#!/usr/bin/env python3
"""New Nessus Report — workflow: source → summary → grouping → report."""
import base64
import csv
import hashlib
import io
import json
import os
import re
import secrets
import sqlite3
import threading
import urllib.error
import urllib.request
from contextlib import contextmanager
from datetime import datetime
from pathlib import Path
from zoneinfo import ZoneInfo

from flask import (Flask, Response, abort, redirect, render_template_string, request,
                   send_file, session, url_for)
from markupsafe import escape
from werkzeug.security import check_password_hash, generate_password_hash
from cryptography.fernet import Fernet

from lib.nessus_file import parse_nessus, NessusFileError
from lib.nessus_client import NessusClient, NessusError, test_connection
from lib.token_format import format_compact_tokens
from lib.integrated_v7.rulebook import seed_rulebook, map_many, match_plugin, stats as rulebook_stats, copy_fields
from lib.integrated_v7.classify import classify_findings, seed_rules as seed_classification_rules
from lib.integrated_v7.summary import consolidate_findings, build_summary as build_deterministic_summary
from lib.integrated_v7.docx_report import render_docx

BASE = Path(__file__).resolve().parent
DATA = BASE / "data"
DB = DATA / "app.db"
ENV = BASE / ".env"
TZ = ZoneInfo("Asia/Jakarta")
DEFAULT_UNCHECKED = ["10107", "10287", "10863", "10919", "11219", "11935", "11936",
                     "12053", "19506", "136318", "156899", "209654", "21643", "22964",
                     "24260", "277650", "277654", "298387", "35297", "45590", "46180",
                     "46215", "54615", "56984", "57041", "84821", "91263", "94761"]
DATA.mkdir(exist_ok=True)


def load_env():
    out = {}
    if ENV.exists():
        for line in ENV.read_text(errors="replace").splitlines():
            line = line.strip()
            if "=" in line and not line.startswith("#"):
                k, v = line.split("=", 1)
                out[k.strip()] = v.strip().strip('"').strip("'")
    return out


ENV_CFG = load_env()
SECRET = ENV_CFG.get("SECRET_KEY", secrets.token_hex(32))
FERNET = Fernet(base64.urlsafe_b64encode(hashlib.sha256(SECRET.encode()).digest()))
AI_BASE = ENV_CFG.get("SHANNON_AI_BASE_URL", "").rstrip("/")
AI_KEY = ENV_CFG.get("SHANNON_AI_API_KEY", "").strip()
if AI_KEY in ("<REDACTED>", "YOUR_API_KEY", "changeme"):
    AI_KEY = ""
AI_MODEL = (ENV_CFG.get("SHANNON_AI_MODEL", "").split(":")[-1] or "glm-5.3")
# Optional provider pricing, expressed as USD per one million tokens.
# Keep at 0 until configured for the exact model/provider in use.
AI_INPUT_USD_PER_1M = max(0.0, float(ENV_CFG.get("AI_INPUT_USD_PER_1M", "0") or 0))
AI_OUTPUT_USD_PER_1M = max(0.0, float(ENV_CFG.get("AI_OUTPUT_USD_PER_1M", "0") or 0))

app = Flask(__name__)
app.secret_key = SECRET
app.config.update(SESSION_COOKIE_NAME="nnr_session", SESSION_COOKIE_HTTPONLY=True,
                  SESSION_COOKIE_SAMESITE="Lax", MAX_CONTENT_LENGTH=100 * 1024 * 1024)


def enc(v):
    return FERNET.encrypt(str(v or "").encode()).decode()


def dec(v):
    try:
        return FERNET.decrypt(str(v or "").encode()).decode()
    except Exception:
        return ""


def now():
    return datetime.now(TZ).strftime("%Y-%m-%d %H:%M:%S")


@contextmanager
def db():
    c = sqlite3.connect(str(DB), timeout=30)
    c.row_factory = sqlite3.Row
    try:
        yield c
        c.commit()
    finally:
        c.close()


def init_db():
    with db() as c:
        c.executescript("""
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT NOT NULL UNIQUE, password_hash TEXT NOT NULL, role TEXT NOT NULL DEFAULT 'admin');
        CREATE TABLE IF NOT EXISTS servers (
            id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT NOT NULL, base_url TEXT NOT NULL,
            username TEXT NOT NULL DEFAULT '', password_enc TEXT NOT NULL DEFAULT '',
            access_key_enc TEXT NOT NULL DEFAULT '', secret_key_enc TEXT NOT NULL DEFAULT '',
            created_at TEXT NOT NULL);
        CREATE TABLE IF NOT EXISTS sources (
            id INTEGER PRIMARY KEY AUTOINCREMENT, kind TEXT NOT NULL, name TEXT NOT NULL,
            targets TEXT NOT NULL DEFAULT '', host_count INTEGER NOT NULL DEFAULT 0,
            finding_count INTEGER NOT NULL DEFAULT 0, scanned_at TEXT NOT NULL DEFAULT '', created_at TEXT NOT NULL);
        CREATE TABLE IF NOT EXISTS findings (
            id INTEGER PRIMARY KEY AUTOINCREMENT, source_id INTEGER NOT NULL,
            plugin_id TEXT NOT NULL DEFAULT '', plugin_name TEXT NOT NULL DEFAULT '',
            severity INTEGER NOT NULL DEFAULT 0, host_count INTEGER NOT NULL DEFAULT 0,
            hosts_json TEXT NOT NULL DEFAULT '', ports_json TEXT NOT NULL DEFAULT '',
            synopsis TEXT NOT NULL DEFAULT '', description TEXT NOT NULL DEFAULT '',
            solution TEXT NOT NULL DEFAULT '', cvss TEXT NOT NULL DEFAULT '',
            plugin_family TEXT NOT NULL DEFAULT '', risk_factor TEXT NOT NULL DEFAULT '',
            cve TEXT NOT NULL DEFAULT '', see_also TEXT NOT NULL DEFAULT '',
            output TEXT NOT NULL DEFAULT '', output_by_host_json TEXT NOT NULL DEFAULT '{}',
            matched INTEGER NOT NULL DEFAULT 0, finding_name_en TEXT NOT NULL DEFAULT '',
            finding_name_id TEXT NOT NULL DEFAULT '', rulebook_severity TEXT NOT NULL DEFAULT '',
            cvss_v4_score REAL NOT NULL DEFAULT 0, cvss_v4_vector TEXT NOT NULL DEFAULT '',
            description_id TEXT NOT NULL DEFAULT '', impact_id TEXT NOT NULL DEFAULT '',
            recommendation_id TEXT NOT NULL DEFAULT '', owasp_category TEXT NOT NULL DEFAULT '',
            references_text TEXT NOT NULL DEFAULT '', software_name TEXT NOT NULL DEFAULT '',
            rulebook_confidence TEXT NOT NULL DEFAULT 'none');
        CREATE TABLE IF NOT EXISTS selected (
            source_id INTEGER NOT NULL, finding_id INTEGER NOT NULL,
            PRIMARY KEY(source_id,finding_id));
        CREATE TABLE IF NOT EXISTS groups (
            id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT NOT NULL,
            examples TEXT NOT NULL DEFAULT '',
            severity TEXT NOT NULL DEFAULT '', description TEXT NOT NULL DEFAULT '',
            impact TEXT NOT NULL DEFAULT '', recommendation TEXT NOT NULL DEFAULT '',
            owasp TEXT NOT NULL DEFAULT '', "references" TEXT NOT NULL DEFAULT '', created_at TEXT NOT NULL);
        CREATE TABLE IF NOT EXISTS group_findings (
            group_id INTEGER NOT NULL, finding_id INTEGER NOT NULL,
            PRIMARY KEY(group_id,finding_id));
        CREATE TABLE IF NOT EXISTS group_recommendations (
            group_id INTEGER NOT NULL, finding_id INTEGER NOT NULL,
            PRIMARY KEY(group_id,finding_id));
        CREATE TABLE IF NOT EXISTS group_narratives (
            source_id INTEGER NOT NULL, group_id INTEGER NOT NULL,
            severity TEXT NOT NULL DEFAULT '', description TEXT NOT NULL DEFAULT '',
            impact TEXT NOT NULL DEFAULT '', recommendation TEXT NOT NULL DEFAULT '',
            owasp TEXT NOT NULL DEFAULT '', references_text TEXT NOT NULL DEFAULT '',
            updated_at TEXT NOT NULL,
            PRIMARY KEY(source_id,group_id));
        CREATE TABLE IF NOT EXISTS correlation_cases (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            source_id INTEGER NOT NULL, group_id INTEGER NOT NULL,
            title TEXT NOT NULL, root_cause TEXT NOT NULL DEFAULT '',
            description TEXT NOT NULL DEFAULT '', impact TEXT NOT NULL DEFAULT '',
            recommendation TEXT NOT NULL DEFAULT '', rationale TEXT NOT NULL DEFAULT '',
            confidence REAL NOT NULL DEFAULT 0,
            status TEXT NOT NULL DEFAULT 'proposed', created_at TEXT NOT NULL,
            reviewed_at TEXT NOT NULL DEFAULT '');
        CREATE TABLE IF NOT EXISTS correlation_case_findings (
            case_id INTEGER NOT NULL, finding_id INTEGER NOT NULL,
            PRIMARY KEY(case_id, finding_id));
        CREATE TABLE IF NOT EXISTS ai_tokens (
            id INTEGER PRIMARY KEY AUTOINCREMENT, source_id INTEGER NOT NULL DEFAULT 0,
            kind TEXT NOT NULL DEFAULT '', prompt_tokens INTEGER NOT NULL DEFAULT 0,
            completion_tokens INTEGER NOT NULL DEFAULT 0, total_tokens INTEGER NOT NULL DEFAULT 0,
            model TEXT NOT NULL DEFAULT '', input_rate_per_1m REAL NOT NULL DEFAULT 0,
            output_rate_per_1m REAL NOT NULL DEFAULT 0, estimated_cost_usd REAL NOT NULL DEFAULT 0,
            created_at TEXT NOT NULL DEFAULT (datetime('now')));
        CREATE TABLE IF NOT EXISTS reports (
            id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT NOT NULL, html TEXT NOT NULL DEFAULT '', created_at TEXT NOT NULL);
        CREATE TABLE IF NOT EXISTS meta (key TEXT PRIMARY KEY, value TEXT NOT NULL DEFAULT '');
        CREATE TABLE IF NOT EXISTS rulebook_findings (
            finding_name_en TEXT PRIMARY KEY, finding_name_id TEXT NOT NULL DEFAULT '',
            severity TEXT NOT NULL DEFAULT '', cvss_v4_score REAL NOT NULL DEFAULT 0,
            cvss_v4_vector TEXT NOT NULL DEFAULT '', description_id TEXT NOT NULL DEFAULT '',
            impact_id TEXT NOT NULL DEFAULT '', recommendation_id TEXT NOT NULL DEFAULT '',
            owasp_category TEXT NOT NULL DEFAULT '', "references" TEXT NOT NULL DEFAULT '');
        CREATE TABLE IF NOT EXISTS rulebook_rules (
            plugin_name TEXT PRIMARY KEY, finding_name_en TEXT NOT NULL,
            software_name TEXT NOT NULL DEFAULT '');
        CREATE TABLE IF NOT EXISTS finding_categories (
            id INTEGER PRIMARY KEY AUTOINCREMENT, pattern TEXT NOT NULL,
            category TEXT NOT NULL DEFAULT 'infra', match_type TEXT NOT NULL DEFAULT 'contains',
            priority INTEGER NOT NULL DEFAULT 0, note TEXT NOT NULL DEFAULT '');
        CREATE TABLE IF NOT EXISTS finding_overrides (
            finding_key TEXT PRIMARY KEY, category TEXT NOT NULL DEFAULT 'infra',
            note TEXT NOT NULL DEFAULT '', updated_at TEXT NOT NULL DEFAULT (datetime('now')));
        CREATE TABLE IF NOT EXISTS plugin_categories (
            plugin_id TEXT PRIMARY KEY, category TEXT NOT NULL DEFAULT 'infra',
            note TEXT NOT NULL DEFAULT '', updated_at TEXT NOT NULL DEFAULT (datetime('now')));
        CREATE INDEX IF NOT EXISTS idx_findings_source ON findings(source_id);
        """)
        token_cols = {r[1] for r in c.execute("PRAGMA table_info(ai_tokens)")}
        for col, declaration in (
            ("model", "TEXT NOT NULL DEFAULT ''"),
            ("input_rate_per_1m", "REAL NOT NULL DEFAULT 0"),
            ("output_rate_per_1m", "REAL NOT NULL DEFAULT 0"),
            ("estimated_cost_usd", "REAL NOT NULL DEFAULT 0"),
        ):
            if col not in token_cols:
                c.execute(f"ALTER TABLE ai_tokens ADD COLUMN {col} {declaration}")
        c.execute("CREATE INDEX IF NOT EXISTS idx_ai_tokens_source_created ON ai_tokens(source_id,created_at)")
        c.execute("CREATE INDEX IF NOT EXISTS idx_ai_tokens_created ON ai_tokens(created_at)")
        report_cols = {r[1] for r in c.execute("PRAGMA table_info(reports)")}
        for col, declaration in (
            ("source_id", "INTEGER NOT NULL DEFAULT 0"),
            ("ai_prompt_tokens", "INTEGER NOT NULL DEFAULT 0"),
            ("ai_completion_tokens", "INTEGER NOT NULL DEFAULT 0"),
            ("ai_total_tokens", "INTEGER NOT NULL DEFAULT 0"),
            ("ai_requests", "INTEGER NOT NULL DEFAULT 0"),
            ("ai_cost_usd", "REAL NOT NULL DEFAULT 0"),
        ):
            if col not in report_cols:
                c.execute(f"ALTER TABLE reports ADD COLUMN {col} {declaration}")
        c.execute("CREATE INDEX IF NOT EXISTS idx_reports_source_created ON reports(source_id,created_at)")
        if not c.execute("SELECT 1 FROM users WHERE username=?",
                         (ENV_CFG.get("ADMIN_USER", "admin"),)).fetchone():
            c.execute("INSERT INTO users(username,password_hash,role) VALUES (?,?,?)",
                      (ENV_CFG.get("ADMIN_USER", "admin"),
                       generate_password_hash(ENV_CFG.get("ADMIN_PASSWORD", "<REDACTED>")),
                       "admin"))
        c.execute("DELETE FROM group_findings WHERE group_id NOT IN (SELECT id FROM groups)")
        c.execute("DELETE FROM group_recommendations WHERE group_id NOT IN (SELECT id FROM groups)")
        gcols = {r[1] for r in c.execute("PRAGMA table_info(groups)")}
        if "examples" not in gcols:
            c.execute("ALTER TABLE groups ADD COLUMN examples TEXT NOT NULL DEFAULT ''")
        scols = {r[1] for r in c.execute("PRAGMA table_info(servers)")}
        for col in ("access_key_enc", "secret_key_enc"):
            if col not in scols:
                c.execute(f"ALTER TABLE servers ADD COLUMN {col} TEXT NOT NULL DEFAULT ''")
        fcols = {r[1] for r in c.execute("PRAGMA table_info(findings)")}
        finding_migrations = {
            "plugin_family": "TEXT NOT NULL DEFAULT ''", "risk_factor": "TEXT NOT NULL DEFAULT ''",
            "cve": "TEXT NOT NULL DEFAULT ''", "see_also": "TEXT NOT NULL DEFAULT ''",
            "output": "TEXT NOT NULL DEFAULT ''", "output_by_host_json": "TEXT NOT NULL DEFAULT '{}'",
            "matched": "INTEGER NOT NULL DEFAULT 0", "finding_name_en": "TEXT NOT NULL DEFAULT ''",
            "finding_name_id": "TEXT NOT NULL DEFAULT ''", "rulebook_severity": "TEXT NOT NULL DEFAULT ''",
            "cvss_v4_score": "REAL NOT NULL DEFAULT 0", "cvss_v4_vector": "TEXT NOT NULL DEFAULT ''",
            "description_id": "TEXT NOT NULL DEFAULT ''", "impact_id": "TEXT NOT NULL DEFAULT ''",
            "recommendation_id": "TEXT NOT NULL DEFAULT ''", "owasp_category": "TEXT NOT NULL DEFAULT ''",
            "references_text": "TEXT NOT NULL DEFAULT ''", "software_name": "TEXT NOT NULL DEFAULT ''",
            "rulebook_confidence": "TEXT NOT NULL DEFAULT 'none'",
        }
        for col, declaration in finding_migrations.items():
            if col not in fcols:
                c.execute(f"ALTER TABLE findings ADD COLUMN {col} {declaration}")
        c.execute("CREATE INDEX IF NOT EXISTS idx_group_findings_finding ON group_findings(finding_id)")
        c.execute("CREATE INDEX IF NOT EXISTS idx_group_recommendations_finding ON group_recommendations(finding_id)")
        c.execute("CREATE INDEX IF NOT EXISTS idx_group_narratives_source ON group_narratives(source_id)")
        cc_cols = {r[1] for r in c.execute("PRAGMA table_info(correlation_cases)")}
        for col in ("description", "impact", "recommendation"):
            if col not in cc_cols:
                c.execute(f"ALTER TABLE correlation_cases ADD COLUMN {col} TEXT NOT NULL DEFAULT ''")
        c.execute("CREATE INDEX IF NOT EXISTS idx_correlation_cases_source_group ON correlation_cases(source_id,group_id)")
        c.execute("CREATE INDEX IF NOT EXISTS idx_correlation_case_findings_finding ON correlation_case_findings(finding_id)")
        c.execute("DELETE FROM correlation_case_findings WHERE case_id NOT IN (SELECT id FROM correlation_cases)")
        # Legacy versions stored narrative fields globally on `groups`. They can
        # be migrated without ambiguity only when exactly one assessment exists.
        source_rows = c.execute("SELECT id FROM sources ORDER BY id").fetchall()
        if len(source_rows) == 1:
            legacy_source_id = source_rows[0]["id"]
            c.execute("""INSERT OR IGNORE INTO group_narratives
                (source_id,group_id,severity,description,impact,recommendation,owasp,references_text,updated_at)
                SELECT ?,id,severity,description,impact,recommendation,owasp,"references",created_at
                FROM groups WHERE severity<>'' OR description<>'' OR impact<>'' OR
                recommendation<>'' OR owasp<>'' OR "references"<>''""", (legacy_source_id,))
        if not c.execute("SELECT 1 FROM meta WHERE key='default_unchecked'").fetchone():
            c.execute("INSERT INTO meta(key,value) VALUES ('default_unchecked',?)",
                      (json.dumps(DEFAULT_UNCHECKED),))


init_db()
try:
    RULEBOOK_SEED_RESULT = seed_rulebook(force=False)
    seed_classification_rules()
except Exception as exc:
    # Aplikasi tetap dapat berjalan tanpa workbook; mapping hanya nonaktif.
    app.logger.exception("Rulebook v7 gagal dimuat: %s", exc)
    RULEBOOK_SEED_RESULT = {"seeded": False, "error": str(exc)}


def token_text(usage):
    pt = int((usage or {}).get("prompt_tokens") or 0)
    ct = int((usage or {}).get("completion_tokens") or 0)
    tt = int((usage or {}).get("total_tokens") or pt + ct)
    return f"{pt:,} in · {ct:,} out · {tt:,} total"


def record_tokens(sid, kind, usage):
    usage = usage or {}
    pt = int(usage.get("prompt_tokens") or usage.get("input_tokens") or 0)
    ct = int(usage.get("completion_tokens") or usage.get("output_tokens") or 0)
    tt = int(usage.get("total_tokens") or pt + ct)
    cost = (pt * AI_INPUT_USD_PER_1M + ct * AI_OUTPUT_USD_PER_1M) / 1_000_000
    with db() as c:
        c.execute("""INSERT INTO ai_tokens
            (source_id,kind,prompt_tokens,completion_tokens,total_tokens,model,
             input_rate_per_1m,output_rate_per_1m,estimated_cost_usd,created_at)
            VALUES (?,?,?,?,?,?,?,?,?,?)""",
            (sid, kind, pt, ct, tt, AI_MODEL, AI_INPUT_USD_PER_1M,
             AI_OUTPUT_USD_PER_1M, cost, now()))
    return {"prompt": pt, "completion": ct, "total": tt, "cost_usd": cost}


def uncheck_ids(sid=None):
    with db() as c:
        r = None
        if sid is not None:
            r = c.execute("SELECT value FROM meta WHERE key=?",
                          (f"default_unchecked:{sid}",)).fetchone()
        if r is None:
            r = c.execute("SELECT value FROM meta WHERE key='default_unchecked'").fetchone()
    try:
        return set(json.loads(r[0] if r else "[]"))
    except Exception:
        return set(DEFAULT_UNCHECKED)


# -------------------------------------------------------------- template
LAYOUT = r'''<!doctype html><html lang="id"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1"><title>New Nessus Report</title>
<style>
:root{--bg:#111722;--card:#19212e;--card2:#202a39;--text:#dce4ef;--muted:#98a5b8;--accent:#8dbbb4;--border:#2d3746;--danger:#c98d8d}
html[data-theme="light"]{--bg:#f5f7fb;--card:#fff;--card2:#f1f4f9;--text:#263248;--muted:#6f7d93;--accent:#2f7d75;--border:#dde4ee;--danger:#b46d6d}
*{box-sizing:border-box}body{margin:0;font-family:system-ui,-apple-system,"Segoe UI",Roboto,sans-serif;font-size:.92rem;line-height:1.6;background:var(--bg);color:var(--text)}
header{padding:14px 24px;border-bottom:1px solid var(--border);background:var(--card)}
.wrap{max-width:1200px;margin:0 auto}.row{display:flex;justify-content:space-between;align-items:center;gap:12px;flex-wrap:wrap}
h1{margin:0;font-size:1.15rem}h2{margin:0 0 12px;font-size:1.02rem}h3{margin:0 0 8px;font-size:.94rem}
.sub{color:var(--muted);font-size:.83rem}main{max-width:1200px;margin:0 auto;padding:20px 24px 60px}
a{color:var(--accent);text-decoration:none;border-bottom:1px solid var(--border)}a:hover{border-bottom-color:var(--accent)}
.card{background:var(--card);border:1px solid var(--border);border-radius:12px;padding:18px;margin-bottom:18px}
.grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(260px,1fr));gap:14px}
table{width:100%;border-collapse:collapse;font-size:.84rem}th,td{text-align:left;padding:8px;border-bottom:1px solid var(--border)}
th{color:var(--muted);font-size:.7rem;text-transform:uppercase;letter-spacing:.06em}
label{display:block;font-size:.83rem;color:var(--muted);margin:9px 0 5px}
input,select,textarea{width:100%;background:var(--card2);border:1px solid var(--border);color:var(--text);border-radius:8px;padding:9px 11px;font:inherit;font-size:.88rem}
button,.btn{background:var(--card2);color:var(--text);border:1px solid var(--border);padding:8px 14px;border-radius:8px;cursor:pointer;font-weight:600;font-size:.83rem;text-decoration:none;display:inline-block}
.btn:hover,.btn.primary{border-color:var(--accent);color:var(--accent)}
.btn.sm{padding:5px 10px;font-size:.78rem}.btn.danger{color:var(--danger)}
.actions{display:flex;gap:8px;flex-wrap:wrap}.muted{color:var(--muted)}.small{font-size:.8rem}
.msg{padding:10px 14px;border-radius:8px;margin-bottom:14px;font-size:.86rem}
.msg.ok{color:#8dc3a4}.msg.err{color:var(--danger)}
pre{background:var(--card2);border:1px solid var(--border);border-radius:8px;padding:14px;overflow:auto;white-space:pre-wrap;word-break:break-word}
.hide{display:none}
</style><script>
(function(){var t='dark';try{t=localStorage.getItem('nnr-theme')||'dark';}catch(e){}
document.documentElement.setAttribute('data-theme',t);})();
function tgTheme(){var h=document.documentElement;var n=h.getAttribute('data-theme')==='dark'?'light':'dark';
h.setAttribute('data-theme',n);try{localStorage.setItem('nnr-theme',n);}catch(e){}}
</script></head><body><header><div class="wrap"><div class="row"><div><h1>📄 New Nessus Report</h1>
<div class="sub">Upload / API → ringkasan → pengelompokan → laporan</div></div>
<div class="actions">{% if user %}<a class="btn sm" href="/">Home</a><a class="btn sm" href="/servers">Server Nessus</a><a class="btn sm" href="/rulebook">Rulebook</a><a class="btn sm" href="/ai-usage">Penggunaan AI</a><button class="btn sm" onclick="tgTheme()">◐ Theme</button><form method="post" action="/logout" style="display:inline"><button class="btn sm">Logout</button></form>{% endif %}</div></div></div></header>
<main>{{ body|safe }}</main></body></html>'''


def render(body, **ctx):
    ctx.setdefault("user", session.get("user"))
    return render_template_string(LAYOUT, body=body, **ctx)


@app.before_request
def guard():
    if request.endpoint in ("login", "health"):
        return None
    if not session.get("user"):
        return redirect(url_for("login"))
    return None


@app.route("/health")
def health():
    return {"ok": True, "service": "new-nessus-report"}


@app.route("/login", methods=["GET", "POST"])
def login():
    err = ""
    if request.method == "POST":
        with db() as c:
            u = c.execute("SELECT * FROM users WHERE username=?",
                          (request.form.get("username", "").strip(),)).fetchone()
        if u and check_password_hash(u["password_hash"], request.form.get("password", "<REDACTED>")):
            session["user"] = u["username"]
            return redirect(url_for("home"))
        err = '<div class="msg err">Username atau password salah.</div>'
    return render(f'''<div class="card" style="max-width:420px;margin:40px auto"><h2>Login</h2>{err}
      <form method="post"><label>Username</label><input name="username" value="admin">
      <label>Password</label><input type="password" name="password">
      <div style="margin-top:14px"><button class="btn primary">Masuk</button></div></form></div>''')


@app.route("/logout", methods=["POST"])
def logout():
    session.clear()
    return redirect(url_for("login"))


@app.route("/")
def home():
    with db() as c:
        servers = c.execute("SELECT id,name,base_url FROM servers ORDER BY id").fetchall()
        sources = c.execute("SELECT * FROM sources ORDER BY id DESC LIMIT 20").fetchall()
        reports = c.execute("SELECT * FROM reports ORDER BY id DESC LIMIT 10").fetchall()
    srows = "".join(
        f'<tr><td>#{s["id"]}</td><td>{escape(s["name"])}</td><td>{escape(s["kind"])}</td>'
        f'<td>{s["finding_count"]}</td><td><a class="btn sm primary" '
        f'href="/summary/{s["id"]}">Lanjut →</a></td></tr>' for s in sources)
    rrows = "".join(
        f'<li><a href="/report/{r["id"]}">{escape(r["name"])}</a> '
        f'<span class="muted small">{escape(r["created_at"])}</span></li>' for r in reports)
    srv_options = "".join(
        f'<option value="{s["id"]}">{escape(s["name"])} — {escape(s["base_url"])}</option>'
        for s in servers)
    return render(f'''<div class="card"><h2>Pilih sumber temuan</h2>
      <div class="grid">
        <details class="card" open><summary style="cursor:pointer;font-weight:700">⬆️ Upload file Nessus</summary>
          <form method="post" action="/upload" enctype="multipart/form-data" style="margin-top:10px">
            <label>File .nessus / .xml</label><input type="file" name="file" required>
            <div style="margin-top:10px"><button class="btn primary">Upload &amp; lanjut</button></div>
          </form></details>
        <details class="card"><summary style="cursor:pointer;font-weight:700">🌐 Ambil finding lewat API</summary>
          <form method="post" action="/api/load" style="margin-top:10px">
            <label>Server Nessus<select name="server_id" required>{srv_options or '<option value="">— belum ada server —</option>'}</select></label>
            <div style="margin-top:10px"><button class="btn primary">🔄 Load scan</button></div>
          </form>
          <p class="muted small">Kelola server di menu <a href="/servers">Server Nessus</a>.</p>
        </details>
      </div></div>
    <div class="card"><h2>Sumber tersimpan</h2>
      <table><thead><tr><th>ID</th><th>Nama</th><th>Sumber</th><th>Temuan</th><th></th></tr></thead>
      <tbody>{srows or '<tr><td colspan="5" class="muted">Belum ada.</td></tr>'}</tbody></table></div>
    <div class="card"><h2>Laporan</h2><ul>{rrows or '<li class="muted">Belum ada laporan.</li>'}</ul></div>''')

# ---------------------------------------------------------------- sources
def save_findings(source_id, items):
    """Simpan finding mentah dan hasil pemetaan rulebook tanpa mengubah evidence asli."""
    names = list(dict.fromkeys(str(f.get("plugin_name") or "") for f in items))
    mapped = map_many(names)
    # Fuzzy matching hanya dijalankan untuk plugin yang belum cocok secara exact/normalized.
    for name in names:
        if (mapped.get(name) or {}).get("confidence") == "none":
            mapped[name] = match_plugin(name)
    with db() as c:
        c.execute("DELETE FROM findings WHERE source_id=?", (source_id,))
        for f in items:
            name = str(f.get("plugin_name") or "")[:300]
            m = mapped.get(name, {}) or {}
            hosts = f.get("hosts") or []
            outputs = f.get("outputs") or f.get("output_by_host") or {}
            if not isinstance(outputs, dict):
                outputs = {}
            output = str(f.get("output") or "")[:4000]
            if not output and outputs:
                output = str(next(iter(outputs.values()), "") or "")[:4000]
            c.execute("""INSERT INTO findings
                (source_id,plugin_id,plugin_name,severity,host_count,hosts_json,ports_json,
                 synopsis,description,solution,cvss,plugin_family,risk_factor,cve,see_also,output,
                 output_by_host_json,matched,finding_name_en,finding_name_id,rulebook_severity,
                 cvss_v4_score,cvss_v4_vector,description_id,impact_id,recommendation_id,
                 owasp_category,references_text,software_name,rulebook_confidence)
                VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
                (source_id, str(f.get("plugin_id") or ""), name,
                 max(0, min(4, int(f.get("severity") or 0))), max(0, int(f.get("host_count") or len(hosts))),
                 json.dumps(hosts), json.dumps(f.get("ports") or []),
                 (f.get("synopsis") or "")[:4000], (f.get("description") or "")[:8000],
                 (f.get("solution") or "")[:6000], str(f.get("cvss") or "")[:60],
                 (f.get("plugin_family") or "")[:200], (f.get("risk_factor") or "")[:30],
                 (f.get("cve") or "")[:4000], (f.get("see_also") or "")[:4000], output,
                 json.dumps(outputs, ensure_ascii=False),
                 int(bool(m.get("finding_name_en"))), str(m.get("finding_name_en") or ""),
                 str(m.get("finding_name_id") or ""), str(m.get("severity") or ""),
                 float(m.get("cvss_v4_score") or 0), str(m.get("cvss_v4_vector") or ""),
                 str(m.get("description_id") or ""), str(m.get("impact_id") or ""),
                 str(m.get("recommendation_id") or ""), str(m.get("owasp_category") or ""),
                 str(m.get("references") or ""), str(m.get("software_name") or ""),
                 str(m.get("confidence") or "none")))
        c.execute("UPDATE sources SET finding_count=? WHERE id=?", (len(items), source_id))


def make_source(kind, name, parsed, findings=None):
    with db() as c:
        cur = c.execute("""INSERT INTO sources(kind,name,targets,host_count,finding_count,scanned_at,created_at)
            VALUES (?,?,?,?,?,?,?)""",
            (kind, name[:200], (parsed.get("targets") or "")[:500],
             int(parsed.get("host_count") or 0), len(findings or parsed.get("findings") or []),
             (parsed.get("scanned_at") or "")[:80], now()))
        sid = cur.lastrowid
    save_findings(sid, findings if findings is not None else parsed.get("findings") or [])
    return sid


@app.route("/upload", methods=["POST"])
def upload():
    f = request.files.get("file")
    if not f or not f.filename:
        return redirect(url_for("home"))
    blob = f.read()
    try:
        parsed = parse_nessus(blob)
    except (NessusFileError, Exception) as exc:
        return render(f'<div class="msg err">{escape(str(exc)[:300])}</div>'
                      '<p><a href="/">← Kembali</a></p>')
    sid = make_source("upload", f.filename, parsed)
    return redirect(url_for("summary", sid=sid))


@app.route("/servers", methods=["GET", "POST"])
def servers(msg=""):
    if request.method == "POST" and request.form.get("name"):
        name = request.form.get("name", "").strip()
        url = request.form.get("base_url", "").strip()
        ak = request.form.get("access_key", "<REDACTED>").strip()
        sk = request.form.get("secret_key", "<REDACTED>").strip()
        if name and url and ak and sk:
            with db() as c:
                c.execute("""INSERT INTO servers
                    (name,base_url,access_key_enc,secret_key_enc,created_at)
                    VALUES (?,?,?,?,?)""", (name, url, enc(ak), enc(sk), now()))
            msg = '<div class="msg ok">Server ditambahkan.</div>'
    with db() as c:
        rows = c.execute("SELECT id,name,base_url,created_at FROM servers ORDER BY id").fetchall()
    trs = "".join(
        f'<tr><td>{r["id"]}</td><td>{escape(r["name"])}</td><td>{escape(r["base_url"])}</td>'
        f'<td><form method="post" action="/servers/delete" style="margin:0" '
        f'onsubmit="return confirm(\'Hapus server ini?\');">'
        f'<input type="hidden" name="sid" value="{r["id"]}">'
        f'<button class="btn danger" type="submit">Hapus</button></form></td></tr>'
        for r in rows)
    return render(f'''{msg}<div class="card"><h2>Server Nessus</h2>
      <form method="post"><div class="grid">
        <label>Nama<input name="name" required></label>
        <label>Base URL<input name="base_url" placeholder="https://nessus:8834" required></label>
        <label>Access key<input name="access_key" required></label>
        <label>Secret key<input type="password" name="secret_key" required></label></div>
        <div style="margin-top:10px"><button class="btn primary">Tambah server</button></div></form></div>
      <div class="card"><table><thead><tr><th>ID</th><th>Nama</th><th>URL</th><th>Aksi</th></tr></thead>
      <tbody>{trs or '<tr><td colspan="4" class="muted">Belum ada server.</td></tr>'}</tbody></table></div>
      <p><a href="/">← Home</a></p>''')


@app.route("/servers/delete", methods=["POST"])
def servers_delete():
    sid = int(request.form.get("sid") or 0)
    if sid:
        with db() as c:
            c.execute("DELETE FROM servers WHERE id=?", (sid,))
    return servers('<div class="msg ok">Server dihapus.</div>')


@app.route("/api/load", methods=["POST"])
def api_load():
    sid = int(request.form.get("server_id") or 0)
    with db() as c:
        s = c.execute("SELECT * FROM servers WHERE id=?", (sid,)).fetchone()
    if not s:
        return redirect(url_for("home"))
    try:
        verify_tls = ENV_CFG.get("NESSUS_VERIFY_TLS", "true").lower() not in ("0", "false", "no", "off")
        client = NessusClient(s["base_url"], access_key=dec(s["access_key_enc"]),
                              secret_key=dec(s["secret_key_enc"]), verify_ssl=verify_tls)
        client.login()
        scans = client.scans()
    except Exception as exc:
        return render(f'<div class="msg err">{escape(str(exc)[:300])}</div><p><a href="/">← Kembali</a></p>')
    rows = "".join(
        f'<label style="display:flex;gap:8px;align-items:center;margin:5px 0">'
        f'<input type="checkbox" name="scan_ids" value="{x["scan_id"]}" style="width:auto">'
        f'<span>{escape(x["name"])} <span class="muted small">#{x["scan_id"]} · '
        f'{escape(x["status"])}</span></span></label>' for x in scans)
    return render(f'''<div class="card"><div class="row"><h2>Pilih scan</h2>
      <span class="muted small">{len(scans)} scan ditemukan</span></div>
      <form method="post" action="/api/import">
        <input type="hidden" name="server_id" value="{sid}">
        {rows or '<p class="muted">Tidak ada scan.</p>'}
        <div style="margin-top:14px"><button class="btn primary">Ambil finding &amp; lanjut →</button></div>
      </form></div><p><a href="/">← Kembali</a></p>''')


@app.route("/api/import", methods=["POST"])
def api_import():
    sid = int(request.form.get("server_id") or 0)
    ids = [int(x) for x in request.form.getlist("scan_ids") if x.isdigit()]
    with db() as c:
        s = c.execute("SELECT * FROM servers WHERE id=?", (sid,)).fetchone()
    if not s or not ids:
        return redirect(url_for("home"))
    verify_tls = ENV_CFG.get("NESSUS_VERIFY_TLS", "true").lower() not in ("0", "false", "no", "off")
    client = NessusClient(s["base_url"], access_key=dec(s["access_key_enc"]),
                          secret_key=dec(s["secret_key_enc"]), verify_ssl=verify_tls)
    client.login()
    aggregated, names, hosts = {}, [], set()
    enrich_limit = max(0, int(ENV_CFG.get("NESSUS_API_ENRICH_LIMIT", "150") or 150))
    enriched_count = 0
    for scan_id in ids[:20]:
        try:
            r = client.scan_findings(scan_id)
        except Exception as exc:
            app.logger.warning("Gagal membaca ringkasan scan %s: %s", scan_id, exc)
            continue
        info = r.get("scan") or {}
        names.append(info.get("name") or f"Scan {scan_id}")
        hosts |= set(x.strip() for x in str(info.get("targets") or "").split(",") if x.strip())
        for base_item in r.get("findings") or []:
            item = dict(base_item)
            pid = str(item.get("plugin_id") or "")
            # Detail plugin diambil per plugin dengan batas eksplisit agar API Nessus tidak dibanjiri.
            if pid and enriched_count < enrich_limit:
                try:
                    detail = client.plugin_output(scan_id, int(pid))
                    enriched_count += 1
                    for field in ("plugin_name", "severity", "risk_factor", "synopsis", "description",
                                  "solution", "cvss", "cve", "see_also"):
                        if detail.get(field) not in (None, ""):
                            item[field] = detail[field]
                    item["hosts"] = detail.get("hosts") or []
                    item["ports"] = detail.get("ports") or []
                    outputs_by_host = {}
                    for output_row in detail.get("outputs") or []:
                        if not isinstance(output_row, dict):
                            continue
                        host_names = []
                        for key in ("hostname", "host_ip"):
                            if output_row.get(key): host_names.append(str(output_row[key]))
                        for host_row in output_row.get("hosts") or []:
                            if isinstance(host_row, dict):
                                h = host_row.get("hostname") or host_row.get("host_ip")
                                if h: host_names.append(str(h))
                            elif host_row: host_names.append(str(host_row))
                        nested_ports = output_row.get("ports") or {}
                        if isinstance(nested_ports, dict):
                            for port_label, entries in nested_ports.items():
                                for entry in (entries if isinstance(entries, list) else [entries]):
                                    if not isinstance(entry, dict):
                                        continue
                                    host = entry.get("hostname") or entry.get("host_ip")
                                    evidence = (entry.get("plugin_output") or entry.get("output") or
                                                entry.get("data") or "")
                                    if host and evidence:
                                        outputs_by_host[str(host)] = str(evidence)[:4000]
                                    if host: host_names.append(str(host))
                        text_value = (output_row.get("plugin_output") or output_row.get("output") or
                                      output_row.get("data") or output_row.get("description") or
                                      json.dumps(output_row, ensure_ascii=False))
                        for h in host_names:
                            outputs_by_host.setdefault(h, str(text_value)[:4000])
                    item["outputs"] = outputs_by_host
                    if outputs_by_host:
                        item["output"] = next(iter(outputs_by_host.values()))
                    item["host_count"] = max(int(item.get("host_count") or 0), len(item["hosts"]))
                except Exception as exc:
                    app.logger.warning("Enrichment plugin %s pada scan %s gagal: %s", pid, scan_id, exc)
            key = (pid, str(item.get("plugin_name") or ""))
            if key not in aggregated:
                aggregated[key] = item
            else:
                current = aggregated[key]
                for field in ("hosts", "ports"):
                    current[field] = list(dict.fromkeys((current.get(field) or []) + (item.get(field) or [])))
                current["host_count"] = max(int(current.get("host_count") or 0),
                                            len(current.get("hosts") or []), int(item.get("host_count") or 0))
                for field in ("outputs",):
                    current[field] = {**(current.get(field) or {}), **(item.get(field) or {})}
                for field in ("synopsis", "description", "solution", "cvss", "cve", "see_also", "risk_factor"):
                    if not current.get(field) and item.get(field): current[field] = item[field]
    all_items = list(aggregated.values())
    parsed = {"name": " + ".join(names)[:200], "targets": ", ".join(sorted(hosts))[:500],
              "host_count": len(hosts), "scanned_at": now(),
              "api_enriched_plugins": enriched_count, "api_enrichment_limit": enrich_limit}
    source_id = make_source("api", parsed["name"], parsed, all_items)
    return redirect(url_for("summary", sid=source_id))

# ---------------------------------------------------------------- summary
@app.route("/summary/<int:sid>", methods=["GET", "POST"])
def summary(sid):
    if request.method == "POST":
        if request.form.get("action") == "remove_info":
            key = f"default_unchecked:{sid}"
            with db() as c:
                info = c.execute(
                    "SELECT id,plugin_id FROM findings WHERE source_id=? AND severity=0",
                    (sid,)).fetchall()
                c.executemany("DELETE FROM selected WHERE source_id=? AND finding_id=?",
                              [(sid, r["id"]) for r in info])
                g = c.execute("SELECT value FROM meta WHERE key='default_unchecked'").fetchone()
                try:
                    skip = set(json.loads(g[0] if g else "[]"))
                except Exception:
                    skip = set(DEFAULT_UNCHECKED)
                skip.update(str(r["plugin_id"]) for r in info)
                c.execute("DELETE FROM meta WHERE key=?", (key,))
                c.execute("INSERT INTO meta(key,value) VALUES (?,?)",
                          (key, json.dumps(sorted(skip))))
            return redirect(url_for("summary", sid=sid, removed=len(info)))
        checked = {int(x) for x in request.form.getlist("finding_ids") if x.isdigit()}
        with db() as c:
            if not c.execute("SELECT 1 FROM sources WHERE id=?", (sid,)).fetchone():
                abort(404)
            c.execute("DELETE FROM selected WHERE source_id=?", (sid,))
            valid_ids = {r[0] for r in c.execute(
                "SELECT id FROM findings WHERE source_id=?", (sid,)).fetchall()}
            c.executemany("INSERT INTO selected(source_id,finding_id) VALUES (?,?)",
                          [(sid, fid) for fid in checked if fid in valid_ids])
        return redirect(url_for("group", sid=sid))
    with db() as c:
        src = c.execute("SELECT * FROM sources WHERE id=?", (sid,)).fetchone()
        if not src:
            abort(404)
        rows = c.execute("SELECT * FROM findings WHERE source_id=? ORDER BY severity DESC,plugin_name",
                         (sid,)).fetchall()
    skip = uncheck_ids(sid)
    trs = "".join(
        f'<tr><td><input type="checkbox" name="finding_ids" value="{r["id"]}" '
        f'style="width:auto" {"checked" if str(r["plugin_id"]) not in skip else ""}></td>'
        f'<td class="small muted">{escape(r["plugin_id"])}</td>'
        f'<td>{escape(r["plugin_name"])}</td><td>{r["severity"]}</td><td>{r["host_count"]}</td></tr>'
        for r in rows)
    removed = request.args.get("removed", "")
    msg = (f'<div class="msg ok">Removed {escape(removed)} temuan severity Info dari seleksi.</div>'
           if removed.isdigit() else "")
    scope = f'''<div class="card" style="background:var(--card2);margin:14px 0">
      <h3>Ruang Lingkup</h3><div class="grid">
        <div><span class="muted small">Sumber</span><div>{escape(src["name"])} <span class="muted small">({escape(src["kind"])})</span></div></div>
        <div><span class="muted small">Target</span><div>{escape(src["targets"] or "-")}</div></div>
        <div><span class="muted small">Jumlah host</span><div>{src["host_count"]}</div></div>
        <div><span class="muted small">Jumlah temuan</span><div>{src["finding_count"]}</div></div>
        <div><span class="muted small">Waktu scan</span><div>{escape(src["scanned_at"] or "-")}</div></div>
        <div><span class="muted small">Diimpor</span><div>{escape(src["created_at"] or "-")}</div></div>
      </div></div>'''
    matched_count = sum(1 for r in rows if r["matched"])
    rulebook_panel = f'''<div class="card" style="background:var(--card2);margin:12px 0">
      <div class="row"><h3>Rulebook VA v4</h3><span class="muted small">Pemetaan deterministik · tanpa AI</span></div>
      <div class="grid"><div><b>{matched_count}</b><div class="muted small">Finding terpetakan</div></div>
      <div><b>{len(rows)-matched_count}</b><div class="muted small">Belum terpetakan</div></div>
      <div><b>{round(matched_count/len(rows)*100) if rows else 0}%</b><div class="muted small">Cakupan rulebook</div></div></div>
      <p class="muted small">Rulebook memberi deskripsi, dampak, rekomendasi, severity, CVSS v4, OWASP dan referensi yang sudah dikurasi. Pemetaan tidak memanggil AI.</p>
      <a class="btn sm" href="/rulebook">Lihat rulebook dan status pemetaan →</a>
    </div>'''
    return render(f'''<div class="card"><div class="row"><h2>Ringkasan temuan</h2>
      <span class="muted small">#{sid} · {len(rows)} finding</span></div>
      {scope}
      {rulebook_panel}
      <div class="actions"><a class="btn" href="/summary/{sid}/consolidation">Pratinjau konsolidasi v7</a><a class="btn" href="/download-docx/{sid}">Unduh DOCX</a></div>
      <p class="muted small">Temuan inventarisasi/informatif tidak dicentang secara default. Centang yang akan dibawa ke pengelompokan.</p>
      {msg}<form method="post">
      <div class="actions" style="margin:14px 0">
        <button class="btn primary">Lanjut ke pengelompokan →</button>
        <button class="btn danger" name="action" value="remove_info"
          title="Batalkan centang semua temuan severity Info pada sumber ini">Remove Severity Info</button>
      </div>
      <table><thead><tr><th></th><th>Plugin ID</th><th>Nama plugin</th><th>Severity</th><th>Host</th></tr></thead>
      <tbody>{trs or '<tr><td colspan="5" class="muted">Tidak ada temuan.</td></tr>'}</tbody></table>
      </form></div>
      <p><a href="/">← Home</a></p>''')


# ---------------------------------------------------------------- grouping
@app.route("/group/<int:sid>", methods=["GET", "POST"])
def group(sid):
    if request.method == "POST":
        action = request.form.get("action", "")
        with db() as c:
            if not c.execute("SELECT 1 FROM sources WHERE id=?", (sid,)).fetchone():
                abort(404)
            if action == "assign":
                try:
                    gid = int(request.form.get("group_id") or 0)
                except (TypeError, ValueError):
                    gid = 0
                ids = list(dict.fromkeys(int(x) for x in request.form.getlist("finding_ids") if x.isdigit()))
                if not c.execute("SELECT 1 FROM groups WHERE id=?", (gid,)).fetchone():
                    abort(400, "Grup tidak valid")
                valid_ids = {r[0] for r in c.execute(
                    """SELECT s.finding_id FROM selected s JOIN findings f ON f.id=s.finding_id
                    WHERE s.source_id=? AND f.source_id=?""", (sid, sid)).fetchall()}
                for fid in ids:
                    if fid not in valid_ids:
                        continue
                    c.execute("DELETE FROM group_findings WHERE finding_id=?", (fid,))
                    c.execute("INSERT OR IGNORE INTO group_findings(group_id,finding_id) VALUES (?,?)",
                              (gid, fid))
            elif action == "unassign":
                try:
                    fid = int(request.form.get("finding_id") or 0)
                except (TypeError, ValueError):
                    fid = 0
                c.execute("""DELETE FROM group_findings WHERE finding_id=? AND finding_id IN
                    (SELECT id FROM findings WHERE source_id=?)""", (fid, sid))
        return redirect(url_for("group", sid=sid))
    with db() as c:
        src = c.execute("SELECT * FROM sources WHERE id=?", (sid,)).fetchone()
        if not src:
            abort(404)
        groups = c.execute("""SELECT g.id,g.name,g.examples, COALESCE(n.severity,'') AS severity,
            COALESCE(n.description,'') AS description, COALESCE(n.impact,'') AS impact,
            COALESCE(n.recommendation,'') AS recommendation, COALESCE(n.owasp,'') AS owasp,
            COALESCE(n.references_text,'') AS references_text
            FROM groups g LEFT JOIN group_narratives n
            ON n.group_id=g.id AND n.source_id=? ORDER BY g.id""", (sid,)).fetchall()
        selected = c.execute("""SELECT f.* FROM findings f JOIN selected s ON s.finding_id=f.id
            WHERE s.source_id=? AND f.source_id=? ORDER BY f.severity DESC,f.plugin_name""", (sid, sid)).fetchall()
        assigned = {r["finding_id"]: r["group_id"] for r in c.execute(
            "SELECT gf.finding_id,gf.group_id FROM group_findings gf "
            "JOIN findings f ON f.id=gf.finding_id WHERE f.source_id=?", (sid,))}
        correlation_summaries = c.execute("""SELECT cc.id,cc.group_id,cc.title,cc.confidence,cc.status,
            COUNT(ccf.finding_id) AS finding_count FROM correlation_cases cc
            LEFT JOIN correlation_case_findings ccf ON ccf.case_id=cc.id
            WHERE cc.source_id=? GROUP BY cc.id ORDER BY cc.id DESC""", (sid,)).fetchall()
    template_options = '<option value="">— pilih kategori —</option>' + "".join(
        f'<option value="{escape(name)}">{escape(name)}</option>' for name, _ in GROUP_TEMPLATE)
    group_cards = []
    for g in groups:
        items = [f for f in selected if assigned.get(f["id"]) == g["id"]]
        rows = "".join(
            f'<tr><td class="small muted">{escape(f["plugin_id"])}</td>'
            f'<td>{escape(f["plugin_name"])}</td>'
            f'<td><form method="post" style="margin:0"><input type="hidden" name="action" value="unassign">'
            f'<input type="hidden" name="finding_id" value="{f["id"]}">'
            f'<button class="btn sm">Keluarkan</button></form></td></tr>' for f in items)
        existing_cases = [x for x in correlation_summaries if x["group_id"] == g["id"]]
        case_summary_html = "".join(
            f'<div class="small" style="margin:4px 0">{escape(x["title"])} · {x["finding_count"]} plugin · '
            f'{x["confidence"]:.0%} · {"Disetujui" if x["status"] == "approved" else "Menunggu review"}</div>'
            for x in existing_cases)
        group_cards.append(f'''<div class="card"><div class="row"><h3>{escape(g["name"])}</h3>
          <span class="muted small">{len(items)} temuan</span></div>
          {f'<p class="muted small" style="margin:0 0 8px">Contoh: {escape(g["examples"])}</p>' if g["examples"] else ''}
          {f'<div class="card" style="margin:8px 0"><b class="small">Korelasi tersimpan</b>{case_summary_html}</div>' if existing_cases else ''}
          <button type="button" class="btn sm primary" onclick="recFindings({g["id"]})">✨ Rekomendasi temuan (AI)</button>
          <div id="tok-{g["id"]}" class="muted small" style="margin-top:6px"></div>
          <div id="rec-{g["id"]}"></div>
          <button type="button" class="btn sm" style="margin-top:8px" onclick="correlateFindings({g["id"]})">🧠 Analisis root cause & korelasi</button>
          <div id="corr-{g["id"]}" style="margin-top:8px"></div>
          <table style="margin-top:10px"><thead><tr><th>Plugin ID</th><th>Nama temuan</th><th></th></tr></thead>
          <tbody>{rows or '<tr><td colspan="3" class="muted">Belum ada temuan.</td></tr>'}</tbody></table></div>''')
    opts = "".join(f'<option value="{g["id"]}">{escape(g["name"])}</option>' for g in groups)
    unassigned = [f for f in selected if f["id"] not in assigned]
    urows = "".join(
        f'<label style="display:flex;gap:8px;align-items:center;justify-content:space-between;'
        f'margin:4px 0;padding:4px 0">'
        f'<span style="display:flex;gap:8px;align-items:center">'
        f'<input type="checkbox" name="finding_ids" value="{f["id"]}" style="width:auto">'
        f'<span class="small">{escape(f["plugin_name"])}</span></span>'
        f'<span class="muted small">Plugin {escape(f["plugin_id"])}</span></label>'
        for f in unassigned)
    return render(f'''<div class="card"><h2>Load kategori</h2>
      <div style="display:flex;gap:8px;flex-wrap:wrap;align-items:end">
        <label style="flex:1;min-width:260px">Template kategori
          <select id="tplSelect">{template_options}</select></label>
        <button type="button" class="btn primary" onclick="loadTemplate()">📋 Load kategori</button>
        <span id="tplMsg" class="muted small" style="align-self:center"></span>
      </div></div>
    {''.join(group_cards) or '<div class="card muted">Belum ada kategori. Load salah satu template di atas.</div>'}
    <div class="card"><div class="row"><h2>Temuan yang belum dikelompokkan</h2>
      <span class="muted small">{len(unassigned)} plugin</span></div>
      <form method="post"><input type="hidden" name="action" value="assign">
        <label>Grup tujuan<select name="group_id" required>{opts or '<option value="">— belum ada grup —</option>'}</select></label>
        {urows or '<p class="muted small">Semua temuan sudah dikelompokkan.</p>'}
        <div style="margin-top:10px"><button class="btn primary">Masukkan ke grup</button></div></form></div>
    <div class="card"><a class="btn primary" href="/group/{sid}/detail">Lanjut ke penilaian →</a></div>
    <script>
    async function loadTemplate(){{
      const m=document.getElementById('tplMsg');
      const name=document.getElementById('tplSelect').value;
      if(!name){{m.textContent='Pilih kategori dulu.';return;}}
      m.textContent='Memuat…';
      try{{
        const r=await fetch('/group/{sid}/template',{{method:'POST',
          headers:{{'Content-Type':'application/x-www-form-urlencoded'}},
          body:'name='+encodeURIComponent(name)}});
        const d=await r.json();if(!d.ok)throw new Error(d.error||'Gagal');
        m.textContent=d.name+': '+d.action+'.';location.reload();
      }}catch(e){{m.textContent=e.message;}}
    }}
    async function recFindings(gid){{
      const box=document.getElementById('rec-'+gid);
      box.innerHTML='<div class="muted small">Meminta rekomendasi…</div>';
      try{{
        const r=await fetch('/group/{sid}/recommend/'+gid,{{method:'POST'}});
        const d=await r.json();if(!d.ok)throw new Error(d.error||'Gagal');
        const items=d.items||[];
        const tok=document.getElementById('tok-'+gid);if(tok&&d.tokens)tok.textContent='Token: '+d.tokens;
        box.innerHTML='<div class="muted small">Token: '+(d.tokens||'-')+'</div>' + (items.length
          ? '<div class="card" style="margin-top:10px"><div class="small"><b>Rekomendasi AI</b> — centang temuan yang akan dimasukkan:</div>'
            + items.map(x=>'<label style="display:flex;gap:8px;align-items:center;margin:4px 0">'
              +'<input type="checkbox" class="rec-find" value="'+x.id+'" checked style="width:auto">'
              +'<span>'+x.plugin_name+' <span class="muted small">Plugin '+x.plugin_id+'</span></span></label>').join('')
            + '<div style="margin-top:8px"><button class="btn sm primary" onclick="addRec('+gid+')">Tambahkan yang dipilih</button></div></div>'
          : '<div class="muted small" style="margin-top:8px">AI tidak menemukan temuan yang cocok.</div>');
      }}catch(e){{box.innerHTML='<div class="msg err">'+e.message+'</div>';}}
    }}
    function addRec(gid){{
      const ids=[...document.querySelectorAll('#rec-'+gid+' .rec-find:checked')].map(x=>x.value);
      if(!ids.length)return alert('Pilih minimal satu temuan.');
      const f=document.createElement('form');f.method='post';f.action='/group/{sid}';
      const add=(n,v)=>{{const i=document.createElement('input');i.type='hidden';i.name=n;i.value=v;f.appendChild(i);}};
      add('action','assign');add('group_id',gid);ids.forEach(v=>add('finding_ids',v));
      document.body.appendChild(f);f.submit();
    }}
    async function correlateFindings(gid){{
      const box=document.getElementById('corr-'+gid);
      box.innerHTML='<div class="muted small">Menganalisis kesamaan akar masalah…</div>';
      try{{
        const r=await fetch('/group/{sid}/correlate/'+gid,{{method:'POST'}});
        const d=await r.json(); if(!d.ok)throw new Error(d.error||'Analisis gagal');
        if(!d.cases.length){{box.innerHTML='<div class="muted small">Tidak ditemukan kelompok multi-plugin yang cukup kuat. Temuan tetap terpisah.</div>';return;}}
        box.innerHTML='<div class="small"><b>Usulan korelasi AI — perlu persetujuan assessor</b></div>'+d.cases.map(c=>
          '<div class="card" style="margin-top:8px"><b>'+escHtml(c.title)+'</b>'+
          '<div class="muted small">Root cause: '+escHtml(c.root_cause)+'</div>'+
          '<div class="small">Deskripsi: '+escHtml(c.description)+'</div>'+
          '<div class="small">Dampak: '+escHtml(c.impact)+'</div>'+
          '<div class="small">Rekomendasi: '+escHtml(c.recommendation)+'</div>'+
          '<div class="small">Alasan: '+escHtml(c.rationale)+'</div>'+
          '<div class="muted small">Keyakinan: '+Math.round(c.confidence*100)+'% · '+c.findings.length+' plugin</div>'+
          '<div class="small">'+c.findings.map(f=>'Plugin '+escHtml(f.plugin_id)+' — '+escHtml(f.plugin_name)).join('<br>')+'</div>'+
          '<form method="post" action="/group/{sid}/correlation/'+c.id+'/approve" style="margin-top:8px">'+
          '<button class="btn sm primary">Setujui sebagai sub-finding</button></form></div>').join('');
      }}catch(e){{box.innerHTML='<div class="msg err">'+escHtml(e.message)+'</div>';}}
    }}
    function escHtml(v){{return String(v??'').replace(/[&<>"']/g,c=>({{'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}}[c]));}}
    </script>
    <p><a href="/summary/{sid}">← Kembali ke ringkasan</a></p>''')


@app.route("/group/<int:sid>/detail", methods=["GET", "POST"])
def group_detail(sid):
    if request.method == "POST":
        action = request.form.get("action", "")
        with db() as c:
            if not c.execute("SELECT 1 FROM sources WHERE id=?", (sid,)).fetchone():
                abort(404)
            if action == "save_group":
                try:
                    gid = int(request.form.get("group_id") or 0)
                except (TypeError, ValueError):
                    gid = 0
                if gid:
                    if not c.execute("SELECT 1 FROM groups WHERE id=?", (gid,)).fetchone():
                        abort(404)
                    c.execute("""INSERT INTO group_narratives
                        (source_id,group_id,severity,description,impact,recommendation,owasp,references_text,updated_at)
                        VALUES (?,?,?,?,?,?,?,?,?)
                        ON CONFLICT(source_id,group_id) DO UPDATE SET
                        severity=excluded.severity, description=excluded.description,
                        impact=excluded.impact, recommendation=excluded.recommendation,
                        owasp=excluded.owasp, references_text=excluded.references_text,
                        updated_at=excluded.updated_at""",
                        (sid, gid, request.form.get("severity", "")[:30],
                         request.form.get("description", "")[:12000], request.form.get("impact", "")[:8000],
                         request.form.get("recommendation", "")[:8000], request.form.get("owasp", "")[:200],
                         request.form.get("references", "")[:4000], now()))
            elif action == "generate":
                return redirect(url_for("report", sid=sid))
        return redirect(url_for("group_detail", sid=sid))
    with db() as c:
        src = c.execute("SELECT * FROM sources WHERE id=?", (sid,)).fetchone()
        if not src:
            abort(404)
        groups = c.execute("""SELECT g.id,g.name,g.examples, COALESCE(n.severity,'') AS severity,
            COALESCE(n.description,'') AS description, COALESCE(n.impact,'') AS impact,
            COALESCE(n.recommendation,'') AS recommendation, COALESCE(n.owasp,'') AS owasp,
            COALESCE(n.references_text,'') AS references_text
            FROM groups g LEFT JOIN group_narratives n
            ON n.group_id=g.id AND n.source_id=? ORDER BY g.id""", (sid,)).fetchall()
    cards = []
    for g in groups:
        cards.append(f'''<div class="card"><div class="row"><h3>{escape(g["name"])}</h3>
          <span id="tok-{g["id"]}" class="muted small"></span></div>
          <form method="post"><input type="hidden" name="action" value="save_group">
            <input type="hidden" name="group_id" value="{g["id"]}">
            <div class="grid">
              <label>Severity<input name="severity" value="{escape(g["severity"] or "")}"></label>
              <label>OWASP<input name="owasp" value="{escape(g["owasp"] or "")}"></label></div>
            <label>Deskripsi ancaman<textarea name="description" rows="3">{escape(g["description"] or "")}</textarea></label>
            <label>Dampak / risiko<textarea name="impact" rows="2">{escape(g["impact"] or "")}</textarea></label>
            <label>Rekomendasi<textarea name="recommendation" rows="2">{escape(g["recommendation"] or "")}</textarea></label>
            <label>Referensi<input name="references" value="{escape(g["references_text"] or "")}"></label>
            <div class="actions" style="margin-top:10px"><button class="btn sm primary">Simpan narasi</button>
              <button type="button" class="btn sm" onclick="aiGroup({g["id"]})">✨ Generate AI</button></div></form></div>''')
    return render(f'''<div class="card"><div class="row"><h2>Penilaian & narasi temuan</h2>
      <span class="muted small">{escape(src["name"])}</span></div>
      <p class="muted small">Isi severity, OWASP, deskripsi, dampak, rekomendasi, dan referensi per kategori.</p></div>
    {''.join(cards) or '<div class="card muted">Belum ada kategori.</div>'}
    <div class="card"><form method="post"><input type="hidden" name="action" value="generate">
      <button class="btn primary">📄 Generate report</button></form></div>
    <script>
    async function aiGroup(id){{
      const btn=document.querySelector('button[onclick="aiGroup('+id+')"]');
      btn.textContent='Meminta AI…';
      try{{
        const r=await fetch('/group/{sid}/ai/'+id,{{method:'POST'}});const d=await r.json();
        if(!d.ok)throw new Error(d.error||'Gagal');
        const f=btn.closest('form');
        ['severity','description','impact','recommendation','owasp','references'].forEach(k=>{{
          const el=f.querySelector('[name="'+k+'"]');if(el&&d[k]!==undefined)el.value=d[k];}});
        const tok=document.getElementById('tok-'+id);if(tok&&d.tokens)tok.textContent='Token: '+d.tokens;
        btn.textContent='✨ Generate AI';
      }}catch(e){{btn.textContent='✨ Generate AI';alert(e.message);}}
    }}
    </script>
    <p><a href="/group/{sid}">← Kembali ke pengelompokan</a></p>''')


GROUP_TEMPLATE = [
    ('Kerentanan Perangkat Lunak', 'CVE, remote code execution, buffer overflow'),
    ('Patch dan Pembaruan Keamanan', 'Missing security updates, outdated software'),
    ('Konfigurasi Keamanan', 'Misconfiguration, insecure settings'),
    ('Keamanan Layanan dan Port', 'Open ports, insecure services, unnecessary services'),
    ('Enkripsi dan Sertifikat Digital', 'SSL/TLS weak cipher, expired certificate, weak protocol'),
    ('Autentikasi dan Kontrol Akses', 'Weak password policy, anonymous access, default credentials'),
    ('Informasi dan Eksposur Sistem', 'Information disclosure, banner disclosure, directory listing'),
    ('Kepatuhan dan Hardening Sistem', 'CIS benchmark, security baseline, hardening gaps'),
]


@app.route("/group/<int:sid>/template", methods=["POST"])
def group_template(sid):
    name = request.form.get("name", "").strip()
    if request.is_json:
        name = str((request.get_json(silent=True) or {}).get("name") or "").strip()
    examples = dict(GROUP_TEMPLATE).get(name)
    if not examples:
        return {"ok": False, "error": "Kategori template tidak dikenal"}, 400
    with db() as c:
        if not c.execute("SELECT 1 FROM sources WHERE id=?", (sid,)).fetchone():
            abort(404)
        row = c.execute("SELECT examples FROM groups WHERE name=?", (name,)).fetchone()
        if not row:
            c.execute("INSERT INTO groups(name,examples,created_at) VALUES (?,?,?)",
                      (name, examples, now()))
            action = "dibuat"
        elif not (row["examples"] or "").strip():
            c.execute("UPDATE groups SET examples=? WHERE name=?", (examples, name))
            action = "contoh diperbarui"
        else:
            action = "sudah ada"
    return {"ok": True, "name": name, "action": action}


@app.route("/group/<int:sid>/recommend/<int:gid>", methods=["POST"])
def group_recommend(sid, gid):
    with db() as c:
        if not c.execute("SELECT 1 FROM sources WHERE id=?", (sid,)).fetchone():
            abort(404)
        g = c.execute("SELECT * FROM groups WHERE id=?", (gid,)).fetchone()
        rows = c.execute("""SELECT f.* FROM findings f JOIN selected s ON s.finding_id=f.id
            WHERE s.source_id=? AND f.source_id=? ORDER BY f.severity DESC,f.plugin_name""", (sid, sid)).fetchall()
        taken = {r["finding_id"] for r in c.execute("""SELECT gf.finding_id
            FROM group_findings gf JOIN findings f ON f.id=gf.finding_id
            WHERE gf.group_id<>? AND f.source_id=?""", (gid, sid))}
    if not g:
        return {"ok": False, "error": "Grup tidak ditemukan"}
    cand = [r for r in rows if r["id"] not in taken]
    if not cand:
        return {"ok": True, "items": [], "tokens": "0 in · 0 out · 0 total"}
    if not AI_BASE or not AI_KEY:
        return {"ok": False, "error": "Gateway AI belum dikonfigurasi"}
    listing = "\n".join(
        f'{r["id"]}|{r["plugin_id"]}|{r["plugin_name"]}|{(r["description"] or "")[:300]}'
        for r in cand[:300])
    prompt = ("Pilih ID temuan dari daftar yang paling sesuai dengan grup berikut. "
              "Balas HANYA JSON array of integer ID, maksimal 12, hanya ID yang ada di daftar.\n\n"
              f"GRUP: {g['name']}\nCONTOH TEMUAN: {g['examples'] or '-'}\n\n"
              f"DATA (id|plugin_id|nama|deskripsi):\n{listing or '- kosong -'}")
    payload = json.dumps({"model": AI_MODEL, "temperature": 0.1, "max_tokens": 1200,
        "messages": [{"role": "system", "content": "Jawab hanya JSON array angka."},
                     {"role": "user", "content": prompt}]}).encode()
    req = urllib.request.Request(AI_BASE + "/chat/completions", data=payload, method="POST",
        headers={"Content-Type": "application/json", "User-Agent": "Mozilla/5.0",
                 "Authorization": "Bearer " + AI_KEY})
    try:
        with urllib.request.urlopen(req, timeout=300) as resp:
            data = json.loads(resp.read().decode())
        text = data["choices"][0]["message"]["content"].strip()
        text = re.sub(r"^```(?:json)?\s*|\s*```$", "", text)
        picked = json.loads(text)
        usage = data.get("usage") or {}
    except (urllib.error.URLError, TimeoutError, KeyError, IndexError, TypeError,
            ValueError, json.JSONDecodeError) as exc:
        app.logger.exception("AI request failed for source=%s group=%s", sid, gid)
        return {"ok": False, "error": "Permintaan AI gagal. Periksa konfigurasi, koneksi, dan format respons."}, 502
    except Exception:
        app.logger.exception("Unexpected AI error for source=%s group=%s", sid, gid)
        return {"ok": False, "error": "Terjadi kesalahan internal saat memproses AI."}, 500
    if not isinstance(picked, list):
        return {"ok": False, "error": "AI tidak mengembalikan daftar."}
    valid = {int(r["id"]): r for r in cand}
    items = []
    for x in picked:
        try:
            fid = int(x)
        except Exception:
            continue
        if fid in valid and fid not in [i["id"] for i in items]:
            r = valid[fid]
            items.append({"id": fid, "plugin_id": r["plugin_id"], "plugin_name": r["plugin_name"]})
        if len(items) >= 12:
            break
    with db() as c:
        c.execute("""DELETE FROM group_recommendations WHERE group_id=? AND finding_id IN
            (SELECT id FROM findings WHERE source_id=?)""", (gid, sid))
        c.executemany("INSERT OR IGNORE INTO group_recommendations(group_id,finding_id) VALUES (?,?)",
                      [(gid, x["id"]) for x in items])
    tokens = record_tokens(sid, "rekomendasi_temuan", usage)
    return {"ok": True, "items": items, "tokens": token_text(usage)}


@app.route("/group/<int:sid>/correlate/<int:gid>", methods=["POST"])
def group_correlate(sid, gid):
    """Propose root-cause clusters inside one already-selected category.

    The AI may only cluster finding IDs supplied for this source/category. It
    cannot create findings or silently move findings between categories.
    """
    with db() as c:
        if not c.execute("SELECT 1 FROM sources WHERE id=?", (sid,)).fetchone():
            abort(404)
        group_row = c.execute("SELECT * FROM groups WHERE id=?", (gid,)).fetchone()
        if not group_row:
            abort(404)
        rows = c.execute("""SELECT f.* FROM findings f
            JOIN group_findings gf ON gf.finding_id=f.id
            JOIN selected s ON s.finding_id=f.id AND s.source_id=?
            WHERE f.source_id=? AND gf.group_id=?
            ORDER BY f.severity DESC, f.plugin_name""", (sid, sid, gid)).fetchall()
    if len(rows) < 2:
        return {"ok": True, "cases": [], "message": "Minimal dua finding dalam kategori diperlukan."}
    if not AI_BASE or not AI_KEY:
        return {"ok": False, "error": "Gateway AI belum dikonfigurasi."}, 400
    allowed = {int(r["id"]): r for r in rows}
    facts = []
    for r in rows[:180]:
        facts.append({
            "finding_id": int(r["id"]), "plugin_id": r["plugin_id"],
            "plugin_name": r["plugin_name"], "severity": int(r["severity"] or 0),
            "cvss": r["cvss"] or "", "cve": r["cve"] or "",
            "plugin_family": r["plugin_family"] or "", "risk_factor": r["risk_factor"] or "",
            "synopsis": (r["synopsis"] or "")[:500],
            "description": (r["description"] or "")[:1000],
            "solution": (r["solution"] or "")[:500],
            "ports": (r["ports_json"] or "[]")[:500],
            "evidence": (r["output"] or "")[:600]
        })
    prompt = ("Lakukan analisis korelasi akar masalah pada temuan yang SUDAH berada dalam satu kategori. "
        "Buat kelompok hanya jika ada bukti kuat bahwa beberapa plugin merepresentasikan kelemahan/akar masalah "
        "yang sama dan dapat dijelaskan dalam satu temuan pentest. Jangan menggabungkan hanya karena sama-sama "
        "berkaitan longgar, sama-sama memiliki tingkat keparahan tinggi, atau berada pada host yang sama. Sertifikat kedaluwarsa, "
        "sertifikat tidak dipercaya, protokol usang, dan cipher lemah dapat memiliki tindakan/akar masalah berbeda; "
        "pisahkan bila tidak benar-benar sama. Temuan yang tidak cocok harus dibiarkan tanpa kelompok. "
        "Jangan mengarang fakta. Confidence adalah angka 0 sampai 1. Semua nilai teks seperti title, root_cause, description, impact, recommendation, dan rationale WAJIB menggunakan Bahasa Indonesia profesional. Pertahankan nama plugin, istilah standar, CVE, CVSS, dan identifier teknis apa adanya. Kembalikan HANYA objek JSON dengan format "
        '{"clusters":[{"title":"...","root_cause":"...","description":"...",'
        '"impact":"...","recommendation":"...","rationale":"...",'
        '"confidence":0.0,"finding_ids":[123,456]}]}. Setiap cluster minimal dua ID. '
        "Setiap ID wajib berasal dari daftar dan tidak boleh muncul di lebih dari satu kelompok. Maksimal 20 kelompok.\n\n"
        f"KATEGORI: {group_row['name']}\nCONTOH KATEGORI: {group_row['examples'] or '-'}\n"
        f"FINDINGS JSON:\n{json.dumps(facts, ensure_ascii=False)}")
    payload = json.dumps({"model": AI_MODEL, "temperature": 0.1, "max_tokens": 3500,
        "messages": [{"role": "system", "content": "Anda adalah analis pengujian keamanan aplikasi/infrastruktur. Tulis seluruh narasi dalam Bahasa Indonesia profesional. Jangan menerjemahkan nama produk, nama plugin, identifier, CVE, CVSS, OWASP, atau bukti mentah. Kembalikan JSON valid saja."},
                     {"role": "user", "content": prompt}]}).encode()
    req = urllib.request.Request(AI_BASE + "/chat/completions", data=payload, method="POST",
        headers={"Content-Type": "application/json", "User-Agent": "Mozilla/5.0",
                 "Authorization": "Bearer " + AI_KEY})
    try:
        with urllib.request.urlopen(req, timeout=300) as resp:
            data = json.loads(resp.read().decode())
        raw = data["choices"][0]["message"]["content"].strip()
        raw = re.sub(r"^```(?:json)?\s*|\s*```$", "", raw)
        result = json.loads(raw)
        usage = data.get("usage") or {}
    except (urllib.error.URLError, TimeoutError, KeyError, IndexError, TypeError, ValueError) as exc:
        app.logger.exception("AI correlation failed source=%s group=%s", sid, gid)
        return {"ok": False, "error": "Analisis AI gagal. Periksa koneksi dan format respons."}, 502
    clusters = result.get("clusters", []) if isinstance(result, dict) else []
    if not isinstance(clusters, list):
        return {"ok": False, "error": "Format hasil korelasi AI tidak valid."}, 502
    # Replace only pending proposals for this source/category; approved decisions remain.
    with db() as c:
        old_ids = [x[0] for x in c.execute("SELECT id FROM correlation_cases WHERE source_id=? AND group_id=? AND status='proposed'", (sid, gid))]
        for old_id in old_ids:
            c.execute("DELETE FROM correlation_case_findings WHERE case_id=?", (old_id,))
            c.execute("DELETE FROM correlation_cases WHERE id=?", (old_id,))
        seen = set()
        output = []
        for cluster in clusters[:20]:
            if not isinstance(cluster, dict):
                continue
            try:
                ids = list(dict.fromkeys(int(x) for x in cluster.get("finding_ids", [])))
                confidence = max(0.0, min(1.0, float(cluster.get("confidence", 0))))
            except (TypeError, ValueError):
                continue
            ids = [fid for fid in ids if fid in allowed and fid not in seen]
            if len(ids) < 2:
                continue
            # Avoid approving a cluster that crosses the source/category boundary.
            seen.update(ids)
            title = str(cluster.get("title") or "Related vulnerability findings")[:240]
            root = str(cluster.get("root_cause") or "")[:3000]
            description = str(cluster.get("description") or "")[:6000]
            impact = str(cluster.get("impact") or "")[:4000]
            recommendation = str(cluster.get("recommendation") or "")[:4000]
            rationale = str(cluster.get("rationale") or "")[:3000]
            cur = c.execute("""INSERT INTO correlation_cases
                (source_id,group_id,title,root_cause,description,impact,recommendation,
                 rationale,confidence,status,created_at)
                VALUES (?,?,?,?,?,?,?,?,?, 'proposed', ?)""",
                (sid, gid, title, root, description, impact, recommendation, rationale, confidence, now()))
            case_id = cur.lastrowid
            c.executemany("INSERT INTO correlation_case_findings(case_id,finding_id) VALUES (?,?)",
                          [(case_id, fid) for fid in ids])
            output.append({"id": case_id, "title": title, "root_cause": root,
                "description": description, "impact": impact, "recommendation": recommendation,
                "rationale": rationale, "confidence": confidence,
                "findings": [{"id": fid, "plugin_id": allowed[fid]["plugin_id"],
                              "plugin_name": allowed[fid]["plugin_name"]} for fid in ids]})
    record_tokens(sid, "root_cause_correlation", usage)
    return {"ok": True, "cases": output, "tokens": token_text(usage)}


@app.route("/group/<int:sid>/correlation/<int:case_id>/approve", methods=["POST"])
def group_correlation_approve(sid, case_id):
    """Assessor explicitly approves an AI-proposed sub-finding cluster."""
    with db() as c:
        case = c.execute("SELECT * FROM correlation_cases WHERE id=? AND source_id=?", (case_id, sid)).fetchone()
        if not case:
            abort(404)
        valid = c.execute("""SELECT COUNT(*) FROM correlation_case_findings ccf
            JOIN findings f ON f.id=ccf.finding_id
            JOIN group_findings gf ON gf.finding_id=f.id AND gf.group_id=?
            JOIN selected s ON s.finding_id=f.id AND s.source_id=?
            WHERE ccf.case_id=? AND f.source_id=?""",
            (case["group_id"], sid, case_id, sid)).fetchone()[0]
        total = c.execute("SELECT COUNT(*) FROM correlation_case_findings WHERE case_id=?", (case_id,)).fetchone()[0]
        if total < 2 or valid != total:
            abort(409, "Finding cluster berubah; jalankan analisis korelasi kembali.")
        c.execute("UPDATE correlation_cases SET status='approved', reviewed_at=? WHERE id=?", (now(), case_id))
    return redirect(url_for("group", sid=sid))


@app.route("/group/<int:sid>/ai/<int:gid>", methods=["POST"])
def group_ai(sid, gid):
    with db() as c:
        g = c.execute("SELECT * FROM groups WHERE id=?", (gid,)).fetchone()
        if not c.execute("SELECT 1 FROM sources WHERE id=?", (sid,)).fetchone():
            abort(404)
        rows = c.execute("""SELECT f.* FROM findings f JOIN group_findings gf ON gf.finding_id=f.id
            WHERE gf.group_id=? AND f.source_id=?""", (gid, sid)).fetchall()
        recs = c.execute("""SELECT f.* FROM findings f JOIN group_recommendations gr ON gr.finding_id=f.id
            WHERE gr.group_id=? AND f.source_id=?""", (gid, sid)).fetchall()
        items = {r["id"]: r for r in rows}
        for r in recs:
            items.setdefault(r["id"], r)
        items = list(items.values())
    if not g:
        return {"ok": False, "error": "Grup tidak ditemukan"}
    if not items:
        return {"ok": False, "error": "Belum ada finding pada grup ini untuk assessment tersebut."}, 400
    if not AI_BASE or not AI_KEY:
        return {"ok": False, "error": "Gateway AI belum dikonfigurasi"}
    facts = "\n".join(
        f"- Plugin {x['plugin_id']} | {x['plugin_name']} | severity={x['severity']} | "
        f"CVSS={x['cvss'] or '-'} | hosts={x['host_count']} | "
        f"ports={x['ports_json'] or '[]'} | CVE={x['cve'] or '-'}\n"
        f"  Synopsis: {(x['synopsis'] or '')[:300]}\n"
        f"  Description: {(x['description'] or '')[:900]}\n"
        f"  Solution Nessus: {(x['solution'] or '')[:500]}\n"
        f"  Evidence: {(x['output'] or '')[:700]}"
        for x in items[:25])
    prompt = ("Buat narasi temuan Vulnerability Assessment berdasarkan grup dan plugin berikut. Balas HANYA JSON dengan kunci: "
              "severity, description, impact, recommendation, owasp, references. "
              "severity harus salah satu dari Info/Low/Medium/High/Critical. Seluruh nilai description, impact, dan recommendation WAJIB ditulis dalam Bahasa Indonesia profesional. Jangan menerjemahkan nama plugin, CVE, CVSS, OWASP, nama produk, atau bukti asli Nessus. Faktual dan jangan mengarang.\n\n"
              f"GRUP: {g['name']}\nCONTOH TEMUAN: {g['examples'] or '-'}\n"
              f"PLUGIN:\n{facts or '- tidak ada plugin -'}")
    payload = json.dumps({"model": AI_MODEL, "temperature": 0.2, "max_tokens": 3000,
        "messages": [{"role": "system", "content": "Anda adalah penulis laporan Vulnerability Assessment profesional berbahasa Indonesia. Semua narasi wajib berbahasa Indonesia. Pertahankan istilah teknis baku, nama plugin, CVE, CVSS, OWASP, dan referensi apa adanya. Jawab hanya JSON valid."},
                     {"role": "user", "content": prompt}]}).encode()
    req = urllib.request.Request(AI_BASE + "/chat/completions", data=payload, method="POST",
        headers={"Content-Type": "application/json", "User-Agent": "Mozilla/5.0",
                 "Authorization": "Bearer " + AI_KEY})
    try:
        with urllib.request.urlopen(req, timeout=300) as resp:
            data = json.loads(resp.read().decode())
        text = data["choices"][0]["message"]["content"].strip()
        text = re.sub(r"^```(?:json)?\s*|\s*```$", "", text)
        rec = json.loads(text)
        usage = data.get("usage") or {}
    except (urllib.error.URLError, TimeoutError, KeyError, IndexError, TypeError,
            ValueError, json.JSONDecodeError) as exc:
        app.logger.exception("AI request failed for source=%s group=%s", sid, gid)
        return {"ok": False, "error": "Permintaan AI gagal. Periksa konfigurasi, koneksi, dan format respons."}, 502
    except Exception:
        app.logger.exception("Unexpected AI error for source=%s group=%s", sid, gid)
        return {"ok": False, "error": "Terjadi kesalahan internal saat memproses AI."}, 500
    tokens = record_tokens(sid, "narasi_grup", usage)
    keys = ["severity", "description", "impact", "recommendation", "owasp", "references"]
    return {"ok": True, "tokens": token_text(usage),
            **{k: str(rec.get(k, "") or "") for k in keys}}

# ---------------------------------------------------------- AI usage analytics
TOKEN_KIND_LABELS = {
    "rekomendasi_temuan": "Rekomendasi kategori",
    "root_cause_correlation": "Korelasi akar masalah",
    "narasi_grup": "Pembuatan narasi",
}


def _usage_filters():
    date_from = request.args.get("from", "").strip()
    date_to = request.args.get("to", "").strip()
    source_id = request.args.get("source", "").strip()
    for value in (date_from, date_to):
        if value and not re.fullmatch(r"\d{4}-\d{2}-\d{2}", value):
            abort(400, "Format tanggal harus YYYY-MM-DD")
    if source_id and not source_id.isdigit():
        abort(400, "Assessment tidak valid")
    clauses, params = [], []
    if date_from:
        clauses.append("date(t.created_at) >= date(?)")
        params.append(date_from)
    if date_to:
        clauses.append("date(t.created_at) <= date(?)")
        params.append(date_to)
    if source_id:
        clauses.append("t.source_id = ?")
        params.append(int(source_id))
    return date_from, date_to, source_id, (" WHERE " + " AND ".join(clauses) if clauses else ""), params


@app.route("/ai-usage")
def ai_usage():
    date_from, date_to, source_filter, where, params = _usage_filters()
    with db() as c:
        sources = c.execute("SELECT id,name FROM sources ORDER BY id DESC").fetchall()
        totals = c.execute(f"""SELECT COUNT(*) AS requests,
            COALESCE(SUM(t.prompt_tokens),0) AS prompt_tokens,
            COALESCE(SUM(t.completion_tokens),0) AS completion_tokens,
            COALESCE(SUM(t.total_tokens),0) AS total_tokens,
            COALESCE(SUM(t.estimated_cost_usd),0) AS cost_usd
            FROM ai_tokens t{where}""", params).fetchone()
        by_kind = c.execute(f"""SELECT t.kind,COUNT(*) AS requests,
            SUM(t.prompt_tokens) AS prompt_tokens,SUM(t.completion_tokens) AS completion_tokens,
            SUM(t.total_tokens) AS total_tokens,SUM(t.estimated_cost_usd) AS cost_usd
            FROM ai_tokens t{where} GROUP BY t.kind ORDER BY total_tokens DESC""", params).fetchall()
        by_source = c.execute(f"""SELECT t.source_id,COALESCE(s.name,'(assessment tidak ditemukan)') AS source_name,
            COUNT(*) AS requests,SUM(t.prompt_tokens) AS prompt_tokens,
            SUM(t.completion_tokens) AS completion_tokens,SUM(t.total_tokens) AS total_tokens,
            SUM(t.estimated_cost_usd) AS cost_usd
            FROM ai_tokens t LEFT JOIN sources s ON s.id=t.source_id
            {where} GROUP BY t.source_id,s.name ORDER BY total_tokens DESC""", params).fetchall()
        recent = c.execute(f"""SELECT t.*,COALESCE(s.name,'(assessment tidak ditemukan)') AS source_name
            FROM ai_tokens t LEFT JOIN sources s ON s.id=t.source_id
            {where} ORDER BY t.id DESC LIMIT 100""", params).fetchall()
        daily = c.execute(f"""SELECT date(t.created_at) AS day,SUM(t.total_tokens) AS total_tokens,
            SUM(t.estimated_cost_usd) AS cost_usd FROM ai_tokens t{where}
            GROUP BY date(t.created_at) ORDER BY day DESC LIMIT 30""", params).fetchall()
        report_where = where.replace("t.", "r.")
        report_rows = c.execute(f"""SELECT r.id,r.name,r.created_at,r.ai_requests,r.ai_prompt_tokens,
            r.ai_completion_tokens,r.ai_total_tokens,r.ai_cost_usd
            FROM reports r{report_where} ORDER BY r.id DESC LIMIT 100""", params).fetchall()
    has_pricing = AI_INPUT_USD_PER_1M > 0 or AI_OUTPUT_USD_PER_1M > 0
    fmt = lambda n: f"{int(n or 0):,}"
    cost_fmt = lambda n: f"US$ {float(n or 0):,.6f}" if has_pricing else "Belum tersedia"
    kind_rows = "".join(
        f'<tr><td>{escape(TOKEN_KIND_LABELS.get(r["kind"], r["kind"] or "Tidak diketahui"))}</td>'
        f'<td>{fmt(r["requests"])}</td><td>{fmt(r["prompt_tokens"])}</td>'
        f'<td>{fmt(r["completion_tokens"])}</td><td><b>{fmt(r["total_tokens"])}</b></td>'
        f'<td>{cost_fmt(r["cost_usd"])}</td></tr>' for r in by_kind)
    source_rows = "".join(
        f'<tr><td>{escape(r["source_name"])} <span class="muted small">(#{r["source_id"]})</span></td>'
        f'<td>{fmt(r["requests"])}</td><td>{fmt(r["prompt_tokens"])}</td>'
        f'<td>{fmt(r["completion_tokens"])}</td><td><b>{fmt(r["total_tokens"])}</b></td>'
        f'<td>{cost_fmt(r["cost_usd"])}</td></tr>' for r in by_source)
    recent_rows = "".join(
        f'<tr><td>{escape(r["created_at"])}</td><td>{escape(r["source_name"])} (#{r["source_id"]})</td>'
        f'<td>{escape(TOKEN_KIND_LABELS.get(r["kind"], r["kind"] or "Tidak diketahui"))}</td>'
        f'<td>{escape(r["model"] or "Tidak tercatat")}</td><td>{fmt(r["prompt_tokens"])}</td>'
        f'<td>{fmt(r["completion_tokens"])}</td><td><b>{fmt(r["total_tokens"])}</b></td>'
        f'<td>{cost_fmt(r["estimated_cost_usd"])}</td></tr>' for r in recent)
    daily_rows = "".join(
        f'<tr><td>{escape(r["day"] or "-")}</td><td>{fmt(r["total_tokens"])}</td>'
        f'<td>{cost_fmt(r["cost_usd"])}</td></tr>' for r in daily)
    report_usage_rows = "".join(
        f'<tr><td>#{r["id"]} · {escape(r["name"])}</td><td>{escape(r["created_at"])}</td>'
        f'<td>{fmt(r["ai_requests"])}</td><td>{fmt(r["ai_prompt_tokens"])}</td>'
        f'<td>{fmt(r["ai_completion_tokens"])}</td><td><b>{fmt(r["ai_total_tokens"])}</b></td>'
        f'<td>{cost_fmt(r["ai_cost_usd"])}</td></tr>' for r in report_rows)
    source_options = '<option value="">Semua assessment</option>' + "".join(
        f'<option value="{r["id"]}"{" selected" if source_filter == str(r["id"]) else ""}>{escape(r["name"])} (#{r["id"]})</option>'
        for r in sources)
    pricing_note = (f'Tarif aktif: input US$ {AI_INPUT_USD_PER_1M:g} / 1 juta token · '
                    f'output US$ {AI_OUTPUT_USD_PER_1M:g} / 1 juta token.' if has_pricing else
                    'Estimasi biaya belum aktif. Atur AI_INPUT_USD_PER_1M dan AI_OUTPUT_USD_PER_1M di .env sesuai tarif model/provider.')
    body = f'''<div class="row" style="margin-bottom:14px"><div><h2>Penggunaan AI & Analitik Token</h2>
      <div class="muted small">Catatan penggunaan dari setiap permintaan AI yang berhasil.</div></div>
      <a class="btn" href="/ai-usage/export.csv?{escape(request.query_string.decode())}">⬇ Ekspor CSV</a></div>
      <div class="card"><form method="get" class="grid" style="align-items:end">
        <div><label>Dari tanggal</label><input type="date" name="from" value="{escape(date_from)}"></div>
        <div><label>Sampai tanggal</label><input type="date" name="to" value="{escape(date_to)}"></div>
        <div><label>Assessment</label><select name="source">{source_options}</select></div>
        <div class="actions"><button class="btn primary">Terapkan filter</button><a class="btn" href="/ai-usage">Reset</a></div>
      </form></div>
      <div class="grid">
        <div class="card"><div class="muted small">Total token</div><div title="{fmt(totals['total_tokens'])} token" style="font-size:1.8rem;font-weight:750">{format_compact_tokens(totals["total_tokens"])}</div><div class="muted small">Input + output</div></div>
        <div class="card"><div class="muted small">Permintaan AI</div><div style="font-size:1.8rem;font-weight:750">{fmt(totals["requests"])}</div><div class="muted small">Permintaan berhasil tercatat</div></div>
        <div class="card"><div class="muted small">Token input</div><div title="{fmt(totals['prompt_tokens'])} token" style="font-size:1.8rem;font-weight:750">{format_compact_tokens(totals["prompt_tokens"])}</div></div>
        <div class="card"><div class="muted small">Token output</div><div title="{fmt(totals['completion_tokens'])} token" style="font-size:1.8rem;font-weight:750">{format_compact_tokens(totals["completion_tokens"])}</div></div>
      </div>
      <div class="card"><div class="row"><h3>Estimasi biaya AI</h3><b>{cost_fmt(totals["cost_usd"])}</b></div>
        <p class="muted small">{escape(pricing_note)}</p></div>
      <div class="card"><h3>Penggunaan per proses</h3><div style="overflow:auto"><table><thead><tr><th>Proses</th><th>Request</th><th>Input</th><th>Output</th><th>Total token</th><th>Estimasi biaya</th></tr></thead>
        <tbody>{kind_rows or '<tr><td colspan="6" class="muted">Belum ada data penggunaan.</td></tr>'}</tbody></table></div></div>
      <div class="card"><h3>Penggunaan per assessment</h3><div style="overflow:auto"><table><thead><tr><th>Assessment</th><th>Request</th><th>Input</th><th>Output</th><th>Total token</th><th>Estimasi biaya</th></tr></thead>
        <tbody>{source_rows or '<tr><td colspan="6" class="muted">Belum ada data penggunaan.</td></tr>'}</tbody></table></div></div>
      <div class="card"><h3>Tren harian (maks. 30 hari aktif)</h3><div style="overflow:auto"><table><thead><tr><th>Tanggal</th><th>Total token</th><th>Estimasi biaya</th></tr></thead>
        <tbody>{daily_rows or '<tr><td colspan="3" class="muted">Belum ada data penggunaan.</td></tr>'}</tbody></table></div></div>
      <div class="card"><h3>Konsumsi AI per laporan yang dibuat (100 terbaru)</h3>
        <p class="muted small">Snapshot kumulatif token yang digunakan untuk menyiapkan assessment pada saat laporan dibuat. Generate HTML sendiri tidak memanggil AI.</p>
        <div style="overflow:auto"><table><thead><tr><th>Laporan</th><th>Dibuat</th><th>Request AI</th><th>Input</th><th>Output</th><th>Total token</th><th>Estimasi biaya</th></tr></thead>
        <tbody>{report_usage_rows or '<tr><td colspan="7" class="muted">Belum ada laporan tercatat.</td></tr>'}</tbody></table></div></div>
      <div class="card"><h3>Riwayat permintaan AI (100 terbaru)</h3><div style="overflow:auto"><table><thead><tr><th>Waktu</th><th>Assessment</th><th>Proses</th><th>Model</th><th>Input</th><th>Output</th><th>Total</th><th>Biaya</th></tr></thead>
        <tbody>{recent_rows or '<tr><td colspan="8" class="muted">Belum ada riwayat penggunaan.</td></tr>'}</tbody></table></div></div>
      <p class="muted small">Catatan: catatan lama sebelum fitur ini mungkin belum memiliki informasi model dan tarif. Total token tetap dapat ditampilkan. Proses pembuatan HTML report tidak memanggil AI sehingga tidak menambah token.</p>'''
    return render(body)


@app.route("/ai-usage/export.csv")
def ai_usage_export():
    _, _, _, where, params = _usage_filters()
    with db() as c:
        rows = c.execute(f"""SELECT t.id,t.created_at,t.source_id,
            COALESCE(s.name,'(assessment tidak ditemukan)') AS source_name,t.kind,t.model,
            t.prompt_tokens,t.completion_tokens,t.total_tokens,t.input_rate_per_1m,
            t.output_rate_per_1m,t.estimated_cost_usd
            FROM ai_tokens t LEFT JOIN sources s ON s.id=t.source_id
            {where} ORDER BY t.id DESC""", params).fetchall()
    output = io.StringIO()
    writer = csv.writer(output)
    writer.writerow(["id", "waktu", "source_id", "assessment", "proses", "model",
                     "input_tokens", "output_tokens", "total_tokens", "input_usd_per_1m",
                     "output_usd_per_1m", "estimated_cost_usd"])
    for r in rows:
        writer.writerow([r[k] for k in ("id", "created_at", "source_id", "source_name", "kind", "model",
                                         "prompt_tokens", "completion_tokens", "total_tokens",
                                         "input_rate_per_1m", "output_rate_per_1m", "estimated_cost_usd")])
    return Response("\ufeff" + output.getvalue(), mimetype="text/csv; charset=utf-8",
                    headers={"Content-Disposition": "attachment; filename=ai-usage.csv"})


# ---------------------------------------------------------------- Rulebook & deterministic consolidation
@app.route("/rulebook")
def rulebook_dashboard():
    info = rulebook_stats()
    with db() as c:
        mapped = c.execute("SELECT COUNT(*) FROM findings WHERE matched=1").fetchone()[0]
        total = c.execute("SELECT COUNT(*) FROM findings").fetchone()[0]
        unmatched = c.execute("SELECT plugin_id,plugin_name,COUNT(*) AS uses FROM findings WHERE matched=0 GROUP BY plugin_id,plugin_name ORDER BY uses DESC,plugin_name LIMIT 100").fetchall()
        top = c.execute("SELECT finding_name_id,COUNT(*) AS n FROM findings WHERE matched=1 GROUP BY finding_name_en,finding_name_id ORDER BY n DESC LIMIT 20").fetchall()
    unmatched_html = "".join(f'<tr><td>{escape(r["plugin_id"])}</td><td>{escape(r["plugin_name"])}</td><td>{r["uses"]}</td></tr>' for r in unmatched)
    top_html = "".join(f'<tr><td>{escape(r["finding_name_id"])}</td><td>{r["n"]}</td></tr>' for r in top)
    return render(f'''<div class="card"><h2>Rulebook VA v4</h2>
      <p class="muted">Mesin pemetaan deterministik dari Nessus Report v7. Tidak menggunakan token AI.</p>
      <div class="grid"><div><b>{info.get("findings",0)}</b><div class="muted small">Template finding</div></div>
      <div><b>{info.get("rules",0)}</b><div class="muted small">Aturan plugin</div></div>
      <div><b>{mapped}</b><div class="muted small">Finding terpetakan</div></div>
      <div><b>{total-mapped}</b><div class="muted small">Belum terpetakan</div></div></div>
      <form method="post" action="/rulebook/reload" style="margin-top:12px"><button class="btn">Muat ulang workbook rulebook</button></form></div>
      <div class="card"><h3>Finding yang paling sering terpetakan</h3><table><thead><tr><th>Nama finding</th><th>Jumlah</th></tr></thead><tbody>{top_html or '<tr><td colspan="2">Belum ada data.</td></tr>'}</tbody></table></div>
      <div class="card"><h3>Plugin yang belum terpetakan (maks. 100)</h3><table><thead><tr><th>Plugin ID</th><th>Nama plugin</th><th>Jumlah</th></tr></thead><tbody>{unmatched_html or '<tr><td colspan="3">Semua plugin sudah terpetakan.</td></tr>'}</tbody></table></div>
      <p><a href="/">← Home</a></p>''')

@app.route("/rulebook/reload", methods=["POST"])
def rulebook_reload():
    try:
        result = seed_rulebook(force=True)
        # Re-map stored findings after the rulebook changes.
        with db() as c:
            rows = c.execute("SELECT id,plugin_name FROM findings ORDER BY id").fetchall()
        names = list(dict.fromkeys(r["plugin_name"] for r in rows))
        mapping = map_many(names)
        for name in names:
            if (mapping.get(name) or {}).get("confidence") == "none":
                mapping[name] = match_plugin(name)
        with db() as c:
            for r in rows:
                m = mapping.get(r["plugin_name"], {})
                c.execute("""UPDATE findings SET matched=?,finding_name_en=?,finding_name_id=?,
                    rulebook_severity=?,cvss_v4_score=?,cvss_v4_vector=?,description_id=?,impact_id=?,
                    recommendation_id=?,owasp_category=?,references_text=?,software_name=?,rulebook_confidence=?
                    WHERE id=?""", (int(bool(m.get("finding_name_en"))),m.get("finding_name_en", ""),
                    m.get("finding_name_id", ""),m.get("severity", ""),float(m.get("cvss_v4_score") or 0),
                    m.get("cvss_v4_vector", ""),m.get("description_id", ""),m.get("impact_id", ""),
                    m.get("recommendation_id", ""),m.get("owasp_category", ""),m.get("references", ""),
                    m.get("software_name", ""),m.get("confidence", "none"),r["id"]))
        return redirect(url_for("rulebook_dashboard"))
    except Exception as exc:
        app.logger.exception("Rulebook reload gagal")
        return render(f'<div class="msg err">Gagal memuat rulebook: {escape(str(exc)[:250])}</div><p><a href="/rulebook">Kembali</a></p>')

@app.route("/summary/<int:sid>/consolidation")
def consolidation_preview(sid):
    with db() as c:
        src = c.execute("SELECT * FROM sources WHERE id=?", (sid,)).fetchone()
        if not src: abort(404)
        rows = c.execute("""SELECT f.* FROM findings f JOIN selected s ON s.finding_id=f.id
            WHERE s.source_id=? AND f.source_id=? ORDER BY f.severity DESC,f.plugin_name""",(sid,sid)).fetchall()
    items=[]
    for row in rows:
        f=dict(row)
        for key, dest in (("hosts_json","hosts"),("ports_json","ports"),("output_by_host_json","outputs")):
            try: f[dest]=json.loads(f.get(key) or ("{}" if dest=="outputs" else "[]"))
            except Exception: f[dest]={} if dest=="outputs" else []
        f["cvss_v4_score"] = f.get("cvss_v4_score") or f.get("cvss") or ""
        items.append(f)
    consolidated, meta = consolidate_findings(items)
    stats=meta.get("stats",{})
    rows_html="".join(f'<tr><td>{escape(x.get("plugin_id",""))}</td><td>{escape(x.get("plugin_name",""))}</td><td>{escape({0:"Informasi",1:"Rendah",2:"Sedang",3:"Tinggi",4:"Kritis"}.get(int(x.get("severity") or 0),"Informasi"))}</td><td>{int(x.get("host_count") or 0)}</td><td>{escape(", ".join(x.get("ports") or []))}</td><td>{len(x.get("_members", [])) if x.get("_consolidated") else 1}</td><td>{escape(x.get("_consolidation_warning", "Digabung" if x.get("_consolidated") else "Dipertahankan"))}</td></tr>' for x in consolidated)
    return render(f'''<div class="card"><h2>Pratinjau konsolidasi deterministik</h2>
      <p class="muted">Algoritma v7. Tidak memakai AI dan tidak mengubah finding asli di database.</p>
      <div class="grid"><div><b>{stats.get("raw",0)}</b><div class="muted small">Finding terpilih awal</div></div>
      <div><b>{stats.get("after",0)}</b><div class="muted small">Finding yang tetap ditampilkan</div></div>
      <div><b>{stats.get("plugins_merged",0)}</b><div class="muted small">Plugin software yang diganti synthetic finding</div></div>
      <div><b>{stats.get("plugins_preserved_individually",0)}</b><div class="muted small">Plugin software dipertahankan individual</div></div></div>
      <table><thead><tr><th>Plugin ID</th><th>Nama finding hasil</th><th>Severity</th><th>Host</th><th>Port</th><th>Plugin asal</th><th>Status</th></tr></thead><tbody>{rows_html or '<tr><td colspan="7">Tidak ada finding terpilih.</td></tr>'}</tbody></table>
      <p class="muted small">Semua produk software yang dikenali Rulebook dipertahankan per Plugin ID. Pengelompokan hanya menjadi metadata dan catatan rekomendasi bersama; tidak ada plugin yang diganti synthetic finding. Temuan tanpa bukti versi tetap dipertahankan dengan catatan verifikasi.</p>
      <a class="btn" href="/summary/{sid}">← Kembali ke ringkasan</a> <a class="btn primary" href="/download-docx/{sid}">Unduh DOCX</a></div>''')

@app.route("/download-docx/<int:sid>")
def download_docx(sid):
    with db() as c:
        src=c.execute("SELECT * FROM sources WHERE id=?",(sid,)).fetchone()
        if not src: abort(404)
        rows=c.execute("""SELECT f.* FROM findings f JOIN selected s ON s.finding_id=f.id
            WHERE s.source_id=? AND f.source_id=? ORDER BY f.severity DESC,f.plugin_name""",(sid,sid)).fetchall()
        approved=c.execute("SELECT * FROM correlation_cases WHERE source_id=? AND status='approved' ORDER BY id",(sid,)).fetchall()
        approved_members={case["id"]:[r[0] for r in c.execute("SELECT finding_id FROM correlation_case_findings WHERE case_id=?",(case["id"],)).fetchall()] for case in approved}
    correlation_by_finding={}
    for case in approved:
        for fid in approved_members.get(case["id"], []):
            correlation_by_finding.setdefault(fid, []).append(case)
    findings=[]
    for row in rows:
        f=dict(row)
        for key,dest in (("hosts_json","hosts"),("ports_json","ports"),("output_by_host_json","outputs")):
            try: f[dest]=json.loads(f.get(key) or ("{}" if dest=="outputs" else "[]"))
            except Exception: f[dest]={} if dest=="outputs" else []
        m=match_plugin(f.get("plugin_name","")) if not f.get("matched") else {
            "finding_name_en":f.get("finding_name_en"),"finding_name_id":f.get("finding_name_id"),
            "severity":f.get("rulebook_severity"),"cvss_v4_score":f.get("cvss_v4_score"),
            "cvss_v4_vector":f.get("cvss_v4_vector"),"description_id":f.get("description_id"),
            "impact_id":f.get("impact_id"),"recommendation_id":f.get("recommendation_id"),
            "owasp_category":f.get("owasp_category"),"references":f.get("references_text"),
            "software_name":f.get("software_name"),"confidence":f.get("rulebook_confidence")}
        f.update({k:v for k,v in m.items() if k != "severity" and v not in (None,"")})
        f["rulebook_severity"] = m.get("severity") or f.get("rulebook_severity", "")
        findings.append(f)
    categorized=classify_findings(findings)
    meta={"name":src["name"],"targets":src["targets"],"host_count":src["host_count"],"scanned_at":src["scanned_at"],"policy":""}
    split_summaries={}
    details_by={}
    for key in ("infra","web"):
        con, cmeta=consolidate_findings(categorized[key])
        summary=build_deterministic_summary(meta,con,source="upload")
        # Terjemahkan label severity pada narasi ringkasan tanpa mengubah kunci numerik/data sumber.
        for source_label, target_label in (("Critical","Kritis"),("High","Tinggi"),("Medium","Sedang"),("Low","Rendah"),("Info","Informasi")):
            summary["executive_summary"] = summary["executive_summary"].replace(source_label, target_label)
        summary["consolidation_stats"]=cmeta.get("stats",{})
        split_summaries[key]=summary
        details=[]
        for f in con:
            if f.get("_consolidated"):
                fields={
                    "description_id":{"label":"Deskripsi konsolidasi","value":f.get("description","")},
                    "affected_assets":{"label":"Aset terdampak","value":__import__("lib.integrated_v7.rulebook",fromlist=["format_assets"]).format_assets(f.get("hosts",[]),f.get("ports",[]))},
                    "recommendation_id":{"label":"Rekomendasi","value":f.get("solution","")},
                    "impact_id":{"label":"CVEs pendukung","value":"\n".join(c.get("cve","") for c in f.get("_cves",[]) if c.get("cve")) or "Tidak tercatat"},
                    "source_plugins":{"label":"Plugin pendukung","value":"\n".join("%s — %s" % (m.get("plugin_id", ""),m.get("plugin_name", "")) for m in f.get("_members",[]))},
                    "source_evidence":{"label":"Bukti teknis asli Nessus","value":"\n\n".join("Host %s: %s" % (h, out) for m in f.get("_members",[]) for h,out in (m.get("outputs") or {}).items() if out) or "Evidence output tidak tersedia pada sumber scan."},
                }
            else:
                fields_f=dict(f)
                # Severity yang tampil sebagai severity finding harus tetap berasal
                # dari Nessus. Severity Rulebook adalah referensi terpisah dan tidak
                # boleh menimpa tingkat keparahan sumber.
                nessus_level = {0: "Info", 1: "Low", 2: "Medium", 3: "High", 4: "Critical"}.get(
                    int(f.get("severity") or 0), "Info")
                fields_f["severity"] = nessus_level
                fields=copy_fields(fields_f,software=f.get("software_name", ""),ports=f.get("ports",[]),hosts=f.get("hosts",[]))
                rulebook_level = str(f.get("rulebook_severity") or "").strip()
                if rulebook_level and rulebook_level.lower() != nessus_level.lower():
                    fields["rulebook_severity"] = {
                        "label": "Severity referensi Rulebook (bukan severity asli Nessus)",
                        "value": rulebook_level,
                    }
                # Semua software findings dikelompokkan hanya untuk rekomendasi bersama;
                # setiap Plugin ID tetap menjadi finding tersendiri dalam laporan.
                if f.get("_consolidation_group_note"):
                    fields["consolidation_group"] = {
                        "label": "Catatan kelompok konsolidasi non-destruktif",
                        "value": f.get("_consolidation_group_note", ""),
                    }
                # Tambahkan bukti teknis asli yang tidak diterjemahkan.
                evidence_map=f.get("outputs") or {}
                evidence_text="\n\n".join("Host %s: %s" % (h,out) for h,out in evidence_map.items() if out)
                if not evidence_text:
                    evidence_text=f.get("output","")
                if evidence_text:
                    fields["evidence"]={"label":"Bukti teknis asli Nessus","value":evidence_text}
            member_ids = {m.get("id") for m in f.get("_members", []) if m.get("id") is not None}
            member_ids.add(f.get("id"))
            related_cases = {case["id"]:case for fid in member_ids for case in correlation_by_finding.get(fid, [])}
            for case in related_cases.values():
                fields["approved_root_cause_%s" % case["id"]] = {"label":"Korelasi disetujui — %s" % case["title"],
                    "value":"Akar masalah: %s\nDeskripsi: %s\nDampak: %s\nRekomendasi: %s\nDasar korelasi: %s\nKeyakinan AI: %.0f%%" %
                    (case["root_cause"],case["description"],case["impact"],case["recommendation"],case["rationale"],float(case["confidence"] or 0)*100)}
            details.append({"plugin":f,"fields":fields})
        details_by[key]=details
    # Tambahkan korelasi yang disetujui sebagai bagian narasi/detail, bukan pengganti bukti plugin.
    correlation_notes=[]
    for case in approved:
        member_names=[f.get("plugin_name","") for f in findings if f.get("id") in approved_members.get(case["id"],[])]
        correlation_notes.append("%s — Akar masalah: %s. %s"%(case["title"],case["root_cause"],", ".join(member_names)))
    split={"report_name":src["name"],"generated_at":now(),"client":src["name"],"version":"Integrated Edition 3.0",
           "counts":{"findings":len(findings)},"infra":split_summaries["infra"],"web":split_summaries["web"],
           "scope_hosts":sorted({h for f in findings for h in f.get("hosts",[])}),
           "target_hosts":[x.strip() for x in str(src["targets"] or "").split(",") if x.strip()]}
    if correlation_notes:
        split["infra"]["executive_summary"] += "\n\nKorelasi yang disetujui assessor: " + "; ".join(correlation_notes)
    payload=render_docx(split,details_by["infra"],details_by["web"])
    return send_file(io.BytesIO(payload),mimetype="application/vnd.openxmlformats-officedocument.wordprocessingml.document",
                     as_attachment=True,download_name=f"laporan-nessus-{sid}.docx")

# ---------------------------------------------------------------- report
SEVERITY_ID = {"critical": "Kritis", "high": "Tinggi", "medium": "Sedang",
               "low": "Rendah", "info": "Informasi", "informational": "Informasi"}

def severity_label(value):
    raw = str(value or "").strip()
    return SEVERITY_ID.get(raw.lower(), raw or "Belum dinilai")

@app.route("/report/<int:sid>")
def report(sid):
    with db() as c:
        src = c.execute("SELECT * FROM sources WHERE id=?", (sid,)).fetchone()
        if not src:
            abort(404)
        groups = c.execute("""SELECT g.id,g.name,g.examples, COALESCE(n.severity,'') AS severity,
            COALESCE(n.description,'') AS description, COALESCE(n.impact,'') AS impact,
            COALESCE(n.recommendation,'') AS recommendation, COALESCE(n.owasp,'') AS owasp,
            COALESCE(n.references_text,'') AS references_text
            FROM groups g LEFT JOIN group_narratives n
            ON n.group_id=g.id AND n.source_id=? ORDER BY g.id""", (sid,)).fetchall()
        selected = c.execute("""SELECT f.* FROM findings f JOIN selected s ON s.finding_id=f.id
            WHERE s.source_id=? AND f.source_id=? ORDER BY f.severity DESC,f.plugin_name""", (sid, sid)).fetchall()
        assigned = {r["finding_id"]: r["group_id"] for r in c.execute("""SELECT gf.finding_id,gf.group_id
            FROM group_findings gf JOIN findings f ON f.id=gf.finding_id
            WHERE f.source_id=?""", (sid,))}
        approved_cases = c.execute("""SELECT cc.* FROM correlation_cases cc
            WHERE cc.source_id=? AND cc.status='approved' ORDER BY cc.group_id,cc.id""", (sid,)).fetchall()
        case_findings = {}
        for case in approved_cases:
            case_findings[case["id"]] = [r[0] for r in c.execute(
                "SELECT finding_id FROM correlation_case_findings WHERE case_id=?", (case["id"],))]
    severity_counts = {label: 0 for label in ("Kritis", "Tinggi", "Sedang", "Rendah", "Informasi")}
    for finding in selected:
        raw_level = {0: "Informasi", 1: "Rendah", 2: "Sedang", 3: "Tinggi", 4: "Kritis"}.get(int(finding["severity"] or 0), "Informasi")
        severity_counts[raw_level] += 1
    summary = " · ".join(f"{label}: {count}" for label, count in severity_counts.items() if count) or "Belum ada temuan terpilih"
    parts = [f'<h1>Laporan Penilaian Kerentanan (Vulnerability Assessment)</h1><p class="muted">{escape(src["name"])} · Tanggal pembuatan: {now()}</p>', f'<h2>Ringkasan Temuan</h2><p>Total temuan terpilih: <b>{len(selected)}</b></p><p>{escape(summary)}</p>']
    for g in groups:
        items = [f for f in selected if assigned.get(f["id"]) == g["id"]]
        parts.append(f'<h2>{escape(g["name"])}</h2>')
        parts.append(f'<p><b>Tingkat Keparahan:</b> {escape(severity_label(g["severity"]))} · '
                     f'<b>OWASP:</b> {escape(g["owasp"] or "-")}</p>')
        for label, val in (("Deskripsi Kerentanan", g["description"]), ("Dampak Keamanan", g["impact"]),
                           ("Rekomendasi Perbaikan", g["recommendation"]), ("Referensi", g["references_text"])):
            if val:
                parts.append(f'<h3>{label}</h3><p>{escape(val).replace(chr(10), "<br>")}</p>')
        for case in [x for x in approved_cases if x["group_id"] == g["id"]]:
            sub_items = [f for f in items if f["id"] in case_findings.get(case["id"], [])]
            if not sub_items:
                continue
            parts.append(f'<h3>Sub-temuan: {escape(case["title"])}</h3>')
            if case["root_cause"]:
                parts.append(f'<p><b>Akar masalah:</b> {escape(case["root_cause"])}</p>')
            for label, value in (("Deskripsi sub-temuan", case["description"]),
                                 ("Dampak sub-temuan", case["impact"]),
                                 ("Rekomendasi sub-temuan", case["recommendation"])):
                if value:
                    parts.append(f'<p><b>{label}:</b> {escape(value).replace(chr(10), "<br>")}</p>')
            if case["rationale"]:
                parts.append(f'<p><b>Dasar korelasi:</b> {escape(case["rationale"])}</p>')
            parts.append(f'<p class="muted">Korelasi ditinjau oleh penilai · Tingkat keyakinan AI: {case["confidence"]:.0%}</p>')
            parts.append('<ul>')
            for sf in sub_items:
                parts.append(f'<li>Plugin {escape(sf["plugin_id"])} — {escape(sf["plugin_name"])}</li>')
            parts.append('</ul>')
        parts.append('<h3>Bukti Teknis dan Aset Terdampak</h3><table><thead><tr><th>ID Plugin</th><th>Nama Plugin (asli Nessus)</th><th>Tingkat Keparahan</th><th>CVSS</th><th>Host Terdampak</th><th>Port</th><th>Temuan Rulebook</th></tr></thead><tbody>')
        for f in items:
            try:
                host_values = json.loads(f["hosts_json"] or "[]")
            except (TypeError, ValueError):
                host_values = []
            try:
                port_values = json.loads(f["ports_json"] or "[]")
            except (TypeError, ValueError):
                port_values = []
            parts.append(f'<tr><td>{escape(f["plugin_id"])}</td><td>{escape(f["plugin_name"])}</td>'
                         f'<td>{escape(severity_label({0: "Info", 1: "Low", 2: "Medium", 3: "High", 4: "Critical"}.get(int(f["severity"] or 0), str(f["severity"]))))}</td><td>{escape(f["cvss"] or "-")}</td>'
                         f'<td>{escape(", ".join(map(str, host_values)) or str(f["host_count"]))}</td>'
                         f'<td>{escape(", ".join(map(str, port_values)) or "-")}</td>'
                         f'<td>{escape(f["finding_name_id"] or "Belum dipetakan")}</td></tr>')
            try:
                evidence_map = json.loads(f["output_by_host_json"] or "{}")
            except (TypeError, ValueError):
                evidence_map = {}
            if evidence_map:
                for evidence_host, evidence_text in evidence_map.items():
                    parts.append(f'<tr><td colspan="7"><b>Bukti teknis asli Nessus — {escape(evidence_host)} (tidak diterjemahkan):</b><pre>{escape(evidence_text)}</pre></td></tr>')
            elif f["output"]:
                parts.append(f'<tr><td colspan="7"><b>Bukti teknis asli Nessus (tidak diterjemahkan):</b><pre>{escape(f["output"])}</pre></td></tr>')
            if f["matched"]:
                rb_fields = [("Deskripsi rulebook", f["description_id"]), ("Dampak rulebook", f["impact_id"]),
                             ("Rekomendasi rulebook", f["recommendation_id"]), ("OWASP", f["owasp_category"]),
                             ("Referensi", f["references_text"])]
                rb_html = "".join(f'<p><b>{label}:</b> {escape(value).replace(chr(10), "<br>")}</p>' for label, value in rb_fields if value)
                if rb_html:
                    parts.append(f'<tr><td colspan="7"><details><summary>Detail rulebook: {escape(f["finding_name_id"] or f["finding_name_en"])}</summary>{rb_html}</details></td></tr>')
        parts.append('</tbody></table>')
    rest = [f for f in selected if f["id"] not in assigned]
    if rest:
        parts.append('<h2>Temuan yang Belum Dikelompokkan</h2><table><thead><tr><th>ID Plugin</th><th>Nama Plugin (asli Nessus)</th></tr></thead><tbody>')
        for f in rest:
            parts.append(f'<tr><td>{escape(f["plugin_id"])}</td><td>{escape(f["plugin_name"])}</td></tr>')
        parts.append('</tbody></table>')
    html = "<html lang='id'><head><meta charset='utf-8'><title>Laporan Penilaian Kerentanan</title><style>body{font:14px/1.6 Arial,sans-serif;max-width:1100px;margin:32px auto;padding:0 22px;color:#20242a}h1,h2,h3{line-height:1.25}h2{margin-top:30px;border-bottom:1px solid #ddd;padding-bottom:7px}table{border-collapse:collapse;width:100%;margin:12px 0 24px}th,td{border:1px solid #d7dce2;padding:8px;text-align:left;vertical-align:top}th{background:#f2f4f7}pre{white-space:pre-wrap;overflow-wrap:anywhere;background:#f6f7f9;padding:12px;border-radius:5px}.muted{color:#667085;font-size:12px}</style></head><body>"
    html += "".join(parts) + "</body></html>"
    with db() as c:
        usage = c.execute("""SELECT COUNT(*) AS requests,
            COALESCE(SUM(prompt_tokens),0) AS prompt_tokens,
            COALESCE(SUM(completion_tokens),0) AS completion_tokens,
            COALESCE(SUM(total_tokens),0) AS total_tokens,
            COALESCE(SUM(estimated_cost_usd),0) AS cost_usd
            FROM ai_tokens WHERE source_id=?""", (sid,)).fetchone()
        cur = c.execute("""INSERT INTO reports
            (name,html,created_at,source_id,ai_prompt_tokens,ai_completion_tokens,
             ai_total_tokens,ai_requests,ai_cost_usd)
            VALUES (?,?,?,?,?,?,?,?,?)""",
            (f'{src["name"]} — {now()}', html, now(), sid, usage["prompt_tokens"],
             usage["completion_tokens"], usage["total_tokens"], usage["requests"], usage["cost_usd"]))
        rid = cur.lastrowid
    return redirect(url_for("report_view", rid=rid))


@app.route("/report/view/<int:rid>")
def report_view(rid):
    with db() as c:
        r = c.execute("SELECT * FROM reports WHERE id=?", (rid,)).fetchone()
    if not r:
        abort(404)
    return render(f'<div class="card"><div class="actions">'
                  f'<a class="btn" href="/download/{rid}">⬇ Unduh Laporan HTML</a>'
                  f'<a class="btn" href="/download-docx/{r["source_id"]}">⬇ Unduh Laporan DOCX</a>'
                  f'<a class="btn" href="/">← Home</a></div>'
                  f'<h2 style="margin-top:12px">{escape(r["name"])}</h2>'
                  f'<div style="background:var(--card2);padding:16px;border-radius:8px">{r["html"]}</div></div>')


@app.route("/download/<int:rid>")
def download(rid):
    with db() as c:
        r = c.execute("SELECT * FROM reports WHERE id=?", (rid,)).fetchone()
    if not r:
        abort(404)
    return send_file(io.BytesIO(r["html"].encode()), mimetype="text/html",
                     as_attachment=True, download_name=f"laporan-{rid}.html")


if __name__ == "__main__":
    import argparse
    ap = argparse.ArgumentParser()
    ap.add_argument("--host", default="0.0.0.0")
    ap.add_argument("--port", type=int, default=1348)
    a = ap.parse_args()
    app.run(host=a.host, port=a.port, threaded=True)
