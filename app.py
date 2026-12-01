#!/usr/bin/env python3
"""New Nessus Report — workflow: source → summary → grouping → report."""
import base64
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

from flask import (Flask, abort, redirect, render_template_string, request,
                   send_file, session, url_for)
from markupsafe import escape
from werkzeug.security import check_password_hash, generate_password_hash
from cryptography.fernet import Fernet

from lib.nessus_file import parse_nessus, NessusFileError
from lib.nessus_client import NessusClient, NessusError, test_connection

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
AI_KEY = ENV_CFG.get("SHANNON_AI_API_KEY", "<REDACTED>")
AI_MODEL = (ENV_CFG.get("SHANNON_AI_MODEL", "").split(":")[-1] or "glm-5.3")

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
            solution TEXT NOT NULL DEFAULT '', cvss TEXT NOT NULL DEFAULT '');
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
        CREATE TABLE IF NOT EXISTS ai_tokens (
            id INTEGER PRIMARY KEY AUTOINCREMENT, source_id INTEGER NOT NULL DEFAULT 0,
            kind TEXT NOT NULL DEFAULT '', prompt_tokens INTEGER NOT NULL DEFAULT 0,
            completion_tokens INTEGER NOT NULL DEFAULT 0, total_tokens INTEGER NOT NULL DEFAULT 0,
            created_at TEXT NOT NULL DEFAULT (datetime('now')));
        CREATE TABLE IF NOT EXISTS reports (
            id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT NOT NULL, html TEXT NOT NULL DEFAULT '', created_at TEXT NOT NULL);
        CREATE TABLE IF NOT EXISTS meta (key TEXT PRIMARY KEY, value TEXT NOT NULL DEFAULT '');
        CREATE INDEX IF NOT EXISTS idx_findings_source ON findings(source_id);
        """)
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
        if not c.execute("SELECT 1 FROM meta WHERE key='default_unchecked'").fetchone():
            c.execute("INSERT INTO meta(key,value) VALUES ('default_unchecked',?)",
                      (json.dumps(DEFAULT_UNCHECKED),))


init_db()


def token_text(usage):
    pt = int((usage or {}).get("prompt_tokens") or 0)
    ct = int((usage or {}).get("completion_tokens") or 0)
    tt = int((usage or {}).get("total_tokens") or pt + ct)
    return f"{pt:,} in · {ct:,} out · {tt:,} total"


def record_tokens(sid, kind, usage):
    pt = int((usage or {}).get("prompt_tokens") or 0)
    ct = int((usage or {}).get("completion_tokens") or 0)
    tt = int((usage or {}).get("total_tokens") or pt + ct)
    with db() as c:
        c.execute("""INSERT INTO ai_tokens(source_id,kind,prompt_tokens,completion_tokens,total_tokens,created_at)
            VALUES (?,?,?,?,?,?)""", (sid, kind, pt, ct, tt, now()))
    return {"prompt": pt, "completion": ct, "total": tt}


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
<div class="actions">{% if user %}<a class="btn sm" href="/">Home</a><a class="btn sm" href="/servers">Server Nessus</a><button class="btn sm" onclick="tgTheme()">◐ Theme</button><a class="btn sm" href="/logout">Logout</a>{% endif %}</div></div></div></header>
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


@app.route("/logout")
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
    with db() as c:
        c.execute("DELETE FROM findings WHERE source_id=?", (source_id,))
        for f in items:
            c.execute("""INSERT INTO findings
                (source_id,plugin_id,plugin_name,severity,host_count,hosts_json,ports_json,synopsis,description,solution,cvss)
                VALUES (?,?,?,?,?,?,?,?,?,?,?)""",
                (source_id, str(f.get("plugin_id") or ""), (f.get("plugin_name") or "")[:300],
                 int(f.get("severity") or 0), int(f.get("host_count") or 0),
                 json.dumps(f.get("hosts") or []), json.dumps(f.get("ports") or []),
                 (f.get("synopsis") or "")[:4000], (f.get("description") or "")[:8000],
                 (f.get("solution") or "")[:6000], str(f.get("cvss") or "")))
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
def servers():
    msg = ""
    if request.method == "POST":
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
        f'<tr><td>{r["id"]}</td><td>{escape(r["name"])}</td><td>{escape(r["base_url"])}</td></tr>'
        for r in rows)
    return render(f'''{msg}<div class="card"><h2>Server Nessus</h2>
      <form method="post"><div class="grid">
        <label>Nama<input name="name" required></label>
        <label>Base URL<input name="base_url" placeholder="https://nessus:8834" required></label>
        <label>Access key<input name="access_key" required></label>
        <label>Secret key<input type="password" name="secret_key" required></label></div>
        <div style="margin-top:10px"><button class="btn primary">Tambah server</button></div></form></div>
      <div class="card"><table><thead><tr><th>ID</th><th>Nama</th><th>URL</th></tr></thead>
      <tbody>{trs or '<tr><td colspan="3" class="muted">Belum ada server.</td></tr>'}</tbody></table></div>
      <p><a href="/">← Home</a></p>''')


@app.route("/api/load", methods=["POST"])
def api_load():
    sid = int(request.form.get("server_id") or 0)
    with db() as c:
        s = c.execute("SELECT * FROM servers WHERE id=?", (sid,)).fetchone()
    if not s:
        return redirect(url_for("home"))
    try:
        client = NessusClient(s["base_url"], access_key=dec(s["access_key_enc"]),
                              secret_key=dec(s["secret_key_enc"]))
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
    client = NessusClient(s["base_url"], access_key=dec(s["access_key_enc"]),
                          secret_key=dec(s["secret_key_enc"]))
    client.login()
    all_items, names, hosts = [], [], set()
    for scan_id in ids[:20]:
        try:
            r = client.scan_findings(scan_id)
        except Exception:
            continue
        info = r.get("scan") or {}
        names.append(info.get("name") or f"Scan {scan_id}")
        hosts |= set(x.strip() for x in str(info.get("targets") or "").split(",") if x.strip())
        all_items.extend(r.get("findings") or [])
    parsed = {"name": " + ".join(names)[:200], "targets": ", ".join(sorted(hosts))[:500],
              "host_count": len(hosts), "scanned_at": now()}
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
            c.execute("DELETE FROM selected WHERE source_id=?", (sid,))
            c.executemany("INSERT INTO selected(source_id,finding_id) VALUES (?,?)",
                          [(sid, fid) for fid in checked])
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
    return render(f'''<div class="card"><div class="row"><h2>Ringkasan temuan</h2>
      <span class="muted small">#{sid} · {len(rows)} finding</span></div>
      {scope}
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
            if action == "assign":
                gid = int(request.form.get("group_id") or 0)
                ids = [int(x) for x in request.form.getlist("finding_ids") if x.isdigit()]
                for fid in ids:
                    c.execute("DELETE FROM group_findings WHERE finding_id=?", (fid,))
                    c.execute("INSERT OR IGNORE INTO group_findings(group_id,finding_id) VALUES (?,?)",
                              (gid, fid))
            elif action == "unassign":
                fid = int(request.form.get("finding_id") or 0)
                if fid:
                    c.execute("DELETE FROM group_findings WHERE finding_id=?", (fid,))
        return redirect(url_for("group", sid=sid))
    with db() as c:
        src = c.execute("SELECT * FROM sources WHERE id=?", (sid,)).fetchone()
        if not src:
            abort(404)
        groups = c.execute("SELECT * FROM groups ORDER BY id").fetchall()
        selected = c.execute("""SELECT f.* FROM findings f JOIN selected s ON s.finding_id=f.id
            WHERE s.source_id=? ORDER BY f.severity DESC,f.plugin_name""", (sid,)).fetchall()
        assigned = {r["finding_id"]: r["group_id"] for r in c.execute(
            "SELECT gf.finding_id,gf.group_id FROM group_findings gf "
            "JOIN groups g ON g.id=gf.group_id")}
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
        group_cards.append(f'''<div class="card"><div class="row"><h3>{escape(g["name"])}</h3>
          <span class="muted small">{len(items)} temuan</span></div>
          {f'<p class="muted small" style="margin:0 0 8px">Contoh: {escape(g["examples"])}</p>' if g["examples"] else ''}
          <button type="button" class="btn sm primary" onclick="recFindings({g["id"]})">✨ Rekomendasi temuan (AI)</button>
          <div id="tok-{g["id"]}" class="muted small" style="margin-top:6px"></div>
          <div id="rec-{g["id"]}"></div>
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
    </script>
    <p><a href="/summary/{sid}">← Kembali ke ringkasan</a></p>''')


@app.route("/group/<int:sid>/detail", methods=["GET", "POST"])
def group_detail(sid):
    if request.method == "POST":
        action = request.form.get("action", "")
        with db() as c:
            if action == "save_group":
                gid = int(request.form.get("group_id") or 0)
                if gid:
                    c.execute("""UPDATE groups SET severity=?,description=?,impact=?,
                        recommendation=?,owasp=?,"references"=? WHERE id=?""",
                        (request.form.get("severity", ""), request.form.get("description", ""),
                         request.form.get("impact", ""), request.form.get("recommendation", ""),
                         request.form.get("owasp", ""), request.form.get("references", ""), gid))
            elif action == "generate":
                return redirect(url_for("report", sid=sid))
        return redirect(url_for("group_detail", sid=sid))
    with db() as c:
        src = c.execute("SELECT * FROM sources WHERE id=?", (sid,)).fetchone()
        if not src:
            abort(404)
        groups = c.execute("SELECT * FROM groups ORDER BY id").fetchall()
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
            <label>Referensi<input name="references" value="{escape(g["references"] or "")}"></label>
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
        g = c.execute("SELECT * FROM groups WHERE id=?", (gid,)).fetchone()
        rows = c.execute("""SELECT f.* FROM findings f JOIN selected s ON s.finding_id=f.id
            WHERE s.source_id=? ORDER BY f.severity DESC,f.plugin_name""", (sid,)).fetchall()
        taken = {r["finding_id"] for r in c.execute(
            "SELECT finding_id FROM group_findings WHERE group_id<>?", (gid,))}
    if not g:
        return {"ok": False, "error": "Grup tidak ditemukan"}
    cand = [r for r in rows if r["id"] not in taken]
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
    except Exception as exc:
        return {"ok": False, "error": str(exc)[:200]}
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
        c.execute("DELETE FROM group_recommendations WHERE group_id=?", (gid,))
        c.executemany("INSERT OR IGNORE INTO group_recommendations(group_id,finding_id) VALUES (?,?)",
                      [(gid, x["id"]) for x in items])
    tokens = record_tokens(sid, "rekomendasi_temuan", usage)
    return {"ok": True, "items": items, "tokens": token_text(usage)}


@app.route("/group/<int:sid>/ai/<int:gid>", methods=["POST"])
def group_ai(sid, gid):
    with db() as c:
        g = c.execute("SELECT * FROM groups WHERE id=?", (gid,)).fetchone()
        rows = c.execute("""SELECT f.* FROM findings f JOIN group_findings gf ON gf.finding_id=f.id
            WHERE gf.group_id=?""", (gid,)).fetchall()
        recs = c.execute("""SELECT f.* FROM findings f JOIN group_recommendations gr ON gr.finding_id=f.id
            WHERE gr.group_id=?""", (gid,)).fetchall()
        items = {r["id"]: r for r in rows}
        for r in recs:
            items.setdefault(r["id"], r)
        items = list(items.values())
    if not g:
        return {"ok": False, "error": "Grup tidak ditemukan"}
    if not AI_BASE or not AI_KEY:
        return {"ok": False, "error": "Gateway AI belum dikonfigurasi"}
    facts = "\n".join(f"- {x['plugin_id']} {x['plugin_name']}: {(x['description'] or '')[:600]}"
                      for x in items[:25])
    prompt = ("Buat narasi temuan VA berdasarkan grup dan plugin berikut. Balas HANYA JSON dengan kunci: "
              "severity, description, impact, recommendation, owasp, references. "
              "severity harus Info/Low/Medium/High/Critical. Bahasa Indonesia, faktual, jangan mengarang.\n\n"
              f"GRUP: {g['name']}\nCONTOH TEMUAN: {g['examples'] or '-'}\n"
              f"PLUGIN:\n{facts or '- tidak ada plugin -'}")
    payload = json.dumps({"model": AI_MODEL, "temperature": 0.2, "max_tokens": 3000,
        "messages": [{"role": "system", "content": "Jawab hanya JSON."},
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
    except Exception as exc:
        return {"ok": False, "error": str(exc)[:200]}
    tokens = record_tokens(sid, "narasi_grup", usage)
    keys = ["severity", "description", "impact", "recommendation", "owasp", "references"]
    return {"ok": True, "tokens": token_text(usage),
            **{k: str(rec.get(k, "") or "") for k in keys}}

# ---------------------------------------------------------------- report
@app.route("/report/<int:sid>")
def report(sid):
    with db() as c:
        src = c.execute("SELECT * FROM sources WHERE id=?", (sid,)).fetchone()
        if not src:
            abort(404)
        groups = c.execute("SELECT * FROM groups ORDER BY id").fetchall()
        selected = c.execute("""SELECT f.* FROM findings f JOIN selected s ON s.finding_id=f.id
            WHERE s.source_id=? ORDER BY f.severity DESC,f.plugin_name""", (sid,)).fetchall()
        assigned = {r["finding_id"]: r["group_id"] for r in c.execute(
            "SELECT finding_id,group_id FROM group_findings")}
    parts = [f'<h1>Laporan Vulnerability Assessment</h1><p class="muted">{escape(src["name"])} · {now()}</p>']
    for g in groups:
        items = [f for f in selected if assigned.get(f["id"]) == g["id"]]
        parts.append(f'<h2>{escape(g["name"])}</h2>')
        parts.append(f'<p><b>Severity:</b> {escape(g["severity"] or "-")} · '
                     f'<b>OWASP:</b> {escape(g["owasp"] or "-")}</p>')
        for label, val in (("Deskripsi ancaman", g["description"]), ("Dampak / risiko", g["impact"]),
                           ("Rekomendasi", g["recommendation"]), ("Referensi", g["references"])):
            if val:
                parts.append(f'<h3>{label}</h3><p>{escape(val).replace(chr(10), "<br>")}</p>')
        parts.append('<table><thead><tr><th>Plugin ID</th><th>Nama plugin</th><th>Host</th></tr></thead><tbody>')
        for f in items:
            parts.append(f'<tr><td>{escape(f["plugin_id"])}</td><td>{escape(f["plugin_name"])}</td>'
                         f'<td>{f["host_count"]}</td></tr>')
        parts.append('</tbody></table>')
    rest = [f for f in selected if f["id"] not in assigned]
    if rest:
        parts.append('<h2>Temuan tanpa grup</h2><table><thead><tr><th>Plugin ID</th><th>Nama plugin</th></tr></thead><tbody>')
        for f in rest:
            parts.append(f'<tr><td>{escape(f["plugin_id"])}</td><td>{escape(f["plugin_name"])}</td></tr>')
        parts.append('</tbody></table>')
    html = "<html><head><meta charset='utf-8'><title>Laporan VA</title></head><body>"
    html += "".join(parts) + "</body></html>"
    with db() as c:
        cur = c.execute("INSERT INTO reports(name,html,created_at) VALUES (?,?,?)",
                        (f'{src["name"]} — {now()}', html, now()))
        rid = cur.lastrowid
    return redirect(url_for("report_view", rid=rid))


@app.route("/report/view/<int:rid>")
def report_view(rid):
    with db() as c:
        r = c.execute("SELECT * FROM reports WHERE id=?", (rid,)).fetchone()
    if not r:
        abort(404)
    return render(f'<div class="card"><div class="actions">'
                  f'<a class="btn" href="/download/{rid}">⬇ Download HTML</a>'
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
