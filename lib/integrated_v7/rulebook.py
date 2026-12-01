"""Rulebook VA: impor workbook, pencocokan plugin Nessus, field siap-copy.

Diekstrak dan disederhanakan dari ASRAI `backend/va.py`.
Sumber kebenaran tetap workbook finding list; tabel SQLite hanya cache.
"""
from __future__ import annotations

import difflib
import re
from datetime import datetime, timezone
from pathlib import Path

import openpyxl

from .config import RULEBOOK_PATH
from .db import connect

SEVERITY_ORDER = {"Critical": 0, "High": 1, "Medium": 2, "Low": 3, "Info": 4}
NESSUS_SEVERITY = {0: "Info", 1: "Low", 2: "Medium", 3: "High", 4: "Critical"}

COPY_FIELDS = (
    ("finding_name_id", "Nama temuan (ID)"),
    ("severity", "Tingkat Keparahan"),
    ("cvss_v4_score", "Skor CVSS v4"),
    ("description_id", "Deskripsi"),
    ("affected_assets", "Host / IP terdampak"),
    ("impact_id", "Ancaman & risiko"),
    ("recommendation_id", "Rekomendasi"),
    ("owasp_category", "Kategori OWASP"),
    ("references", "Referensi"),
)


def _rows(ws):
    data = list(ws.iter_rows(values_only=True))
    if not data:
        return []
    hdr = [str(h).strip() if h else "" for h in data[0]]
    return [dict(zip(hdr, r)) for r in data[1:] if any(v not in (None, "") for v in r)]


def _normalize(text: str) -> str:
    """Normalkan nama plugin tanpa menghilangkan angka versi.

    Angka versi itu bermakna: 'TLS 1.2' tidak boleh disamakan dengan 'TLS 1.0'.
    """
    text = (text or "").lower()
    text = re.sub(r"[^a-z0-9]+", " ", text)
    return re.sub(r"\s+", " ", text).strip()


def load_rulebook(path: Path | None = None) -> tuple[list[dict], list[dict]]:
    path = path or RULEBOOK_PATH
    if not path.exists():
        raise FileNotFoundError(f"Rulebook tidak ditemukan: {path}")
    wb = openpyxl.load_workbook(path, data_only=True)
    findings = []
    for r in _rows(wb["finding_details"]):
        name = (r.get("finding_name_en") or "").strip()
        if not name:
            continue
        findings.append({
            "finding_name_en": name,
            "finding_name_id": r.get("finding_name_id") or "",
            "severity": r.get("severity") or "",
            "cvss_v4_score": float(r.get("cvss_v4_score") or 0),
            "cvss_v4_vector": r.get("cvss_v4_vector") or "",
            "description_id": r.get("description_id") or "",
            "impact_id": r.get("impact_id") or "",
            "recommendation_id": r.get("recommendation_id") or "",
            "owasp_category": r.get("owasp_category") or "",
            "references": r.get("references") or "",
        })
    rules = []
    for r in _rows(wb["finding_plugin_rules"]):
        plugin = (r.get("plugin_name") or "").strip()
        if not plugin:
            continue
        rules.append({
            "plugin_name": plugin,
            "finding_name_en": (r.get("finding_name") or "").strip(),
            "software_name": r.get("software_name") or "",
        })
    return findings, rules


def seed_rulebook(force: bool = False) -> dict:
    conn = connect()
    try:
        have = conn.execute("SELECT COUNT(*) FROM rulebook_findings").fetchone()[0]
        if have and not force:
            conn.execute("INSERT OR REPLACE INTO meta (key, value) VALUES ('rulebook_source', 'sqlite')")
            conn.commit()
            return {"seeded": False, "findings": have}
        findings, rules = load_rulebook()
        conn.execute("DELETE FROM rulebook_findings")
        conn.execute("DELETE FROM rulebook_rules")
        conn.executemany(
            """INSERT OR REPLACE INTO rulebook_findings
               (finding_name_en, finding_name_id, severity, cvss_v4_score, cvss_v4_vector,
                description_id, impact_id, recommendation_id, owasp_category, "references")
               VALUES (:finding_name_en, :finding_name_id, :severity, :cvss_v4_score, :cvss_v4_vector,
                       :description_id, :impact_id, :recommendation_id, :owasp_category, :references)""",
            findings,
        )
        names = {f["finding_name_en"] for f in findings}
        valid = [r for r in rules if r["finding_name_en"] in names]
        conn.executemany(
            "INSERT OR REPLACE INTO rulebook_rules (plugin_name, finding_name_en, software_name) "
            "VALUES (:plugin_name, :finding_name_en, :software_name)", valid)
        # SQLite sekarang menjadi sumber kebenaran; XLSX hanya dipakai saat import.
        conn.execute("INSERT OR REPLACE INTO meta (key, value) VALUES ('rulebook_source', 'sqlite')")
        conn.execute("INSERT OR REPLACE INTO meta (key, value) VALUES ('rulebook_imported_at', ?)",
                     (datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC"),))
        conn.commit()
        return {"seeded": True, "findings": len(findings), "rules": len(valid)}
    finally:
        conn.close()


def stats() -> dict:
    conn = connect()
    try:
        findings = conn.execute("SELECT COUNT(*) FROM rulebook_findings").fetchone()[0]
        rules = conn.execute("SELECT COUNT(*) FROM rulebook_rules").fetchone()[0]
        src = conn.execute("SELECT value FROM meta WHERE key='rulebook_source'").fetchone()
        return {"findings": findings, "rules": rules, "source": src[0] if src else ""}
    finally:
        conn.close()


def _joined_row(where: str, value: str):
    conn = connect()
    try:
        return conn.execute(
            f"""SELECT r.plugin_name, r.finding_name_en, r.software_name, f.*
                FROM rulebook_rules r JOIN rulebook_findings f
                  ON f.finding_name_en=r.finding_name_en
                WHERE {where} LIMIT 1""", (value,)).fetchone()
    finally:
        conn.close()


# Teks khusus untuk plugin yang pemetaan rulebook generiknya menyesatkan.
# ICMP Timestamp bukan kebocoran banner/header web server, jadi narasinya
# diganti di sini (sumber rulebook SQLite/XLSX tidak diubah).
# Plugin inventarisasi/enumerasi: jangan dipetakan ke finding risiko lewat
# fuzzy match (mis. "Service Detection" -> "Echo Service Detection").
PLUGIN_UNMAPPED = {
    "Service Detection",
    "SSL Cipher Suites Supported",
    "SSL Perfect Forward Secrecy Cipher Suites Supported",
    "TLS Version 1.2 Protocol Detection",
}

PLUGIN_TEXT_OVERRIDES = {
    "ICMP Timestamp Request Remote Date Disclosure": {
        "finding_name_id": "Kebocoran Informasi Waktu Sistem via ICMP Timestamp",
        "owasp_category": "Tidak relevan (information disclosure pada layer jaringan)",
        "references": "https://www.rfc-editor.org/rfc/rfc792",
        "description_id": (
            "Host merespons permintaan ICMP Timestamp (ICMP type 13) dengan mengembalikan "
            "waktu sistem lokalnya (ICMP type 14) kepada siapa pun yang dapat menjangkau host "
            "tanpa autentikasi. Nilai ini bukan data rahasia, tetapi selisih waktu (clock skew) "
            "antar sistem dapat dikorelasikan dengan informasi lain untuk memetakan jaringan "
            "dan mendukung serangan berbasis waktu."
        ),
        "impact_id": (
            "Penyerang dapat memperoleh waktu sistem target secara akurat, lalu "
            "membandingkannya dengan host lain untuk mengidentifikasi sumber sinkronisasi waktu, "
            "sidik jari sistem operasi, dan pola jaringan. Informasi ini membantu penyerang "
            "menyelaraskan serangan dengan mekanisme berbasis waktu seperti validitas sertifikat "
            "atau token, catatan log, dan jadwal proses. Dampak langsungnya terbatas pada "
            "kebocoran informasi, bukan akses tidak sah atau pengambilan data."
        ),
        "recommendation_id": (
            "Nonaktifkan atau blokir respons ICMP Timestamp di host dan pada perimeter jaringan. "
            "Filter ICMP type 13 (timestamp request) dan type 14 (timestamp reply) memakai "
            "firewall/IDS; pada Linux misalnya "
            "'iptables -A INPUT -p icmp --icmp-type timestamp-request -j DROP' atau aturan "
            "nftables yang setara, sedangkan pada Windows gunakan aturan Windows Firewall untuk "
            "memblokir ICMP Timestamp. Batasi trafik ICMP hanya pada tipe yang benar-benar "
            "diperlukan (echo request/reply, destination unreachable, dan time exceeded) serta "
            "hanya dari jaringan administrasi tepercaya. Setelah perubahan, verifikasi bahwa "
            "host tidak lagi membalas permintaan timestamp."
        ),
    },
    "SSL Certificate Cannot Be Trusted": {
        "severity": "Medium",
        "description_id": (
            "Sertifikat TLS pada layanan tidak diterbitkan oleh certificate authority (CA) "
            "yang dipercaya oleh klien, misalnya self-signed atau berasal dari CA internal "
            "yang belum terdistribusi. Rantai sertifikat tidak dapat divalidasi hingga ke "
            "root CA tepercaya, sehingga identitas server tidak dapat dibuktikan."
        ),
        "impact_id": (
            "Klien tidak dapat memverifikasi identitas server sehingga koneksi rentan "
            "disadap melalui serangan man-in-the-middle. Browser akan menampilkan peringatan "
            "validasi sertifikat yang sering diabaikan pengguna, membuat pengguna terbiasa "
            "menerima koneksi yang tidak aman dan melemahkan kepercayaan terhadap mekanisme TLS."
        ),
        "recommendation_id": (
            "Ganti sertifikat dengan sertifikat dari CA publik yang tepercaya, atau dari CA "
            "internal yang sudah diimpor dan didistribusikan ke seluruh klien. Pastikan rantai "
            "sertifikat lengkap (intermediate CA disertakan), nama domain/SAN sesuai, dan "
            "sertifikat belum kedaluwarsa. Terapkan proses pemantauan masa berlaku sertifikat "
            "serta minta pengguna tidak mengabaikan peringatan validasi sertifikat."
        ),
    },
    "SSL Cipher Block Chaining Cipher Suites Supported": {
        "description_id": (
            "Layanan TLS masih menerima cipher suite yang menggunakan mode Cipher Block "
            "Chaining (CBC), misalnya AES-CBC pada TLS 1.0/1.1. Mode CBC memiliki kerentanan "
            "terhadap serangan chosen-plaintext seperti BEAST bila dikombinasikan dengan "
            "protokol lama atau implementasi yang tidak menerapkan explicit IV dengan benar."
        ),
        "impact_id": (
            "Penyerang yang dapat mengamati atau memanipulasi trafik berpeluang melakukan "
            "dekripsi sebagian plaintext, seperti cookie sesi, pada koneksi yang memakai suite "
            "CBC dengan protokol TLS lama. Hal ini dapat mengarah pada pembajakan sesi dan "
            "pengambilan informasi sensitif."
        ),
        "recommendation_id": (
            "Nonaktifkan cipher suite berbasis CBC dan prioritaskan suite AEAD seperti "
            "AES-GCM atau ChaCha20-Poly1305. Gunakan TLS 1.2 atau TLS 1.3 saja, karena TLS 1.3 "
            "tidak lagi mendukung mode CBC. Tinjau konfigurasi cipher pada server web/proxy "
            "(misalnya konfigurasi ssl_ciphers Nginx atau SSLCipherSuite Apache), lalu uji "
            "ulang dengan sslscan/testssl.sh untuk memastikan suite CBC tidak diterima."
        ),
    },
    "HTTP Methods Allowed (per directory)": {
        "finding_name_en": "HTTP Methods Allowed (per directory)",
        "finding_name_id": "Metode HTTP yang Diizinkan per Direktori",
        "severity": "Info",
        "owasp_category": "A02:2025 Security Misconfiguration",
        "references": "https://top10.owasp.org/2025/A02_2025-Security_Misconfiguration/",
        "description_id": (
            "Server web menerima satu atau lebih metode HTTP pada direktori tertentu di luar "
            "GET, HEAD, dan POST yang lazim dipakai. Plugin melakukan enumerasi dengan "
            "mengirim permintaan OPTIONS/metode lain dan melaporkan metode mana yang aktif "
            "untuk setiap direktori. Temuan ini bersifat informatif; tingkat risikonya "
            "bergantung pada metode apa yang benar-benar diizinkan dan bagaimana aplikasi "
            "memprosesnya."
        ),
        "impact_id": (
            "Apabila metode yang tidak diperlukan tetap aktif, penyerang dapat menyalahgunakannya. "
            "PUT atau DELETE berpotensi dipakai untuk mengunggah, mengubah, atau menghapus file "
            "bila izin dan autentikasi tidak memadai, yang dapat berujung pada defacement atau "
            "penempatan web shell. TRACE dapat memantulkan header dan cookie ke dalam respons "
            "sehingga membantu serangan Cross-Site Tracing dan pencurian kredensial. Metode "
            "OPTIONS dan metode lain mengungkap kemampuan server yang membantu fingerprinting. "
            "Bila hanya metode standar yang diizinkan, dampaknya terbatas pada kebocoran "
            "informasi konfigurasi."
        ),
        "recommendation_id": (
            "Periksa output plugin untuk mengetahui metode mana yang benar-benar diterima pada "
            "masing-masing direktori, lalu nonaktifkan semua metode yang tidak diperlukan. "
            "Pada Nginx gunakan 'limit_except GET HEAD POST { deny all; }'; pada Apache gunakan "
            "directive 'LimitExcept GET HEAD POST' pada konfigurasi direktori atau aturan "
            "mod_rewrite; pada IIS hapus metode melalui Request Filtering. Pastikan PUT, DELETE, "
            "dan TRACE benar-benar dinonaktifkan atau dilindungi autentikasi serta pembatasan "
            "akses yang tepat. Terapkan prinsip least privilege pada izin direktori, lalu "
            "verifikasi ulang dengan mengirim permintaan OPTIONS setelah perubahan."
        ),
    },
    "HSTS Missing From HTTPS Server": {
        "description_id": (
            "Server HTTPS tidak mengirimkan header respons Strict-Transport-Security (HSTS). "
            "Tanpa header ini, browser tidak memiliki petunjuk untuk memaksa koneksi HTTPS "
            "pada kunjungan berikutnya dan masih dapat diarahkan ke versi HTTP melalui "
            "redirect."
        ),
        "impact_id": (
            "Penyerang dapat melakukan downgrade/SSL stripping, terutama saat pengguna "
            "mengakses situs untuk pertama kali atau melalui jaringan yang tidak tepercaya. "
            "Cookie sesi dan kredensial berisiko terkirim melalui koneksi HTTP plaintext, "
            "membuka peluang pencurian sesi dan manipulasi konten."
        ),
        "recommendation_id": (
            "Tambahkan header 'Strict-Transport-Security: max-age=31536000; includeSubDomains' "
            "pada semua respons HTTPS, lalu pertimbangkan submission ke daftar HSTS preload "
            "setelah memastikan seluruh subdomain siap melayani HTTPS. Pastikan seluruh traffic "
            "HTTP dialihkan ke HTTPS dan sertifikat valid sebelum mengaktifkan max-age panjang."
        ),
    },
}


def _with_text_override(plugin_name: str, hit: dict) -> dict:
    extra = PLUGIN_TEXT_OVERRIDES.get(plugin_name)
    return {**hit, **extra} if extra else hit


def match_plugin(plugin_name: str) -> dict:
    """Cocokkan nama plugin Nessus ke finding rulebook.

    Urutan: exact → normalisasi → kemiripan (>=0.86). Hasil memuat `confidence`.
    """
    if plugin_name in PLUGIN_UNMAPPED:
        return {"confidence": "none"}
    row = _joined_row("r.plugin_name=?", plugin_name)
    if row:
        return _with_text_override(plugin_name, {**dict(row), "confidence": "exact"})

    target = _normalize(plugin_name)
    conn = connect()
    try:
        candidates = [n for (n,) in conn.execute("SELECT plugin_name FROM rulebook_rules").fetchall()]
    finally:
        conn.close()
    for name in candidates:
        if _normalize(name) == target:
            row = _joined_row("r.plugin_name=?", name)
            if row:
                return _with_text_override(plugin_name, {**dict(row), "confidence": "normalized"})
    close = difflib.get_close_matches(plugin_name, candidates, n=1, cutoff=0.86)
    if close:
        row = _joined_row("r.plugin_name=?", close[0])
        if row:
            return _with_text_override(plugin_name, {**dict(row), "confidence": "fuzzy"})
    # Plugin tanpa rulebook tetapi punya narasi khusus (mis. 43111) tetap
    # diberikan teks laporan walaupun tidak dihitung sebagai temuan rulebook.
    if plugin_name in PLUGIN_TEXT_OVERRIDES:
        return {**PLUGIN_TEXT_OVERRIDES[plugin_name], "confidence": "custom"}
    return {"confidence": "none"}


def map_many(plugin_names: list[str]) -> dict:
    """Versi cepat (exact + normalisasi) untuk daftar finding satu scan."""
    conn = connect()
    try:
        rows = conn.execute(
            """SELECT r.plugin_name, r.finding_name_en, r.software_name,
                      f.finding_name_id, f.severity, f.cvss_v4_score, f.cvss_v4_vector,
                      f.description_id, f.impact_id, f.recommendation_id,
                      f.owasp_category, f."references"
               FROM rulebook_rules r JOIN rulebook_findings f
                 ON f.finding_name_en=r.finding_name_en"""
        ).fetchall()
    finally:
        conn.close()
    exact = {r["plugin_name"]: dict(r) for r in rows}
    norm = {}
    for r in rows:
        norm.setdefault(_normalize(r["plugin_name"]), dict(r))
    out = {}
    for name in plugin_names:
        if name in PLUGIN_UNMAPPED:
            out[name] = {"confidence": "none"}
            continue
        hit = exact.get(name)
        if hit:
            out[name] = _with_text_override(name, {**hit, "confidence": "exact"})
            continue
        hit = norm.get(_normalize(name))
        if hit:
            out[name] = _with_text_override(name, {**hit, "confidence": "normalized"})
        elif name in PLUGIN_TEXT_OVERRIDES:
            out[name] = {**PLUGIN_TEXT_OVERRIDES[name], "confidence": "custom"}
        else:
            out[name] = {"confidence": "none"}
    return out


def _fill_placeholders(text: str, software: str, ports: list[str]) -> str:
    if not text:
        return text
    comp = software or "komponen yang tidak didukung"
    port_txt = ", ".join(ports) if ports else "port yang tidak teridentifikasi"
    return (text.replace("{{komponen}}", comp)
                .replace("{{ports}}", port_txt)
                .replace("{{jumlah}}", "1" if software else "beberapa"))


def format_assets(hosts: list[str], ports: list[str], url: str = "") -> str:
    hosts = [h for h in dict.fromkeys(str(x).strip() for x in (hosts or [])) if h]
    ports = [str(p).split(" / ")[0].strip() for p in (ports or []) if str(p).strip()]
    ports = list(dict.fromkeys(ports))
    if not hosts and not ports and not url:
        return "Tidak tercatat pada output scan."
    lines = []
    if url:
        lines.append(f"URL   : {url}")
    if hosts:
        shown = hosts[:20]
        extra = f" (dan {len(hosts) - len(shown)} host lain)" if len(hosts) > len(shown) else ""
        lines.append(f"Host  : {', '.join(shown)}{extra}")
        lines.append(f"Jumlah: {len(hosts)} host")
    if ports:
        lines.append(f"Port  : {', '.join(ports)}")
    return "\n".join(lines)


def url_from_output(output: str) -> str:
    if not output:
        return ""
    skip = ("apache.org", "w3.org", "microsoft.com", "oracle.com", "tenable.com",
            "openssl.org", "rfc-editor.org", "python.org", "nginx.org", "ietf.org",
            "github.com", "cve.org", "nist.gov", "mitre.org", "msdn.")
    for m in re.finditer(r"https?://[^\s'\"<>]+", output):
        u = m.group(0)[:200]
        host = u.split("//", 1)[-1].split("/", 1)[0].lower()
        if any(s in host for s in skip):
            continue
        return u
    return ""


def copy_fields(finding: dict, software: str = "", ports: list[str] | None = None,
                hosts: list[str] | None = None) -> dict:
    """Field laporan siap-copy, placeholder rulebook sudah diisi data scan."""
    ports = [p.split(" / ")[0] for p in (ports or [])]
    fields = {}
    if not finding or finding.get("confidence") == "none":
        fields["affected_assets"] = {"label": "Host / IP terdampak",
                                     "value": format_assets(hosts or [], ports)}
        return fields
    for key, label in COPY_FIELDS:
        value = finding.get(key)
        if key == "cvss_v4_score" and value not in (None, ""):
            score = f"{float(value):.1f}"
            vector = str(finding.get("cvss_v4_vector") or "").strip()
            value = f"{score} ({vector})" if vector else score
        if isinstance(value, str) and "{{" in value:
            value = _fill_placeholders(value, software, ports)
        fields[key] = {"label": label, "value": "" if value is None else str(value)}
    fields["affected_assets"] = {"label": "Host / IP terdampak",
                                 "value": format_assets(hosts or [], ports)}
    return fields
