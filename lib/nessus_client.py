"""Klien REST Tenable Nessus (stdlib, tanpa dependensi eksternal).

Dipakai fitur ASR VA: koneksi ke Nessus, daftar scan, dan daftar finding.
Semua request memakai TLS tanpa verifikasi sertifikat karena Nessus on-prem
umumnya memakai sertifikat self-signed. Kredensial tidak pernah ditulis ke log.
"""
# Diekstrak dari ASRAI /tmp/ASRAI/backend.
from __future__ import annotations

import http.client
import json
import ssl
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timedelta, timezone

TIMEOUT = 25
WIB = timezone(timedelta(hours=7))


def _scan_time(value) -> str:
    """Ubah timestamp epoch dari Nessus menjadi waktu WIB (UTC+7)."""
    try:
        return datetime.fromtimestamp(int(value), WIB).strftime("%Y-%m-%d %H:%M:%S WIB")
    except (TypeError, ValueError, OverflowError, OSError):
        return ""


class NessusError(RuntimeError):
    """Kesalahan yang aman ditampilkan ke pengguna (tanpa kredensial)."""


def normalize_base(url: str) -> str:
    url = (url or "").strip().rstrip("/")
    if not url:
        raise NessusError("Alamat Nessus kosong")
    if not url.startswith(("http://", "https://")):
        url = "https://" + url
    parsed = urllib.parse.urlparse(url)
    if not parsed.hostname:
        raise NessusError("Alamat Nessus tidak valid")
    return url


def _host_value(item) -> str:
    if isinstance(item, dict):
        return str(item.get("hostname") or item.get("host_ip") or "")
    return str(item) if item else ""


def _iter_output_hosts(out: dict):
    """Kumpulkan host/IP dari semua bentuk yang dipakai Nessus API."""
    for key in ("hostname", "host_ip"):
        if out.get(key):
            yield out[key]
    for item in (out.get("hosts") or []):
        value = _host_value(item)
        if value:
            yield value
    # Nessus on-prem menyimpan IP di dalam tiap entri `ports`.
    for entries in (out.get("ports") or {}).values():
        if isinstance(entries, list):
            for item in entries:
                value = _host_value(item)
                if value:
                    yield value


class NessusClient:
    def __init__(self, base_url: str, username: str = "", password: str = "",
                 token: str = "", timeout: int = TIMEOUT,
                 access_key: str = "", secret_key: str = "", verify_ssl: bool = True):
        self.base = normalize_base(base_url)
        self.username = username
        self.password = password
        self.token = token
        self.timeout = timeout
        self.access_key = access_key
        self.secret_key = secret_key
        self.verify_ssl = bool(verify_ssl)
        self._ssl = ssl.create_default_context()
        if not self.verify_ssl:
            # Hanya gunakan untuk Nessus internal dengan sertifikat self-signed.
            self._ssl.check_hostname = False
            self._ssl.verify_mode = ssl.CERT_NONE

    # ---------------- transport ----------------
    def _request(self, method: str, path: str, payload=None):
        url = self.base + path
        data = json.dumps(payload).encode() if payload is not None else None
        req = urllib.request.Request(url, data=data, method=method)
        req.add_header("Accept", "application/json")
        if data is not None:
            req.add_header("Content-Type", "application/json")
        if self.access_key and self.secret_key:
            req.add_header("X-ApiKeys",
                           f"accessKey={self.access_key}; secretKey={self.secret_key}")
        elif self.token:
            req.add_header("X-Cookie", f"token={self.token}")
        try:
            with urllib.request.urlopen(req, timeout=self.timeout, context=self._ssl) as resp:
                raw = resp.read()
                return json.loads(raw) if raw else {}
        except (ConnectionResetError, ConnectionAbortedError, http.client.RemoteDisconnected) as exc:
            # Nessus kadang memutus koneksi tanpa respons (bukan timeout) untuk
            # request yang ditolak sebelum diproses. "" = tanpa detail HTTP.
            raise NessusError(f"Koneksi diputus Nessus (kemungkinan request ditolak). {exc}") from None
        except urllib.error.HTTPError as exc:
            body = exc.read()[:400].decode("utf-8", "replace")
            try:
                detail = json.loads(body).get("error") or body
            except Exception:
                detail = body
            if exc.code == 401:
                raise NessusError("Login Nessus ditolak (username/password salah)") from None
            if exc.code == 403:
                raise NessusError("Akun Nessus tidak punya izin untuk operasi ini") from None
            if exc.code == 404:
                raise NessusError("Endpoint Nessus tidak ditemukan — cek alamat/port") from None
            raise NessusError(f"Nessus HTTP {exc.code}: {detail}") from None
        except urllib.error.URLError as exc:
            reason = getattr(exc, "reason", exc)
            raise NessusError(f"Tidak bisa menghubungi Nessus: {reason}") from None
        except TimeoutError:
            raise NessusError("Koneksi ke Nessus timeout") from None
        except ValueError:
            raise NessusError("Respons Nessus bukan JSON — alamat mungkin bukan REST API Nessus") from None

    # ---------------- auth ----------------
    def login(self) -> str:
        if self.access_key and self.secret_key:
            return ""
        body = self._request("POST", "/session",
                             {"username": self.username, "password": self.password})
        token = body.get("token") or ""
        if not token:
            raise NessusError("Nessus tidak mengembalikan token sesi")
        self.token = token
        return token

    def logout(self):
        if not self.token:
            return
        try:
            self._request("DELETE", "/session")
        except NessusError:
            pass

    # ---------------- data ----------------
    def properties(self):
        return self._request("GET", "/server/properties")

    def scans(self):
        body = self._request("GET", "/scans")
        folders = {f.get("id"): f.get("name") for f in body.get("folders", [])}
        out = []
        for s in body.get("scans", []):
            out.append({
                "scan_id": s.get("id"),
                "name": s.get("name") or f"Scan {s.get('id')}",
                "status": (s.get("status") or "").lower(),
                "folder": folders.get(s.get("folder_id"), ""),
                "targets": s.get("targets") or "",
                "last_modification_date": s.get("last_modification_date"),
                "uuid": s.get("uuid") or "",
            })
        out.sort(key=lambda x: x.get("last_modification_date") or 0, reverse=True)
        return out

    def scan(self, scan_id: int):
        return self._request("GET", f"/scans/{int(scan_id)}")

    def scan_findings(self, scan_id: int):
        """Ringkas vulnerabilities[] dari detail scan."""
        body = self.scan(scan_id)
        info = body.get("info") or {}
        scanned_at = (_scan_time(info.get("scan_end_timestamp"))
                      or _scan_time(info.get("scan_start"))
                      or _scan_time(info.get("timestamp")))
        hosts = body.get("hosts") or []
        items = []
        for v in body.get("vulnerabilities") or []:
            items.append({
                "plugin_id": v.get("plugin_id"),
                "plugin_name": v.get("plugin_name") or "",
                "plugin_family": v.get("plugin_family") or "",
                "severity": int(v.get("severity") or 0),
                "host_count": int(v.get("count") or 0),
                "cvss": str(v.get("cvss3_base_score") or v.get("cvss_base_score") or ""),
                "cve": str(v.get("cve") or ""),
            })
        items.sort(key=lambda x: (-x["severity"], -x["host_count"], x["plugin_name"]))
        host_rows = [{
            "hostname": h.get("hostname") or "",
            "host_id": h.get("host_id"),
            "critical": int(h.get("critical") or 0),
            "high": int(h.get("high") or 0),
            "medium": int(h.get("medium") or 0),
            "low": int(h.get("low") or 0),
            "info": int(h.get("info") or 0),
        } for h in hosts]
        return {
            "scan": {
                "scan_id": int(scan_id),
                "name": info.get("name") or "",
                "status": (info.get("status") or "").lower(),
                "targets": info.get("targets") or "",
                "host_count": len(hosts),
                "policy": info.get("policy") or "",
                "scanned_at": scanned_at,
                "hosts": host_rows,
            },
            "findings": items,
        }

    def plugin_output(self, scan_id: int, plugin_id: int):
        raw = self._request("GET", f"/scans/{int(scan_id)}/plugins/{int(plugin_id)}")
        info = raw.get("info") or {}
        pd = info.get("plugindescription") or {}
        attrs = raw.get("attributes") or []
        attr_map = {}
        for a in attrs:
            name = (a.get("attribute_name") or "").lower()
            if name:
                attr_map[name] = a.get("attribute_value")
        ports, hosts = set(), set()
        for out in raw.get("outputs") or []:
            for host in _iter_output_hosts(out):
                hosts.add(str(host).strip())
            for port in (out.get("ports") or {}):
                ports.add(str(port).split(" / ")[0].strip())
        return {
            "plugin_id": int(plugin_id),
            "plugin_name": pd.get("pluginname") or attr_map.get("plugin_name") or "",
            "severity": int(pd.get("severity") or info.get("severity") or 0),
            "risk_factor": attr_map.get("risk_factor") or "",
            "synopsis": pd.get("synopsis") or attr_map.get("synopsis") or "",
            "description": pd.get("description") or attr_map.get("description") or "",
            "solution": pd.get("solution") or attr_map.get("solution") or "",
            "cvss": attr_map.get("cvss3_base_score") or attr_map.get("cvss_base_score") or "",
            "cve": attr_map.get("cve") or "",
            "see_also": attr_map.get("see_also") or "",
            "hosts": sorted(set(hosts)),
            "ports": sorted(ports),
            "outputs": raw.get("outputs") or [],
        }


def test_connection(base_url: str, username: str, password: str) -> dict:
    """Login, ambil versi server, lalu logout. Dipakai tombol Konek."""
    client = NessusClient(base_url, username, password)
    token = client.login()
    try:
        props = client.properties()
        return {
            "ok": True,
            "token": token,
            "server": {
                "version": props.get("nessus_version") or props.get("server_version") or "",
                "type": props.get("server_type") or "",
                "hostname": props.get("hostname") or "",
            },
        }
    finally:
        client.logout()
