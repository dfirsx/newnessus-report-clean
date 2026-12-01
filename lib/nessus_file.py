"""Parser file ekspor Nessus (.nessus / XML).

Nessus menyimpan hasil ekspor sebagai XML `NessusClientData_v2`. File `.db` milik
Nessus tidak portabel (butuh service Nessus), jadi hanya XML yang diterima.
"""
# Diekstrak dari ASRAI /tmp/ASRAI/backend.
import xml.etree.ElementTree as ET
from datetime import datetime, timezone


class NessusFileError(ValueError):
    pass


MAX_BYTES = 80 * 1024 * 1024


def _text(node, tag: str) -> str:
    el = node.find(tag)
    return (el.text or "").strip() if el is not None and el.text else ""


def _severity(value: str) -> int:
    try:
        n = int(value)
    except (TypeError, ValueError):
        return 0
    return max(0, min(4, n))


def parse_nessus(blob: bytes) -> dict:
    if len(blob) > MAX_BYTES:
        raise NessusFileError("File terlalu besar (maks 80 MB).")
    head = blob[:400].lstrip()
    if head[:15] == b"SQLite format 3":
        raise NessusFileError(
            "Ini file database internal Nessus (.db), bukan hasil ekspor. "
            "Di Nessus: Scan → Export → Nessus (.nessus), lalu unggah file itu.")
    if b"<!DOCTYPE" in blob[:2000] or b"<!ENTITY" in blob[:2000]:
        raise NessusFileError("XML dengan DOCTYPE/ENTITY tidak diterima.")
    try:
        root = ET.fromstring(blob)
    except ET.ParseError as exc:
        raise NessusFileError(f"XML tidak valid: {exc}") from exc
    if root.tag not in ("NessusClientData_v2", "NessusClientData"):
        raise NessusFileError("Bukan file ekspor Nessus (root bukan NessusClientData_v2).")

    report = root.find("Report")
    if report is None:
        raise NessusFileError("File tidak berisi <Report>.")

    policy = root.find("Policy")
    policy_name = ""
    if policy is not None:
        policy_name = _text(policy, "policyName")

    findings: dict[tuple, dict] = {}
    hosts = set()
    for host in report.findall("ReportHost"):
        host_ip = host.get("name") or ""
        props = {}
        hp = host.find("HostProperties")
        if hp is not None:
            for tag in hp.findall("tag"):
                props[(tag.get("name") or "").lower()] = (tag.text or "").strip()
        ip = props.get("host-ip") or host_ip
        fqdn = props.get("host-fqdn") or ""
        hosts.add(ip or host_ip)
        for item in host.findall("ReportItem"):
            plugin_id = item.get("pluginID") or ""
            name = item.get("pluginName") or ""
            if not plugin_id or not name:
                continue
            sev = _severity(item.get("severity"))
            key = (plugin_id, name)
            row = findings.get(key)
            if not row:
                row = {
                    "plugin_id": plugin_id,
                    "plugin_name": name,
                    "plugin_family": item.get("pluginFamily") or "",
                    "severity": sev,
                    "hosts": [],
                    "ports": [],
                    "outputs": {},
                    "synopsis": _text(item, "synopsis"),
                    "description": _text(item, "description"),
                    "solution": _text(item, "solution"),
                    "risk_factor": _text(item, "risk_factor"),
                    "cvss": _text(item, "cvss3_base_score") or _text(item, "cvss_base_score"),
                    "cve": _text(item, "cve"),
                    "see_also": _text(item, "see_also"),
                }
                findings[key] = row
            if ip not in row["hosts"]:
                row["hosts"].append(ip)
            port = f'{item.get("port") or 0} / {item.get("protocol") or "tcp"}'
            if port not in row["ports"]:
                row["ports"].append(port)
            out = _text(item, "plugin_output")
            if out and ip not in row["outputs"]:
                row["outputs"][ip] = out[:4000]

    items = []
    for row in findings.values():
        first_host = row["hosts"][0] if row["hosts"] else ""
        items.append({
            "plugin_id": row["plugin_id"],
            "plugin_name": row["plugin_name"],
            "plugin_family": row["plugin_family"],
            "severity": row["severity"],
            "host_count": len(row["hosts"]),
            "hosts": row["hosts"],
            "ports": row["ports"],
            "synopsis": row["synopsis"],
            "description": row["description"],
            "solution": row["solution"],
            "risk_factor": row["risk_factor"],
            "cvss": row["cvss"],
            "cve": row["cve"],
            "see_also": row["see_also"],
            "output": row["outputs"].get(first_host, ""),
            "outputs": dict(row["outputs"]),
        })
    items.sort(key=lambda x: (-x["severity"], -x["host_count"], x["plugin_name"]))

    date = report.get("name") or ""
    return {
        "name": (report.get("name") or "Upload Nessus").strip(),
        "targets": ", ".join(sorted(hosts))[:500],
        "host_count": len(hosts),
        "policy": policy_name,
        "scanned_at": date[:80],
        "findings": items,
        "parsed_at": datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC"),
    }
