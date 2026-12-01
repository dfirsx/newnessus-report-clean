"""Ringkasan deterministik + laporan HTML dari hasil Nessus.

Tidak memakai LLM: semua angka diambil dari data scan dan rulebook supaya
bisa dipakai tanpa API key dan bisa diaudit.
"""
from __future__ import annotations

import html
import ipaddress
import itertools
import json
import re
from collections import Counter
from datetime import datetime, timezone

from .db import connect

SEV_LABELS = ["Info", "Low", "Medium", "High", "Critical"]  # index = severity Nessus


def _now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")


def _finding_hosts(finding: dict) -> set:
    """Host unik dari finding (upload memakai hosts_json)."""
    value = finding.get("hosts") or finding.get("hosts_json") or []
    if isinstance(value, str):
        try:
            value = json.loads(value)
        except (ValueError, TypeError):
            value = []
    return {str(h).strip() for h in (value or []) if str(h).strip()}


def _targets_of(meta: dict) -> list[str]:
    """Uraikan target scan menjadi daftar IP individu.

    Format didukung: IP tunggal, rentang (172.24.32.1-172.24.32.50 atau
    172.24.32.1-50), CIDR (172.24.32.0/24), dan wildcard (172.24.32.*).
    Token yang bukan IP dikembalikan apa adanya (misalnya hostname).
    """
    raw = meta.get("targets") or ""
    if isinstance(raw, (list, tuple)):
        items = raw
    else:
        items = re.split(r"[,\s]+", str(raw))
    out: set[str] = set()
    max_expand = 65536
    for token in items:
        token = str(token).strip()
        if not token:
            continue
        try:
            if "/" in token:
                net = ipaddress.ip_network(token, strict=False)
                for ip in net:
                    if len(out) >= max_expand:
                        out.add("# rentang terlalu besar: %s" % token)
                        break
                    out.add(str(ip))
                continue
            if "*" in token:
                parts = token.split(".")
                pools = []
                for part in parts:
                    if part == "*":
                        pools.append([str(x) for x in range(256)])
                    elif part.isdigit() and 0 <= int(part) <= 255:
                        pools.append([part])
                    else:
                        pools = None
                        break
                if pools:
                    for combo in itertools.product(*pools):
                        if len(out) >= max_expand:
                            out.add("# wildcard terlalu besar: %s" % token)
                            break
                        out.add(".".join(combo))
                    continue
            if "-" in token:
                start_s, end_s = [x.strip() for x in token.split("-", 1)]
                if "." not in end_s and "." in start_s:
                    end_s = start_s.rsplit(".", 1)[0] + "." + end_s
                start = ipaddress.ip_address(start_s)
                end = ipaddress.ip_address(end_s)
                for n in range(int(start), int(end) + 1):
                    if len(out) >= max_expand:
                        out.add("# rentang terlalu besar: %s" % token)
                        break
                    out.add(str(ipaddress.ip_address(n)))
                continue
            out.add(str(ipaddress.ip_address(token)))
        except (ValueError, TypeError):
            out.add(token)
    return sorted(out)


def _compress_ips(items: list[str]) -> list[str]:
    """Ringkas IP berurutan menjadi rentang: 172.24.32.1-172.24.32.20."""
    ips, others = [], []
    for x in items:
        try:
            ips.append((int(ipaddress.ip_address(x)), str(x)))
        except (ValueError, TypeError):
            others.append(str(x))
    ips.sort()
    out = list(others)
    i = 0
    while i < len(ips):
        start_val, start_txt = ips[i]
        end_val, end_txt = start_val, start_txt
        j = i + 1
        while j < len(ips) and ips[j][0] == end_val + 1:
            end_val, end_txt = ips[j]
            j += 1
        if end_val > start_val:
            out.append(f"{start_txt}-{end_txt}")
        else:
            out.append(start_txt)
        i = j
    return out


def _affected_hosts(findings: list[dict], severity_hosts: dict) -> int:
    """Jumlah host unik yang benar-benar terdampak (bukan jumlah target scan).

    Pakai gabungan nama host bila tersedia; bila sebagian finding hanya
    memiliki host_count, jangan pernah mengklaim lebih dari angka yang sudah
    dipakai pada baris per-severity.
    """
    named = set()
    for finding in findings:
        named.update(_finding_hosts(finding))
    estimated = max([int(v or 0) for v in severity_hosts.values()] or [0])
    return max(len(named), estimated)



# ---------------------------------------------------------------------------
# Konsolidasi non-destruktif temuan versi software (seluruh produk Rulebook)
# ---------------------------------------------------------------------------
_PRODUCTS = (
    ("Apache Tomcat", re.compile(r"apache.?tomcat", re.I)),
    ("Apache HTTP Server", re.compile(r"apache(?:(?:http)?\s*server)?", re.I)),
    ("PHP", re.compile(r"\bphp\b", re.I)),
    ("OpenSSL", re.compile(r"\bopenssl\b", re.I)),
)
_RE_INSTALLED = re.compile(r"installed\s+version\s*[:=]\s*([0-9][0-9A-Za-z.\-_]*)", re.I)
_RE_FIXED = re.compile(r"fixed\s+version\s*[:=]\s*([0-9][0-9A-Za-z.\-_]*)", re.I)
_RE_NAME_FIXED = re.compile(r"<\s*([0-9][0-9A-Za-z.\-_]*)")
_RE_VERSION = re.compile(r"(\d+)")


def _outputs_text(finding: dict) -> str:
    """Gabungkan output tunggal dan output per-host untuk analisis versi."""
    chunks = [str(finding.get("output") or "")]
    outputs = finding.get("outputs") or finding.get("output_by_host") or {}
    if isinstance(outputs, str):
        try:
            outputs = json.loads(outputs)
        except (TypeError, ValueError):
            outputs = {}
    if isinstance(outputs, dict):
        chunks.extend(str(value or "") for value in outputs.values())
    return "\n".join(x for x in chunks if x)


def _product_of(finding: dict) -> str | None:
    """Identifikasi produk dari mapping Rulebook, lalu fallback nama/plugin output.

    `software_name` berasal dari kolom rulebook_plugin_rules. Dengan demikian,
    perlindungan tidak terbatas pada Apache/PHP/OpenSSL/Tomcat, tetapi berlaku
    juga untuk produk lain yang sudah dikenali Rulebook (mis. VMware, Jenkins,
    Windows, Grafana, OpenSSH, database, web server, dan middleware).
    """
    mapped = str(finding.get("software_name") or "").strip()
    if mapped:
        return mapped
    hay = "%s %s" % (finding.get("plugin_name") or "", _outputs_text(finding))
    for label, pattern in _PRODUCTS:
        if pattern.search(hay):
            return label
    # Fallback untuk plugin software yang belum memiliki mapping Rulebook:
    # ambil nama produk sebelum ekspresi versi rentan, tetapi hanya dipakai
    # bila caller juga menemukan installed/fixed version.
    name = str(finding.get("plugin_name") or "").strip()
    if "<" in name:
        prefix = re.split(r"<\s*\d", name, maxsplit=1)[0]
        prefix = re.sub(
            r"\b(?:multiple vulnerabilities|multiple security vulnerabilities|"
            r"security update|version detection|vulnerabilities)\b",
            "", prefix, flags=re.I,
        )
        prefix = re.sub(r"\s+", " ", prefix).strip(" -:()")
        if prefix:
            return prefix
    return None


def _version_key(value: str):
    return tuple(int(x) if x.isdigit() else 0 for x in _RE_VERSION.findall(value or ""))


def _ports_of(finding: dict) -> list[str]:
    value = finding.get("ports") or finding.get("ports_json") or []
    if isinstance(value, str):
        try:
            value = json.loads(value)
        except (ValueError, TypeError):
            value = [value]
    return sorted({str(x).strip() for x in (value or []) if str(x).strip()})


def _cves_of(finding: dict) -> list[dict]:
    raw = finding.get("cve") or ""
    if isinstance(raw, str):
        items = [x.strip() for x in re.split(r"[,\s]+", raw) if x.strip()]
    else:
        items = [str(x).strip() for x in raw if str(x).strip()]
    cvss = finding.get("cvss_v4_score") or finding.get("cvss") or ""
    return [{"cve": c, "cvss": str(cvss), "plugin_id": str(finding.get("plugin_id") or ""),
             "severity": finding.get("severity", "")} for c in items]


def consolidate_findings(findings: list[dict]):
    """Gabungkan temuan versi usang per produk+versi. Kembalikan (list, stats)."""
    groups: dict[tuple, list] = {}
    plain: list[dict] = []
    warnings = 0

    for f in findings:
        product = _product_of(f)
        name = str(f.get("plugin_name") or "")
        output = _outputs_text(f)
        has_installed = bool(_RE_INSTALLED.search(output))
        has_fixed = bool(_RE_FIXED.search(output) or _RE_NAME_FIXED.search(name))
        is_version = bool(product and (has_installed or has_fixed or "<" in name))
        if not is_version:
            plain.append(dict(f))
            continue

        m_inst = _RE_INSTALLED.search(output)
        installed = m_inst.group(1) if m_inst else ""
        if not installed:
            # Versi terpasang tidak bisa diekstrak -> jangan dibuang, tampilkan
            # sebagai temuan individual dengan catatan peringatan (aturan 7).
            item = dict(f)
            item["_consolidation_warning"] = (
                "Versi terpasang tidak ditemukan pada plugin_output; temuan ini "
                "sengaja tidak digabungkan agar tidak ada data yang hilang.")
            if product == "OpenSSL":
                item["category"] = "infra"
            plain.append(item)
            warnings += 1
            continue

        m_fixed = _RE_FIXED.search(output) or _RE_NAME_FIXED.search(name)
        fixed = m_fixed.group(1) if m_fixed else ""
        key = (product, installed)
        groups.setdefault(key, []).append((f, fixed))

    merged: list[dict] = []
    cve_appendix: list[dict] = []
    for (product, installed), items in groups.items():
        # Semua produk software diperlakukan non-destruktif: setiap Plugin ID
        # tetap menjadi finding tersendiri. Konsolidasi hanya membuat metadata
        # kelompok dan rekomendasi bersama; severity, host, port, CVE, serta
        # evidence asli tidak diganti dengan synthetic finding.
        group_id = "%s-%s" % (
            re.sub(r"[^A-Za-z0-9]+", "-", product).strip("-").upper(),
            re.sub(r"[^A-Za-z0-9]+", "-", installed).strip("-").upper(),
        )
        fixed_versions = [fx for _, fx in items if fx]
        fixed = max(fixed_versions, key=_version_key) if fixed_versions else ""
        group_note = (
            "%d plugin untuk %s terdeteksi pada versi terpasang %s. "
            "Setiap temuan dipertahankan secara individual agar Plugin ID, "
            "severity, host, port, CVE, dan evidence masing-masing tetap terlihat. "
            "Tindakan perbaikan dapat dikoordinasikan melalui upgrade ke versi "
            "yang masih didukung%s." %
            (len(items), product, installed, (" (minimal %s)" % fixed) if fixed else "")
        )
        group_hosts = sorted({h for f, _ in items for h in _finding_hosts(f)})
        group_ports = sorted({p for f, _ in items for p in _ports_of(f)})
        group_cves = [c for f, _ in items for c in _cves_of(f)]
        plugin_ids = [str(f.get("plugin_id") or "") for f, _ in items]
        for original, _fixed in items:
            item = dict(original)
            item["_consolidation_group"] = group_id
            item["_consolidation_group_size"] = len(items)
            item["_consolidation_group_note"] = group_note
            item["_consolidation_product"] = product
            item["_consolidation_installed"] = installed
            item["_consolidation_fixed"] = _fixed or fixed
            item["_consolidation_warning"] = (
                "Dipertahankan per-plugin; hanya rekomendasi perbaikan yang dikelompokkan."
            )
            merged.append(item)
        cve_appendix.append({
            "product": product,
            "installed": installed,
            "fixed": fixed,
            "plugin_ids": plugin_ids,
            "cves": group_cves,
            "hosts": group_hosts,
            "ports": group_ports,
            "preserved_individually": True,
        })
        continue

    # Non-versi: hapus hanya duplikat persis (plugin_id + host + port)
    seen = set()
    deduped = []
    removed = 0
    for f in plain:
        key = (str(f.get("plugin_id") or ""),
               tuple(sorted(_finding_hosts(f))), tuple(_ports_of(f)))
        if key in seen:
            removed += 1
            continue
        seen.add(key)
        deduped.append(f)

    result = merged + deduped
    result.sort(key=lambda f: (-int(f.get("severity") or 0),
                               -int(f.get("host_count") or 0),
                               str(f.get("plugin_name") or "")))
    preserved = sum(len(items) for items in groups.values())
    stats = {
        "raw": len(findings),
        "after": len(result),
        "groups": len(groups),
        # Backward compatibility: tidak ada lagi plugin software yang
        # diganti oleh synthetic CONSOL finding.
        "plugins_merged": 0,
        "plugins_preserved_individually": preserved,
        "apache_plugins_preserved": sum(
            len(items) for (product, _), items in groups.items()
            if product == "Apache HTTP Server"
        ),
        "warnings": warnings,
        "dedup_removed": removed,
    }
    return result, {"stats": stats, "cve_appendix": cve_appendix}


def build_summary(meta: dict, findings: list[dict], source: str = "upload",
                  severity_hosts: dict | None = None) -> dict:
    sev_counts = Counter()
    host_sets = {label: set() for label in SEV_LABELS}
    for f in findings:
        sev = int(f.get("severity") or 0)
        label = SEV_LABELS[sev] if 0 <= sev < len(SEV_LABELS) else "Info"
        sev_counts[label] += 1
        host_sets[label].update(_finding_hosts(f))
    if severity_hosts is None:
        severity_hosts = {}
        for label in SEV_LABELS:
            if host_sets[label]:
                severity_hosts[label] = len(host_sets[label])
            elif sev_counts[label]:
                severity_hosts[label] = int(meta.get("host_count") or 0)
            else:
                severity_hosts[label] = 0
    sev_hosts = {label: int(severity_hosts.get(label) or 0) for label in SEV_LABELS}
    affected_hosts = _affected_hosts(findings, sev_hosts)

    matched = sum(1 for f in findings if f.get("matched") or f.get("finding_name_en"))
    total = len(findings)
    ordered = sorted(findings, key=lambda f: (-int(f.get("severity") or 0),
                                              -int(f.get("host_count") or 0),
                                              f.get("plugin_name") or ""))

    rulebook_counter = Counter()
    recommendations = {}
    for f in findings:
        name_en = f.get("finding_name_en") or ""
        if not name_en:
            continue
        rulebook_counter[name_en] += 1
        rec = f.get("recommendation_id") or ""
        if rec and name_en not in recommendations:
            recommendations[name_en] = rec

    top = []
    for f in ordered[:10]:
        hosts = sorted(_finding_hosts(f))
        top.append({
            "plugin_id": f.get("plugin_id", ""),
            "plugin_name": f.get("plugin_name", ""),
            "severity": SEV_LABELS[int(f.get("severity") or 0)] if 0 <= int(f.get("severity") or 0) < 5 else "Info",
            "host_count": len(hosts) if hosts else int(f.get("host_count") or 0),
            "hosts": hosts,
            "finding_name_en": f.get("finding_name_en", ""),
            "finding_name_id": f.get("finding_name_id", ""),
            "cvss_v4_score": f.get("cvss_v4_score", ""),
            "mapped": bool(f.get("finding_name_en")),
        })

    crit = sev_counts["Critical"]
    high = sev_counts["High"]
    med = sev_counts["Medium"]
    low = sev_counts["Low"]
    info = sev_counts["Info"]
    host_total = int(meta.get("host_count") or 0)
    if total == 0:
        narrative = "Tidak ada finding yang tercatat pada hasil pemindaian ini."
    else:
        parts = [f"Hasil pemindaian mencatat {total} finding pada {affected_hosts} host "
                 f"terdampak (dari {host_total} host dalam ruang lingkup)."]
        if crit or high:
            parts.append(f" Temuan prioritas utama: {crit} Critical dan {high} High yang perlu ditindaklanjuti segera.")
        elif med:
            parts.append(f" Tidak ada temuan Critical/High; {med} temuan Medium menjadi prioritas utama.")
        else:
            parts.append(" Tidak ada temuan Critical/High/Medium.")
        if low or info:
            parts.append(f" Sebagai pelengkap, terdapat {low} Low dan {info} Info.")
        if matched:
            parts.append(f" Sebanyak {matched} dari {total} finding ({round(matched / total * 100)}%) berhasil dipetakan ke rulebook VA.")
        narrative = "".join(parts)

    conn = connect()
    try:
        ids = {r[0]: r[1] for r in conn.execute(
            "SELECT finding_name_en, finding_name_id FROM rulebook_findings").fetchall()}
    finally:
        conn.close()

    return {
        "generated_at": _now(),
        "source": source,
        "scan": {
            "name": meta.get("name") or "Laporan Nessus",
            "targets": meta.get("targets") or "",
            "host_count": host_total,
            "affected_host_count": affected_hosts,
            "policy": meta.get("policy") or "",
            "scanned_at": meta.get("scanned_at") or "",
            "host_names": list(meta.get("host_names") or []),
            "client": meta.get("client") or "",
            "version": meta.get("version") or "",
        },
        "totals": {
            "findings": total,
            "matched": matched,
            "unmatched": total - matched,
            "match_rate": round(matched / total * 100) if total else 0,
            "unique_hosts": affected_hosts,
        },
        "severity_counts": {k: sev_counts[k] for k in ("Critical", "High", "Medium", "Low", "Info")},
        "severity_hosts": {k: sev_hosts[k] for k in ("Critical", "High", "Medium", "Low", "Info")},
        "severity_host_list": {k: sorted(host_sets[k]) for k in ("Critical", "High", "Medium", "Low", "Info")},
        "top_findings": top,
        "rulebook_findings": [
            {"finding_name_en": k, "finding_name_id": ids.get(k, ""), "count": v,
             "recommendation_id": recommendations.get(k, "")}
            for k, v in sorted(rulebook_counter.items(), key=lambda x: -x[1])
        ],
        "executive_summary": narrative,
    }


SEV_COLOR = {"Critical": "#dc2626", "High": "#ea580c", "Medium": "#ca8a04",
             "Low": "#16a34a", "Info": "#0284c7"}


def sev_color(value) -> str:
    return SEV_COLOR.get(str(value or "").strip(), "#64748b")


def _pie_svg(counts: dict) -> str:
    """Donut chart severity murni SVG (aman untuk print, tanpa JS)."""
    import math
    total = sum(int(counts.get(k) or 0) for k in SEV_LABELS)
    if total == 0:
        return ('<div class="pie"><svg viewBox="0 0 100 100" width="130" height="130">'
                '<circle cx="50" cy="50" r="42" fill="none" stroke="#e2e8f0" stroke-width="14"/>'
                '</svg><div class="pie-total">0<small>finding</small></div></div>')
    circumference = 2 * math.pi * 42
    offset = 0.0
    parts = []
    for key in SEV_LABELS:
        value = int(counts.get(key) or 0)
        if not value:
            continue
        length = circumference * value / total
        parts.append(
            f'<circle cx="50" cy="50" r="42" fill="none" stroke="{SEV_COLOR[key]}" '
            f'stroke-width="14" stroke-dasharray="{length:.2f} {circumference - length:.2f}" '
            f'stroke-dashoffset="{-offset:.2f}" transform="rotate(-90 50 50)"/>')
        offset += length
    return (f'<div class="pie"><svg viewBox="0 0 100 100" width="130" height="130">{"".join(parts)}</svg>'
            f'<div class="pie-total">{total}<small>finding</small></div></div>')


def _pie_legend(counts: dict) -> str:
    rows = []
    for key in SEV_LABELS:
        value = int(counts.get(key) or 0)
        rows.append(
            f'<div class="lg"><i style="background:{SEV_COLOR[key]}"></i>'
            f'<span>{key}</span><b>{value}</b></div>')
    return '<div class="legend">' + "".join(rows) + '</div>'


def _product_key(name: str) -> str:
    """Buang suffix versi/Range agar temuan versi yang sama bisa dikelompokkan."""
    return re.sub(r"\s+\d[\d.]*(?:\s*<.*)?$", "", (name or "").strip()).strip(" -:")


def _consolidation_note(details: list[dict] | None) -> str:
    """Catatan audit: temuan versi berulang sebaiknya satu tindakan perbaikan."""
    e = html.escape
    groups = {}
    for d in details or []:
        plugin = d.get("plugin") or {}
        name = str(plugin.get("plugin_name") or "")
        if not re.search(r"<\s*\d", name):
            continue
        fields = d.get("fields") or {}
        label = str((fields.get("finding_name_id") or fields.get("finding_name_en") or {}).get("value") or "")
        key = (_product_key(name), label)
        groups.setdefault(key, []).append(str(plugin.get("plugin_id") or ""))
    notes = []
    for (product, label), pids in sorted(groups.items(), key=lambda x: -len(x[1])):
        if len(pids) < 3:
            continue
        sample = ", ".join(pids[:5]) + (" …" if len(pids) > 5 else "")
        notes.append(f"<b>{e(product)}</b>: {len(pids)} temuan versi "
                     f"({e(sample)}) mengarah pada satu akar penyebab"
                     + (f" — {e(label)}" if label else "")
                     + ". Konsolidasikan menjadi satu tindakan upgrade/patch; "
                       "daftar plugin tetap dipertahankan sebagai inventaris.")
    if not notes:
        return ""
    return ("<p class='note'><b>Catatan konsolidasi:</b> " + "<br>".join(notes) + "</p>")


def _severity_pie(summary: dict, title: str) -> str:
    """Donut chart distribusi severity (CSS murni, tanpa dependency)."""
    e = html.escape
    counts = summary.get("severity_counts") or {}
    order = ["Critical", "High", "Medium", "Low", "Info"]
    total = sum(int(counts.get(k) or 0) for k in order)
    stops, legend = [], []
    start = 0.0
    for key in order:
        n = int(counts.get(key) or 0)
        if not n or not total:
            continue
        pct = n / total * 100
        stops.append(f"{SEV_COLOR[key]} {start:.2f}% {start + pct:.2f}%")
        start += pct
        legend.append(
            f"<div class='pie-lg'><i style='background:{SEV_COLOR[key]}'></i>"
            f"<span>{key}</span><b>{n}</b></div>")
    gradient = "conic-gradient(" + ",".join(stops) + ")" if stops else "#e2e8f0"
    return (
        f"<div class='pie-card'><h4>{e(title)}</h4><div class='pie-row'>"
        f"<div class='pie' style='background:{gradient}'>"
        f"<div class='pie-hole'><b>{total}</b><small>finding</small></div></div>"
        f"<div class='pie-legend'>{''.join(legend) or '<span class=meta>Tidak ada finding</span>'}</div>"
        f"</div></div>")


def render_team_report(split: dict, details_infra: list[dict] | None = None,
                       details_web: list[dict] | None = None) -> str:
    """Satu laporan HTML dengan dua bagian: Infrastructure dan Web Application."""
    e = html.escape
    infra, web = split["infra"], split["web"]
    name = e(split.get("report_name") or infra["scan"]["name"])

    def summary_table(summary, title):
        counts = summary["severity_counts"]
        ip_lists = summary.get("severity_host_list") or {}
        host_counts = summary["severity_hosts"]
        rows = ""
        for k in ("Critical", "High", "Medium", "Low", "Info"):
            ips = ip_lists.get(k) or []
            cell = (f"<div class='ip-list'>{', '.join(e(x) for x in ips)}</div>" if ips
                    else (f"<span class='meta'>{host_counts[k]} host (IP tidak tercatat)</span>"
                          if counts[k] else "-"))
            rows += (f"<tr><td><span class='sev' style='background:{SEV_COLOR[k]}'>{k}</span></td>"
                     f"<td>{counts[k]}</td><td>{cell}</td></tr>")
        total_findings = sum(counts.values())
        return (f"<div class='sum-card'><h4>{e(title)}</h4>"
                f"<table><thead><tr><th>Severity</th><th>Jumlah Finding</th>"
                f"<th>IP Terdampak</th></tr></thead><tbody>{rows}</tbody>"
                f"<tfoot><tr><th>Total</th><th>{total_findings}</th><th></th></tr></tfoot></table></div>")

    def detail_section(summary, details, accent, number, label):
        detail_html = ""
        for index, d in enumerate(details or [], start=1):
            fields = d.get("fields") or {}
            plugin = d.get("plugin") or {}
            frows = "".join(
                (f"<tr><th>{e(v.get('label', ''))}</th>"
                 f"<td><span class='sev' style='background:{sev_color(v.get('value'))}'>{e(str(v.get('value') or '-'))}</span></td></tr>"
                 if v.get('label') == 'Severity' else
                 f"<tr><th>{e(v.get('label', ''))}</th><td><pre>{e(str(v.get('value') or '-'))}</pre></td></tr>")
                for v in fields.values()
            )
            detail_html += (
                f"<section class='finding'><h3>{index}. {e(str(plugin.get('plugin_name', '')))} "
                f"<small>Plugin {e(str(plugin.get('plugin_id', '')))}</small></h3>"
                f"<table class='fields'>{frows}</table></section>"
            )
        all_findings = (summary.get("top_findings") or []) + (summary.get("other_findings") or [])
        findings_table = ""
        if all_findings:
            rows = "".join(
                f"<tr><td>{i + 1}</td><td>{e(str(f.get('plugin_name') or ''))}</td>"
                f"<td><span class='sev' style='background:{SEV_COLOR.get(f.get('severity'), '#64748b')}'>{e(str(f.get('severity')))}</span></td>"
                f"<td>{f.get('host_count', 0)}</td><td>{e(str(f.get('finding_name_en') or '-'))}</td></tr>"
                for i, f in enumerate(all_findings)
            )
            findings_table = (f"<table><thead><tr><th>No</th><th>Nama Plugin</th><th>Severity</th>"
                              f"<th>Host unik</th><th>Temuan Rulebook</th></tr></thead><tbody>{rows}</tbody></table>")
        affected = int((summary.get("totals") or {}).get("unique_hosts")
                       or (summary.get("scan") or {}).get("affected_host_count")
                       or max((summary.get("severity_hosts") or {}).values(), default=0) or 0)
        return (f"<h3 style='color:{accent}'>{number} {label}</h3>"
                f"<p class='meta'>Finding: <b>{summary['totals']['findings']}</b> · Dipetakan: "
                f"<b>{summary['totals']['matched']}</b> ({summary['totals']['match_rate']}%) · "
                f"Host terdampak: <b>{affected}</b></p>"
                f"<p class='lead'>{e(summary['executive_summary'])}</p>"
                f"{_consolidation_note(details)}"
                f"<h4>Tabel Temuan</h4>{findings_table}"
                f"<h4>Detail Temuan</h4>"
                f"{detail_html or '<p class=\"meta\">Tidak ada detail temuan.</p>'}")

    scope = infra["scan"]
    scope_ranges = _compress_ips(split.get("target_hosts") or split.get("scope_hosts") or [])
    scope_target_html = (
        "<div class='ip-grid3'>" + "".join(
            f"<span class='ip-cell mono'>{e(x)}</span>" for x in scope_ranges[:300]
        ) + "</div>"
        + (f"<p class='meta'>Menampilkan 300 rentang pertama dari {len(scope_ranges)}.</p>"
           if len(scope_ranges) > 300 else "")
    ) if scope_ranges else "-"
    scope_hosts_raw = sorted({str(h).strip() for h in (split.get("scope_hosts") or [])
                              if str(h).strip()})
    scope_ip_html = (
        "<div class='ip-grid3'>" + "".join(
            f"<span class='ip-cell mono'>{e(x)}</span>" for x in scope_hosts_raw[:500]
        ) + "</div>"
        + (f"<p class='meta'>Menampilkan 500 IP pertama dari {len(scope_hosts_raw)}.</p>"
           if len(scope_hosts_raw) > 500 else "")
    ) if scope_hosts_raw else "-"
    return f"""<!doctype html><html lang="id"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>{name} — Laporan Nessus v7</title>
<style>
*{{box-sizing:border-box}} body{{font-family:system-ui,-apple-system,Segoe UI,Roboto,sans-serif;color:#1e293b;margin:0;background:#f8fafc}}
.wrap{{max-width:980px;margin:0 auto;padding:48px 32px;background:white;min-height:100vh}}
h1{{font-size:28px;margin:0 0 4px}} h2{{font-size:20px;margin:32px 0 12px;border-bottom:2px solid #e2e8f0;padding-bottom:6px}}
h3{{font-size:15px;margin:22px 0 8px}} h3 small{{font-weight:400;color:#64748b}}
.meta{{color:#64748b;font-size:13px;line-height:1.7}} .lead{{background:#f1f5f9;border-left:4px solid #2563eb;padding:12px 16px;border-radius:6px;line-height:1.7;margin:12px 0}}
.note{{background:#fffbeb;border-left:4px solid #f59e0b;padding:10px 14px;border-radius:6px;line-height:1.7;font-size:12.5px;margin:12px 0}}
table{{width:100%;border-collapse:collapse;font-size:13px;margin-top:8px}} th,td{{border:1px solid #e2e8f0;padding:8px 10px;text-align:left;vertical-align:top}}
thead th{{background:#f1f5f9}} tfoot th{{background:#f8fafc}} td pre{{white-space:pre-wrap;word-break:break-word;font-family:inherit;margin:0}}
table.scope th{{width:190px;background:#f8fafc}} table.scope ul{{margin:0;padding-left:18px}}
.sev{{color:white;padding:2px 8px;border-radius:10px;font-size:11px;font-weight:700}}
.pie-grid{{display:grid;grid-template-columns:1fr 1fr;gap:16px;margin-bottom:16px}}
.pie-card{{border:1px solid #e2e8f0;border-radius:10px;padding:14px;break-inside:avoid;background:#fff}}
.pie-card h4{{margin:0 0 10px;font-size:12px;color:#64748b;text-transform:uppercase;letter-spacing:.8px}}
.pie-row{{display:flex;align-items:center;gap:18px}}
.pie{{position:relative;width:104px;height:104px;flex:0 0 104px;border-radius:50%}}
.pie-hole{{position:absolute;inset:18px;background:#fff;border-radius:50%;display:flex;flex-direction:column;align-items:center;justify-content:center}}
.pie-hole b{{font-size:19px;line-height:1;color:#0f172a}} .pie-hole small{{font-size:9px;color:#64748b}}
.pie-legend{{display:flex;flex-direction:column;gap:5px;font-size:11px;flex:1}}
.pie-lg{{display:flex;align-items:center;gap:7px}} .pie-lg i{{width:9px;height:9px;border-radius:2px;flex:0 0 9px}}
.pie-lg b{{margin-left:auto;color:#0f172a}}
.sum-grid{{display:grid;grid-template-columns:1fr 1fr;gap:16px}}
.sum-card{{border:1px solid #e2e8f0;border-radius:8px;padding:14px;break-inside:avoid}}
.sum-card h4{{margin:0 0 10px;font-size:13px}}
.ip-list{{font-size:10.5px;color:#475569;line-height:1.6;word-break:break-all;max-width:380px}}
.ip-list .meta{{color:#94a3b8}}
.chart{{display:flex;align-items:center;gap:12px;margin-bottom:10px}}
.pie{{position:relative;width:130px;height:130px;flex:0 0 130px}}
.pie-total{{position:absolute;inset:0;display:flex;flex-direction:column;align-items:center;justify-content:center;font-weight:700;font-size:18px}}
.pie-total small{{font-size:10px;color:#64748b;font-weight:400}}
.legend{{display:flex;flex-direction:column;gap:3px;font-size:11px;flex:1}}
.legend .lg{{display:flex;align-items:center;gap:6px}} .legend i{{width:9px;height:9px;border-radius:2px}}
.legend b{{margin-left:auto}}
.subbab{{border-left:5px solid #2563eb;padding-left:14px;margin:20px 0}} .subbab.web{{border-left-color:#7c3aed}}
.finding{{margin:14px 0;padding:14px;border:1px solid #e2e8f0;border-radius:8px;break-inside:avoid}}
.finding h3{{margin:0 0 8px}} .fields th{{width:210px;background:#f8fafc}}
.ip-grid{{display:grid;grid-template-columns:repeat(5,minmax(0,1fr));gap:4px 10px;margin:10px 0 4px}}
.ip-grid3{{display:grid;grid-template-columns:repeat(3,minmax(0,1fr));gap:4px 10px;margin:2px 0}}
@media(max-width:760px){{.ip-grid3{{grid-template-columns:repeat(2,minmax(0,1fr))}}}}
.ip-cell{{font-size:11.5px;color:#475569;padding:3px 6px;border-radius:5px;background:#f8fafc;border:1px solid #f1f5f9;white-space:nowrap;overflow:hidden;text-overflow:ellipsis}}
@media(max-width:760px){{.ip-grid{{grid-template-columns:repeat(2,minmax(0,1fr))}}}}
@media print{{.ip-grid{{grid-template-columns:repeat(5,minmax(0,1fr))}} .ip-grid3{{grid-template-columns:repeat(3,minmax(0,1fr))}}}}
footer{{margin-top:40px;color:#94a3b8;font-size:12px;border-top:1px solid #e2e8f0;padding-top:12px}}
@media print{{body{{background:white}} .wrap{{padding:0}} .sum-grid{{grid-template-columns:1fr 1fr}}}}
@media(max-width:760px){{.sum-grid{{grid-template-columns:1fr}}}}
</style></head><body><div class="wrap">
<h1>{name}</h1>
<div class="meta">Dibuat: {e(split['generated_at'])} · Infra: {split['counts']['infra']} finding · Web: {split['counts']['web']} finding</div>

<h2>1. Ruang Lingkup</h2>
<table class="scope"><tbody>
<tr><th>Nama laporan</th><td>{name}</td></tr>
<tr><th>Target</th><td>{scope_target_html}</td></tr>
<tr><th>Jumlah host (ruang lingkup)</th><td><b>{scope.get('host_count', 0)}</b>{scope_ip_html}</td></tr>
<tr><th>Host terdampak</th><td>{infra.get('totals', {}).get('unique_hosts', 0)} (infra) · {web.get('totals', {}).get('unique_hosts', 0)} (web)</td></tr>
<tr><th>Waktu scan</th><td>{e(str(scope.get('scanned_at') or 'Tidak tercatat pada data scan'))}</td></tr>
</tbody></table>

<h2>2. Ringkasan Temuan</h2>
<div class="pie-grid">{_severity_pie(infra, 'Infrastruktur')}{_severity_pie(web, 'Web Application')}</div>
<div class="sum-grid">
  {summary_table(infra, '2.1 Infrastruktur')}
  {summary_table(web, '2.2 Web Application')}
</div>

<h2>3. Tabel Temuan &amp; Detail Temuan</h2>
<div class="subbab infra">{detail_section(infra, details_infra, classify_color_infra(), '3.1', 'Infrastruktur')}</div>
<div class="subbab web">{detail_section(web, details_web, classify_color_web(), '3.2', 'Web Application')}</div>

<footer>Dibuat oleh Nessus Report v7 · {e(split['generated_at'])}</footer>
</div></body></html>"""


def classify_color_infra() -> str:
    return "#2563eb"


def classify_color_web() -> str:
    return "#7c3aed"


def render_html(summary: dict, details: list[dict] | None = None) -> str:
    """Laporan HTML mandiri (print ke PDF lewat browser)."""
    e = html.escape
    scan = summary["scan"]
    counts = summary["severity_counts"]
    hosts = summary["severity_hosts"]
    ip_lists = summary.get("severity_host_list") or {}
    rows = ""
    for k in ("Critical", "High", "Medium", "Low", "Info"):
        ips = ip_lists.get(k) or []
        cell = (", ".join(e(x) for x in ips) if ips else
                (f"{hosts[k]} host (IP tidak tercatat)" if counts[k] else "-"))
        rows += (f"<tr><td><span class='sev' style='background:{SEV_COLOR[k]}'>{k}</span></td>"
                 f"<td>{counts[k]}</td><td>{cell}</td></tr>")
    top_rows = "".join(
        f"<tr><td>{e(str(f['plugin_name']))}</td>"
        f"<td><span class='sev sm' style='background:{SEV_COLOR.get(f['severity'], '#64748b')}'>{e(f['severity'])}</span></td>"
        f"<td>{f['host_count']}</td><td>{e(str(f.get('finding_name_en') or '-'))}</td></tr>"
        for f in summary["top_findings"]
    )
    detail_html = ""
    for d in (details or []):
        fields = d.get("fields") or {}
        plugin = d.get("plugin") or {}
        frows = "".join(
            (f"<tr><th>{e(v.get('label', ''))}</th>"
             f"<td><span class='sev' style='background:{sev_color(v.get('value'))}'>{e(str(v.get('value') or '-'))}</span></td></tr>"
             if v.get('label') == 'Severity' else
             f"<tr><th>{e(v.get('label', ''))}</th><td><pre>{e(str(v.get('value') or '-'))}</pre></td></tr>")
            for v in fields.values()
        )
        detail_html += (
            f"<section class='finding'><h3>{e(str(plugin.get('plugin_name', '')))} "
            f"<small>Plugin {e(str(plugin.get('plugin_id', '')))} · {e(str(d.get('match', {}).get('confidence', '')))}</small></h3>"
            f"<table class='fields'>{frows}</table></section>"
        )

    affected = int(summary.get("totals", {}).get("unique_hosts")
                   or scan.get("affected_host_count") or max(hosts.values()) or 0)
    return f"""<!doctype html><html lang="id"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>{e(scan['name'])} — Laporan Nessus</title>
<style>
*{{box-sizing:border-box}} body{{font-family:system-ui,-apple-system,Segoe UI,Roboto,sans-serif;color:#1e293b;margin:0;background:#f8fafc}}
.wrap{{max-width:960px;margin:0 auto;padding:48px 32px;background:white;min-height:100vh}}
h1{{font-size:28px;margin:0 0 4px}} h2{{font-size:19px;margin:32px 0 12px;border-bottom:2px solid #e2e8f0;padding-bottom:6px}}
h3{{font-size:15px;margin:0 0 10px}} h3 small{{font-weight:400;color:#64748b}}
.meta{{color:#64748b;font-size:13px;line-height:1.7}} .lead{{background:#f1f5f9;border-left:4px solid #2563eb;padding:14px 18px;border-radius:6px;line-height:1.7}}
table{{width:100%;border-collapse:collapse;font-size:13px;margin-top:8px}} th,td{{border:1px solid #e2e8f0;padding:8px 10px;text-align:left;vertical-align:top}}
thead th{{background:#f1f5f9}} td pre{{white-space:pre-wrap;word-break:break-word;font-family:inherit;margin:0}}
.sev{{color:white;padding:2px 8px;border-radius:10px;font-size:11px;font-weight:700}} .sev.sm{{font-size:10px}}
.finding{{margin:18px 0;padding:16px;border:1px solid #e2e8f0;border-radius:8px;break-inside:avoid}}
.fields th{{width:210px;background:#f8fafc}} footer{{margin-top:40px;color:#94a3b8;font-size:12px;border-top:1px solid #e2e8f0;padding-top:12px}}
@media print{{body{{background:white}} .wrap{{padding:0}}}}
</style></head><body><div class="wrap">
<h1>{e(scan['name'])}</h1>
<div class="meta">Target: {e(scan['targets'] or '-')}<br>Host terdampak: {affected} · Ruang lingkup: {scan['host_count']} host · Policy: {e(scan['policy'] or '-')}<br>
Scan: {e(str(scan['scanned_at'] or 'Tidak tercatat pada data scan'))} · Dibuat: {e(summary['generated_at'])}</div>
<h2>Ringkasan Eksekutif</h2><p class="lead">{e(summary['executive_summary'])}</p>
<p class="meta">Total finding: <b>{summary['totals']['findings']}</b> · Dipetakan ke rulebook: <b>{summary['totals']['matched']}</b> ({summary['totals']['match_rate']}%)</p>
<h2>Ringkasan per Severity</h2>
<table><thead><tr><th>Severity</th><th>Jumlah Finding</th><th>IP Terdampak</th></tr></thead><tbody>{rows}</tbody></table>
<h2>Temuan Prioritas</h2>
<table><thead><tr><th>Nama Plugin</th><th>Severity</th><th>Host unik</th><th>Temuan Rulebook</th></tr></thead><tbody>{top_rows or '<tr><td colspan="4">Tidak ada finding.</td></tr>'}</tbody></table>
{detail_html}
<footer>Dibuat oleh Nessus Report · {e(summary['generated_at'])} · Data dari Nessus dan rulebook VA.</footer>
</div></body></html>"""
